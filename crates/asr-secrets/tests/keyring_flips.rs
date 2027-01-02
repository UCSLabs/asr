// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Byte-flip tests for stored keyrings (the keyring counterpart of
//! `inv_004_no_byte_of_an_object_can_change_unnoticed`), and the audit events of the passphrase
//! paths.
//!
//! Every byte of a version 4 keyring made here, and of the committed golden version 4 fixture
//! (read only), is flipped by one bit, and three paths are tried on each result:
//!
//! - `Vault::open` then `unlock(passphrase)`;
//! - `Vault::open` then `reset_passphrase(recovery secret, ...)` from SEALED;
//! - `Vault::open`, `quarantine`, `recover(recovery secret)`.
//!
//! Every one must fail on every flip. The keyring body binds the whole header and both wraps, so each credential authenticates every byte, not only the part it opens: a flip
//! in the other credential's wrap, or (on the recovery paths) in the passphrase cost, fails the
//! body. Before 2026-12-17 the passphrase path accepted a flip in the recovery wrap, and the
//! recovery paths a flip in the passphrase wrap or to a cost the policy allowed.
//!
//! The policy is set just above the keyring's cost, so some flipped costs still pass the parser
//! and `Vault::open`'s policy check; the test asserts that some do, so the recovery paths refuse
//! them by authentication, not by the policy.
//!
//! Every position is flipped on the recovery paths (cheap). The passphrase path runs Argon2id at
//! 64 MiB per attempt, so it is tried at a sample: every header byte, the first and last byte of
//! the passphrase wrap, the recovery wrap and the body, and every 32nd byte. The version byte is
//! also set to each retired version (1 to 3) and to an unknown one (5), which must fail every
//! path.
//!
//! Helpers return `Result` (the workspace's clippy floor allows `unwrap` only in `#[test]`
//! functions).

use std::sync::Arc;
use std::time::Duration;

use asr_core::{EventKind, Identifier, MemorySink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, Vault, VaultConfig};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Test only. Not a real passphrase.
const V4_PASSPHRASE: &[u8] = b"keyring flip test, test only";
/// The golden fixtures' public test passphrase.
const GOLDEN_PASSPHRASE: &[u8] = b"asr golden fixture, test only";

/// The policy for every flipped keyring: just above the version 4 keyring's cost, so flipping one
/// of the low bits of its memory field gives a cost the policy still accepts (65536 to 65569 KiB)
/// and flipping the next one does not (65601). Kept near the floor because every accepted flip,
/// and every unlock that upgrades, runs Argon2id at this cost.
const BIG_POLICY: Argon2idParams = Argon2idParams {
    memory_kib: 64 * 1024 + 64,
    iterations: 4,
    parallelism: 1,
};
/// The cost the version 4 keyring is created at: neighbours of each field are valid values.
const V4_COST: Argon2idParams = Argon2idParams {
    memory_kib: 64 * 1024 + 1,
    iterations: 4,
    parallelism: 1,
};

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

fn config(product: &str, vault: &str, kdf: Argon2idParams) -> asr_core::Result<VaultConfig> {
    Ok(VaultConfig {
        scope: SecurityScope::new(TrustDomain::PersonalSecrets, Identifier::new(product)?),
        vault: Identifier::new(vault)?,
        policy: Identifier::new("test-policy")?,
        kdf,
        max_wraps_per_key: 1_000,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

fn fixture(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    Ok(std::fs::read(path)?)
}

fn open(cfg: &VaultConfig, bytes: &[u8]) -> asr_core::Result<Vault> {
    Vault::open(cfg.clone(), memory(), Arc::new(MemorySink::new(64)), bytes)
}

fn passphrase_path(cfg: &VaultConfig, bytes: &[u8], passphrase: &[u8]) -> bool {
    open(cfg, bytes).and_then(|v| v.unlock(passphrase)).is_ok()
}

fn reset_path(cfg: &VaultConfig, bytes: &[u8], secret: &[u8]) -> bool {
    open(cfg, bytes)
        .and_then(|v| v.reset_passphrase(secret, b"a new passphrase"))
        .is_ok()
}

fn recover_path(cfg: &VaultConfig, bytes: &[u8], secret: &[u8]) -> bool {
    open(cfg, bytes)
        .and_then(|v| v.quarantine("flip test").and_then(|()| v.recover(secret)))
        .is_ok()
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, Box<dyn std::error::Error>> {
    let raw: [u8; 4] = bytes.get(at..at + 4).ok_or("short")?.try_into()?;
    Ok(u32::from_be_bytes(raw))
}

/// Whether a flipped cost still passes the parser and the policy check of `Vault::open`.
fn cost_is_acceptable(bytes: &[u8], cost_at: usize) -> Result<bool, Box<dyn std::error::Error>> {
    let cost = Argon2idParams {
        memory_kib: u32_at(bytes, cost_at)?,
        iterations: u32_at(bytes, cost_at + 4)?,
        parallelism: u32_at(bytes, cost_at + 8)?,
    };
    Ok(cost.validate().is_ok()
        && cost.memory_kib <= BIG_POLICY.memory_kib
        && cost.iterations <= BIG_POLICY.iterations
        && cost.parallelism <= BIG_POLICY.parallelism)
}

/// Where the three cost fields start: after magic, version, domain, product and vault names.
fn cost_offset(product: &str, vault: &str) -> usize {
    4 + 1 + 1 + 1 + product.len() + 1 + vault.len()
}

struct Subject<'a> {
    label: &'a str,
    cfg: VaultConfig,
    bytes: Vec<u8>,
    cost_at: usize,
    passphrase: &'a [u8],
    secret: Vec<u8>,
}

/// The length of the header: after the three cost fields (12 bytes) and the salt (16).
fn header_len(s: &Subject<'_>) -> usize {
    s.cost_at + 12 + 16
}

/// Whether the (slow, Argon2id) passphrase path is tried at byte `i`: every header byte, the first
/// and last byte of each wrap and of the body, and every 32nd byte after that.
fn passphrase_sampled(s: &Subject<'_>, i: usize) -> bool {
    let h = header_len(s);
    i < h
        || [h, h + 59, h + 60, h + 119, h + 120, s.bytes.len() - 1].contains(&i)
        || i.is_multiple_of(32)
}

fn run_flips(s: &Subject<'_>) -> TestResult {
    // Controls: the unflipped keyring opens by every path.
    assert!(
        passphrase_path(&s.cfg, &s.bytes, s.passphrase),
        "{}",
        s.label
    );
    assert!(reset_path(&s.cfg, &s.bytes, &s.secret), "{}", s.label);
    assert!(recover_path(&s.cfg, &s.bytes, &s.secret), "{}", s.label);

    let mut costs_past_the_policy_check = 0usize;
    for i in 0..s.bytes.len() {
        let mut bad = s.bytes.clone();
        *bad.get_mut(i).ok_or("index")? ^= 0x01;
        if passphrase_sampled(s, i) {
            assert!(
                !passphrase_path(&s.cfg, &bad, s.passphrase),
                "{}: byte {i}: the passphrase path accepted a flip",
                s.label
            );
        }
        assert!(
            !reset_path(&s.cfg, &bad, &s.secret),
            "{}: byte {i}: reset accepted a flip",
            s.label
        );
        assert!(
            !recover_path(&s.cfg, &bad, &s.secret),
            "{}: byte {i}: recovery accepted a flip",
            s.label
        );
        let in_cost = (s.cost_at..s.cost_at + 12).contains(&i);
        if in_cost && cost_is_acceptable(&bad, s.cost_at)? {
            assert!(open(&s.cfg, &bad).is_ok(), "{}: byte {i}", s.label);
            costs_past_the_policy_check += 1;
        }
    }
    // Some flipped costs got past the parser and the policy check, so the recovery paths refused
    // them by authentication: the cost binding is exercised, not vacuous.
    assert!(
        costs_past_the_policy_check > 0,
        "{}: no cost flip stayed valid",
        s.label
    );

    // The retired versions (1 to 3) and an unknown one: every path fails.
    for version in [1u8, 2, 3, 5] {
        let mut other = s.bytes.clone();
        *other.get_mut(4).ok_or("index")? = version;
        assert!(
            !passphrase_path(&s.cfg, &other, s.passphrase),
            "{}: version {version}",
            s.label
        );
        assert!(
            !reset_path(&s.cfg, &other, &s.secret),
            "{}: version {version}",
            s.label
        );
        assert!(
            !recover_path(&s.cfg, &other, &s.secret),
            "{}: version {version}",
            s.label
        );
    }
    Ok(())
}

#[test]
fn no_byte_of_a_version_4_keyring_can_change_unnoticed() -> TestResult {
    let create_cfg = config("flip-product", "flip-vault", V4_COST)?;
    let new = Vault::create(
        create_cfg.clone(),
        memory(),
        Arc::new(MemorySink::new(64)),
        V4_PASSPHRASE,
    )?;
    let bytes = new.vault.stored_keyring();
    assert_eq!(bytes.get(4), Some(&4));
    run_flips(&Subject {
        label: "v4",
        cfg: config("flip-product", "flip-vault", BIG_POLICY)?,
        bytes,
        cost_at: cost_offset("flip-product", "flip-vault"),
        passphrase: V4_PASSPHRASE,
        secret: new.recovery_secret.expose().to_vec(),
    })
}

#[test]
fn no_byte_of_the_golden_version_4_keyring_can_change_unnoticed() -> TestResult {
    let bytes = fixture("keyring-v4.bin")?;
    assert_eq!(bytes.get(4), Some(&4));
    run_flips(&Subject {
        label: "golden v4",
        cfg: config("golden-product", "golden-vault", BIG_POLICY)?,
        bytes,
        cost_at: cost_offset("golden-product", "golden-vault"),
        passphrase: GOLDEN_PASSPHRASE,
        secret: fixture("recovery-secret.bin")?,
    })
}

#[test]
fn a_cost_upgrade_that_happens_records_no_skip_event() -> TestResult {
    let cfg = config("flip-product", "flip-vault", V4_COST)?;
    let new = Vault::create(
        cfg.clone(),
        memory(),
        Arc::new(MemorySink::new(64)),
        V4_PASSPHRASE,
    )?;
    let sink = Arc::new(MemorySink::new(64));
    let mut dearer = cfg;
    dearer.kdf.iterations += 1;
    let want = dearer.kdf;
    let vault = Vault::open(dearer, memory(), sink.clone(), &new.vault.stored_keyring())?;
    let before = vault.stored_keyring();
    vault.unlock(V4_PASSPHRASE)?;
    let after = vault.stored_keyring();
    assert_eq!(after.get(4), Some(&4));
    // The stored header carries the policy's cost now, not the cost it was made at. Comparing
    // the whole stored form would not show it: every encode reseals under fresh nonces.
    let at = cost_offset("flip-product", "flip-vault");
    let cost = |bytes: &[u8]| -> Result<[u32; 3], Box<dyn std::error::Error>> {
        Ok([
            u32_at(bytes, at)?,
            u32_at(bytes, at + 4)?,
            u32_at(bytes, at + 8)?,
        ])
    };
    let [memory_kib, iterations, parallelism] = cost(&before)?;
    assert_eq!(
        Argon2idParams {
            memory_kib,
            iterations,
            parallelism
        },
        V4_COST,
        "the cost it was made at"
    );
    let [memory_kib, iterations, parallelism] = cost(&after)?;
    assert_eq!(
        Argon2idParams {
            memory_kib,
            iterations,
            parallelism
        },
        want,
        "the cost was upgraded"
    );
    assert!(
        sink.events()
            .iter()
            .all(|e| e.context != "passphrase cost upgrade skipped")
    );
    Ok(())
}

fn count_resets(sink: &MemorySink) -> usize {
    sink.events()
        .iter()
        .filter(|e| e.kind == EventKind::PassphraseReset)
        .count()
}

#[test]
fn a_passphrase_reset_is_recorded_from_sealed_and_from_quarantined_and_a_refusal_is_not()
-> TestResult {
    let cfg = config("flip-product", "flip-vault", V4_COST)?;
    let sink = Arc::new(MemorySink::new(64));
    let new = Vault::create(cfg, memory(), sink.clone(), V4_PASSPHRASE)?;
    let v = &new.vault;
    // A wrong secret is no reset.
    assert!(v.reset_passphrase(&[1u8; 32], b"x").is_err());
    assert_eq!(count_resets(&sink), 0);
    // From SEALED.
    v.reset_passphrase(new.recovery_secret.expose(), b"second passphrase")?;
    assert_eq!(count_resets(&sink), 1);
    let last = sink.events().into_iter().last().ok_or("no events")?;
    assert_eq!(last.kind, EventKind::PassphraseReset);
    assert_eq!(last.error, None);
    // From QUARANTINED.
    v.quarantine("test")?;
    v.reset_passphrase(new.recovery_secret.expose(), b"third passphrase")?;
    assert_eq!(count_resets(&sink), 2);
    assert_eq!(v.state(), State::Sealed);
    v.unlock(b"third passphrase")?;
    // A plain recover() is not a reset.
    v.lock()?;
    v.quarantine("test")?;
    v.recover(new.recovery_secret.expose())?;
    assert_eq!(count_resets(&sink), 2);
    Ok(())
}
