// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The reference consumer: what a product does with ASR, from its signed profile to a sealed
//! vault, using the profiles shipped in `profiles/`. The signing key is a throwaway generated here;
//! a real deployment signs offline and supplies the anchor (INV-001, INV-021).

use std::path::Path;
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use asr_core::{
    Capability, CapabilityStatus, ErrorKind, EventKind, EventSink, Identifier, MemorySink, State,
    TrustDomain,
};
// The guarded and secret-memory tests below are Linux only, and so is what only they use.
#[cfg(target_os = "linux")]
use asr_core::UnavailableReason;
use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};
#[cfg(target_os = "linux")]
use asr_memory::BufferKind;
use asr_memory::LockRequirement;
use asr_memory::process::HardenOptions;
use asr_policy::{Policy, RuntimeMode, TrustAnchors, sign_policy};
use asr_runtime::{ExpectedPolicy, StartOptions, Started, memory_config, start, vault_config};
use asr_secrets::{IntegrityResponse, SecretClass, Vault};
use asr_storage::{PolicyFloor, StoredVault};

/// Installed Releases, as the release check's own tests make them.
#[cfg(target_os = "linux")]
#[path = "../../asr-release/tests/it/support.rs"]
mod release;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
#[cfg(target_os = "linux")]
fn to_log(line: &str) {
    use std::io::Write as _;
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

const HARDEN: HardenOptions = HardenOptions {
    suppress_core_dumps: true,
    lock_all_memory: false,
    protect_from_debuggers: true,
    limit_core_files_only: false,
    forbid_new_privileges: false,
    windows_core_dumps: None,
};

const PRODUCTION: StartOptions = StartOptions {
    mode: RuntimeMode::Production,
    harden: HARDEN,
    release: None,
    vault: None,
    tpm: false,
};

const DEVELOPMENT: StartOptions = StartOptions {
    mode: RuntimeMode::Development,
    harden: HARDEN,
    release: None,
    vault: None,
    tpm: false,
};

fn profile(name: &str) -> TestResult<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profiles")
        .join(name);
    Ok(std::fs::read(path)?)
}

/// The client's shipped profile (version 1) at another version.
fn vault_at(version: u64) -> TestResult<Vec<u8>> {
    let text = String::from_utf8(profile("example-client.toml")?)?;
    assert_eq!(text.matches("\nversion = 1").count(), 1);
    Ok(text
        .replace("\nversion = 1", &format!("\nversion = {version}"))
        .into_bytes())
}

/// A folder of its own under the test target's temporary folder, removed when dropped.
struct Folder(std::path::PathBuf);

impl Folder {
    fn new(name: &str) -> asr_core::Result<Self> {
        let tag = u64::from_be_bytes(asr_crypto::random::array()?);
        Ok(Self(
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{tag:016x}")),
        ))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A product as installed: its policy floor, created at 0 in a folder of its own.
struct Installed {
    floor: PolicyFloor,
    folder: Folder,
}

impl Installed {
    fn new(expected: &ExpectedPolicy) -> asr_core::Result<Self> {
        let folder = Folder::new("installed")?;
        let floor = PolicyFloor::create(&folder.0, &expected.product, &expected.policy)?;
        Ok(Self { floor, folder })
    }

    /// The floor as the next start opens it: a fresh instance, read from the file.
    fn reopen(&self, expected: &ExpectedPolicy) -> asr_core::Result<PolicyFloor> {
        PolicyFloor::open(&self.folder.0, &expected.product, &expected.policy)
    }

    fn floor_file(&self, expected: &ExpectedPolicy) -> std::path::PathBuf {
        self.folder
            .0
            .join(format!("policy-{}.floor", expected.policy.as_str()))
    }
}

struct Signer {
    key: SlhDsaSha2_256sSigningKey,
}

impl Signer {
    fn new() -> TestResult<Self> {
        let seed: [u8; SEED_LEN] = asr_crypto::random::array()?;
        Ok(Self {
            key: SlhDsaSha2_256sSigningKey::from_seed(&seed),
        })
    }

    fn anchors(&self) -> TrustAnchors {
        std::iter::once(self.key.verifying_key()).collect()
    }

    fn sign(&self, policy: &[u8]) -> TestResult<Vec<u8>> {
        Ok(sign_policy(policy, &self.key)?.into_bytes())
    }

    /// Start a freshly installed product, whose floor is 0.
    fn start(
        &self,
        policy: &[u8],
        expected: &ExpectedPolicy,
        events: &Arc<dyn EventSink>,
    ) -> asr_core::Result<Started> {
        let installed = Installed::new(expected)?;
        self.start_on(policy, expected, &installed.floor, events)
    }

    /// Start with the floor the product keeps.
    fn start_on(
        &self,
        policy: &[u8],
        expected: &ExpectedPolicy,
        floor: &PolicyFloor,
        events: &Arc<dyn EventSink>,
    ) -> asr_core::Result<Started> {
        let sig = sign_policy(policy, &self.key)?;
        start(
            policy,
            Some(sig.as_bytes()),
            &self.anchors(),
            expected,
            floor,
            PRODUCTION,
            events,
        )
    }
}

fn expect(name: &str, trust_domain: TrustDomain) -> TestResult<ExpectedPolicy> {
    Ok(ExpectedPolicy {
        product: id(name)?,
        trust_domain,
        policy: id(name)?,
    })
}

fn vault_product() -> TestResult<ExpectedPolicy> {
    expect("example-client", TrustDomain::PersonalSecrets)
}

fn sink() -> (Arc<MemorySink>, Arc<dyn EventSink>) {
    let memory = Arc::new(MemorySink::new(64));
    let dynamic: Arc<dyn EventSink> = memory.clone();
    (memory, dynamic)
}

/// The kinds, in order, of the events a sink recorded.
fn kinds(memory: &MemorySink) -> Vec<EventKind> {
    memory.events().iter().map(|e| e.kind).collect()
}

fn id(s: &str) -> TestResult<Identifier> {
    Ok(Identifier::new(s)?)
}

#[test]
fn a_desktop_product_starts_and_runs_a_vault_from_its_signed_profile() -> TestResult {
    let signer = Signer::new()?;
    let started = signer.start(
        &profile("example-client.toml")?,
        &vault_product()?,
        &sink().1,
    )?;
    assert!(started.policy().is_signed());
    let report = started.capabilities();
    assert_eq!(
        report.status(Capability::SoftwareCrypto),
        CapabilityStatus::Available
    );
    assert_eq!(
        report.status(Capability::MemoryLock),
        CapabilityStatus::Available
    );
    // Nothing is claimed that was not probed (INV-024).
    assert_eq!(
        report.status(Capability::Tpm2),
        CapabilityStatus::NotImplemented
    );

    let config = started.vault_config(id("personal")?);
    assert_eq!(config.scope.domain(), TrustDomain::PersonalSecrets);
    assert_eq!(config.on_integrity_failure, IntegrityResponse::Seal);
    let memory = started.memory();
    let new = Vault::create(
        config,
        memory.clone(),
        Arc::new(MemorySink::new(64)),
        b"passphrase",
    )?;
    let vault = new.vault;
    vault.unlock(b"passphrase")?;
    let stored = vault.encrypt(SecretClass::RecoverablePassword, b"s3cret")?;
    let h = vault.open_object(&stored, SecretClass::RecoverablePassword, None)?;
    assert_eq!(vault.with_plaintext(h, <[u8]>::to_vec)?, b"s3cret");
    // Every buffer is page-locked: the policy requires it, and the allocation would have failed.
    assert_eq!(memory.config().lock, LockRequirement::Required);
    assert_eq!(memory.stats().lock_failures, 0);

    // The profile says a verified integrity failure seals.
    let mut bad = stored.clone();
    if let Some(last) = bad.last_mut() {
        *last ^= 1;
    }
    assert!(
        vault
            .open_object(&bad, SecretClass::RecoverablePassword, None)
            .is_err()
    );
    assert_eq!(vault.state(), State::Sealed);
    assert_eq!(
        memory.stats().live_buffers,
        1,
        "only the recovery secret is left"
    );
    drop(new.recovery_secret);
    assert_eq!(memory.stats().live_buffers, 0);
    Ok(())
}

#[test]
fn a_server_profile_needs_core_dump_suppression() -> TestResult {
    let signer = Signer::new()?;
    let result = signer.start(
        &profile("example-server.toml")?,
        &expect("example-server", TrustDomain::Communications)?,
        &sink().1,
    );
    if cfg!(windows) {
        // ASR cannot suppress core dumps on Windows (docs/known-limitations.md), so a server
        // profile cannot start there, and says why.
        let err = result.err().ok_or("a server profile started on Windows")?;
        assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
        assert_eq!(err.capability(), Some(Capability::CoreDumpSuppression));
    } else {
        let started = result?;
        assert_eq!(
            started
                .capabilities()
                .status(Capability::CoreDumpSuppression),
            CapabilityStatus::Available
        );
        let config = started.vault_config(id("outbound-queue")?);
        assert_eq!(config.on_integrity_failure, IntegrityResponse::Quarantine);
    }
    Ok(())
}

#[test]
fn production_start_refuses_unsigned_tampered_or_foreign_policies() -> TestResult {
    let signer = Signer::new()?;
    let policy = profile("example-client.toml")?;
    let anchors = signer.anchors();
    let expected = vault_product()?;
    let installed = Installed::new(&expected)?;
    let events = sink().1;
    let kind = |r: asr_core::Result<Started>| r.err().map(|e| e.kind());

    assert_eq!(
        kind(start(
            &policy,
            None,
            &anchors,
            &expected,
            &installed.floor,
            PRODUCTION,
            &events
        )),
        Some(ErrorKind::SignatureInvalid),
        "unsigned (INV-008)"
    );
    let sig = signer.sign(&policy)?;
    let mut tampered = policy.clone();
    let at = tampered.len() / 2;
    if let Some(b) = tampered.get_mut(at) {
        *b ^= 0x20;
    }
    assert_eq!(
        kind(start(
            &tampered,
            Some(&sig),
            &anchors,
            &expected,
            &installed.floor,
            PRODUCTION,
            &events
        )),
        Some(ErrorKind::SignatureInvalid),
        "one byte changed after signing"
    );
    let stranger = Signer::new()?;
    assert_eq!(
        kind(start(
            &policy,
            Some(&stranger.sign(&policy)?),
            &anchors,
            &expected,
            &installed.floor,
            PRODUCTION,
            &events
        )),
        Some(ErrorKind::SignatureInvalid),
        "signed by a key that is not an anchor"
    );
    assert_eq!(
        kind(start(
            &policy,
            Some(&sig),
            &TrustAnchors::new(),
            &expected,
            &installed.floor,
            PRODUCTION,
            &events
        )),
        Some(ErrorKind::SignatureInvalid),
        "no anchors at all"
    );
    // Nothing refused before acceptance moved the floor.
    assert_eq!(installed.floor.min_version()?, 0);
    Ok(())
}

#[test]
fn a_validly_signed_profile_for_another_product_is_refused() -> TestResult {
    let signer = Signer::new()?;
    let vault = profile("example-client.toml")?;
    let kind = |r: asr_core::Result<Started>| r.err().map(|e| e.kind());

    // A genuine, validly signed client profile, started as the server (same trust anchor).
    let (memory, events) = sink();
    assert_eq!(
        kind(signer.start(
            &vault,
            &expect("example-server", TrustDomain::PersonalSecrets)?,
            &events
        )),
        Some(ErrorKind::PolicyViolation),
        "wrong product"
    );
    // Right product, wrong trust domain.
    assert_eq!(
        kind(signer.start(
            &vault,
            &expect("example-client", TrustDomain::Communications)?,
            &events
        )),
        Some(ErrorKind::PolicyViolation),
        "wrong trust domain"
    );
    // Right product and domain, wrong policy id.
    let other_id = ExpectedPolicy {
        policy: id("something-else")?,
        ..vault_product()?
    };
    assert_eq!(
        kind(signer.start(&vault, &other_id, &events)),
        Some(ErrorKind::PolicyViolation),
        "wrong policy id"
    );
    // Each refusal was recorded, and none was accepted.
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused; 3]);
    Ok(())
}

#[test]
fn a_rolled_back_policy_version_is_refused() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    let floor = &installed.floor;

    // Version 2 is accepted, and `start` raised the floor to it: the product did nothing.
    let (memory, events) = sink();
    signer.start_on(&vault_at(2)?, &product, floor, &events)?;
    assert_eq!(kinds(&memory), vec![EventKind::PolicyAccepted]);
    assert_eq!(floor.min_version()?, 2);

    // Version 1, validly signed, is now a rollback.
    let (memory, events) = sink();
    let err = signer
        .start_on(&vault_at(1)?, &product, floor, &events)
        .err()
        .ok_or("an older policy started")?;
    assert_eq!(err.kind(), ErrorKind::PolicyViolation);
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused]);
    assert_eq!(
        memory.events().first().and_then(|e| e.error),
        Some(ErrorKind::PolicyViolation)
    );
    assert_eq!(floor.min_version()?, 2, "a refusal never lowers the floor");

    // The version at the floor starts again.
    signer.start_on(&vault_at(2)?, &product, floor, &sink().1)?;
    assert_eq!(installed.reopen(&product)?.min_version()?, 2);
    Ok(())
}

#[test]
fn a_product_keeps_its_vault_and_policy_floor_across_restarts() -> TestResult {
    let signer = Signer::new()?;
    let folder = Folder::new("reference-product")?;
    let vault_dir = folder.0.join("vault");
    let product = vault_product()?;
    let profile = profile("example-client.toml")?;
    let version = Policy::parse(&profile)?.version();

    // Installation: the floor is created once, then the vault. `start` raises the floor itself.
    let floor = PolicyFloor::create(&folder.0, &product.product, &product.policy)?;
    assert_eq!(floor.min_version()?, 0);
    let started = signer.start_on(&profile, &product, &floor, &sink().1)?;
    assert_eq!(floor.min_version()?, version);
    let new = StoredVault::create(
        &vault_dir,
        started.vault_config(id("personal")?),
        started.memory(),
        sink().1,
        b"passphrase",
    )?;
    new.vault.unlock(b"passphrase")?;
    // Stored as `objects/<id>.asro` in the vault's folder; only the id is kept.
    let object = new
        .vault
        .encrypt(SecretClass::RecoverablePassword, b"s3cret")?;
    drop((new, started, floor));

    // A restart: the floor, the policy and the vault come back from disk.
    let floor = PolicyFloor::open(&folder.0, &product.product, &product.policy)?;
    let started = signer.start_on(&profile, &product, &floor, &sink().1)?;
    let vault = StoredVault::open(
        &vault_dir,
        started.vault_config(id("personal")?),
        started.memory(),
        sink().1,
    )?;
    vault.unlock(b"passphrase")?;
    // Read back from the folder, by the id it is stored under.
    let h = vault.open_object(&object, SecretClass::RecoverablePassword)?;
    assert_eq!(vault.with_plaintext(h, <[u8]>::to_vec)?, b"s3cret");
    drop((vault, started));

    // An update to a newer version starts, and raises the floor.
    drop(signer.start_on(&vault_at(version + 1)?, &product, &floor, &sink().1)?);
    drop(floor);

    // Once a newer version has been accepted, the shipped one is a rollback, across restarts.
    let floor = PolicyFloor::open(&folder.0, &product.product, &product.policy)?;
    assert_eq!(floor.min_version()?, version + 1);
    let (memory, events) = sink();
    let err = signer
        .start_on(&profile, &product, &floor, &events)
        .err()
        .ok_or("an older policy started")?;
    assert_eq!(err.kind(), ErrorKind::PolicyViolation);
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused]);
    Ok(())
}

/// The process is hardened before the policy is read, so a policy that is refused leaves it
/// hardened. In a child process, whose first start this is.
#[cfg(target_os = "linux")]
#[test]
fn start_hardens_before_it_reads_the_policy() -> TestResult {
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "child_starts_with_a_bad_policy", "--ignored"])
        .env("ASR_RUNTIME_CHILD", "1")
        .output()?;
    let out = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success() && out.contains("1 passed"), "{out}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "runs only as a child of start_hardens_before_it_reads_the_policy"]
fn child_starts_with_a_bad_policy() -> TestResult {
    use asr_memory::process::was_dumpable_before_hardening;
    if std::env::var_os("ASR_RUNTIME_CHILD").is_none() {
        return Ok(());
    }
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    assert_eq!(was_dumpable_before_hardening(), None, "not hardened yet");
    let refused = start(
        b"not a policy",
        None,
        &TrustAnchors::new(),
        &product,
        &installed.floor,
        PRODUCTION,
        &sink().1,
    );
    assert!(refused.is_err());
    assert!(was_dumpable_before_hardening().is_some());
    Ok(())
}

#[test]
fn a_floor_another_process_raised_is_seen() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    // Two instances of the product, each with the floor it opened at 0.
    let first = &installed.floor;
    let second = installed.reopen(&product)?;
    signer.start_on(&vault_at(3)?, &product, &second, &sink().1)?;

    // The first has not looked at the file since it opened it; `start` reads it again.
    let (memory, events) = sink();
    let err = signer
        .start_on(&vault_at(2)?, &product, first, &events)
        .err()
        .ok_or("a version another process moved past started")?;
    assert_eq!(err.kind(), ErrorKind::PolicyViolation);
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused]);
    assert_eq!(second.min_version()?, 3);
    Ok(())
}

#[test]
fn a_floor_for_another_product_or_policy_is_refused() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let vault = profile("example-client.toml")?;
    for (name, other) in [
        (
            "another policy",
            ExpectedPolicy {
                policy: id("something-else")?,
                ..product.clone()
            },
        ),
        (
            "another product",
            ExpectedPolicy {
                product: id("example-server")?,
                ..product.clone()
            },
        ),
    ] {
        let installed = Installed::new(&other)?;
        let (memory, events) = sink();
        let signed = signer.start_on(&vault, &product, &installed.floor, &events);
        let unsigned = start(
            &vault,
            None,
            &signer.anchors(),
            &product,
            &installed.floor,
            DEVELOPMENT,
            &events,
        );
        for (mode, result) in [("signed", signed), ("unsigned", unsigned)] {
            assert_eq!(
                result.err().map(|e| e.kind()),
                Some(ErrorKind::InvalidArgument),
                "{name}, {mode}"
            );
        }
        assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused; 2], "{name}");
        assert_eq!(installed.floor.min_version()?, 0, "{name}: not raised");
    }
    Ok(())
}

#[test]
fn a_missing_or_damaged_floor_refuses_the_policy() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let vault = profile("example-client.toml")?;
    let installed = Installed::new(&product)?;
    let file = installed.floor_file(&product);
    let anchors = signer.anchors();
    // Both the production path (a signed policy) and the development path (an unsigned one) read
    // the floor here, and neither may fall back to 0.
    let attempts = |memory: &Arc<MemorySink>,
                    events: &Arc<dyn EventSink>|
     -> TestResult<[Option<ErrorKind>; 2]> {
        let signed = signer.start_on(&vault, &product, &installed.floor, events);
        let unsigned = start(
            &vault,
            None,
            &anchors,
            &product,
            &installed.floor,
            DEVELOPMENT,
            events,
        );
        assert_eq!(kinds(memory), vec![EventKind::PolicyRefused; 2]);
        Ok([signed, unsigned].map(|r| r.err().map(|e| e.kind())))
    };

    // A bit of the stored version flipped: the record parses, and its checksum does not match.
    let mut bytes = std::fs::read(&file)?;
    let at = bytes
        .len()
        .checked_sub(48 + 1)
        .ok_or("floor record too short")?;
    if let Some(b) = bytes.get_mut(at) {
        *b ^= 0x01;
    }
    std::fs::write(&file, &bytes)?;
    let (memory, events) = sink();
    assert_eq!(
        attempts(&memory, &events)?,
        [Some(ErrorKind::IntegrityFailure); 2],
        "bad checksum"
    );

    // Gone after it was opened: never read as 0.
    std::fs::remove_file(&file)?;
    let (memory, events) = sink();
    assert_eq!(
        attempts(&memory, &events)?,
        [Some(ErrorKind::InvalidState); 2],
        "missing"
    );

    // Not a floor record at all.
    std::fs::write(&file, b"not a floor")?;
    let (memory, events) = sink();
    assert_eq!(
        attempts(&memory, &events)?,
        [Some(ErrorKind::UnsupportedFormat); 2],
        "malformed"
    );
    Ok(())
}

/// A sink that, when `start` accepts the policy, has another instance of the product raise the
/// floor: what a second process can do between `start`'s check of the floor and its raise.
struct RaiseOnAccept {
    floor: PolicyFloor,
    to: u64,
    events: Arc<MemorySink>,
}

impl EventSink for RaiseOnAccept {
    fn record(&self, event: &asr_core::SecurityEvent) {
        if event.kind == EventKind::PolicyAccepted {
            assert!(
                self.floor.record(self.to).is_ok(),
                "the other instance raises"
            );
        }
        self.events.record(event);
    }
}

#[test]
fn a_floor_raised_during_start_stops_it() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    let memory = Arc::new(MemorySink::new(64));
    let events: Arc<dyn EventSink> = Arc::new(RaiseOnAccept {
        floor: installed.reopen(&product)?,
        to: 3,
        events: memory.clone(),
    });

    // Version 2 passes the first check against floor 0, and every capability check; the raise
    // at the end finds 3 and refuses, so start-up stops.
    let err = signer
        .start_on(&vault_at(2)?, &product, &installed.floor, &events)
        .err()
        .ok_or("started on a version another process moved past")?;
    assert_eq!(err.kind(), ErrorKind::PolicyViolation);
    let recorded = memory.events();
    assert_eq!(
        recorded.first().map(|e| e.kind),
        Some(EventKind::PolicyAccepted)
    );
    assert_eq!(
        recorded.last().map(|e| (e.kind, e.error)),
        Some((
            EventKind::OperationRefused,
            Some(ErrorKind::PolicyViolation)
        ))
    );
    // The floor stays where the other instance put it.
    assert_eq!(installed.reopen(&product)?.min_version()?, 3);
    Ok(())
}

#[test]
fn an_unsigned_development_policy_is_held_to_the_floor_but_never_raises_it() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    signer.start_on(&vault_at(2)?, &product, &installed.floor, &sink().1)?;
    let unsigned = |version| -> TestResult<asr_core::Result<Started>> {
        Ok(start(
            &vault_at(version)?,
            None,
            &signer.anchors(),
            &product,
            &installed.floor,
            DEVELOPMENT,
            &sink().1,
        ))
    };

    // Below the floor: refused, even in development.
    assert_eq!(
        unsigned(1)?.err().map(|e| e.kind()),
        Some(ErrorKind::PolicyViolation)
    );
    // Above it: starts, and leaves the floor where it was. Anyone who can write the policy file
    // could have written this version.
    let started = unsigned(9)?;
    assert!(started.as_ref().is_ok_and(|s| !s.policy().is_signed()));
    assert_eq!(installed.floor.min_version()?, 2);
    assert_eq!(installed.reopen(&product)?.min_version()?, 2);
    Ok(())
}

#[test]
fn a_policy_this_host_cannot_run_never_raises_the_floor() -> TestResult {
    let signer = Signer::new()?;
    let product = vault_product()?;
    let installed = Installed::new(&product)?;
    signer.start_on(&vault_at(1)?, &product, &installed.floor, &sink().1)?;
    // Version 2 names a hardware profile, which cannot start here.
    let text = String::from_utf8(vault_at(2)?)?.replace("profile = \"P0\"", "profile = \"P1\"");
    let (memory, events) = sink();
    assert!(
        signer
            .start_on(text.as_bytes(), &product, &installed.floor, &events)
            .is_err()
    );
    let recorded = memory.events();
    assert_eq!(
        recorded.first().map(|e| e.kind),
        Some(EventKind::PolicyAccepted)
    );
    assert_eq!(
        recorded.last().map(|e| e.kind),
        Some(EventKind::OperationRefused)
    );
    // It never started, so the host can go back to the policy it ran before.
    assert_eq!(installed.reopen(&product)?.min_version()?, 1);
    signer.start_on(&vault_at(1)?, &product, &installed.floor, &sink().1)?;
    assert_eq!(installed.floor.min_version()?, 1);
    Ok(())
}

#[test]
fn events_record_acceptance_and_each_kind_of_refusal() -> TestResult {
    let signer = Signer::new()?;
    let vault = profile("example-client.toml")?;

    let (memory, events) = sink();
    signer.start(&vault, &vault_product()?, &events)?;
    assert_eq!(kinds(&memory), vec![EventKind::PolicyAccepted]);

    // Unsigned.
    let (memory, events) = sink();
    let anchors = signer.anchors();
    let installed = Installed::new(&vault_product()?)?;
    let refused = start(
        &vault,
        None,
        &anchors,
        &vault_product()?,
        &installed.floor,
        PRODUCTION,
        &events,
    );
    assert!(refused.is_err());
    let recorded = memory.events();
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused]);
    assert_eq!(
        recorded.first().and_then(|e| e.error),
        Some(ErrorKind::SignatureInvalid)
    );

    // Foreign product.
    let (memory, events) = sink();
    assert!(
        signer
            .start(
                &vault,
                &expect("example-server", TrustDomain::Communications)?,
                &events
            )
            .is_err()
    );
    assert_eq!(kinds(&memory), vec![EventKind::PolicyRefused]);
    assert_eq!(
        memory.events().first().and_then(|e| e.error),
        Some(ErrorKind::PolicyViolation)
    );

    // Accepted, then a required capability is unavailable: a hardware profile.
    let text = String::from_utf8(vault)?.replace("profile = \"P0\"", "profile = \"P1\"");
    let (memory, events) = sink();
    assert!(
        signer
            .start(text.as_bytes(), &vault_product()?, &events)
            .is_err()
    );
    let recorded = memory.events();
    assert_eq!(
        recorded.first().map(|e| e.kind),
        Some(EventKind::PolicyAccepted)
    );
    assert_eq!(
        recorded.last().map(|e| e.kind),
        Some(EventKind::OperationRefused)
    );
    assert!(
        recorded
            .iter()
            .any(|e| e.kind == EventKind::CapabilityUnavailable && e.capability.is_some())
    );

    // A server profile on Windows: core-dump suppression is unavailable.
    if cfg!(windows) {
        let (memory, events) = sink();
        assert!(
            signer
                .start(
                    &profile("example-server.toml")?,
                    &expect("example-server", TrustDomain::Communications)?,
                    &events
                )
                .is_err()
        );
        let recorded = memory.events();
        assert!(recorded.iter().any(|e| {
            e.kind == EventKind::CapabilityUnavailable
                && e.capability == Some(Capability::CoreDumpSuppression)
        }));
        assert_eq!(
            recorded.last().and_then(|e| e.error),
            Some(ErrorKind::CapabilityUnavailable)
        );
    }
    Ok(())
}

#[test]
fn a_hardware_profile_does_not_start_on_software_alone() -> TestResult {
    let signer = Signer::new()?;
    let text = String::from_utf8(profile("example-client.toml")?)?;
    assert!(text.contains("profile = \"P0\""));
    for p in ["P1", "P2", "P3", "P4"] {
        let raised = text.replace("profile = \"P0\"", &format!("profile = \"{p}\""));
        let err = signer
            .start(raised.as_bytes(), &vault_product()?, &sink().1)
            .err()
            .ok_or("a hardware profile started")?;
        // Not implemented, never silently downgraded to P0 (INV-002, INV-024).
        assert!(
            matches!(
                err.kind(),
                ErrorKind::NotImplemented | ErrorKind::CapabilityUnavailable
            ),
            "{p}: {err}"
        );
    }
    Ok(())
}

#[test]
fn settings_map_from_the_policy_exactly() -> TestResult {
    let policy = Policy::parse(&profile("example-server.toml")?)?;
    let config = vault_config(&policy, id("queue")?);
    assert_eq!(config.scope.domain(), TrustDomain::Communications);
    assert_eq!(config.scope.product(), &id("example-server")?);
    assert_eq!(config.policy, id("example-server")?);
    assert_eq!(config.vault, id("queue")?);
    assert_eq!(config.kdf, policy.cryptography().password_kdf);
    assert_eq!(config.max_wraps_per_key, 1_000_000);
    assert_eq!(config.auth_failure_limit, 5);
    assert_eq!(config.idle_timeout, Duration::from_secs(900));
    assert_eq!(config.max_session, Duration::from_secs(28_800));
    assert_eq!(config.on_integrity_failure, IntegrityResponse::Quarantine);

    let memory = memory_config(&policy)?;
    assert_eq!(memory.max_sensitive_bytes, 16 * 1024 * 1024);
    assert_eq!(memory.max_buffers, 4096);
    assert_eq!(memory.lock, LockRequirement::Required);
    Ok(())
}

#[test]
fn every_shipped_profile_maps_to_its_own_scope() -> TestResult {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let mut scopes = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let policy = Policy::parse(&std::fs::read(&path)?)?;
        let config = vault_config(&policy, id("default")?);
        assert_eq!(
            config.scope.product(),
            policy.product(),
            "{}",
            path.display()
        );
        scopes.push(config.scope);
    }
    assert!(scopes.len() >= 2, "the two examples at least");
    // No two products share a scope, so no two share a key hierarchy (INV-014, INV-019).
    let mut encoded: Vec<Vec<u8>> = scopes.iter().map(asr_core::SecurityScope::encode).collect();
    encoded.sort();
    encoded.dedup();
    assert_eq!(encoded.len(), scopes.len());
    Ok(())
}

/// The client's shipped profile, requiring `extra` as well.
#[cfg(target_os = "linux")]
fn vault_requiring(extra: &str) -> TestResult<Vec<u8>> {
    let text = String::from_utf8(profile("example-client.toml")?)?;
    let from = "require-capabilities = [\"zeroize-on-drop\", \"memory-lock\", \"software-crypto\"]";
    assert_eq!(text.matches(from).count(), 1);
    let to = format!(
        "require-capabilities = [\"zeroize-on-drop\", \"memory-lock\", \"software-crypto\", \"{extra}\"]"
    );
    Ok(text.replace(from, &to).into_bytes())
}

/// Whether CI requires the secret-memory tests to run.
#[cfg(target_os = "linux")]
fn secret_memory_required() -> bool {
    std::env::var_os("ASR_REQUIRE_SECRET_MEMORY").is_some_and(|v| v == "1")
}

/// A policy that requires secret memory does not start where `memfd_secret` is missing, and says
/// why, though guarded buffers work here: no fallback.
#[cfg(target_os = "linux")]
#[test]
fn a_secret_memory_policy_refuses_to_start_without_it_and_says_why() -> TestResult {
    use asr_memory::test_hooks::{SecretMemoryFault, fail_secret_memory};

    const ENOSYS: &str = "memfd_secret is missing: the kernel is older than 5.14 or secretmem is off (secretmem.enable)";
    let signer = Signer::new()?;
    fail_secret_memory(Some(SecretMemoryFault::NoSystemCall));
    let (memory, events) = sink();
    let refused = signer.start(
        &vault_requiring("secret-memory")?,
        &vault_product()?,
        &events,
    );
    // Guarded buffers still work on this thread, under the same hook.
    let guarded = signer.start(
        &vault_requiring("guarded-allocation")?,
        &vault_product()?,
        &sink().1,
    );
    fail_secret_memory(None);

    let err = refused
        .err()
        .ok_or("a secret-memory policy started without memfd_secret")?;
    assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
    assert_eq!(err.capability(), Some(Capability::SecretMemory));
    assert_eq!(err.context(), ENOSYS);
    let recorded = memory.events();
    assert!(
        recorded
            .iter()
            .any(|e| e.kind == EventKind::CapabilityUnavailable
                && e.capability == Some(Capability::SecretMemory)
                && e.context == ENOSYS),
        "{recorded:?}"
    );
    assert_eq!(
        recorded.last().map(|e| e.kind),
        Some(EventKind::OperationRefused)
    );

    let guarded = guarded?;
    assert_eq!(
        guarded.capabilities().status(Capability::GuardedAllocation),
        CapabilityStatus::Available
    );
    assert_eq!(
        guarded.capabilities().status(Capability::SecretMemory),
        CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
    );
    Ok(())
}

/// A policy that requires guarded buffers gets a runtime that hands out only guarded buffers.
#[cfg(target_os = "linux")]
#[test]
fn a_guarded_policy_gets_guarded_buffers() -> TestResult {
    let signer = Signer::new()?;
    let started = signer.start(
        &vault_requiring("guarded-allocation")?,
        &vault_product()?,
        &sink().1,
    )?;
    assert_eq!(
        started.capabilities().status(Capability::GuardedAllocation),
        CapabilityStatus::Available
    );
    let memory = started.memory();
    assert_eq!(memory.config().buffers, BufferKind::Guarded);
    let mut buf = memory.alloc(48)?;
    buf.expose_mut().fill(9);
    assert!(buf.ct_eq(&[9; 48]));
    Ok(())
}

/// A policy that requires secret memory gets a runtime that hands out only secret-memory buffers,
/// and an allocation that cannot get one fails with nothing counted, never a guarded or heap
/// buffer instead.
#[cfg(target_os = "linux")]
#[test]
fn a_secret_memory_policy_gets_secret_memory_and_never_falls_back() -> TestResult {
    use asr_memory::test_hooks::{SecretMemoryFault, fail_secret_memory};

    let signer = Signer::new()?;
    let started = match signer.start(
        &vault_requiring("secret-memory")?,
        &vault_product()?,
        &sink().1,
    ) {
        Ok(started) => started,
        Err(err)
            if !secret_memory_required() && err.capability() == Some(Capability::SecretMemory) =>
        {
            to_log(&format!("SKIPPED: secret memory unavailable here ({err})"));
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let memory = started.memory();
    assert_eq!(memory.config().buffers, BufferKind::SecretMemory);
    let buf = memory.alloc(32)?;
    assert!(buf.is_locked());
    let before = memory.stats();

    fail_secret_memory(Some(SecretMemoryFault::NoSystemCall));
    let refused = memory.alloc(32);
    fail_secret_memory(None);
    let err = refused
        .err()
        .ok_or("an allocation fell back without memfd_secret")?;
    assert_eq!(err.capability(), Some(Capability::SecretMemory));
    assert_eq!(memory.stats(), before, "nothing left counted");
    Ok(())
}

/// A product names its folder in its source, for as long as it runs. A test's is new each time, so it is kept
/// here: LeakSanitizer reports what nothing refers to any more.
#[cfg(target_os = "linux")]
fn kept(folder: String) -> &'static str {
    static KEPT: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let folder: &'static str = folder.leak();
    KEPT.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(folder);
    folder
}

/// Start the client as a program installed from a Release, whose files are in a folder of
/// their own. `prepare` gets that folder and this program's contents.
#[cfg(target_os = "linux")]
fn start_from_release(
    policy: &[u8],
    prepare: impl FnOnce(&Path, &[u8]) -> TestResult,
) -> TestResult<(asr_core::Result<Started>, Arc<MemorySink>)> {
    let folder = release::Folder::new("start")?;
    prepare(
        &folder.0.join("release"),
        &std::fs::read(std::env::current_exe()?)?,
    )?;
    let options = StartOptions {
        release: Some(asr_runtime::Installed {
            folder: kept(folder.path("release")?),
            project: release::PROJECT,
            program: LISTED,
        }),
        ..PRODUCTION
    };
    let signer = Signer::new()?;
    let expected = vault_product()?;
    let installed = Installed::new(&expected)?;
    let (memory, events) = sink();
    let started = start(
        policy,
        Some(&signer.sign(policy)?),
        &signer.anchors(),
        &expected,
        &installed.floor,
        options,
        &events,
    );
    Ok((started, memory))
}

/// The path the test Releases list this program at.
#[cfg(target_os = "linux")]
const LISTED: &str = "/usr/bin/demo";

/// The product's process is closed to debuggers by the time the check runs, so this also shows that
/// such a process can read its own program.
#[cfg(target_os = "linux")]
#[test]
fn a_policy_that_requires_release_integrity_starts_only_the_listed_program() -> TestResult {
    let policy = vault_requiring("release-integrity")?;
    let own = Capability::ReleaseIntegrity;

    let (started, _) = start_from_release(&policy, |to, program| {
        release::install(to, &[(LISTED, program)])
    })?;
    assert_eq!(
        started?.capabilities().status(own),
        CapabilityStatus::Available
    );

    let changed = "the program is not the one in the signed release";
    let (refused, memory) = start_from_release(&policy, |to, program| {
        let mut other = program.to_vec();
        *other.last_mut().ok_or("not empty")? ^= 1;
        release::install(to, &[(LISTED, &other)])
    })?;
    let err = refused.err().ok_or("a changed program started")?;
    assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
    assert_eq!(err.capability(), Some(own));
    assert_eq!(err.context(), changed);
    assert_eq!(
        kinds(&memory),
        [
            EventKind::PolicyAccepted,
            EventKind::CapabilityUnavailable,
            EventKind::OperationRefused
        ]
    );

    // A product that names no Release cannot meet the policy.
    let signer = Signer::new()?;
    let err = signer
        .start(&policy, &vault_product()?, &sink().1)
        .err()
        .ok_or("started with no Release named")?;
    assert_eq!(err.capability(), Some(own));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_failed_release_check_the_policy_does_not_require_is_recorded() -> TestResult {
    let own = Capability::ReleaseIntegrity;
    let (started, memory) = start_from_release(&profile("example-client.toml")?, |_, _| Ok(()))?;
    assert_eq!(
        started?.capabilities().status(own),
        CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
    );
    let events = memory.events();
    let event = events.get(1).ok_or("no event after the policy's")?;
    assert_eq!(event.kind, EventKind::CapabilityUnavailable);
    assert_eq!(event.capability, Some(own));
    assert_eq!(event.context, "the installed release files are not there");
    assert_eq!(events.len(), 2);
    Ok(())
}

/// The vault itself is tested in `asr-vault-service`. This is what `start` makes of one that is not
/// there.
#[cfg(target_os = "linux")]
#[test]
fn a_product_whose_vault_is_not_there_starts_only_if_its_policy_allows() -> TestResult {
    let own = Capability::IsolatedService;
    let try_start = |policy: &[u8]| -> TestResult<_> {
        let signer = Signer::new()?;
        let expected = vault_product()?;
        let installed = Installed::new(&expected)?;
        let (memory, events) = sink();
        let options = StartOptions {
            vault: Some(asr_runtime::InstalledVault {
                socket: "/nowhere/vault",
                user: "no-such-user",
            }),
            ..PRODUCTION
        };
        let started = start(
            policy,
            Some(&signer.sign(policy)?),
            &signer.anchors(),
            &expected,
            &installed.floor,
            options,
            &events,
        );
        Ok((started, memory))
    };

    let (refused, _) = try_start(&vault_requiring("isolated-service")?)?;
    let err = refused.err().ok_or("started without its vault")?;
    assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
    assert_eq!(err.capability(), Some(own));
    assert_eq!(err.context(), "no such user");

    let (started, memory) = try_start(&profile("example-client.toml")?)?;
    assert!(!started?.capabilities().status(own).is_available());
    let events = memory.events();
    let event = events.get(1).ok_or("no event after the policy's")?;
    assert_eq!(event.kind, EventKind::CapabilityUnavailable);
    assert_eq!(event.capability, Some(own));
    assert_eq!(events.len(), 2);
    Ok(())
}

/// A product that seals its keys to the TPM, on a host whose TPM does not qualify or that has none, or
/// that this test may not open: it starts, unless its policy requires `tpm2`, and the reason is there.
#[cfg(target_os = "linux")]
#[test]
fn a_product_without_a_tpm_that_qualifies_starts_only_if_its_policy_allows() -> TestResult {
    let own = Capability::Tpm2;
    let options = StartOptions {
        tpm: true,
        ..PRODUCTION
    };
    let try_start = |policy: &[u8]| -> TestResult<_> {
        let signer = Signer::new()?;
        let expected = vault_product()?;
        let installed = Installed::new(&expected)?;
        let (memory, events) = sink();
        let started = start(
            policy,
            Some(&signer.sign(policy)?),
            &signer.anchors(),
            &expected,
            &installed.floor,
            options,
            &events,
        );
        Ok((started, memory))
    };
    let (started, memory) = try_start(&profile("example-client.toml")?)?;
    let started = started?;
    if started.capabilities().status(own).is_available() {
        to_log("SKIPPED: this host has a TPM that qualifies and that this user may open");
        return Ok(());
    }
    assert_ne!(
        started.capabilities().status(own),
        CapabilityStatus::NotImplemented
    );
    let events = memory.events();
    let event = events.get(1).ok_or("no event after the policy's")?;
    assert_eq!(event.kind, EventKind::CapabilityUnavailable);
    assert_eq!(event.capability, Some(own));

    let (refused, _) = try_start(&vault_requiring("tpm2")?)?;
    let err = refused.err().ok_or("started without its TPM")?;
    assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
    assert_eq!(err.capability(), Some(own));
    Ok(())
}

/// Otherwise every server would stop at its next restart.
#[cfg(target_os = "linux")]
#[test]
fn a_certificate_that_ran_out_is_recorded_and_does_not_stop_the_start() -> TestResult {
    let policy = vault_requiring("release-integrity")?;
    let (started, memory) = start_from_release(&policy, |to, program| {
        release::install(to, &[(LISTED, program)])?;
        for name in ["SHA384SUMS-demo.cert", "SHA384SUMS-demo.cert.sig"] {
            let old = std::fs::read(release::fixture("ran-out").join(name))?;
            release::write(&to.join(name), &old)?;
        }
        Ok(())
    })?;
    assert_eq!(
        started?.capabilities().status(Capability::ReleaseIntegrity),
        CapabilityStatus::Available
    );
    assert_eq!(
        kinds(&memory),
        [
            EventKind::PolicyAccepted,
            EventKind::ReleaseCertificateOutOfDate
        ]
    );
    Ok(())
}
