// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR start-up for a product, in the order the runtime requires:
//!
//! 0. Check that the product's [`PolicyFloor`] is for this product and policy
//!    ([`ExpectedPolicy`]). This compares identifiers held in memory, before the policy or the
//!    floor's file is read.
//! 1. Verify the product's policy, in this order: signed, from a trust anchor and for the runtime
//!    mode ([`asr_policy::load`]); for this product ([`ExpectedPolicy`]); and not older than the
//!    floor, the highest signed version recorded for this product and policy, read again from its
//!    file under its lock (a missing or damaged floor stops start-up here). The policy counts as
//!    accepted only after this. Apart from step 0, nothing start-up does comes before it.
//! 2. Harden the process as the product asks (core dumps, debuggers, whole-process memory lock).
//! 3. Probe what this host really provides ([`asr_memory::probe`], [`asr_crypto::probe`],
//!    [`asr_release::probe`]). The crypto probe runs the known-answer self-test, and comes before the
//!    release probe, which checks that this program is the one its signed Release lists.
//!    Last, [`asr_vault_protocol::probe`] asks the product's vault process whether it is there.
//! 4. Check the capabilities against the report. The runtime itself needs
//!    [`Capability::SoftwareCrypto`] (the crypto known-answer self-test passed) for every policy,
//!    whatever its profile, because every vault it builds uses software crypto; then the policy's
//!    own required capabilities. A missing one stops start-up with
//!    [`ErrorKind::CapabilityUnavailable`] naming it, and why as its context: there is no fallback
//!    (INV-002, INV-018).
//! 5. Record a signed policy's version as the new floor, once everything else has passed, then
//!    hand the product its [`SensitiveMemory`], built from the policy's limits and of the buffer
//!    kind its required capabilities name ([`memory_config`]), and build each
//!    vault's [`VaultConfig`] from the same policy ([`Started::vault_config`]).
//!
//! The tests in `tests/reference_product.rs` are the reference consumer: what a product does with
//! ASR from a signed profile to a sealed vault.

use std::sync::Arc;
use std::time::Duration;

use asr_core::{
    Capability, CapabilityReport, Error, ErrorKind, EventKind, EventSink, Identifier, Result,
    SecurityEvent, SecurityScope, TrustDomain,
};
use asr_memory::process::{HardenOptions, harden, waited_for_attaches_under_way};
use asr_memory::{BufferKind, LockRequirement, MemoryConfig, SensitiveMemory};
use asr_policy::{
    MemoryLockPolicy, Policy, ResponseAction, RuntimeMode, TrustAnchors, VerifiedPolicy, load,
};
pub use asr_release::Installed;
use asr_secrets::{IntegrityResponse, VaultConfig};
use asr_storage::PolicyFloor;
pub use asr_vault_protocol::InstalledVault;

/// A product's ASR, started. Only [`start`] makes one, so its policy is verified and bound to the
/// product.
#[derive(Debug)]
pub struct Started {
    policy: VerifiedPolicy,
    report: CapabilityReport,
    memory: SensitiveMemory,
}

/// What a product is, fixed in its own code and never read from the policy file or from
/// configuration. [`start`] refuses a policy that names anything else, so a validly signed
/// profile for another product cannot be started in its place (the signature context is the same
/// for every product, and one anchor set may sign all of them).
///
/// It carries no minimum version: the lowest version [`start`] accepts is the stored
/// [`PolicyFloor`] it is given, which it reads and raises itself, so a product that starts
/// through [`start`] never handles the version and cannot pass 0. A product that assembles its
/// own start-up from [`asr_policy::load`], [`memory_config`] and [`vault_config`] keeps no floor
/// at all (`docs/known-limitations.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedPolicy {
    /// The product the policy must be for.
    pub product: Identifier,
    /// The trust domain the policy must name.
    pub trust_domain: TrustDomain,
    /// The identifier the policy must carry.
    pub policy: Identifier,
}

impl ExpectedPolicy {
    /// Refuse a floor kept for another product or policy, before anything is loaded: its version
    /// says nothing about this policy.
    fn check_floor(&self, floor: &PolicyFloor) -> Result<()> {
        if floor.product() != &self.product || floor.policy() != &self.policy {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "policy floor is for a different product or policy",
            ));
        }
        Ok(())
    }

    fn check(&self, policy: &Policy) -> Result<()> {
        if policy.product() != &self.product {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "policy is for a different product",
            ));
        }
        if policy.trust_domain() != self.trust_domain {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "policy names a different trust domain",
            ));
        }
        if policy.id() != &self.policy {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "policy has a different identifier",
            ));
        }
        Ok(())
    }
}

/// How a product's build runs ASR: both fixed by the build, never taken from configuration, the
/// environment or any input.
#[derive(Clone, Copy, Debug)]
pub struct StartOptions {
    /// [`RuntimeMode::Production`] in any shipped build: a development runtime accepts an
    /// unsigned policy.
    pub mode: RuntimeMode,
    /// Which process-wide measures to apply. A policy that requires one of them fails the
    /// capability check if it was not applied or did not work.
    pub harden: HardenOptions,
    /// Which installed Release this program is from, so that `start` can check it against the
    /// signed list ([`Capability::ReleaseIntegrity`]). `None`, and the capability is unavailable:
    /// a policy that requires it then stops start-up. `'static`, because it is a constant in the
    /// product's code.
    pub release: Option<Installed<'static>>,
    /// Where the product's vault process is and which user it runs as, so that `start` can ask
    /// whether it is there ([`Capability::IsolatedService`]). `None` for a product that has none.
    /// `'static`, because it is a constant in the product's code. The vault itself starts first.
    pub vault: Option<InstalledVault<'static>>,
    /// This process seals its keys to the host's TPM, so `start` tries it ([`Capability::Tpm2`]). Only
    /// the process that holds the keys sets it, as no other may open the TPM's device: with a vault process that is the vault, not the product.
    pub tpm: bool,
}

fn refuse(events: &dyn EventSink, kind: EventKind, error: &Error, context: &'static str) {
    let mut event = SecurityEvent::new(kind, context);
    event.error = Some(error.kind());
    event.capability = error.capability();
    events.record(&event);
}

/// Record each required capability the report does not show as available, with why as the event's
/// context. For an any-of set, the alternatives are recorded only when none
/// of them is available.
fn record_unavailable(policy: &Policy, report: &CapabilityReport, events: &dyn EventSink) {
    let missing = |capability: Capability| {
        let reason = report.reason(capability).unwrap_or("required by policy");
        let mut event = SecurityEvent::new(EventKind::CapabilityUnavailable, reason);
        event.capability = Some(capability);
        events.record(&event);
    };
    for capability in policy.required_capabilities() {
        if !report.status(capability).is_available() {
            missing(capability);
        }
    }
    let any_of = policy.required_any_of();
    if !any_of.iter().any(|c| report.status(*c).is_available()) {
        for capability in any_of {
            missing(*capability);
        }
    }
}

/// Record what the runtime itself needs, then what the policy needs, and refuse if either is
/// missing. The runtime needs [`Capability::SoftwareCrypto`] whatever the profile: P3 and P4 do
/// not list it, but every vault built here uses software crypto, so a failed known-answer
/// self-test must stop start-up. The error names the first missing capability.
fn check_capabilities(
    policy: &Policy,
    report: &CapabilityReport,
    events: &dyn EventSink,
) -> Result<()> {
    record_unavailable(policy, report, events);
    let own = Capability::SoftwareCrypto;
    if !report.status(own).is_available() && !policy.required_capabilities().contains(&own) {
        let reason = report.reason(own).unwrap_or("required by runtime");
        let mut event = SecurityEvent::new(EventKind::CapabilityUnavailable, reason);
        event.capability = Some(own);
        events.record(&event);
    }
    report.require(&[own])?;
    policy.check_capabilities(report)
}

/// Check the running program against its signed Release, and record what the capability report alone
/// would not show: a check that the product asked for and that failed, though the policy does not
/// require it ([`check_capabilities`] records it when the policy does), and a certificate that ran
/// out, which stops nothing.
fn check_release(
    policy: &Policy,
    report: &mut CapabilityReport,
    release: Option<&Installed<'static>>,
    events: &dyn EventSink,
) {
    let own = Capability::ReleaseIntegrity;
    let checked = asr_release::probe(report, release);
    let (kind, context) = match checked {
        Some(checked) if checked.certificate_in_date => return,
        Some(_) => (
            EventKind::ReleaseCertificateOutOfDate,
            "today is outside the dates of the release's certificate",
        ),
        None => {
            if release.is_some() {
                record_asked(policy, report, own, events);
            }
            return;
        }
    };
    let mut event = SecurityEvent::new(kind, context);
    event.capability = Some(own);
    events.record(&event);
}

/// Record that `debugger-protection` rests on a pause, not on a wait, as the report alone does not show it;
/// or that the capability was refused without such a wait, though the policy does not require it.
/// `waited` is what [`asr_memory::process::waited_for_attaches_under_way`] gave.
fn record_attach_wait(
    policy: &Policy,
    report: &CapabilityReport,
    waited: Option<bool>,
    events: &dyn EventSink,
) {
    let own = Capability::DebuggerProtection;
    if waited != Some(false) {
        return;
    }
    if report.status(own).is_available() {
        let mut event = SecurityEvent::new(
            EventKind::AttachWaitUnavailable,
            "this host gives no way to wait for a debugger that is attaching",
        );
        event.capability = Some(own);
        events.record(&event);
    } else {
        record_asked(policy, report, own, events);
    }
}

/// Record a check that the product asked for and that failed, though the policy does not require it.
/// [`check_capabilities`] records it when the policy does.
fn record_asked(
    policy: &Policy,
    report: &CapabilityReport,
    capability: Capability,
    events: &dyn EventSink,
) {
    if report.status(capability).is_available()
        || policy.required_capabilities().contains(&capability)
        || policy.required_any_of().contains(&capability)
    {
        return;
    }
    let reason = report.reason(capability).unwrap_or("the check failed");
    let mut event = SecurityEvent::new(EventKind::CapabilityUnavailable, reason);
    event.capability = Some(capability);
    events.record(&event);
}

/// Refuse a verified policy older than the stored floor. The floor is read again from its file
/// under its lock, so a floor another process raised is seen, and a floor file that is missing or
/// damaged refuses the policy, never reads as 0.
fn check_floor_version(policy: &VerifiedPolicy, floor: &PolicyFloor) -> Result<()> {
    if policy.policy().version() < floor.min_version()? {
        return Err(Error::new(
            ErrorKind::PolicyViolation,
            "policy version is below the stored floor",
        ));
    }
    Ok(())
}

/// Raise the floor to a signed policy's version, once start-up has passed every check.
/// [`PolicyFloor::record`] reads the stored floor again under its lock and refuses a version below
/// it, so a version another process moved past since [`check_floor_version`] is refused here. An
/// unsigned policy, which only a development runtime accepts, never raises the floor: anyone who
/// can write the policy file could write any version into it.
fn raise_floor(policy: &VerifiedPolicy, floor: &PolicyFloor) -> Result<()> {
    if policy.is_signed() {
        floor.record(policy.policy().version())
    } else {
        Ok(())
    }
}

/// Start ASR for one product. `expected` is what the product is; `floor` is the product's stored
/// policy floor for that policy ([`PolicyFloor::create`] once at install, [`PolicyFloor::open`] at
/// each start); and `options` says how the build runs ASR ([`StartOptions`]).
///
/// The process is hardened first, before the policy is read: what `options.harden` asks for comes
/// from the product, not from the policy, and until it is done other processes of the same user may
/// open this one's memory (`asr_memory::process`). So it stays in force when `start` then fails.
///
/// **Hazard:** `floor` is open before `start` runs, and [`PolicyFloor::open`] waits for a lock that
/// another process of the same user can hold. So call [`asr_memory::process::harden`] yourself, with
/// the same options, as the first thing the program does, before it opens the floor or starts a
/// thread. `start` applies them again and reports what holds.
///
/// `start` applies the floor itself. After the signature and the [`ExpectedPolicy`] check, and
/// before the policy counts as accepted, it refuses a policy older than the floor. Last, once every
/// other check has passed, it raises the floor to a signed policy's version, and a failure there
/// stops start-up. A policy this host cannot run (a capability it lacks, a limit that does not fit)
/// never raises the floor, so the host can go back to the policy it ran before. An unsigned policy
/// (development only) is held to the floor and never raises it. A policy the product takes later
/// with [`VerifiedPolicy::accept_update`] is not recorded here: for a signed one, the product calls
/// [`PolicyFloor::record`] with its version before it uses it.
///
/// Events go to `events`: [`EventKind::PolicyAccepted`] or [`EventKind::PolicyRefused`] (with the
/// error kind; a floor that refuses the policy before acceptance is a refusal), then
/// [`EventKind::CapabilityUnavailable`] for each required capability (the policy's, and software
/// crypto) this host does not provide. Before those, [`EventKind::AttachWaitUnavailable`] if
/// `debugger-protection` is available but ASR could only pause for a debugger that was attaching, or
/// [`EventKind::CapabilityUnavailable`] if it was refused without a wait for one and the policy does not
/// require it. With `options.release`, two more: the same kind of event if
/// the release check failed and the policy does not require it, and
/// [`EventKind::ReleaseCertificateOutOfDate`]. With `options.vault`, the same kind of event if the
/// vault did not answer and the policy does not require it, and with `options.tpm` for a TPM that did
/// not qualify. Then [`EventKind::OperationRefused`] if start-up stops
/// after the policy was accepted, raising the floor included. Events carry no policy bytes and no
/// secrets.
///
/// `options.mode` must be [`RuntimeMode::Production`] in any shipped build, fixed by the build and
/// never taken from configuration, the environment or any input: a development runtime accepts an
/// unsigned policy.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `floor` is for another product or policy than `expected`
/// (checked before anything is loaded); [`ErrorKind::SignatureInvalid`],
/// [`ErrorKind::PolicyInvalid`] or [`ErrorKind::PolicyViolation`] from loading the policy;
/// [`ErrorKind::PolicyViolation`] if the verified policy is not for `expected`, or its version is
/// below the stored floor (checked after the signature and before anything uses the policy, and
/// again when the floor is raised); the floor's own errors if its file is missing
/// ([`ErrorKind::InvalidState`]), too large ([`ErrorKind::ResourceLimit`]), malformed
/// ([`ErrorKind::UnsupportedFormat`]), damaged or for another product or policy
/// ([`ErrorKind::IntegrityFailure`]), or cannot be read, locked or written
/// ([`ErrorKind::Platform`]), each of which stops start-up; [`ErrorKind::CapabilityUnavailable`]
/// naming the first required capability this host does not provide,
/// [`Capability::SoftwareCrypto`] included for every policy; [`ErrorKind::ResourceLimit`] if a
/// policy limit does not fit this platform.
pub fn start(
    policy_bytes: &[u8],
    signature: Option<&[u8]>,
    anchors: &TrustAnchors,
    expected: &ExpectedPolicy,
    floor: &PolicyFloor,
    options: StartOptions,
    events: &Arc<dyn EventSink>,
) -> Result<Started> {
    let events: &dyn EventSink = events.as_ref();
    let mut report = CapabilityReport::baseline();
    harden(&mut report, options.harden);
    let policy = expected
        .check_floor(floor)
        .and_then(|()| load(policy_bytes, signature, anchors, options.mode))
        .and_then(|policy| expected.check(policy.policy()).map(|()| policy))
        .and_then(|policy| check_floor_version(&policy, floor).map(|()| policy))
        .inspect_err(|e| refuse(events, EventKind::PolicyRefused, e, "policy refused"))?;
    events.record(&SecurityEvent::new(
        EventKind::PolicyAccepted,
        "policy accepted",
    ));
    let waited = waited_for_attaches_under_way().filter(|_| options.harden.protect_from_debuggers);
    record_attach_wait(policy.policy(), &report, waited, events);
    let stopped = |e: Error| {
        refuse(events, EventKind::OperationRefused, &e, "start refused");
        e
    };
    let memory = SensitiveMemory::new(memory_config(policy.policy()).map_err(stopped)?);
    asr_memory::probe(&memory, &mut report);
    asr_crypto::probe(&mut report);
    check_release(
        policy.policy(),
        &mut report,
        options.release.as_ref(),
        events,
    );
    asr_vault_protocol::probe(&mut report, options.vault.as_ref());
    if options.vault.is_some() {
        record_asked(
            policy.policy(),
            &report,
            Capability::IsolatedService,
            events,
        );
    }
    if options.tpm {
        asr_tpm::probe(&memory, &mut report);
        record_asked(policy.policy(), &report, Capability::Tpm2, events);
    }
    check_capabilities(policy.policy(), &report, events).map_err(stopped)?;
    raise_floor(&policy, floor).map_err(stopped)?;
    Ok(Started {
        policy,
        report,
        memory,
    })
}

/// The memory limits, lock rule and buffer kind a policy sets. The kind follows the policy's
/// required capabilities, and nothing else: [`BufferKind::SecretMemory`]
/// if it requires `secret-memory` (whose buffers have the guard pages too),
/// [`BufferKind::Guarded`] if it requires `guarded-allocation`, and heap buffers otherwise. A
/// runtime of either mapped kind hands out only buffers of that kind: an allocation that cannot
/// get one fails, and never falls back.
///
/// **Hazard:** this trusts `policy` completely. A product must pass a policy that came from
/// [`start`] (or [`asr_policy::load`]) with its own trust anchors, never one from
/// [`Policy::parse`] on unverified bytes, or an attacker's limits and lock rule take effect. The
/// safe path is [`Started::memory`], which is already built from the verified policy.
///
/// # Errors
///
/// [`ErrorKind::ResourceLimit`] if a limit does not fit in this platform's `usize`.
pub fn memory_config(policy: &Policy) -> Result<MemoryConfig> {
    let runtime = policy.runtime();
    let limit = |v: u64| {
        usize::try_from(v).map_err(|_| Error::new(ErrorKind::ResourceLimit, "policy memory limit"))
    };
    Ok(MemoryConfig {
        max_sensitive_bytes: limit(runtime.max_sensitive_bytes)?,
        max_buffers: limit(runtime.max_secret_buffers)?,
        lock: match runtime.memory_lock {
            MemoryLockPolicy::Required => LockRequirement::Required,
            MemoryLockPolicy::BestEffort => LockRequirement::BestEffort,
        },
        buffers: buffer_kind(&policy.required_capabilities()),
    })
}

/// The buffer kind a policy's required capabilities name: see [`memory_config`].
fn buffer_kind(required: &[Capability]) -> BufferKind {
    if required.contains(&Capability::SecretMemory) {
        BufferKind::SecretMemory
    } else if required.contains(&Capability::GuardedAllocation) {
        BufferKind::Guarded
    } else {
        BufferKind::Heap
    }
}

/// The vault settings a policy sets, for the vault named `vault`. Every key and object of the
/// vault is bound to the policy's product and trust domain.
///
/// **Hazard:** this trusts `policy` completely, including its product and trust domain, so an
/// unverified or foreign policy gives the vault another product's scope. A product must pass a
/// policy that came from [`start`] (or [`asr_policy::load`]) with its own trust anchors and an
/// [`ExpectedPolicy`] check. The safe path is [`Started::vault_config`], which uses the policy
/// [`start`] verified and bound to the product; prefer it.
#[must_use]
pub fn vault_config(policy: &Policy, vault: Identifier) -> VaultConfig {
    let crypto = policy.cryptography();
    let runtime = policy.runtime();
    let response = policy.response();
    VaultConfig {
        scope: SecurityScope::new(policy.trust_domain(), policy.product().clone()),
        vault,
        policy: policy.id().clone(),
        kdf: crypto.password_kdf,
        max_wraps_per_key: crypto.max_wraps_per_key,
        auth_failure_limit: response.authentication_failure_limit,
        idle_timeout: Duration::from_secs(runtime.session_idle_seconds),
        max_session: Duration::from_secs(runtime.session_max_seconds),
        on_integrity_failure: match response.verified_integrity_failure {
            ResponseAction::Reject => IntegrityResponse::Reject,
            ResponseAction::Seal => IntegrityResponse::Seal,
            ResponseAction::Quarantine => IntegrityResponse::Quarantine,
        },
    }
}

impl Started {
    /// The verified policy.
    #[must_use]
    pub const fn policy(&self) -> &VerifiedPolicy {
        &self.policy
    }

    /// What this host provides, as probed at start-up.
    #[must_use]
    pub const fn capabilities(&self) -> &CapabilityReport {
        &self.report
    }

    /// The product's sensitive memory, with the policy's limits.
    #[must_use]
    pub fn memory(&self) -> SensitiveMemory {
        self.memory.clone()
    }

    /// The settings for one of the product's vaults.
    #[must_use]
    pub fn vault_config(&self, vault: Identifier) -> VaultConfig {
        vault_config(self.policy.policy(), vault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asr_core::{CapabilityStatus, MemorySink, UnavailableReason};

    /// A shipped P0 profile, rewritten to other profiles by `policy`.
    const PROFILE: &str = include_str!("../../../profiles/example-client.toml");

    fn policy(profile: &str) -> Policy {
        let text = PROFILE.replace("profile = \"P0\"", &format!("profile = \"{profile}\""));
        Policy::parse(text.as_bytes()).unwrap()
    }

    fn everything_available() -> CapabilityReport {
        let mut report = CapabilityReport::baseline();
        for capability in Capability::ALL {
            report.set(capability, CapabilityStatus::Available);
        }
        report
    }

    #[test]
    fn every_policy_needs_software_crypto() {
        // P3 and P4 do not list it themselves.
        let mut failed = CapabilityReport::baseline();
        failed.set(
            Capability::SoftwareCrypto,
            CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed),
        );
        for profile in ["P0", "P3", "P4"] {
            let policy = policy(profile);
            let sink = MemorySink::new(16);
            let err = check_capabilities(&policy, &failed, &sink).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable, "{profile}");
            assert_eq!(err.capability(), Some(Capability::SoftwareCrypto));
            let recorded = sink.events();
            assert_eq!(
                recorded
                    .iter()
                    .filter(|e| e.kind == EventKind::CapabilityUnavailable
                        && e.capability == Some(Capability::SoftwareCrypto))
                    .count(),
                1,
                "{profile}: recorded once"
            );
        }
    }

    /// A host that gives no way to wait is told of, and only then: not when ASR waited or was not asked,
    /// nor when the capability is refused, which has another event, recorded once.
    #[test]
    fn a_pause_in_place_of_a_wait_is_recorded() {
        let optional = policy("P0");
        let kinds_for = |policy: &Policy, report: &CapabilityReport, waited| {
            let sink = MemorySink::new(4);
            record_attach_wait(policy, report, waited, &sink);
            let events = sink.events();
            assert!(
                events
                    .iter()
                    .all(|e| e.capability == Some(Capability::DebuggerProtection))
            );
            events.iter().map(|e| e.kind).collect::<Vec<_>>()
        };
        let kinds = |report: &CapabilityReport, waited| kinds_for(&optional, report, waited);
        let available = everything_available();
        assert_eq!(
            kinds(&available, Some(false)),
            [EventKind::AttachWaitUnavailable]
        );
        assert_eq!(kinds(&available, Some(true)), []);
        assert_eq!(kinds(&available, None), []);
        // Refused, as the wait failed. Nothing else says so unless the policy requires the capability.
        let refused = CapabilityReport::baseline();
        assert_eq!(
            kinds(&refused, Some(false)),
            [EventKind::CapabilityUnavailable]
        );
        let text = PROFILE.replace(
            "require-capabilities = [",
            "require-capabilities = [\"debugger-protection\", ",
        );
        let required = Policy::parse(text.as_bytes()).unwrap();
        assert_eq!(kinds_for(&required, &refused, Some(false)), []);
        assert_eq!(kinds(&refused, None), []);
    }

    #[test]
    fn the_buffer_kind_follows_the_required_capabilities_only() {
        assert_eq!(buffer_kind(&[]), BufferKind::Heap);
        assert_eq!(buffer_kind(&[Capability::MemoryLock]), BufferKind::Heap);
        assert_eq!(
            buffer_kind(&[Capability::GuardedAllocation]),
            BufferKind::Guarded
        );
        assert_eq!(
            buffer_kind(&[Capability::SecretMemory]),
            BufferKind::SecretMemory
        );
        assert_eq!(
            buffer_kind(&[Capability::GuardedAllocation, Capability::SecretMemory]),
            BufferKind::SecretMemory
        );
        // A shipped profile requires neither, so keeps heap buffers.
        assert_eq!(
            memory_config(&policy("P0")).unwrap().buffers,
            BufferKind::Heap
        );
    }

    #[test]
    fn a_missing_capability_is_recorded_with_its_reason() {
        let mut report = everything_available();
        report.set_with_reason(
            Capability::SoftwareCrypto,
            CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed),
            "the known-answer self-test failed",
        );
        let sink = MemorySink::new(16);
        let err = check_capabilities(&policy("P0"), &report, &sink).unwrap_err();
        assert_eq!(err.context(), "the known-answer self-test failed");
        let recorded = sink.events();
        assert!(
            recorded
                .iter()
                .any(|e| e.kind == EventKind::CapabilityUnavailable
                    && e.capability == Some(Capability::SoftwareCrypto)
                    && e.context == "the known-answer self-test failed")
        );
    }

    #[test]
    fn available_software_crypto_lets_a_software_profile_through() {
        let sink = MemorySink::new(16);
        assert!(check_capabilities(&policy("P0"), &everything_available(), &sink).is_ok());
        assert!(sink.events().is_empty());
    }
}
