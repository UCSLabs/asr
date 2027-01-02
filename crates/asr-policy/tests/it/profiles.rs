// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use asr_core::{
    Capability, CapabilityReport, CapabilityStatus, ErrorKind, TrustDomain, UnavailableReason,
};
use asr_policy::{DeploymentRequirement, Policy, PolicyMode, ProtectionProfile, ResponseAction};

use crate::common::{TestResult, base_with};

fn p0_report() -> CapabilityReport {
    let mut r = CapabilityReport::baseline();
    for c in [
        Capability::ZeroizeOnDrop,
        Capability::SoftwareCrypto,
        Capability::MemoryLock,
        Capability::CoreDumpSuppression,
    ] {
        r.set(c, CapabilityStatus::Available);
    }
    r
}

fn with_profile(profile: &str) -> TestResult<Policy> {
    let text = base_with("profile = \"P0\"", &format!("profile = \"{profile}\""))?;
    Ok(Policy::parse(text.as_bytes())?)
}

#[test]
fn p0_passes_when_everything_it_needs_is_available() -> TestResult {
    with_profile("P0")?.check_capabilities(&p0_report())?;
    Ok(())
}

#[test]
fn missing_capability_fails_closed_and_is_named() -> TestResult {
    let policy = with_profile("P0")?;
    let mut r = p0_report();
    r.set(
        Capability::MemoryLock,
        CapabilityStatus::Unavailable(UnavailableReason::PermissionDenied),
    );
    let e = policy.check_capabilities(&r).unwrap_err();
    assert_eq!(
        (e.kind(), e.capability()),
        (
            ErrorKind::CapabilityUnavailable,
            Some(Capability::MemoryLock)
        )
    );

    let e = policy
        .check_capabilities(&CapabilityReport::baseline())
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotImplemented);

    // memory-lock = required implies the capability even if the list omitted it.
    let text = base_with("\"memory-lock\", ", "")?;
    let policy = Policy::parse(text.as_bytes())?;
    assert!(
        policy
            .required_capabilities()
            .contains(&Capability::MemoryLock)
    );
    Ok(())
}

#[test]
fn p1_to_p4_are_not_implemented_today() -> TestResult {
    let report = p0_report();
    for (profile, named) in [
        ("P1", Capability::Tpm2),
        ("P2", Capability::RemoteKms),
        ("P3", Capability::Attestation),
        ("P4", Capability::Pkcs11),
    ] {
        let e = with_profile(profile)?
            .check_capabilities(&report)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotImplemented, "{profile}");
        assert_eq!(e.capability(), Some(named), "{profile}");
    }
    Ok(())
}

#[test]
fn any_of_sets_work_when_a_provider_exists() -> TestResult {
    let mut r = p0_report();
    r.set(Capability::WindowsCng, CapabilityStatus::Available);
    with_profile("P1")?.check_capabilities(&r)?;
    assert!(with_profile("P2")?.check_capabilities(&r).is_err());
    r.set(Capability::IsolatedService, CapabilityStatus::Available);
    with_profile("P2")?.check_capabilities(&r)?;

    r.set(Capability::TrustedExecution, CapabilityStatus::Available);
    assert!(with_profile("P3")?.check_capabilities(&r).is_err());
    r.set(Capability::Attestation, CapabilityStatus::Available);
    // P3 needs only its own set, plus the policy's require-capabilities, which p0_report meets.
    with_profile("P3")?.check_capabilities(&r)?;
    Ok(())
}

#[test]
fn p4_is_never_satisfied_by_the_runtime_alone() -> TestResult {
    let mut r = p0_report();
    r.set(Capability::Pkcs11, CapabilityStatus::Available);
    r.set(Capability::Attestation, CapabilityStatus::Available);
    let e = with_profile("P4")?.check_capabilities(&r).unwrap_err();
    assert_eq!(
        (e.kind(), e.capability()),
        (ErrorKind::NotImplemented, Some(Capability::Attestation))
    );
    Ok(())
}

#[test]
fn profiles_do_not_inherit() {
    let p3 = ProtectionProfile::P3.requirements();
    assert!(!p3.all_of.contains(&Capability::ZeroizeOnDrop));
    assert!(!p3.all_of.contains(&Capability::SoftwareCrypto));
    assert!(
        ProtectionProfile::P1
            .requirements()
            .all_of
            .contains(&Capability::SoftwareCrypto)
    );
    assert!(ProtectionProfile::P0.requirements().any_of.is_empty());
    for p in ProtectionProfile::ALL {
        assert!(!p.summary().is_empty());
    }
}

/// Holds for every file in `profiles/`, whichever are there.
#[test]
fn every_shipped_profile_file_parses_and_validates() -> TestResult {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("name")?
            .to_owned();
        let policy = Policy::parse(&std::fs::read(&path)?).map_err(|e| format!("{stem}: {e}"))?;
        assert_eq!(policy.id().as_str(), stem);
        assert_eq!(policy.product().as_str(), stem);
        assert_eq!(policy.mode(), PolicyMode::Production, "{stem}");
        assert_eq!(policy.profile(), ProtectionProfile::P0, "{stem}");
        for r in [
            DeploymentRequirement::SecureBoot,
            DeploymentRequirement::DiskEncryption,
            DeploymentRequirement::DmaProtection,
        ] {
            assert!(policy.deployment().require.contains(&r), "{stem}");
        }
        assert!(
            !policy
                .build()
                .pe
                .contains(&asr_policy::ArtefactProperty::ControlFlowGuard),
            "{stem}"
        );
        seen.push(stem);
    }
    for example in ["example-client", "example-server"] {
        assert!(seen.iter().any(|s| s == example), "{example} is missing");
    }
    Ok(())
}

#[test]
fn the_example_profiles_are_a_client_and_a_server() -> TestResult {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    for (name, domain, response, core_dumps) in [
        (
            "example-client",
            TrustDomain::PersonalSecrets,
            ResponseAction::Seal,
            false,
        ),
        (
            "example-server",
            TrustDomain::Communications,
            ResponseAction::Quarantine,
            true,
        ),
    ] {
        let policy = Policy::parse(&std::fs::read(dir.join(format!("{name}.toml")))?)?;
        assert_eq!(policy.version(), 1, "{name}");
        assert_eq!(policy.trust_domain(), domain, "{name}");
        assert_eq!(
            policy.response().verified_integrity_failure,
            response,
            "{name}"
        );
        assert_eq!(
            policy
                .runtime()
                .require_capabilities
                .contains(&Capability::CoreDumpSuppression),
            core_dumps,
            "{name}"
        );
    }
    Ok(())
}
