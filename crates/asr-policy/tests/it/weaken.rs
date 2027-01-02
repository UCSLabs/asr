// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use asr_core::ErrorKind;
use asr_policy::{RuntimeMode, TrustAnchors, load};

use crate::common::{BASE, TestResult, dev, mutate};

/// A development-mode base with room to move every limit and KDF cost in both directions.
fn strong() -> TestResult<String> {
    let t = dev(BASE)?;
    let t = mutate(
        &t,
        "password-kdf = { memory-kib = 65536, iterations = 3, parallelism = 1 }",
        "password-kdf = { memory-kib = 131072, iterations = 4, parallelism = 2 }",
    )?;
    mutate(&t, "[deployment]", "[deployment]\n# strong")
}

fn parse_dev(text: &str) -> TestResult<asr_policy::VerifiedPolicy> {
    Ok(load(
        text.as_bytes(),
        None,
        &TrustAnchors::new(),
        RuntimeMode::Development,
    )?)
}

/// (from, to, the one field reported weaker)
const WEAKER: &[(&str, &str, &str)] = &[
    (
        "require-compiler-hardening = true",
        "require-compiler-hardening = false",
        "build.require-compiler-hardening",
    ),
    (
        "require-release-signing = true",
        "require-release-signing = false",
        "build.require-release-signing",
    ),
    (
        "require-dependency-verification = true",
        "require-dependency-verification = false",
        "build.require-dependency-verification",
    ),
    (
        "generate-sbom = true",
        "generate-sbom = false",
        "build.generate-sbom",
    ),
    (", \"no-rpath\"]", "]", "build.artefact.elf"),
    ("\"high-entropy-aslr\", ", "", "build.artefact.pe"),
    (
        "macho = [\"pie\", \"nx\", ",
        "macho = [\"pie\", ",
        "build.artefact.macho",
    ),
    (
        ", \"software-crypto\"]\nmemory",
        "]\nmemory",
        "runtime.require-capabilities",
    ),
    (
        "memory-lock = \"required\"",
        "memory-lock = \"best-effort\"",
        "runtime.memory-lock",
    ),
    (
        "max-sensitive-bytes = 16777216",
        "max-sensitive-bytes = 16777217",
        "runtime.max-sensitive-bytes",
    ),
    (
        "max-secret-buffers = 4096",
        "max-secret-buffers = 4097",
        "runtime.max-secret-buffers",
    ),
    (
        "session-idle-seconds = 900",
        "session-idle-seconds = 901",
        "runtime.session-idle-seconds",
    ),
    (
        "session-max-seconds = 28800",
        "session-max-seconds = 28801",
        "runtime.session-max-seconds",
    ),
    (
        "allowed-providers = [\"software\"]",
        "allowed-providers = [\"software\", \"tpm2\"]",
        "cryptography.allowed-providers",
    ),
    (
        "prefer-hardware-provider = true",
        "prefer-hardware-provider = false",
        "cryptography.prefer-hardware-provider",
    ),
    (
        "allow-raw-private-key-export = false",
        "allow-raw-private-key-export = true",
        "cryptography.allow-raw-private-key-export",
    ),
    (
        "memory-kib = 131072",
        "memory-kib = 65536",
        "cryptography.password-kdf",
    ),
    (
        "iterations = 4",
        "iterations = 3",
        "cryptography.password-kdf",
    ),
    (
        "parallelism = 2",
        "parallelism = 1",
        "cryptography.password-kdf",
    ),
    (
        "max-wraps-per-key = 1000000",
        "max-wraps-per-key = 1000001",
        "cryptography.max-wraps-per-key",
    ),
    (
        "verified-integrity-failure = \"quarantine\"",
        "verified-integrity-failure = \"seal\"",
        "response.verified-integrity-failure",
    ),
    (
        "verified-integrity-failure = \"quarantine\"",
        "verified-integrity-failure = \"reject\"",
        "response.verified-integrity-failure",
    ),
    (
        "authentication-failure-limit = 5",
        "authentication-failure-limit = 6",
        "response.authentication-failure-limit",
    ),
    (
        "require = [\"secure-boot\", \"disk-encryption\", \"dma-protection\"]",
        "require = [\"secure-boot\", \"disk-encryption\"]",
        "deployment.require",
    ),
    ("prefer = [\"tpm2\"]", "prefer = []", "deployment.prefer"),
    ("profile = \"P0\"", "profile = \"P1\"", "product.profile"),
];

#[test]
fn every_weakening_is_detected_and_refused_as_an_override() -> TestResult {
    let base_text = strong()?;
    let base = parse_dev(&base_text)?;
    for (from, to, field) in WEAKER {
        let weaker = mutate(&base_text, from, to)?;
        let candidate = parse_dev(&weaker)?;
        assert_eq!(
            base.policy().weakenings(candidate.policy()),
            vec![*field],
            "{to}"
        );
        let e = base.apply_local_override(weaker.as_bytes()).unwrap_err();
        assert_eq!(
            (e.kind(), e.context()),
            (
                ErrorKind::PolicyViolation,
                "unsigned override weakens the policy (INV-020)"
            ),
            "{to}"
        );
    }
    Ok(())
}

#[test]
fn production_to_development_is_a_weakening() -> TestResult {
    let prod = load(
        BASE.as_bytes(),
        Some(&[]),
        &TrustAnchors::new(),
        RuntimeMode::Development,
    )
    .is_err();
    assert!(prod, "an empty signature must not load");
    let base = asr_policy::Policy::parse(BASE.as_bytes())?;
    let dev_policy = asr_policy::Policy::parse(dev(BASE)?.as_bytes())?;
    assert_eq!(base.weakenings(&dev_policy), vec!["policy.mode"]);
    assert!(dev_policy.weakenings(&base).is_empty());
    Ok(())
}

#[test]
fn strengthening_is_allowed_and_nothing_is_a_weakening_of_itself() -> TestResult {
    let base_text = strong()?;
    let base = parse_dev(&base_text)?;
    assert!(base.policy().weakenings(base.policy()).is_empty());
    let stronger = [
        (
            "max-sensitive-bytes = 16777216",
            "max-sensitive-bytes = 1048576",
        ),
        ("session-idle-seconds = 900", "session-idle-seconds = 60"),
        (
            "authentication-failure-limit = 5",
            "authentication-failure-limit = 3",
        ),
        ("memory-kib = 131072", "memory-kib = 262144"),
        ("max-wraps-per-key = 1000000", "max-wraps-per-key = 1000"),
        (
            "\"software-crypto\"]\nmemory",
            "\"software-crypto\", \"tpm2\"]\nmemory",
        ),
        ("prefer = [\"tpm2\"]", "prefer = [\"tpm2\", \"iommu\"]"),
        (
            "allowed-providers = [\"software\"]",
            "allowed-providers = []",
        ), // refused below: empty
    ];
    for (from, to) in stronger {
        let text = mutate(&base_text, from, to)?;
        if to.contains("providers = []") {
            assert!(base.apply_local_override(text.as_bytes()).is_err());
            continue;
        }
        let policy = base.apply_local_override(text.as_bytes())?;
        assert!(base.policy().weakenings(&policy).is_empty(), "{to}");
    }
    // Quarantine is the strictest response; seal as base, quarantine override is stronger.
    let seal = mutate(
        &base_text,
        "verified-integrity-failure = \"quarantine\"",
        "verified-integrity-failure = \"seal\"",
    )?;
    let sealed = parse_dev(&seal)?;
    assert!(sealed.apply_local_override(base_text.as_bytes()).is_ok());
    Ok(())
}

#[test]
fn an_override_cannot_smuggle_in_what_validation_refuses() -> TestResult {
    let base = parse_dev(&strong()?)?;
    for (from, to) in [
        (
            "allow-implicit-downgrade = false",
            "allow-implicit-downgrade = true",
        ),
        (
            "preserve-audit-records = true",
            "preserve-audit-records = false",
        ),
        (
            "preserve-encrypted-storage = true",
            "preserve-encrypted-storage = false",
        ),
    ] {
        let text = mutate(&strong()?, from, to)?;
        let e = base.apply_local_override(text.as_bytes()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::PolicyViolation, "{to}");
    }
    assert!(base.apply_local_override(b"garbage").is_err());
    Ok(())
}

#[test]
fn an_override_must_be_for_the_same_policy() -> TestResult {
    let base = parse_dev(&strong()?)?;
    for (from, to) in [
        ("id = \"example-server\"", "id = \"other-policy\""),
        ("name = \"example-server\"", "name = \"other-product\""),
        (
            "trust-domain = \"identity\"",
            "trust-domain = \"communications\"",
        ),
    ] {
        let text = mutate(&strong()?, from, to)?;
        let e = base.apply_local_override(text.as_bytes()).unwrap_err();
        assert_eq!(
            (e.kind(), e.context()),
            (
                ErrorKind::PolicyViolation,
                "override is for a different policy, product or trust domain"
            ),
            "{to}"
        );
    }
    Ok(())
}
