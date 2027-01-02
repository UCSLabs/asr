// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use crate::common::{BASE, TestResult, base_with, dev, mutate};
use asr_core::{Capability, ErrorKind};
use asr_policy::{MemoryLockPolicy, Policy, PolicyMode, ProtectionProfile, ResponseAction};

#[test]
fn base_policy_is_valid_and_typed() -> TestResult {
    let p = Policy::parse(BASE.as_bytes())?;
    assert_eq!(p.id().as_str(), "example-server");
    assert_eq!(p.version(), 1);
    assert_eq!(p.mode(), PolicyMode::Production);
    assert_eq!(p.profile(), ProtectionProfile::P0);
    assert_eq!(p.runtime().memory_lock, MemoryLockPolicy::Required);
    assert_eq!(
        p.response().verified_integrity_failure,
        ResponseAction::Quarantine
    );
    assert_eq!(p.cryptography().password_kdf.memory_kib, 65536);
    assert!(
        p.runtime()
            .require_capabilities
            .contains(&Capability::MemoryLock)
    );
    assert_eq!(p.deployment().require.len(), 3);
    Ok(())
}

#[test]
fn deployment_table_is_optional() -> TestResult {
    let text = BASE.split("[deployment]").next().ok_or("split")?;
    let p = Policy::parse(text.as_bytes())?;
    assert!(p.deployment().require.is_empty());
    Ok(())
}

/// (from, to, kind, context). Every row is one distinct refusal.
const REFUSALS: &[(&str, &str, ErrorKind, &str)] = &[
    (
        "schema = 1",
        "schema = 2",
        ErrorKind::PolicyInvalid,
        "unsupported or missing schema version",
    ),
    (
        "schema = 1\n",
        "",
        ErrorKind::PolicyInvalid,
        "unsupported or missing schema version",
    ),
    (
        "version = 1\n",
        "version = 1\nbogus = 1\n",
        ErrorKind::PolicyInvalid,
        "policy file has an unknown, missing or mistyped key",
    ),
    (
        "[deployment]",
        "[extra]\nx = 1\n[deployment]",
        ErrorKind::PolicyInvalid,
        "policy file has an unknown, missing or mistyped key",
    ),
    (
        "generate-sbom = true\n",
        "",
        ErrorKind::PolicyInvalid,
        "policy file has an unknown, missing or mistyped key",
    ),
    (
        "max-secret-buffers = 4096",
        "max-secret-buffers = \"many\"",
        ErrorKind::PolicyInvalid,
        "policy file has an unknown, missing or mistyped key",
    ),
    (
        "password-kdf = { memory-kib = 65536,",
        "password-kdf = { bogus = 1, memory-kib = 65536,",
        ErrorKind::PolicyInvalid,
        "policy file has an unknown, missing or mistyped key",
    ),
    (
        "id = \"example-server\"",
        "id = \"Example_Server\"",
        ErrorKind::PolicyInvalid,
        "policy id is not a valid identifier",
    ),
    (
        "version = 1\n\n[product]",
        "version = 0\n\n[product]",
        ErrorKind::PolicyInvalid,
        "policy version must be at least 1",
    ),
    (
        "mode = \"production\"",
        "mode = \"staging\"",
        ErrorKind::PolicyInvalid,
        "unknown policy mode",
    ),
    (
        "name = \"example-server\"",
        "name = \"-bad-\"",
        ErrorKind::PolicyInvalid,
        "product name is not a valid identifier",
    ),
    (
        "trust-domain = \"identity\"",
        "trust-domain = \"everything\"",
        ErrorKind::PolicyInvalid,
        "unknown trust domain",
    ),
    (
        "profile = \"P0\"",
        "profile = \"P9\"",
        ErrorKind::PolicyInvalid,
        "unknown protection profile",
    ),
    (
        "\"software-crypto\"]",
        "\"software-crypto\", \"memory-lock\"]",
        ErrorKind::PolicyInvalid,
        "duplicate capability in require-capabilities",
    ),
    (
        "\"software-crypto\"]",
        "\"software-crypto\", \"quantum-magic\"]",
        ErrorKind::PolicyInvalid,
        "unknown capability in require-capabilities",
    ),
    (
        "elf = [\"pie\",",
        "elf = [\"pie\", \"pie\",",
        ErrorKind::PolicyInvalid,
        "duplicate ELF artefact property",
    ),
    (
        "elf = [\"pie\",",
        "elf = [\"code-signature-present\",",
        ErrorKind::PolicyInvalid,
        "unknown ELF artefact property",
    ),
    (
        "pe = [\"pie\",",
        "pe = [\"nx\", \"pie\",",
        ErrorKind::PolicyInvalid,
        "duplicate PE artefact property",
    ),
    (
        "pe = [\"pie\",",
        "pe = [\"cfg\",",
        ErrorKind::PolicyInvalid,
        "unknown PE artefact property",
    ),
    (
        "macho = [\"pie\",",
        "macho = [\"nx\", \"pie\",",
        ErrorKind::PolicyInvalid,
        "duplicate Mach-O artefact property",
    ),
    (
        "macho = [\"pie\",",
        "macho = [\"full-relro-ish\",",
        ErrorKind::PolicyInvalid,
        "unknown Mach-O artefact property",
    ),
    (
        "memory-lock = \"required\"",
        "memory-lock = \"maybe\"",
        ErrorKind::PolicyInvalid,
        "unknown memory-lock value",
    ),
    (
        "memory-lock = \"required\"",
        "memory-lock = \"best-effort\"",
        ErrorKind::PolicyViolation,
        "production policy needs memory-lock = required",
    ),
    (
        "max-sensitive-bytes = 16777216",
        "max-sensitive-bytes = 0",
        ErrorKind::PolicyInvalid,
        "max-sensitive-bytes is zero",
    ),
    (
        "max-secret-buffers = 4096",
        "max-secret-buffers = 0",
        ErrorKind::PolicyInvalid,
        "max-secret-buffers is zero",
    ),
    (
        "session-idle-seconds = 900",
        "session-idle-seconds = 0",
        ErrorKind::PolicyInvalid,
        "session-idle-seconds is zero",
    ),
    (
        "session-max-seconds = 28800",
        "session-max-seconds = 0",
        ErrorKind::PolicyInvalid,
        "session-max-seconds is zero",
    ),
    (
        "session-idle-seconds = 900",
        "session-idle-seconds = 90000",
        ErrorKind::PolicyInvalid,
        "session-idle-seconds is above session-max-seconds",
    ),
    (
        "allowed-providers = [\"software\"]",
        "allowed-providers = []",
        ErrorKind::PolicyInvalid,
        "allowed-providers is empty",
    ),
    (
        "allowed-providers = [\"software\"]",
        "allowed-providers = [\"software\", \"software\"]",
        ErrorKind::PolicyInvalid,
        "duplicate cryptographic provider",
    ),
    (
        "allowed-providers = [\"software\"]",
        "allowed-providers = [\"software\", \"abacus\"]",
        ErrorKind::PolicyInvalid,
        "unknown cryptographic provider",
    ),
    (
        "allow-implicit-downgrade = false",
        "allow-implicit-downgrade = true",
        ErrorKind::PolicyViolation,
        "allow-implicit-downgrade must be false (INV-002)",
    ),
    (
        "allow-raw-private-key-export = false",
        "allow-raw-private-key-export = true",
        ErrorKind::PolicyViolation,
        "production policy forbids raw private-key export (INV-003)",
    ),
    (
        "memory-kib = 65536",
        "memory-kib = 1024",
        ErrorKind::PolicyViolation,
        "password-kdf is below the Argon2id floor",
    ),
    (
        "iterations = 3",
        "iterations = 2",
        ErrorKind::PolicyViolation,
        "password-kdf is below the Argon2id floor",
    ),
    (
        "parallelism = 1",
        "parallelism = 0",
        ErrorKind::PolicyViolation,
        "password-kdf is below the Argon2id floor",
    ),
    (
        "iterations = 3",
        "iterations = 1000",
        ErrorKind::PolicyInvalid,
        "password-kdf is above the Argon2id ceiling",
    ),
    (
        "max-wraps-per-key = 1000000",
        "max-wraps-per-key = 0",
        ErrorKind::PolicyInvalid,
        "max-wraps-per-key is outside 1..=2^32",
    ),
    (
        "max-wraps-per-key = 1000000",
        "max-wraps-per-key = 4294967297",
        ErrorKind::PolicyInvalid,
        "max-wraps-per-key is outside 1..=2^32",
    ),
    (
        "verified-integrity-failure = \"quarantine\"",
        "verified-integrity-failure = \"shrug\"",
        ErrorKind::PolicyInvalid,
        "unknown verified-integrity-failure action",
    ),
    (
        "authentication-failure-limit = 5",
        "authentication-failure-limit = 0",
        ErrorKind::PolicyInvalid,
        "authentication-failure-limit is outside 1..=100",
    ),
    (
        "authentication-failure-limit = 5",
        "authentication-failure-limit = 101",
        ErrorKind::PolicyInvalid,
        "authentication-failure-limit is outside 1..=100",
    ),
    (
        "preserve-encrypted-storage = true",
        "preserve-encrypted-storage = false",
        ErrorKind::PolicyViolation,
        "preserve-encrypted-storage must be true (INV-010)",
    ),
    (
        "preserve-audit-records = true",
        "preserve-audit-records = false",
        ErrorKind::PolicyViolation,
        "preserve-audit-records must be true (INV-010)",
    ),
    (
        "require-compiler-hardening = true",
        "require-compiler-hardening = false",
        ErrorKind::PolicyViolation,
        "production policy needs every build requirement true",
    ),
    (
        "require-release-signing = true",
        "require-release-signing = false",
        ErrorKind::PolicyViolation,
        "production policy needs every build requirement true",
    ),
    (
        "require-dependency-verification = true",
        "require-dependency-verification = false",
        ErrorKind::PolicyViolation,
        "production policy needs every build requirement true",
    ),
    (
        "generate-sbom = true",
        "generate-sbom = false",
        ErrorKind::PolicyViolation,
        "production policy needs every build requirement true",
    ),
    (
        "require = [\"secure-boot\",",
        "require = [\"secure-boot\", \"secure-boot\",",
        ErrorKind::PolicyInvalid,
        "duplicate deployment requirement",
    ),
    (
        "require = [\"secure-boot\",",
        "require = [\"bios-password\",",
        ErrorKind::PolicyInvalid,
        "unknown deployment requirement",
    ),
    (
        "prefer = [\"tpm2\"]",
        "prefer = [\"tpm2\", \"tpm2\"]",
        ErrorKind::PolicyInvalid,
        "duplicate deployment preference",
    ),
    (
        "prefer = [\"tpm2\"]",
        "prefer = [\"fairy-dust\"]",
        ErrorKind::PolicyInvalid,
        "unknown deployment preference",
    ),
];

#[test]
fn every_refusal_has_its_kind_and_context() -> TestResult {
    for (from, to, kind, context) in REFUSALS {
        let text = base_with(from, to)?;
        let err = Policy::parse(text.as_bytes())
            .err()
            .ok_or(format!("accepted: {to}"))?;
        assert_eq!(err.kind(), *kind, "{to}");
        assert_eq!(err.context(), *context, "{to}");
    }
    Ok(())
}

#[test]
fn input_level_refusals() {
    let too_big = format!("{BASE}\n# {}\n", "x".repeat(70_000));
    let e = Policy::parse(too_big.as_bytes()).unwrap_err();
    assert_eq!(
        (e.kind(), e.context()),
        (
            ErrorKind::PolicyInvalid,
            "policy file is larger than 64 KiB"
        )
    );
    let e = Policy::parse(&[0xff, 0xfe, 0x00]).unwrap_err();
    assert_eq!(
        (e.kind(), e.context()),
        (ErrorKind::PolicyInvalid, "policy file is not UTF-8")
    );
    let e = Policy::parse(b"this is = not [toml").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyInvalid);
    assert!(Policy::parse(b"").is_err());
    // Exactly at the limit is fine.
    let padded = format!("{BASE}# {}", "x".repeat(64 * 1024 - BASE.len() - 2));
    assert_eq!(padded.len(), 64 * 1024);
    assert!(Policy::parse(padded.as_bytes()).is_ok());
}

#[test]
fn a_key_repeated_in_one_table_is_refused() -> TestResult {
    // `version = 1` is the one key repeated: the same value, then a different one.
    for repeated in [
        "version = 1
version = 1",
        "version = 1
version = 2",
    ] {
        let text = base_with("version = 1", repeated)?;
        let err = Policy::parse(text.as_bytes())
            .err()
            .ok_or(format!("accepted: {repeated}"))?;
        assert_eq!(err.kind(), ErrorKind::PolicyInvalid, "{repeated}");
    }
    Ok(())
}

#[test]
fn a_table_repeated_is_refused() -> TestResult {
    // A second `[policy]` table, and a second `[response]` table with a different value.
    let again = format!(
        "{BASE}
[policy]
id = \"example-server\"
"
    );
    let err = Policy::parse(again.as_bytes())
        .err()
        .ok_or("a repeated [policy] table was accepted")?;
    assert_eq!(err.kind(), ErrorKind::PolicyInvalid);
    let again = format!(
        "{BASE}
[response]
authentication-failure-limit = 3
"
    );
    let err = Policy::parse(again.as_bytes())
        .err()
        .ok_or("a repeated [response] table was accepted")?;
    assert_eq!(err.kind(), ErrorKind::PolicyInvalid);
    Ok(())
}

#[test]
fn refusals_are_distinct_enough() {
    // Each context identifies one rule; contexts shared across rows are the same rule applied to
    // several fields (build booleans, limits that share an error), listed here on purpose.
    let mut contexts: Vec<&str> = REFUSALS.iter().map(|r| r.3).collect();
    contexts.sort_unstable();
    contexts.dedup();
    assert!(contexts.len() >= 30, "{}", contexts.len());
}

#[test]
fn development_mode_relaxes_only_the_production_rules() -> TestResult {
    let relaxed = [
        (
            "allow-raw-private-key-export = false",
            "allow-raw-private-key-export = true",
        ),
        (
            "memory-lock = \"required\"",
            "memory-lock = \"best-effort\"",
        ),
        ("generate-sbom = true", "generate-sbom = false"),
        (
            "require-release-signing = true",
            "require-release-signing = false",
        ),
    ];
    for (from, to) in relaxed {
        let text = dev(&base_with(from, to)?)?;
        assert!(Policy::parse(text.as_bytes()).is_ok(), "{to}");
    }
    // Refused in every mode.
    for (from, to) in [
        (
            "allow-implicit-downgrade = false",
            "allow-implicit-downgrade = true",
        ),
        (
            "preserve-encrypted-storage = true",
            "preserve-encrypted-storage = false",
        ),
        (
            "preserve-audit-records = true",
            "preserve-audit-records = false",
        ),
        ("memory-kib = 65536", "memory-kib = 1024"),
    ] {
        let text = dev(&base_with(from, to)?)?;
        assert_eq!(
            Policy::parse(text.as_bytes()).unwrap_err().kind(),
            ErrorKind::PolicyViolation,
            "{to}"
        );
    }
    // An unknown capability cannot be enforced, so it is refused in development too.
    let text = dev(&base_with(
        "\"software-crypto\"]",
        "\"software-crypto\", \"x-ray\"]",
    )?)?;
    assert_eq!(
        Policy::parse(text.as_bytes()).unwrap_err().kind(),
        ErrorKind::PolicyInvalid
    );
    Ok(())
}

#[test]
fn mutate_helper_refuses_a_no_op() {
    assert!(mutate("abc", "zzz", "y").is_err());
    assert!(mutate("aa", "a", "b").is_err());
}
