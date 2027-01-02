// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The no-weakening rule (INV-020).

use crate::model::{MemoryLockPolicy, Policy, PolicyMode};

impl Policy {
    /// Every field in which `other` is weaker than `self`, by policy-file path. Empty means
    /// `other` is at least as strict everywhere.
    ///
    /// Weaker means: a boolean requirement turned off (build requirements, `preserve-*`,
    /// `prefer-hardware-provider`); a prohibition turned off (`allow-raw-private-key-export` or
    /// `allow-implicit-downgrade` true); `production` changed to `development`; `memory-lock`
    /// `best-effort` instead of `required`; a required capability, artefact property, deployment
    /// requirement or deployment preference removed; a provider added; a limit raised
    /// (`max-sensitive-bytes`, `max-secret-buffers`, both session timeouts,
    /// `authentication-failure-limit`, `max-wraps-per-key`); any Argon2id cost lowered; a softer
    /// response (reject < seal < quarantine); and a different profile, because profiles do not
    /// inherit and so none is provably at least as strict as another.
    #[must_use]
    pub fn weakenings(&self, other: &Self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let mut flag = |weaker: bool, field: &'static str| {
            if weaker {
                out.push(field);
            }
        };
        flag(
            self.mode == PolicyMode::Production && other.mode == PolicyMode::Development,
            "policy.mode",
        );
        flag(self.profile != other.profile, "product.profile");

        let (a, b) = (&self.build, &other.build);
        flag(
            a.require_compiler_hardening && !b.require_compiler_hardening,
            "build.require-compiler-hardening",
        );
        flag(
            a.require_release_signing && !b.require_release_signing,
            "build.require-release-signing",
        );
        flag(
            a.require_dependency_verification && !b.require_dependency_verification,
            "build.require-dependency-verification",
        );
        flag(a.generate_sbom && !b.generate_sbom, "build.generate-sbom");
        flag(!a.elf.is_subset(&b.elf), "build.artefact.elf");
        flag(!a.pe.is_subset(&b.pe), "build.artefact.pe");
        flag(!a.macho.is_subset(&b.macho), "build.artefact.macho");

        let (a, b) = (&self.runtime, &other.runtime);
        flag(
            !a.require_capabilities.is_subset(&b.require_capabilities),
            "runtime.require-capabilities",
        );
        flag(
            a.memory_lock == MemoryLockPolicy::Required
                && b.memory_lock == MemoryLockPolicy::BestEffort,
            "runtime.memory-lock",
        );
        flag(
            b.max_sensitive_bytes > a.max_sensitive_bytes,
            "runtime.max-sensitive-bytes",
        );
        flag(
            b.max_secret_buffers > a.max_secret_buffers,
            "runtime.max-secret-buffers",
        );
        flag(
            b.session_idle_seconds > a.session_idle_seconds,
            "runtime.session-idle-seconds",
        );
        flag(
            b.session_max_seconds > a.session_max_seconds,
            "runtime.session-max-seconds",
        );

        let (a, b) = (&self.cryptography, &other.cryptography);
        flag(
            !b.allowed_providers.is_subset(&a.allowed_providers),
            "cryptography.allowed-providers",
        );
        flag(
            a.prefer_hardware_provider && !b.prefer_hardware_provider,
            "cryptography.prefer-hardware-provider",
        );
        flag(
            !a.allow_raw_private_key_export && b.allow_raw_private_key_export,
            "cryptography.allow-raw-private-key-export",
        );
        flag(
            !a.allow_implicit_downgrade && b.allow_implicit_downgrade,
            "cryptography.allow-implicit-downgrade",
        );
        flag(
            b.password_kdf.memory_kib < a.password_kdf.memory_kib
                || b.password_kdf.iterations < a.password_kdf.iterations
                || b.password_kdf.parallelism < a.password_kdf.parallelism,
            "cryptography.password-kdf",
        );
        flag(
            b.max_wraps_per_key > a.max_wraps_per_key,
            "cryptography.max-wraps-per-key",
        );

        let (a, b) = (&self.response, &other.response);
        flag(
            b.verified_integrity_failure.strictness() < a.verified_integrity_failure.strictness(),
            "response.verified-integrity-failure",
        );
        flag(
            b.authentication_failure_limit > a.authentication_failure_limit,
            "response.authentication-failure-limit",
        );
        flag(
            a.preserve_encrypted_storage && !b.preserve_encrypted_storage,
            "response.preserve-encrypted-storage",
        );
        flag(
            a.preserve_audit_records && !b.preserve_audit_records,
            "response.preserve-audit-records",
        );

        let (a, b) = (&self.deployment, &other.deployment);
        flag(!a.require.is_subset(&b.require), "deployment.require");
        flag(!a.prefer.is_subset(&b.prefer), "deployment.prefer");
        out
    }
}
