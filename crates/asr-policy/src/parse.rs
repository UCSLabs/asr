// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Strict parsing and semantic validation of schema v1.

use std::collections::BTreeSet;

use asr_core::{Capability, Error, ErrorKind, Identifier, Result, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use serde::Deserialize;

use crate::model::{
    ArtefactProperty, BuildRequirements, CryptoProvider, CryptoSettings, DeploymentRequirement,
    DeploymentSettings, MemoryLockPolicy, Policy, PolicyMode, ProtectionProfile, ResponseAction,
    ResponseSettings, RuntimeSettings,
};

/// The largest policy file accepted, in bytes.
pub const MAX_POLICY_BYTES: usize = 64 * 1024;

/// The only schema version accepted.
pub const SCHEMA_VERSION: u64 = 1;

const MAX_WRAPS_CEILING: u64 = 1 << 32;

const fn invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::PolicyInvalid, context)
}

const fn violation(context: &'static str) -> Error {
    Error::new(ErrorKind::PolicyViolation, context)
}

#[derive(Deserialize)]
struct SchemaProbe {
    schema: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawPolicy {
    schema: u64,
    policy: RawPolicyTable,
    product: RawProduct,
    build: RawBuild,
    runtime: RawRuntime,
    cryptography: RawCrypto,
    response: RawResponse,
    deployment: Option<RawDeployment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawPolicyTable {
    id: String,
    version: u64,
    mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawProduct {
    name: String,
    trust_domain: String,
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawBuild {
    require_compiler_hardening: bool,
    require_release_signing: bool,
    require_dependency_verification: bool,
    generate_sbom: bool,
    artefact: RawArtefact,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawArtefact {
    elf: Vec<String>,
    pe: Vec<String>,
    macho: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawRuntime {
    require_capabilities: Vec<String>,
    memory_lock: String,
    max_sensitive_bytes: u64,
    max_secret_buffers: u64,
    session_idle_seconds: u64,
    session_max_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawCrypto {
    allowed_providers: Vec<String>,
    prefer_hardware_provider: bool,
    allow_raw_private_key_export: bool,
    allow_implicit_downgrade: bool,
    password_kdf: RawKdf,
    max_wraps_per_key: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawKdf {
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawResponse {
    verified_integrity_failure: String,
    authentication_failure_limit: u32,
    preserve_encrypted_storage: bool,
    preserve_audit_records: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct RawDeployment {
    require: Vec<String>,
    #[serde(default)]
    prefer: Vec<String>,
}

fn parse_set<T: Ord + Copy>(
    items: &[String],
    from_name: fn(&str) -> Option<T>,
    unknown: &'static str,
    duplicate: &'static str,
) -> Result<BTreeSet<T>> {
    let mut set = BTreeSet::new();
    for item in items {
        let value = from_name(item).ok_or(invalid(unknown))?;
        if !set.insert(value) {
            return Err(invalid(duplicate));
        }
    }
    Ok(set)
}

impl Policy {
    /// Parse and validate a policy file. This does not check any signature: use
    /// [`crate::load`] for anything that will be enforced.
    ///
    /// Refused, each with its own context string: input over [`MAX_POLICY_BYTES`], non-UTF-8,
    /// invalid TOML, any unknown or missing key, a schema other than 1, invalid identifiers and
    /// names, duplicates in any list, unknown capabilities (in every mode, because a requirement
    /// that cannot be checked cannot be enforced), zero limits, idle timeout above the maximum,
    /// KDF parameters outside the floor and ceilings, `allow-implicit-downgrade = true` and
    /// `preserve-* = false` (any mode), and in production mode `allow-raw-private-key-export =
    /// true`, any `[build]` boolean false, and `memory-lock = "best-effort"`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyInvalid`] for malformed input, [`ErrorKind::PolicyViolation`] for a
    /// well-formed policy that breaks a rule.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(invalid("policy file is larger than 64 KiB"));
        }
        let text = core::str::from_utf8(bytes).map_err(|_| invalid("policy file is not UTF-8"))?;
        let probe: SchemaProbe = toml::from_str(text).map_err(|_| {
            invalid("policy file is not valid TOML or its schema is not an integer")
        })?;
        if probe.schema != Some(SCHEMA_VERSION) {
            return Err(invalid("unsupported or missing schema version"));
        }
        let raw: RawPolicy = toml::from_str(text)
            .map_err(|_| invalid("policy file has an unknown, missing or mistyped key"))?;
        raw.validate()
    }
}

impl RawPolicy {
    fn validate(self) -> Result<Policy> {
        if self.schema != SCHEMA_VERSION {
            return Err(invalid("unsupported or missing schema version"));
        }
        let id = Identifier::new(&self.policy.id)
            .map_err(|_| invalid("policy id is not a valid identifier"))?;
        if self.policy.version == 0 {
            return Err(invalid("policy version must be at least 1"));
        }
        let mode =
            PolicyMode::from_name(&self.policy.mode).ok_or(invalid("unknown policy mode"))?;
        let production = mode == PolicyMode::Production;

        let product = Identifier::new(&self.product.name)
            .map_err(|_| invalid("product name is not a valid identifier"))?;
        let trust_domain = TrustDomain::from_name(&self.product.trust_domain)
            .ok_or(invalid("unknown trust domain"))?;
        let profile = ProtectionProfile::from_name(&self.product.profile)
            .ok_or(invalid("unknown protection profile"))?;

        let build = self.build.validate(production)?;
        let runtime = self.runtime.validate(production)?;
        let cryptography = self.cryptography.validate(production)?;
        let response = self.response.validate()?;
        let deployment = match self.deployment {
            None => DeploymentSettings::default(),
            Some(d) => DeploymentSettings {
                require: parse_set(
                    &d.require,
                    DeploymentRequirement::from_name,
                    "unknown deployment requirement",
                    "duplicate deployment requirement",
                )?,
                prefer: parse_set(
                    &d.prefer,
                    DeploymentRequirement::from_name,
                    "unknown deployment preference",
                    "duplicate deployment preference",
                )?,
            },
        };

        Ok(Policy {
            id,
            version: self.policy.version,
            mode,
            product,
            trust_domain,
            profile,
            build,
            runtime,
            cryptography,
            response,
            deployment,
        })
    }
}

impl RawBuild {
    fn validate(self, production: bool) -> Result<BuildRequirements> {
        if production
            && !(self.require_compiler_hardening
                && self.require_release_signing
                && self.require_dependency_verification
                && self.generate_sbom)
        {
            return Err(violation(
                "production policy needs every build requirement true",
            ));
        }
        let set = |items: &[String], unknown, duplicate| {
            parse_set(items, ArtefactProperty::from_name, unknown, duplicate)
        };
        Ok(BuildRequirements {
            require_compiler_hardening: self.require_compiler_hardening,
            require_release_signing: self.require_release_signing,
            require_dependency_verification: self.require_dependency_verification,
            generate_sbom: self.generate_sbom,
            elf: set(
                &self.artefact.elf,
                "unknown ELF artefact property",
                "duplicate ELF artefact property",
            )?,
            pe: set(
                &self.artefact.pe,
                "unknown PE artefact property",
                "duplicate PE artefact property",
            )?,
            macho: set(
                &self.artefact.macho,
                "unknown Mach-O artefact property",
                "duplicate Mach-O artefact property",
            )?,
        })
    }
}

impl RawRuntime {
    fn validate(self, production: bool) -> Result<RuntimeSettings> {
        let require_capabilities = parse_set(
            &self.require_capabilities,
            Capability::from_name,
            "unknown capability in require-capabilities",
            "duplicate capability in require-capabilities",
        )?;
        let memory_lock = MemoryLockPolicy::from_name(&self.memory_lock)
            .ok_or(invalid("unknown memory-lock value"))?;
        if production && memory_lock != MemoryLockPolicy::Required {
            return Err(violation("production policy needs memory-lock = required"));
        }
        if self.max_sensitive_bytes == 0 {
            return Err(invalid("max-sensitive-bytes is zero"));
        }
        if self.max_secret_buffers == 0 {
            return Err(invalid("max-secret-buffers is zero"));
        }
        if self.session_idle_seconds == 0 {
            return Err(invalid("session-idle-seconds is zero"));
        }
        if self.session_max_seconds == 0 {
            return Err(invalid("session-max-seconds is zero"));
        }
        if self.session_idle_seconds > self.session_max_seconds {
            return Err(invalid("session-idle-seconds is above session-max-seconds"));
        }
        Ok(RuntimeSettings {
            require_capabilities,
            memory_lock,
            max_sensitive_bytes: self.max_sensitive_bytes,
            max_secret_buffers: self.max_secret_buffers,
            session_idle_seconds: self.session_idle_seconds,
            session_max_seconds: self.session_max_seconds,
        })
    }
}

impl RawCrypto {
    fn validate(self, production: bool) -> Result<CryptoSettings> {
        let allowed_providers = parse_set(
            &self.allowed_providers,
            CryptoProvider::from_name,
            "unknown cryptographic provider",
            "duplicate cryptographic provider",
        )?;
        if allowed_providers.is_empty() {
            return Err(invalid("allowed-providers is empty"));
        }
        if self.allow_implicit_downgrade {
            return Err(violation(
                "allow-implicit-downgrade must be false (INV-002)",
            ));
        }
        if production && self.allow_raw_private_key_export {
            return Err(violation(
                "production policy forbids raw private-key export (INV-003)",
            ));
        }
        let password_kdf = Argon2idParams {
            memory_kib: self.password_kdf.memory_kib,
            iterations: self.password_kdf.iterations,
            parallelism: self.password_kdf.parallelism,
        };
        password_kdf.validate().map_err(|e| {
            if e.kind() == ErrorKind::PolicyViolation {
                violation("password-kdf is below the Argon2id floor")
            } else {
                invalid("password-kdf is above the Argon2id ceiling")
            }
        })?;
        if self.max_wraps_per_key == 0 || self.max_wraps_per_key > MAX_WRAPS_CEILING {
            return Err(invalid("max-wraps-per-key is outside 1..=2^32"));
        }
        Ok(CryptoSettings {
            allowed_providers,
            prefer_hardware_provider: self.prefer_hardware_provider,
            allow_raw_private_key_export: self.allow_raw_private_key_export,
            allow_implicit_downgrade: false,
            password_kdf,
            max_wraps_per_key: self.max_wraps_per_key,
        })
    }
}

impl RawResponse {
    fn validate(self) -> Result<ResponseSettings> {
        let verified_integrity_failure =
            ResponseAction::from_name(&self.verified_integrity_failure)
                .ok_or(invalid("unknown verified-integrity-failure action"))?;
        if self.authentication_failure_limit == 0 || self.authentication_failure_limit > 100 {
            return Err(invalid("authentication-failure-limit is outside 1..=100"));
        }
        if !self.preserve_encrypted_storage {
            return Err(violation(
                "preserve-encrypted-storage must be true (INV-010)",
            ));
        }
        if !self.preserve_audit_records {
            return Err(violation("preserve-audit-records must be true (INV-010)"));
        }
        Ok(ResponseSettings {
            verified_integrity_failure,
            authentication_failure_limit: self.authentication_failure_limit,
            preserve_encrypted_storage: true,
            preserve_audit_records: true,
        })
    }
}
