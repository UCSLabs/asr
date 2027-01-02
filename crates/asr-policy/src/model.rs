// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The typed policy model: what a validated policy says. Fields are plain data; a [`Policy`] can
//! only be built by [`Policy::parse`], which validates it.

use std::collections::BTreeSet;

use asr_core::{Capability, Identifier, TrustDomain};
use asr_crypto::kdf::Argon2idParams;

macro_rules! named_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        $vis enum $name { $($(#[$vmeta])* $variant),+ }

        impl $name {
            /// Every value, in a fixed order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The name used in policy files.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            /// The value with this policy-file name.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|v| v.name() == name)
            }
        }
    };
}

named_enum! {
    /// Whether a policy is for production use.
    pub enum PolicyMode {
        /// Signed, strict. The only mode a production runtime accepts.
        Production => "production",
        /// Development and tests: unsigned files allowed, a few production rules relaxed.
        Development => "development",
    }
}

named_enum! {
    /// Whether failing to lock secret pages in RAM is an error.
    pub enum MemoryLockPolicy {
        /// Locking must work (strict).
        Required => "required",
        /// Try to lock; carry on if it fails (weaker).
        BestEffort => "best-effort",
    }
}

named_enum! {
    /// What to do after a verified integrity failure. Strictness: reject < seal < quarantine.
    pub enum ResponseAction {
        /// Refuse the object and carry on.
        Reject => "reject",
        /// Seal the runtime (handles invalid, keys wiped from memory).
        Seal => "seal",
        /// Quarantine the affected scope and preserve the evidence.
        Quarantine => "quarantine",
    }
}

impl ResponseAction {
    /// Higher is stricter.
    #[must_use]
    pub const fn strictness(self) -> u8 {
        match self {
            Self::Reject => 1,
            Self::Seal => 2,
            Self::Quarantine => 3,
        }
    }
}

named_enum! {
    /// A kind of cryptographic key provider.
    pub enum CryptoProvider {
        /// Pure-Rust software provider.
        Software => "software",
        /// TPM 2.0.
        Tpm2 => "tpm2",
        /// Windows CNG.
        WindowsCng => "windows-cng",
        /// Apple Secure Enclave.
        AppleSecureEnclave => "apple-secure-enclave",
        /// PKCS#11 token or HSM.
        Pkcs11 => "pkcs11",
        /// Remote key-management service.
        RemoteKms => "remote-kms",
        /// Trusted execution environment.
        TrustedExecution => "trusted-execution",
    }
}

named_enum! {
    /// A requirement on the host, checked by deployment validation and not by the runtime.
    pub enum DeploymentRequirement {
        /// Secure boot.
        SecureBoot => "secure-boot",
        /// Full-disk encryption.
        DiskEncryption => "disk-encryption",
        /// DMA protection.
        DmaProtection => "dma-protection",
        /// A TPM 2.0.
        Tpm2 => "tpm2",
        /// An IOMMU.
        Iommu => "iommu",
        /// Hardware key storage.
        HardwareKeyStorage => "hardware-key-storage",
        /// Hardware attestation.
        Attestation => "attestation",
    }
}

named_enum! {
    /// A property of a compiled artefact, as reported by `asr-inspect`.
    pub enum ArtefactProperty {
        /// Position-independent executable.
        Pie => "pie",
        /// Non-executable stack and data.
        Nx => "nx",
        /// No segment is both writable and executable.
        WxSegmentsAbsent => "wx-segments-absent",
        /// Full RELRO (ELF).
        FullRelro => "full-relro",
        /// Stack protector.
        StackProtector => "stack-protector",
        /// High-entropy ASLR (PE).
        HighEntropyAslr => "high-entropy-aslr",
        /// Control Flow Guard (PE).
        ControlFlowGuard => "control-flow-guard",
        /// CET shadow stack.
        CetShadowStack => "cet-shadow-stack",
        /// Indirect branch tracking.
        IndirectBranchTracking => "indirect-branch-tracking",
        /// No RPATH or RUNPATH (ELF).
        NoRpath => "no-rpath",
        /// Debug info is separate from the shipped binary.
        DebugInfoSeparated => "debug-info-separated",
        /// A code-signature blob is present (not validated).
        CodeSignatureBlobPresent => "code-signature-blob-present",
    }
}

named_enum! {
    /// A capability-based protection profile. Profiles do not inherit from each other.
    pub enum ProtectionProfile {
        /// Software-hardened.
        P0 => "P0",
        /// Hardware-backed, device-bound.
        P1 => "P1",
        /// Independently authorised, online.
        P2 => "P2",
        /// Hardware-isolated execution.
        P3 => "P3",
        /// Evaluated tamper-resistant hardware.
        P4 => "P4",
    }
}

/// Build-time requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRequirements {
    /// Compiler hardening flags are required.
    pub require_compiler_hardening: bool,
    /// Release artefacts must be signed.
    pub require_release_signing: bool,
    /// Dependencies must be verified (lockfile, audit, deny).
    pub require_dependency_verification: bool,
    /// An SBOM must be generated.
    pub generate_sbom: bool,
    /// Properties an ELF artefact must have.
    pub elf: BTreeSet<ArtefactProperty>,
    /// Properties a PE artefact must have.
    pub pe: BTreeSet<ArtefactProperty>,
    /// Properties a Mach-O artefact must have.
    pub macho: BTreeSet<ArtefactProperty>,
}

/// Runtime requirements and limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeSettings {
    /// Capabilities required on top of the profile's own.
    pub require_capabilities: BTreeSet<Capability>,
    /// Memory-lock policy.
    pub memory_lock: MemoryLockPolicy,
    /// Limit on live sensitive bytes.
    pub max_sensitive_bytes: u64,
    /// Limit on live secret buffers.
    pub max_secret_buffers: u64,
    /// Idle session timeout, seconds.
    pub session_idle_seconds: u64,
    /// Absolute session lifetime, seconds.
    pub session_max_seconds: u64,
}

/// Cryptography settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoSettings {
    /// Providers a key may live in.
    pub allowed_providers: BTreeSet<CryptoProvider>,
    /// Use a hardware provider when one is available.
    pub prefer_hardware_provider: bool,
    /// Raw private-key export (always false in production, INV-003).
    pub allow_raw_private_key_export: bool,
    /// Implicit downgrade (always false, INV-002).
    pub allow_implicit_downgrade: bool,
    /// Password KDF cost.
    pub password_kdf: Argon2idParams,
    /// Rotation trigger: wraps per wrapping key.
    pub max_wraps_per_key: u64,
}

/// Response to failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseSettings {
    /// Action after a verified integrity failure.
    pub verified_integrity_failure: ResponseAction,
    /// Authentication failures before lockout.
    pub authentication_failure_limit: u32,
    /// Encrypted storage is never destroyed (always true, INV-010).
    pub preserve_encrypted_storage: bool,
    /// Audit records are never destroyed (always true, INV-010).
    pub preserve_audit_records: bool,
}

/// Requirements on the host, for deployment validation only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeploymentSettings {
    /// Must hold.
    pub require: BTreeSet<DeploymentRequirement>,
    /// Should hold.
    pub prefer: BTreeSet<DeploymentRequirement>,
}

/// A validated security policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub(crate) id: Identifier,
    pub(crate) version: u64,
    pub(crate) mode: PolicyMode,
    pub(crate) product: Identifier,
    pub(crate) trust_domain: TrustDomain,
    pub(crate) profile: ProtectionProfile,
    pub(crate) build: BuildRequirements,
    pub(crate) runtime: RuntimeSettings,
    pub(crate) cryptography: CryptoSettings,
    pub(crate) response: ResponseSettings,
    pub(crate) deployment: DeploymentSettings,
}

impl Policy {
    /// The policy's identifier.
    #[must_use]
    pub const fn id(&self) -> &Identifier {
        &self.id
    }
    /// The version, at least 1, monotonic per id.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }
    /// The mode.
    #[must_use]
    pub const fn mode(&self) -> PolicyMode {
        self.mode
    }
    /// The product the policy is for.
    #[must_use]
    pub const fn product(&self) -> &Identifier {
        &self.product
    }
    /// The product's trust domain.
    #[must_use]
    pub const fn trust_domain(&self) -> TrustDomain {
        self.trust_domain
    }
    /// The protection profile.
    #[must_use]
    pub const fn profile(&self) -> ProtectionProfile {
        self.profile
    }
    /// Build requirements.
    #[must_use]
    pub const fn build(&self) -> &BuildRequirements {
        &self.build
    }
    /// Runtime requirements and limits.
    #[must_use]
    pub const fn runtime(&self) -> &RuntimeSettings {
        &self.runtime
    }
    /// Cryptography settings.
    #[must_use]
    pub const fn cryptography(&self) -> &CryptoSettings {
        &self.cryptography
    }
    /// Failure responses.
    #[must_use]
    pub const fn response(&self) -> &ResponseSettings {
        &self.response
    }
    /// Deployment requirements.
    #[must_use]
    pub const fn deployment(&self) -> &DeploymentSettings {
        &self.deployment
    }
}
