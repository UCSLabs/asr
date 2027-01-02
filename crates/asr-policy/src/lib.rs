// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR security policy: a versioned, strictly parsed, signed, product-specific policy (schema
//! v1, TOML) and the rules around it.
//!
//! - [`Policy::parse`] validates a policy file; [`load`] also verifies its SLH-DSA-SHA2-256s
//!   detached signature against [`TrustAnchors`] (INV-008, INV-001). A policy key is a root, so it is SLH-DSA.
//! - [`ProtectionProfile`] P0 to P4 each have their own requirement set (no inheritance);
//!   [`Policy::check_capabilities`] fails closed (INV-002, INV-024).
//! - [`VerifiedPolicy::accept_update`] refuses rollback; [`VerifiedPolicy::apply_local_override`]
//!   refuses any weakening ([`Policy::weakenings`], INV-020).
//! - Policy text is data: errors carry fixed strings only.
//!
//! This crate does not depend on `asr-memory`; callers map the plain settings in [`Policy`] to
//! runtime configuration.

pub mod hex;
mod model;
mod parse;
mod profile;
mod signing;
mod weaken;

pub use model::{
    ArtefactProperty, BuildRequirements, CryptoProvider, CryptoSettings, DeploymentRequirement,
    DeploymentSettings, MemoryLockPolicy, Policy, PolicyMode, ProtectionProfile, ResponseAction,
    ResponseSettings, RuntimeSettings,
};
pub use parse::{MAX_POLICY_BYTES, SCHEMA_VERSION};
pub use profile::ProfileRequirements;
pub use signing::{
    Fingerprint, MAX_SIGNATURE_FILE_BYTES, RuntimeMode, SIGNATURE_ALGORITHM, SIGNATURE_FORMAT,
    TrustAnchors, VerifiedPolicy, encode_signature_file, load, sign_policy,
};
