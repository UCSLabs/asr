// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Detached signatures, trust anchors, loading and anti-rollback.

use std::collections::BTreeMap;

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::SHA384_LEN;
use asr_crypto::sign::SignatureContext;
use asr_crypto::slh_dsa::{SlhDsaSha2_256sSigningKey, SlhDsaSha2_256sVerifyingKey};
use serde::Deserialize;

use crate::hex;
use crate::model::{Policy, PolicyMode};
use crate::parse::MAX_POLICY_BYTES;

/// The largest detached signature file accepted, in bytes. An SLH-DSA-SHA2-256s signature is
/// 29,792 bytes, 59,584 hex digits, and a file that holds one is about 59,800 bytes.
pub const MAX_SIGNATURE_FILE_BYTES: usize = 64 * 1024;

/// The signature file format version. Each earlier one is refused, not read:
///
/// - Version 1 named ML-DSA-65 (a 3309-byte signature). It was removed with the move to ML-DSA-87.
/// - Version 2 named ML-DSA-87 (a 4627-byte signature). It was removed with the move to
///   SLH-DSA-SHA2-256s, because a policy key is a root.
/// - Version 3 signed under a context with ASR's earlier name in it.
///
/// Each was removed when no deployment held a signed policy.
pub const SIGNATURE_FORMAT: u64 = 4;

/// The only signature algorithm name.
pub const SIGNATURE_ALGORITHM: &str = "slh-dsa-sha2-256s";

/// A SHA-384 key fingerprint.
pub type Fingerprint = [u8; SHA384_LEN];

const fn sig_invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::SignatureInvalid, context)
}

/// Public keys the deployment trusts to sign policies: SLH-DSA-SHA2-256s keys.
/// Supplied by the deployment, never embedded in a binary (INV-001).
#[derive(Clone, Debug, Default)]
pub struct TrustAnchors {
    keys: BTreeMap<Fingerprint, SlhDsaSha2_256sVerifyingKey>,
}

impl TrustAnchors {
    /// No anchors: nothing verifies.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Trust one more key.
    pub fn add(&mut self, key: SlhDsaSha2_256sVerifyingKey) {
        self.keys.insert(key.fingerprint(), key);
    }

    /// Trust one more key, given encoded: for a caller that cannot name the key type, such as the
    /// C ABI (`asr-ffi`, which does not depend on `asr-crypto`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `bytes` is not an encoded SLH-DSA-SHA2-256s public key.
    pub fn add_encoded(&mut self, bytes: &[u8]) -> Result<()> {
        self.add(SlhDsaSha2_256sVerifyingKey::from_bytes(bytes)?);
        Ok(())
    }

    /// The key with this fingerprint.
    #[must_use]
    pub fn lookup(&self, fingerprint: &Fingerprint) -> Option<&SlhDsaSha2_256sVerifyingKey> {
        self.keys.get(fingerprint)
    }

    /// How many keys are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether no key is trusted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl FromIterator<SlhDsaSha2_256sVerifyingKey> for TrustAnchors {
    fn from_iter<I: IntoIterator<Item = SlhDsaSha2_256sVerifyingKey>>(iter: I) -> Self {
        let mut anchors = Self::new();
        for key in iter {
            anchors.add(key);
        }
        anchors
    }
}

/// How the runtime that loads a policy is itself running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeMode {
    /// Only signed `production` policies.
    Production,
    /// Unsigned files and either mode; a signature that is present must still verify.
    Development,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    format: u64,
    algorithm: String,
    key: String,
    signature: String,
}

/// The text of a detached signature file for `signature` made by `key`.
#[must_use]
pub fn encode_signature_file(key: &SlhDsaSha2_256sVerifyingKey, signature: &[u8]) -> String {
    format!(
        "format = {SIGNATURE_FORMAT}\nalgorithm = \"{SIGNATURE_ALGORITHM}\"\nkey = \"{}\"\nsignature = \"{}\"\n",
        hex::encode(&key.fingerprint()),
        hex::encode(signature)
    )
}

/// Sign `policy_bytes` (the exact file bytes) with the POLICY context and return the signature
/// file text. Signing keys must be used offline only (INV-021). Takes about 0.25 s, and builds the
/// 29,792-byte signature on the stack ([`SlhDsaSha2_256sSigningKey::sign`]).
///
/// # Errors
///
/// [`ErrorKind::CryptoFailure`] if the primitive fails; [`ErrorKind::Platform`] if the OS random
/// source does.
pub fn sign_policy(policy_bytes: &[u8], key: &SlhDsaSha2_256sSigningKey) -> Result<String> {
    let signature = key.sign(policy_bytes, SignatureContext::POLICY)?;
    Ok(encode_signature_file(&key.verifying_key(), &signature))
}

fn verify_detached(
    policy_bytes: &[u8],
    signature_file: &[u8],
    anchors: &TrustAnchors,
) -> Result<Fingerprint> {
    if signature_file.len() > MAX_SIGNATURE_FILE_BYTES {
        return Err(sig_invalid("signature file is too large"));
    }
    let text = core::str::from_utf8(signature_file)
        .map_err(|_| sig_invalid("signature file is not UTF-8"))?;
    let raw: RawSignature =
        toml::from_str(text).map_err(|_| sig_invalid("signature file is malformed"))?;
    if raw.format != SIGNATURE_FORMAT {
        return Err(sig_invalid("unsupported signature file format"));
    }
    if raw.algorithm != SIGNATURE_ALGORITHM {
        return Err(sig_invalid("unsupported signature algorithm"));
    }
    let fingerprint: Fingerprint = hex::decode(&raw.key)
        .and_then(|b| Fingerprint::try_from(b).ok())
        .ok_or(sig_invalid("signer key fingerprint is malformed"))?;
    let key = anchors
        .lookup(&fingerprint)
        .ok_or(sig_invalid("signer is not a trust anchor"))?;
    let signature = hex::decode(&raw.signature).ok_or(sig_invalid("signature is not hex"))?;
    key.verify(policy_bytes, SignatureContext::POLICY, &signature)?;
    Ok(fingerprint)
}

/// A policy that passed [`load`]. It cannot be built any other way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPolicy {
    policy: Policy,
    signer: Option<Fingerprint>,
    runtime_mode: RuntimeMode,
}

/// Load a policy.
///
/// A signature, when given, is verified first, over the exact bytes, before the policy is
/// parsed; it must come from an anchor. In [`RuntimeMode::Production`] a signature is required
/// (INV-008) and the file's `mode` must be `production`. In [`RuntimeMode::Development`] an
/// unsigned file and either mode are accepted, but a present signature must verify.
///
/// # Errors
///
/// [`ErrorKind::SignatureInvalid`] for a missing (production), malformed, unknown-signer or bad
/// signature; [`ErrorKind::PolicyInvalid`] or [`ErrorKind::PolicyViolation`] from parsing, or for
/// a development-mode file in production.
pub fn load(
    policy_bytes: &[u8],
    signature: Option<&[u8]>,
    anchors: &TrustAnchors,
    mode: RuntimeMode,
) -> Result<VerifiedPolicy> {
    if policy_bytes.len() > MAX_POLICY_BYTES {
        return Err(Error::new(
            ErrorKind::PolicyInvalid,
            "policy file is larger than 64 KiB",
        ));
    }
    let signer = match signature {
        Some(sig) => Some(verify_detached(policy_bytes, sig, anchors)?),
        None if mode == RuntimeMode::Production => {
            return Err(sig_invalid("production policy needs a signature (INV-008)"));
        }
        None => None,
    };
    let policy = Policy::parse(policy_bytes)?;
    if mode == RuntimeMode::Production && policy.mode() != PolicyMode::Production {
        return Err(Error::new(
            ErrorKind::PolicyViolation,
            "production runtime refuses a development-mode policy",
        ));
    }
    Ok(VerifiedPolicy {
        policy,
        signer,
        runtime_mode: mode,
    })
}

impl VerifiedPolicy {
    /// The policy.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Take the policy.
    #[must_use]
    pub fn into_policy(self) -> Policy {
        self.policy
    }

    /// Whether a signature was verified.
    #[must_use]
    pub const fn is_signed(&self) -> bool {
        self.signer.is_some()
    }

    /// The signer's SHA-384 key fingerprint, if signed.
    #[must_use]
    pub const fn signer(&self) -> Option<&Fingerprint> {
        self.signer.as_ref()
    }

    /// The mode of the runtime that loaded it.
    #[must_use]
    pub const fn runtime_mode(&self) -> RuntimeMode {
        self.runtime_mode
    }

    /// Accept `new` as a replacement for this policy (anti-rollback). `new` must already have
    /// been loaded; it must have the same policy id, product and trust domain, a strictly
    /// greater version, the same runtime mode, and be signed if this one is. A signed update may
    /// weaken the policy: signing is the authorisation (INV-020).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] naming the rule broken.
    pub fn accept_update(&self, new: Self) -> Result<Self> {
        let violation = |c: &'static str| Error::new(ErrorKind::PolicyViolation, c);
        if new.policy.id != self.policy.id {
            return Err(violation("update is for a different policy id"));
        }
        if new.policy.product != self.policy.product
            || new.policy.trust_domain != self.policy.trust_domain
        {
            return Err(violation(
                "update is for a different product or trust domain",
            ));
        }
        if new.policy.version <= self.policy.version {
            return Err(violation(
                "update version is not greater (rollback refused)",
            ));
        }
        if new.runtime_mode != self.runtime_mode {
            return Err(violation(
                "update was loaded under a different runtime mode",
            ));
        }
        if self.is_signed() && !new.is_signed() {
            return Err(violation(
                "update is unsigned but the current policy is signed",
            ));
        }
        Ok(new)
    }

    /// Apply an unsigned local override: a full policy file that must be for the same policy id,
    /// product and trust domain and must not weaken anything ([`Policy::weakenings`] empty). The
    /// override's own `version` is not compared.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyInvalid`] or [`ErrorKind::PolicyViolation`] from parsing;
    /// [`ErrorKind::PolicyViolation`] for a different identity or any weakening.
    pub fn apply_local_override(&self, override_bytes: &[u8]) -> Result<Policy> {
        let candidate = Policy::parse(override_bytes)?;
        if candidate.id != self.policy.id
            || candidate.product != self.policy.product
            || candidate.trust_domain != self.policy.trust_domain
        {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "override is for a different policy, product or trust domain",
            ));
        }
        if !self.policy.weakenings(&candidate).is_empty() {
            return Err(Error::new(
                ErrorKind::PolicyViolation,
                "unsigned override weakens the policy (INV-020)",
            ));
        }
        Ok(candidate)
    }
}
