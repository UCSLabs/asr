// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ML-DSA-87 (FIPS 204) signatures: NIST security category 5, the parameter set CNSA 2.0 names.
//!
//! - **Non-exportable signing keys.** [`MlDsa87SigningKey`] has no method that returns its seed or
//!   its expanded key, no `Clone` and a `Debug` that prints only the public key's fingerprint
//!   (INV-003). A key is made from a 32-byte seed the caller keeps in protected storage.
//! - **Purpose-bound signatures.** Every signature carries a FIPS 204 context string. Contexts
//!   are [`SignatureContext`] constants written in source, one per purpose, so a signature made
//!   for one purpose never verifies for another, and no caller input becomes a context.
//! - **Hedged signing.** Signing mixes fresh OS randomness with the key (FIPS 204 Algorithm 2), so
//!   it does not depend on a perfect RNG and leaks less to fault and side-channel attacks than
//!   deterministic signing.
//! - **One parameter set.** ML-DSA-65 is not implemented. A 1952-byte public key or a 3309-byte
//!   signature is the wrong length and is refused.

use asr_core::{Error, ErrorKind, Result};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature};

use crate::hash::{SHA384_LEN, sha384};

/// Length of an encoded ML-DSA-87 public key.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// Length of an encoded ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;
/// Length of an ML-DSA seed (FIPS 204 xi).
pub const SEED_LEN: usize = 32;

/// A FIPS 204 context string: what a signature is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureContext(&'static [u8]);

impl SignatureContext {
    /// Security policy documents (`asr-policy`).
    pub const POLICY: Self = Self(b"ucslabs-asr/policy/v1");
    /// Release manifests.
    pub const RELEASE_MANIFEST: Self = Self(b"ucslabs-asr/release-manifest/v1");
    /// The power-on self-test only. Public so that `asr-policy`'s tests can show a signature made
    /// for another context is refused (`tests/it/signing.rs`).
    pub const SELF_TEST: Self = Self(b"ucslabs-asr/self-test/v1");
    /// Tests only.
    #[cfg(test)]
    pub const TEST: Self = Self(b"ucslabs-asr/test/v1");

    /// The prefix reserved for ASR's own contexts (the constants above). [`Self::new`] refuses it,
    /// so a caller's context can never equal or imitate one of ASR's.
    pub const RESERVED_PREFIX: &'static [u8] = b"ucslabs-asr/";

    /// A consumer's own context, such as `b"example/access-token/v1"`. It must be written in
    /// source (`'static`), so that no runtime input can choose what a signature is for.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is empty, longer than 255 bytes (FIPS 204), or starts
    /// with [`Self::RESERVED_PREFIX`] (`ucslabs-asr/`).
    pub fn new(context: &'static [u8]) -> Result<Self> {
        if context.is_empty() || context.len() > 255 {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "signature context length",
            ));
        }
        if context.starts_with(Self::RESERVED_PREFIX) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "signature context uses the reserved ucslabs-asr/ prefix",
            ));
        }
        Ok(Self(context))
    }

    /// The context's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.0
    }
}

/// An ML-DSA-87 signing key. Zeroised on drop by the primitive.
pub struct MlDsa87SigningKey {
    inner: Box<ml_dsa::SigningKey<MlDsa87>>,
}

impl core::fmt::Debug for MlDsa87SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fp = self.verifying_key().fingerprint();
        let short: [u8; 8] = core::array::from_fn(|i| fp.get(i).copied().unwrap_or(0));
        write!(f, "MlDsa87SigningKey {{ public-key-sha384: ")?;
        for b in short {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl MlDsa87SigningKey {
    /// The key for this seed (FIPS 204 `ML-DSA.KeyGen_internal`). The caller keeps the seed in a
    /// secret buffer and zeroises its own copy.
    ///
    /// # What stays in memory (checked against `ml-dsa` 0.1.3)
    ///
    /// - The expanded key and the seed are held by `ml_dsa::SigningKey` in ordinary heap
    ///   allocations (its `alloc` feature boxes them). ASR's own `Box` holds only that small
    ///   struct. The heap is not locked, so it can be swapped or dumped.
    /// - Both are wiped on drop: the crate's `zeroize` feature is enabled in the workspace, and
    ///   `Drop for SigningKey` zeroises the seed while `Drop for ExpandedSigningKey` zeroises
    ///   `rho`, `K`, `tr`, `s1`, `s2`, `t0` and their NTT forms. The public matrix is not wiped
    ///   (it is public). ML-DSA-87 works on larger vectors than ML-DSA-65 (k and l are 8 and 7,
    ///   against 6 and 5; the encoded signing key is 4896 bytes, against 4032), so more secret
    ///   material sits in that unlocked heap, from `from_seed` until the key is dropped.
    /// - Not wiped, and not reachable from safe Rust: stack copies. `ml_dsa::SigningKey::from_seed`
    ///   builds the secret vectors in locals and moves the expanded key by value into its box
    ///   before returning, and signing builds temporaries on the stack. Those frames are left
    ///   as they were when the call returns. ASR adds no copy of its own: it passes the caller's
    ///   seed by reference and moves only the small boxed struct.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let seed: &ml_dsa::Seed = seed.into();
        Self {
            inner: Box::new(ml_dsa::SigningKey::<MlDsa87>::from_seed(seed)),
        }
    }

    /// The public key.
    #[must_use]
    pub fn verifying_key(&self) -> MlDsa87VerifyingKey {
        MlDsa87VerifyingKey {
            inner: self.inner.expanded_key().verifying_key(),
        }
    }

    /// Sign `message` for `context`, hedged with OS randomness.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::CryptoFailure`] if randomness fails or the primitive gives up.
    pub fn sign(&self, message: &[u8], context: SignatureContext) -> Result<Vec<u8>> {
        let mut rng = getrandom::SysRng;
        self.inner
            .expanded_key()
            .sign_randomized(message, context.0, &mut rng)
            .map(|sig| sig.encode().to_vec())
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "ml-dsa-87 sign"))
    }
}

/// An ML-DSA-87 public key.
#[derive(Clone, PartialEq)]
pub struct MlDsa87VerifyingKey {
    inner: ml_dsa::VerifyingKey<MlDsa87>,
}

impl core::fmt::Debug for MlDsa87VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlDsa87VerifyingKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl MlDsa87VerifyingKey {
    /// Decode a public key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly [`PUBLIC_KEY_LEN`] bytes. That includes
    /// the 1952 bytes of an ML-DSA-65 key, which ASR does not implement.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidArgument, "ml-dsa-87 public key length"))?;
        Ok(Self {
            inner: ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded),
        })
    }

    /// The encoded public key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.encode().to_vec()
    }

    /// SHA-384 of the encoded public key: how policies and manifests name a trusted key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; SHA384_LEN] {
        sha384(&self.to_bytes())
    }

    /// Verify `signature` over `message` for `context`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if it does not verify, has the wrong length (an ML-DSA-65
    /// signature is 3309 bytes, not [`SIGNATURE_LEN`]), or was made for another context.
    pub fn verify(
        &self,
        message: &[u8],
        context: SignatureContext,
        signature: &[u8],
    ) -> Result<()> {
        self.verify_raw(message, context.0, signature)
    }

    /// [`Self::verify`] with the context as plain bytes. Crate-private: it takes contexts that are
    /// not `'static` (known-answer vectors), which the public API never does.
    pub(crate) fn verify_raw(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let invalid = || Error::new(ErrorKind::SignatureInvalid, "ml-dsa-87 signature");
        let signature = Signature::<MlDsa87>::try_from(signature).map_err(|_| invalid())?;
        if self.inner.verify_with_context(message, context, &signature) {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn acvp_keygen_known_answers() {
        // NIST ACVP-Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc,
        // gen-val/json-files/ML-DSA-keyGen-FIPS204, test group 3 (ML-DSA-87): the seed is from
        // prompt.json and the public key from expectedResults.json, both pinned by SHA-256
        // when they were fetched (docs/crypto-design.md).
        // The expected public keys are 2592 bytes; their SHA-384 is compared here.
        let cases = [
            (
                51,
                "8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8",
                "5632aa2e66ad82d46ad1cbb9dbcfee6ccc0c00300897e1d13d3764a4abf8a4c9aabef3dcd0754d32f1502c8953b0b39f",
            ),
            (
                52,
                "d698fa936dab984ba0edf571fb8bb036d6a2752e0f933b2d88e0ef547db30e8d",
                "b252cce51d5faf0aac69c914dba474eb8b8c20dbe2b22548d370cb953b04702808a0d4e2bf676e2825f5a26326b5b7a7",
            ),
        ];
        for (tc, seed, pk_sha384) in cases {
            let seed: [u8; 32] = hex(seed).try_into().unwrap();
            let pk = MlDsa87SigningKey::from_seed(&seed).verifying_key();
            assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN, "tcId {tc}");
            assert_eq!(pk.fingerprint().to_vec(), hex(pk_sha384), "tcId {tc}");
        }
    }

    #[test]
    fn sign_verify_and_domain_separation() {
        let key = MlDsa87SigningKey::from_seed(&[1u8; 32]);
        let pk = key.verifying_key();
        let sig = key.sign(b"message", SignatureContext::TEST).unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(pk.verify(b"message", SignatureContext::TEST, &sig).is_ok());

        let invalid =
            |r: Result<()>| assert_eq!(r.unwrap_err().kind(), ErrorKind::SignatureInvalid);
        invalid(pk.verify(b"messagf", SignatureContext::TEST, &sig));
        invalid(pk.verify(b"message", SignatureContext::POLICY, &sig));
        invalid(pk.verify(
            b"message",
            SignatureContext::TEST,
            &sig[..SIGNATURE_LEN - 1],
        ));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        invalid(pk.verify(b"message", SignatureContext::TEST, &bad));
        let other = MlDsa87SigningKey::from_seed(&[2u8; 32]).verifying_key();
        invalid(other.verify(b"message", SignatureContext::TEST, &sig));
    }

    #[test]
    fn acvp_sigver_known_answers() {
        // NIST ACVP ML-DSA-87 sigVer cases; source and commit in the file's header.
        let mut seen = (0, 0);
        for line in include_str!("vectors/mldsa87_sigver.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let f: Vec<&str> = line.split(';').collect();
            let (tc, expected) = (f[0], f[1] == "1");
            let pk = MlDsa87VerifyingKey::from_bytes(&hex(f[2])).unwrap();
            let (msg, ctx, sig) = (hex(f[3]), hex(f[4]), hex(f[5]));
            assert_eq!(
                pk.verify_raw(&msg, &ctx, &sig).is_ok(),
                expected,
                "tcId {tc}: {}",
                f[6]
            );
            if expected {
                seen.0 += 1;
            } else {
                seen.1 += 1;
            }
        }
        assert_eq!(seen, crate::MLDSA87_SIGVER_CASES);
    }

    #[test]
    fn ml_dsa_65_keys_and_signatures_are_refused() {
        // Sizes of the retired parameter set: a public key of 1952
        // bytes and a signature of 3309. Neither is a length ML-DSA-87 has.
        let key = MlDsa87SigningKey::from_seed(&[5u8; 32]);
        assert_eq!(
            MlDsa87VerifyingKey::from_bytes(&[0u8; 1952])
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            key.verifying_key()
                .verify(b"m", SignatureContext::TEST, &[0u8; 3309])
                .unwrap_err()
                .kind(),
            ErrorKind::SignatureInvalid
        );
        assert_ne!((PUBLIC_KEY_LEN, SIGNATURE_LEN), (1952, 3309));
    }

    #[test]
    fn reserved_context_prefix_is_refused_but_builtins_work() {
        for bad in [
            &b"ucslabs-asr/"[..],
            b"ucslabs-asr/policy/v1",
            b"ucslabs-asr/anything/else",
        ] {
            assert_eq!(
                SignatureContext::new(bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
        assert!(SignatureContext::new(b"ucslabs-asr").is_ok());
        assert!(SignatureContext::new(b"Ucslabs-asr/x").is_ok());
        assert!(SignatureContext::new(b"example/access-token/v1").is_ok());
        assert!(SignatureContext::new(b"").is_err());
        assert!(SignatureContext::new(&[b'a'; 256]).is_err());
        let key = MlDsa87SigningKey::from_seed(&[9u8; 32]);
        for ctx in [
            SignatureContext::POLICY,
            SignatureContext::RELEASE_MANIFEST,
            SignatureContext::SELF_TEST,
        ] {
            assert!(
                ctx.as_bytes()
                    .starts_with(SignatureContext::RESERVED_PREFIX)
            );
            let sig = key.sign(b"m", ctx).unwrap();
            assert!(key.verifying_key().verify(b"m", ctx, &sig).is_ok());
        }
    }

    #[test]
    fn signing_is_hedged() {
        let key = MlDsa87SigningKey::from_seed(&[3u8; 32]);
        let a = key.sign(b"m", SignatureContext::TEST).unwrap();
        let b = key.sign(b"m", SignatureContext::TEST).unwrap();
        assert_ne!(
            a, b,
            "two signatures of the same message must differ (hedged signing)"
        );
    }

    #[test]
    fn public_keys_round_trip_and_bad_lengths_are_refused() {
        let pk = MlDsa87SigningKey::from_seed(&[4u8; 32]).verifying_key();
        let again = MlDsa87VerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(pk, again);
        assert!(MlDsa87VerifyingKey::from_bytes(&[0u8; PUBLIC_KEY_LEN - 1]).is_err());
        assert!(MlDsa87VerifyingKey::from_bytes(&[0u8; PUBLIC_KEY_LEN + 1]).is_err());
        assert!(MlDsa87VerifyingKey::from_bytes(&[]).is_err());
    }

    #[test]
    fn debug_shows_no_private_key_material() {
        // Canary: the seed is a recognisable pattern; Debug must not contain it in any form.
        let key = MlDsa87SigningKey::from_seed(&[0xA5; 32]);
        let text = format!("{key:?}");
        assert!(text.starts_with("MlDsa87SigningKey { public-key-sha384: "));
        assert!(!text.to_lowercase().contains("a5a5"));
        assert!(!text.contains("165, 165"));
    }
}
