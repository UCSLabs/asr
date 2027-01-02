// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The check of an SLH-DSA-SHA2-256s signature on an X.509 certificate or revocation list, made by
//! a root (RFC 9909, `id-slh-dsa-sha2-256s`). Verify only. Compiled with the `slh-dsa` feature
//! only.
//!
//! RFC 9909 requires the empty FIPS 205 context, which no
//! [`SignatureContext`](crate::sign::SignatureContext) can be, so this is a type of its own:
//!
//! - **Verify only.** [`X509RootVerifyingKey`] is a public key. ASR has no call that signs with the
//!   empty context under SLH-DSA.
//! - **Apart from the context-bound check.** It converts into no other key type, and none into it.
//!   [`SlhDsaSha2_256sVerifyingKey`](crate::slh_dsa::SlhDsaSha2_256sVerifyingKey) goes on checking a
//!   context that is never empty, so a policy signature does not pass for a certificate's, nor a
//!   certificate's for a policy's.
//! - **No parser.** ASR reads no certificate here and does not check the form of the signed bytes:
//!   the product hands over the bytes its X.509 library says were signed, and answers for them
//!   (`docs/known-limitations.md`).

use asr_core::{Error, ErrorKind, Result};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

/// The empty FIPS 205 context that RFC 9909 requires.
const EMPTY_CONTEXT: &[u8] = &[];

/// The known answers the self-test reads: NIST ACVP signatures with an empty context, with their
/// source in the file's header. Each signature is 29,792 bytes.
const NIST_VECTORS: &str = include_str!("vectors/slhdsa_sha2_256s_x509.txt");

/// How many signatures that file holds, so a truncated file fails.
const NIST_CASES: usize = 2;

/// The SLH-DSA-SHA2-256s public key of a root, which verifies signatures on X.509 bodies, made
/// with the empty context, and nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct X509RootVerifyingKey {
    inner: VerifyingKey<Sha2_256s>,
}

impl core::fmt::Debug for X509RootVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "X509RootVerifyingKey {{ sha384: ")?;
        for b in crate::hash::sha384(&self.inner.to_bytes()).iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl X509RootVerifyingKey {
    /// Decode a public key, the raw bytes of a certificate's `subjectPublicKey`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly
    /// [`PUBLIC_KEY_LEN`](crate::slh_dsa::PUBLIC_KEY_LEN) bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = VerifyingKey::<Sha2_256s>::try_from(bytes).map_err(|_| {
            Error::new(
                ErrorKind::InvalidArgument,
                "slh-dsa-sha2-256s public key length",
            )
        })?;
        Ok(Self { inner })
    }

    /// Verify `signature` over `body` with the empty context. `body` is the DER of
    /// `tbsCertificate` or `tbsCertList`, its tag and length included. The caller first checks that
    /// the key's and the signature's `AlgorithmIdentifier` are both `id-slh-dsa-sha2-256s`: the
    /// bytes of a key do not say which parameter set it is.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if the signature is not
    /// [`SIGNATURE_LEN`](crate::slh_dsa::SIGNATURE_LEN) bytes, or does not verify with the empty
    /// context, which a signature made for a context never does.
    pub fn verify(&self, body: &[u8], signature: &[u8]) -> Result<()> {
        let invalid = || {
            Error::new(
                ErrorKind::SignatureInvalid,
                "slh-dsa-sha2-256s x.509 signature",
            )
        };
        let signature = Signature::<Sha2_256s>::try_from(signature).map_err(|_| invalid())?;
        self.inner
            .try_verify_with_context(body, EMPTY_CONTEXT, &signature)
            .map_err(|_| invalid())
    }
}

/// The start-up part: every NIST signature of `file` verifies, and stops verifying when one message
/// bit or one signature bit changes. Run by [`crate::self_test`] whenever this module is compiled
/// in.
fn check_vectors(file: &str) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let mut cases = 0usize;
    for line in file.lines().filter(|l| !l.starts_with('#')) {
        let mut f = line.split(';').skip(2);
        let mut next = || f.next().and_then(crate::decode_hex).ok_or_else(fail);
        let (public, mut message, mut signature) = (next()?, next()?, next()?);
        let key = X509RootVerifyingKey::from_bytes(&public).map_err(|_| fail())?;
        key.verify(&message, &signature).map_err(|_| fail())?;
        *signature
            .get_mut(crate::slh_dsa::SIGNATURE_LEN / 2)
            .ok_or_else(fail)? ^= 1;
        if key.verify(&message, &signature).is_ok() {
            return Err(fail());
        }
        *signature
            .get_mut(crate::slh_dsa::SIGNATURE_LEN / 2)
            .ok_or_else(fail)? ^= 1;
        *message.first_mut().ok_or_else(fail)? ^= 1;
        if key.verify(&message, &signature).is_ok() {
            return Err(fail());
        }
        cases += 1;
    }
    if cases != NIST_CASES {
        return Err(fail());
    }
    Ok(())
}

pub(crate) fn self_test() -> Result<()> {
    check_vectors(NIST_VECTORS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::SignatureContext;
    use crate::slh_dsa::{
        PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN, SlhDsaSha2_256sSigningKey,
        SlhDsaSha2_256sVerifyingKey,
    };

    fn hex(s: &str) -> Vec<u8> {
        crate::decode_hex(s).unwrap()
    }

    fn data(file: &str) -> impl Iterator<Item = Vec<&str>> {
        file.lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split(';').collect())
    }

    fn invalid(result: Result<()>) {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::SignatureInvalid);
    }

    #[test]
    fn the_vector_file_is_the_pinned_one() {
        // NIST's files by SHA-256, as fetch-vectors.py pins them, and each extracted line by
        // SHA-384, so an edited or swapped line is caught.
        for hash in [
            "c719d09ba78c58c8a2083f0967c23fafb2e088bc",
            "b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a",
            "4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf",
        ] {
            assert!(NIST_VECTORS.contains(hash), "the header lacks {hash}");
        }
        let lines: Vec<String> = NIST_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| {
                crate::hash::sha384(l.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect()
            })
            .collect();
        assert_eq!(
            lines,
            [
                "51a2b44090aa554e460f59558c4e8eb3d42b4a4c48f5d549bba061169e25accebed4c9537c4b352b3375982982468fbb",
                "a4bb8ec3e7ee0b35b6fa6aa872fe4c0d4007f8a55bcfb69615be71935d069336defd21564cb8f0dd04513df5815a5c14",
            ]
        );
    }

    #[test]
    fn nist_signatures_with_an_empty_context_verify_and_only_with_none() {
        assert!(self_test().is_ok());
        for f in data(NIST_VECTORS) {
            let (public, message, signature) = (hex(f[2]), hex(f[3]), hex(f[4]));
            let key = X509RootVerifyingKey::from_bytes(&public).unwrap();
            assert!(key.verify(&message, &signature).is_ok(), "tcId {}", f[1]);
            // `Debug` prints the fingerprint the context-bound type prints, not the key's bytes.
            let printed = format!("{key:?}");
            let fingerprint = crate::hash::sha384(&public);
            let short: String = fingerprint[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(
                printed,
                format!("X509RootVerifyingKey {{ sha384: {short}… }}")
            );
            // The context-bound check refuses a certificate's signature.
            let bound = SlhDsaSha2_256sVerifyingKey::from_bytes(&public).unwrap();
            invalid(bound.verify(&message, SignatureContext::POLICY, &signature));
            // Another length, and another key.
            invalid(key.verify(&message, &signature[..SIGNATURE_LEN - 1]));
            invalid(key.verify(&message, &[signature.as_slice(), &[0]].concat()));
            invalid(key.verify(&message, &[]));
            let mut other = public.clone();
            other[0] ^= 1;
            let other = X509RootVerifyingKey::from_bytes(&other).unwrap();
            invalid(other.verify(&message, &signature));
        }
        assert!(SignatureContext::new(b"").is_err());
    }

    #[test]
    fn a_signature_made_with_a_context_is_refused() {
        // NIST's own: the two sigVer cases that must verify, each with its context.
        let mut checked = 0;
        for f in data(crate::SLHDSA_SIGVER).filter(|f| f[1] == "1") {
            let (public, message, context, signature) =
                (hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]));
            assert!(!context.is_empty());
            let bound = SlhDsaSha2_256sVerifyingKey::from_bytes(&public).unwrap();
            assert!(bound.verify_raw(&message, &context, &signature).is_ok());
            let key = X509RootVerifyingKey::from_bytes(&public).unwrap();
            invalid(key.verify(&message, &signature));
            checked += 1;
        }
        assert_eq!(checked, 2);
        // And ASR's own, for a policy.
        let signing = SlhDsaSha2_256sSigningKey::from_seed(&[7u8; SEED_LEN]);
        let signature = signing.sign(b"message", SignatureContext::POLICY).unwrap();
        let key = X509RootVerifyingKey::from_bytes(&signing.verifying_key().to_bytes()).unwrap();
        invalid(key.verify(b"message", &signature));
    }

    #[test]
    fn other_key_lengths_are_refused() {
        for len in [0, 32, 48, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1, 2592] {
            assert_eq!(
                X509RootVerifyingKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
    }

    #[test]
    fn a_truncated_vector_file_fails_the_self_test() {
        let lines: Vec<&str> = NIST_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert!(check_vectors(lines[0]).is_err());
        assert!(check_vectors(lines[1]).is_err());
        assert!(check_vectors("").is_err());
        // A key of the wrong length in the file is a failed self-test, not a bad argument.
        let mut fields: Vec<&str> = lines[0].split(';').collect();
        fields[2] = "00";
        let error = check_vectors(&fields.join(";")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::CryptoFailure);
    }

    /// The tripwire of `jose.rs` for this type: this file has one check, no signing call and no
    /// other key type, and offers no way to become one; `slh_dsa.rs`, which holds the signing key,
    /// signs with no empty context and offers no way to its key; and no other signature file names
    /// this type or SLH-DSA.
    ///
    /// It is a check of the source text: it catches what such an edit would plainly write, not every
    /// way round it. `sign_raw` being private closes only the route through our wrapper: another
    /// module could still call the `slh-dsa` crate itself, and a file not read here could do so
    /// unseen. Review stays the guard.
    #[test]
    fn the_x509_root_key_type_stays_apart() {
        fn code(src: &str) -> String {
            let end = src.find("\nmod tests {").unwrap();
            src[..end]
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        let ours = code(include_str!("x509_root.rs"));
        assert!(ours.contains(".try_verify_with_context(body, EMPTY_CONTEXT, &signature)"));
        assert_eq!(ours.matches("verify_").count(), 1);
        for other in [
            "SigningKey",
            "sign_",
            "try_sign",
            "Signer",
            "SlhDsaSha2_256s",
            "SignatureContext",
            "impl From<",
            "impl TryFrom<",
            "impl Into<",
            "Deref",
            "AsRef<",
            "Borrow<",
            "pub inner",
            "pub(crate) inner",
        ] {
            assert!(!ours.contains(other), "x509_root.rs: {other}");
        }
        // `sign_raw` takes the context as bytes: its definition, the public `sign` with a
        // `SignatureContext`, and the known answer are its only uses.
        let bound = code(include_str!("slh_dsa.rs"));
        assert_eq!(bound.matches("sign_raw(").count(), 3);
        assert_eq!(bound.matches("try_sign").count(), 1);
        for empty in ["&[]", "b\"\"", "EMPTY_CONTEXT"] {
            assert!(!bound.contains(empty), "slh_dsa.rs: {empty}");
        }
        // The crate's other signing calls, which take no context or hide it.
        for other in ["Signer", "slh_sign_internal", "multipart", "sign_with_rng"] {
            assert!(!bound.contains(other), "slh_dsa.rs: {other}");
        }
        // Nor a way to the key inside, which signs with any context.
        for other in [
            "Deref",
            "AsRef<",
            "Borrow<",
            "impl From<",
            "impl Into<",
            "pub inner",
            "pub(crate) inner",
        ] {
            assert!(!bound.contains(other), "slh_dsa.rs: {other}");
        }
        // The other signature files call neither our SLH-DSA wrapper nor the crate under it.
        let others = [
            ("sign.rs", code(include_str!("sign.rs"))),
            ("jose.rs", code(include_str!("jose.rs"))),
            ("x509.rs", code(include_str!("x509.rs"))),
            ("platform_key.rs", code(include_str!("platform_key.rs"))),
        ];
        for (file, src) in &others {
            assert!(!src.contains("slh_dsa"), "{file}: slh_dsa");
        }
        for (file, src) in others.into_iter().chain([("slh_dsa.rs", bound)]) {
            for name in ["X509Root", "x509_root::"] {
                assert!(!src.contains(name), "{file}: {name}");
            }
        }
    }
}
