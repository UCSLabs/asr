// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ML-DSA-87 signatures for JOSE (RFC 9964, JWS `alg` `"ML-DSA-87"`), kept apart from the
//! context-bound signatures of [`crate::sign`].
//!
//! RFC 9964 (section 5) requires the empty FIPS 204 context, so a JWS cannot say what it is for
//! the way a [`SignatureContext`](crate::sign::SignatureContext) does. Three rules take the
//! context's place. They meet one condition: no key can make both empty-context and context-bound
//! signatures.
//!
//! - **Its own key type.** A [`JoseSigningKey`] signs with the empty context, and with nothing else.
//!   (So does the certificate key of `crate::x509`, a third type kept apart by the same rules.) [`MlDsa87SigningKey`](crate::sign::MlDsa87SigningKey) never signs with the
//!   empty context. Neither converts into the other.
//! - **Its own key pairs, even from the same seed.** [`JoseSigningKey::from_seed`] does not use the
//!   caller's seed as the FIPS 204 seed ξ: it derives ξ from it with HKDF-SHA-384 under a label of
//!   its own (`jose-ml-dsa-87-seed`). The same 32 bytes given to both key types make two unrelated
//!   key pairs, so a seed used by mistake for both still gives no key pair that signs both with
//!   and without a context. ξ is what RFC 9964 calls `priv`; ASR never exports it (INV-003).
//! - **Only text of the form `A.B`.** Signing and verifying take only the form of a compact JWS
//!   Signing Input (RFC 7515, section 5.1): a non-empty first part, one dot and a second part,
//!   both in the base64url alphabet without padding, neither of a length that no base64url
//!   encoding has (4n + 1). Other uses of ML-DSA-87 with the empty context, such as COSE (RFC 9964
//!   itself) and X.509 certificates, sign CBOR or DER, which always hold bytes outside that
//!   alphabet: a COSE `Sig_structure` starts with 0x84 or 0x85, and DER's tags, such as 0x02 for
//!   the certificate's serial number, are control characters. So a JOSE key cannot be made to
//!   sign one.
//!
//! The third rule checks a form, not a JWS. ASR does not decode the header, so it signs any text
//! of that form: `AAAA.AAAA`, whose header decodes to three zero bytes; a header that names
//! another `alg`; and an unencoded payload (RFC 7797, `"b64": false`) whose bytes all happen to be
//! in the alphabet. It refuses an unencoded payload only when the payload holds a byte outside
//! the alphabet. Checking the header, its `alg` and `b64` included, is the product's work
//! (`docs/known-limitations.md`).
//!
//! Signing is hedged, as in [`crate::sign`]. Building the JWS (its header, its claims, the
//! base64url encoding) is the product's work: ASR signs and verifies the bytes.

use asr_core::{Error, ErrorKind, Result};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature};
use zeroize::Zeroizing;

use crate::hash::{SHA384_LEN, sha384};
use crate::kdf;
use crate::sign::SEED_LEN;

/// The JWS `alg` value of these signatures (RFC 9964, section 8.1.4).
pub const ALG: &str = "ML-DSA-87";

/// The purpose in the HKDF label that derives a JOSE key's FIPS 204 seed from the caller's seed.
const SEED_LABEL: &str = "jose-ml-dsa-87-seed";

/// The empty FIPS 204 context that RFC 9964 requires.
const EMPTY_CONTEXT: &[u8] = &[];

/// Whether `input` has the form of a compact JWS Signing Input: a non-empty first part, one dot
/// and a second part, both in the base64url alphabet without padding. A length that leaves one
/// character over is no base64url encoding, so it is refused too. The form only: the header is not
/// decoded, so text of this form need not be a JWS (the module's documentation says what follows).
fn has_signing_input_form(input: &[u8]) -> bool {
    let mut parts = input.split(|&b| b == b'.');
    let (Some(header), Some(payload), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let base64url = |part: &[u8]| {
        part.len() % 4 != 1
            && part
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    !header.is_empty() && base64url(header) && base64url(payload)
}

/// An ML-DSA-87 key that signs text of the form of a JWS Signing Input with the empty context, and
/// nothing else. Zeroised on drop by the primitive. It has no method that returns its seed or
/// expanded key, no `Clone`, and a `Debug` that prints only the public key's fingerprint
/// (INV-003).
pub struct JoseSigningKey {
    inner: Box<ml_dsa::SigningKey<MlDsa87>>,
}

impl core::fmt::Debug for JoseSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fp = self.verifying_key().fingerprint();
        write!(f, "JoseSigningKey {{ public-key-sha384: ")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl JoseSigningKey {
    /// The JOSE key for `seed`. Its FIPS 204 seed is `HKDF-SHA-384(salt: none, ikm: seed, info:
    /// kdf::label("jose-ml-dsa-87-seed"))`, 32 bytes, so the key pair differs from the one
    /// [`MlDsa87SigningKey::from_seed`](crate::sign::MlDsa87SigningKey::from_seed) makes from the
    /// same seed. The caller keeps `seed` in a secret buffer and zeroises its own copy.
    ///
    /// `seed` is ASR's, not RFC 9964's `priv`. A private JWK's `priv` is the FIPS 204 seed
    /// itself: given here, it is derived again and makes another key pair, with no error. Only a
    /// [`verifying_key`](Self::verifying_key) that differs from the JWK's `pub` would show it, and
    /// ASR does not compare them. ASR can neither import nor export a private JWK
    /// (`docs/known-limitations.md`).
    ///
    /// # What stays in memory (checked against `hkdf` 0.13.0 and `ml-dsa` 0.1.3)
    ///
    /// - What [`MlDsa87SigningKey::from_seed`](crate::sign::MlDsa87SigningKey::from_seed) leaves,
    ///   as its documentation lists: the key in unlocked heap memory, wiped on drop, and stack
    ///   copies inside `ml-dsa` that are not wiped.
    /// - Two secret copies more, both from HKDF. `hkdf` 0.13.0 has no `zeroize` feature and no
    ///   `Drop`. It returns the pseudorandom key (PRK) of its extract step as a plain array and
    ///   drops it unwiped, and its expand step keeps its last 48-byte output block, whose first 32
    ///   bytes are the derived seed, and drops that unwiped too. Both stay in dead stack frames.
    ///   The label is public, so the PRK is as good as the derived seed to anyone who reads it.
    ///   ASR's own buffer for the derived seed is zeroised before this returns, but that does not
    ///   reach `hkdf`'s copies. The recovery key's derivation in the keyring leaves the same
    ///   (`docs/known-limitations.md`).
    ///
    /// # Errors
    ///
    /// Only if HKDF-SHA-384 fails, which it cannot for a fixed label and a 32-byte output.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Result<Self> {
        let info = kdf::label(SEED_LABEL, &[])?;
        let mut xi = Zeroizing::new([0u8; SEED_LEN]);
        kdf::hkdf_sha384(seed, &[], &info, xi.as_mut_slice())?;
        let xi_ref: &ml_dsa::Seed = (&*xi).into();
        Ok(Self {
            inner: Box::new(ml_dsa::SigningKey::<MlDsa87>::from_seed(xi_ref)),
        })
    }

    /// The public key, to publish in a JWK of key type `AKP` (RFC 9964, section 3).
    #[must_use]
    pub fn verifying_key(&self) -> JoseVerifyingKey {
        JoseVerifyingKey {
            inner: self.inner.expanded_key().verifying_key(),
        }
    }

    /// Sign a JWS Signing Input with the empty context, hedged with OS randomness. The result is
    /// the raw signature, which the JWS carries base64url-encoded. ASR checks the input's form,
    /// not its header: the product checks that the header is the one it means to sign.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `signing_input` does not have the form of a compact JWS
    /// Signing Input (the module's documentation says what that is). [`ErrorKind::CryptoFailure`]
    /// if randomness fails or the primitive gives up.
    pub fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>> {
        if !has_signing_input_form(signing_input) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "not of the form of a jws signing input",
            ));
        }
        let mut rng = getrandom::SysRng;
        self.inner
            .expanded_key()
            .sign_randomized(signing_input, EMPTY_CONTEXT, &mut rng)
            .map(|sig| sig.encode().to_vec())
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "ml-dsa-87 jose sign"))
    }
}

/// The public key of a [`JoseSigningKey`]: it verifies JWS signatures made with the empty context,
/// and nothing else.
#[derive(Clone, PartialEq)]
pub struct JoseVerifyingKey {
    inner: ml_dsa::VerifyingKey<MlDsa87>,
}

impl core::fmt::Debug for JoseVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "JoseVerifyingKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl JoseVerifyingKey {
    /// Decode a public key, the raw bytes of a JWK's `pub` (RFC 9964, section 3).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly
    /// [`PUBLIC_KEY_LEN`](crate::sign::PUBLIC_KEY_LEN) bytes, which includes the 1952 bytes of an
    /// ML-DSA-65 key.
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

    /// SHA-384 of the encoded public key.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; SHA384_LEN] {
        sha384(&self.to_bytes())
    }

    /// Verify `signature` over a JWS Signing Input, with the empty context. As for signing, ASR
    /// checks the input's form, not its header: the product checks the header's `alg` and `b64`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if `signing_input` does not have the form of a compact JWS
    /// Signing Input, if the signature has the wrong length (an ML-DSA-65 signature is 3309
    /// bytes, not [`SIGNATURE_LEN`](crate::sign::SIGNATURE_LEN)), or if it does not verify with
    /// the empty context, which a signature made for a context never does.
    pub fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<()> {
        let invalid = || Error::new(ErrorKind::SignatureInvalid, "ml-dsa-87 jose signature");
        if !has_signing_input_form(signing_input) {
            return Err(invalid());
        }
        let signature = Signature::<MlDsa87>::try_from(signature).map_err(|_| invalid())?;
        if self
            .inner
            .verify_with_context(signing_input, EMPTY_CONTEXT, &signature)
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

/// The known answers that OpenSSL 4.0.4 made for this path (`vectors/jose_mldsa87_openssl.txt`;
/// its header says how). The power-on self-test reads them, so every binary that links
/// `asr-crypto` carries them, about 35 KB.
pub(crate) const OPENSSL_VECTORS: &str = include_str!("vectors/jose_mldsa87_openssl.txt");

/// The values of a vector file like [`OPENSSL_VECTORS`], decoded.
pub(crate) struct OpensslVectors<'a> {
    /// The caller's seed: NIST ACVP keyGen tcId 51's.
    pub(crate) seed: [u8; SEED_LEN],
    /// The HKDF `info`, `kdf::label("jose-ml-dsa-87-seed", &[])`.
    pub(crate) info: Vec<u8>,
    /// The FIPS 204 seed derived from `seed`.
    pub(crate) xi: Vec<u8>,
    pub(crate) public_key: Vec<u8>,
    /// ASCII, of the form of a JWS Signing Input.
    pub(crate) signing_input: &'a [u8],
    /// Deterministic, with the empty context.
    pub(crate) deterministic: Vec<u8>,
    /// Hedged, with the empty context.
    pub(crate) hedged: Vec<u8>,
    /// By the same key pair, with the context `example/test`.
    pub(crate) context_bound: Vec<u8>,
}

/// Read a vector file: one `name=value` a line, in hex except `signing-input`, with exactly the
/// names `seed`, `info`, `xi`, `public-key`, `signing-input`, `deterministic`, `hedged` and
/// `context-bound`, once each and in that order. Lines that start with `#`, and empty lines, are
/// comments. Anything else is an error, never a panic, so a truncated, reordered or padded file
/// fails. The self-test and the known-answer test both read the file through this one parser.
pub(crate) fn openssl_vectors(file: &str) -> Result<OpensslVectors<'_>> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let mut lines = file
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut value = |name: &str| {
        lines
            .next()
            .and_then(|line| line.split_once('='))
            .filter(|(found, _)| *found == name)
            .map(|(_, value)| value)
            .ok_or_else(fail)
    };
    let hex = |text: &str| crate::decode_hex(text).ok_or_else(fail);
    let vectors = OpensslVectors {
        seed: hex(value("seed")?)?.try_into().map_err(|_| fail())?,
        info: hex(value("info")?)?,
        xi: hex(value("xi")?)?,
        public_key: hex(value("public-key")?)?,
        signing_input: value("signing-input")?.as_bytes(),
        deterministic: hex(value("deterministic")?)?,
        hedged: hex(value("hedged")?)?,
        context_bound: hex(value("context-bound")?)?,
    };
    if lines.next().is_some() {
        return Err(fail());
    }
    Ok(vectors)
}

/// The JOSE path against the known answers in `file`, for the power-on self-test
/// ([`crate::self_test`]): the seed's label and its HKDF-SHA-384 derivation, the key pair
/// [`JoseSigningKey::from_seed`] makes (the whole public key), OpenSSL's deterministic and hedged
/// signatures verifying with the empty context, and a hedged signature of ASR's own. It also
/// checks that verifying refuses: the same key pair's context-bound signature, a good signature
/// with one bit flipped, and the signing input with one bit flipped. So a `verify` that always
/// answered yes, or one that used a context, fails it. ASR's deterministic signature is compared
/// byte for byte by a test (`openssl_known_answers`), not here: the public API has no
/// deterministic signing. A separate function so a test can pass it a damaged file.
pub(crate) fn self_test(file: &str) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let v = openssl_vectors(file)?;

    let info = kdf::label(SEED_LABEL, &[])?;
    let mut xi = [0u8; SEED_LEN];
    kdf::hkdf_sha384(&v.seed, &[], &info, &mut xi)?;
    if info != v.info || xi.as_slice() != v.xi {
        return Err(fail());
    }
    let key = JoseSigningKey::from_seed(&v.seed)?;
    let pk = key.verifying_key();
    if pk.to_bytes() != v.public_key {
        return Err(fail());
    }

    let input = v.signing_input;
    pk.verify(input, &v.deterministic).map_err(|_| fail())?;
    pk.verify(input, &v.hedged).map_err(|_| fail())?;
    let mut flipped = v.deterministic.clone();
    *flipped
        .get_mut(crate::sign::SIGNATURE_LEN / 2)
        .ok_or_else(fail)? ^= 1;
    // One bit of the first character: in the file's input, 'e' becomes 'd'. The changed input
    // must still have the form, so that its refusal is the signature check's.
    let mut changed = input.to_vec();
    *changed.first_mut().ok_or_else(fail)? ^= 1;
    if !has_signing_input_form(&changed)
        || pk.verify(input, &v.context_bound).is_ok()
        || pk.verify(input, &flipped).is_ok()
        || pk.verify(&changed, &v.deterministic).is_ok()
    {
        return Err(fail());
    }

    let own = key.sign(input).map_err(|_| fail())?;
    pk.verify(input, &own).map_err(|_| fail())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::{
        MlDsa87SigningKey, MlDsa87VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN, SignatureContext,
    };

    fn hex(s: &str) -> Vec<u8> {
        crate::decode_hex(s).unwrap()
    }

    fn invalid(r: Result<()>) {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::SignatureInvalid);
    }

    /// The deterministic variant of FIPS 204 signing with the empty context, with no check of the
    /// message: for comparing with another implementation's known answer, and for making a
    /// signature around the signing-input check. The public API signs hedged, and checks.
    fn sign_deterministic(key: &JoseSigningKey, message: &[u8]) -> Vec<u8> {
        key.inner
            .expanded_key()
            .sign_deterministic(message, EMPTY_CONTEXT)
            .unwrap()
            .encode()
            .to_vec()
    }

    /// A JWS Signing Input: `{"alg":"ML-DSA-87"}` and `{}`, base64url-encoded.
    const INPUT: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.e30";

    #[test]
    fn openssl_known_answers() {
        let v = openssl_vectors(OPENSSL_VECTORS).unwrap();
        // Each of the eight values is pinned by its SHA-384, so a change to the file shows here
        // as well as in its diff.
        for (name, value, pin) in [
            (
                "seed",
                &v.seed[..],
                "7ac88380e1e1f68af4f9e4d79089f5893a48613617072ec7d7bc17e855777190a2e53b36de195795eae11f8184d14b55",
            ),
            (
                "info",
                &v.info[..],
                "2d160e903088a1e0be39cb0e7a9c46c14fa87b9819197a6676f8de4fb47c73c76207e350fb31f5650e01e229b1c0cf28",
            ),
            (
                "xi",
                &v.xi[..],
                "1399d208cbf7b29dd547409fb3c32c666b8b56d2baf29012a923b51fdf31c3f907a2bccfc251cd000b191dc313e3b931",
            ),
            (
                "public-key",
                &v.public_key[..],
                "366d0074df6cecc1bb3e8212caf27c75c3ca2bd16bf6856d86bf74fa2af48b83554e2663166be6a67f51789ab94f281c",
            ),
            (
                "signing-input",
                v.signing_input,
                "2ea6a67e0975fb12ce0dcff8c7bbe7c8f0f8bff05818a698d0a5ded56837ad3fef6a1cf7cf40717436807a2f52393a3b",
            ),
            (
                "deterministic",
                &v.deterministic[..],
                "086d0636fc73585a07709cc5ccec0d33e5e384d41e34a6c5d7dd08cb3c7e92cf65fc678d1310d47c8a481a7e88d34ebb",
            ),
            (
                "hedged",
                &v.hedged[..],
                "e5305c655db0ae318b9e0519ea552cf750d42dba6f88647721c12f0ea38d3ba9a79fcbb395a5bc3c55160e5338aa936f",
            ),
            (
                "context-bound",
                &v.context_bound[..],
                "f2e819bd0be0394af4f545fed59f3f646abc38ef5f474382acd591cd1c9e89cf6819d7a7a24f30a14f6cb3f960264bd5",
            ),
        ] {
            assert_eq!(sha384(value).to_vec(), hex(pin), "{name}");
        }

        // The seed derivation: ASR's label, and OpenSSL's HKDF-SHA-384 over it.
        assert_eq!(kdf::label(SEED_LABEL, &[]).unwrap(), v.info);
        let mut xi = [0u8; SEED_LEN];
        kdf::hkdf_sha384(&v.seed, &[], &v.info, &mut xi).unwrap();
        assert_eq!(xi.to_vec(), v.xi);

        // Key generation from that seed, and the deterministic signature byte for byte.
        let key = JoseSigningKey::from_seed(&v.seed).unwrap();
        let pk = key.verifying_key();
        assert_eq!(pk.to_bytes(), v.public_key);
        let input = v.signing_input;
        assert!(has_signing_input_form(input));
        assert_eq!(sign_deterministic(&key, input), v.deterministic);

        // OpenSSL's signatures verify with the empty context.
        assert!(pk.verify(input, &v.deterministic).is_ok());
        assert!(pk.verify(input, &v.hedged).is_ok());
        assert!(
            JoseVerifyingKey::from_bytes(&v.public_key)
                .unwrap()
                .verify(input, &v.hedged)
                .is_ok()
        );

        // The same key pair's signature for a context is refused here, and the context-bound API
        // accepts it and refuses the JOSE signatures.
        invalid(pk.verify(input, &v.context_bound));
        let ctx_pk = MlDsa87VerifyingKey::from_bytes(&v.public_key).unwrap();
        let ctx = SignatureContext::new(b"example/test").unwrap();
        assert!(ctx_pk.verify(input, ctx, &v.context_bound).is_ok());
        invalid(ctx_pk.verify(input, ctx, &v.hedged));
        invalid(ctx_pk.verify(input, ctx, &v.deterministic));

        // One changed bit of the input or the signature is refused.
        let mut changed = input.to_vec();
        changed[0] ^= 0x01; // 'e' becomes 'd', still base64url
        invalid(pk.verify(&changed, &v.hedged));
        let mut sig = v.hedged.clone();
        sig[SIGNATURE_LEN / 2] ^= 1;
        invalid(pk.verify(input, &sig));
    }

    #[test]
    fn a_damaged_vector_file_fails_the_jose_self_test() {
        assert!(self_test(OPENSSL_VECTORS).is_ok());
        let lines: Vec<&str> = OPENSSL_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(lines.len(), 8);
        assert!(self_test(&lines.join("\n")).is_ok());

        // Any line missing, a line too many, two lines swapped, or nothing at all.
        for dropped in 0..lines.len() {
            let mut short = lines.clone();
            short.remove(dropped);
            assert!(
                self_test(&short.join("\n")).is_err(),
                "the self-test passed without line {dropped}"
            );
        }
        assert!(self_test(&format!("{}\nxi=00", lines.join("\n"))).is_err());
        // The deterministic and hedged signatures both verify, so only their names show the swap.
        let mut swapped = lines.clone();
        swapped.swap(5, 6);
        assert!(self_test(&swapped.join("\n")).is_err());
        assert!(self_test("").is_err());

        // One value replaced. The context-bound signature where an empty-context one belongs (a
        // verify that ignored the context would pass that), the reverse, and one hex digit changed
        // in each value the self-test compares.
        let value_of = |name: &str| {
            lines
                .iter()
                .find_map(|l| l.strip_prefix(&format!("{name}=")))
                .unwrap()
        };
        let with = |name: &str, value: &str| {
            lines
                .iter()
                .map(|l| {
                    if l.starts_with(&format!("{name}=")) {
                        format!("{name}={value}")
                    } else {
                        (*l).to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert!(self_test(&with("hedged", value_of("context-bound"))).is_err());
        assert!(self_test(&with("context-bound", value_of("hedged"))).is_err());
        for name in [
            "seed",
            "info",
            "xi",
            "public-key",
            "deterministic",
            "hedged",
        ] {
            let value = value_of(name);
            let first = if value.starts_with('0') { "1" } else { "0" };
            let changed = format!("{first}{}", &value[1..]);
            assert!(self_test(&with(name, &changed)).is_err(), "{name}");
        }
        // And a signing input that is not of the form.
        assert!(self_test(&with("signing-input", "e30")).is_err());
    }

    #[test]
    fn the_seed_is_not_rfc_9964s_priv() {
        // A private JWK's `priv` is the FIPS 204 seed, the file's `xi`. Given to `from_seed`, it
        // is derived again and makes another key pair, with no error.
        let v = openssl_vectors(OPENSSL_VECTORS).unwrap();
        let xi: [u8; SEED_LEN] = v.xi.as_slice().try_into().unwrap();
        let key = JoseSigningKey::from_seed(&xi).unwrap();
        assert_ne!(key.verifying_key().to_bytes(), v.public_key);
    }

    #[test]
    fn the_same_seed_makes_two_unrelated_key_pairs() {
        let seed = [7u8; SEED_LEN];
        let jose = JoseSigningKey::from_seed(&seed).unwrap();
        let bound = MlDsa87SigningKey::from_seed(&seed);
        let jose_pk = jose.verifying_key();
        let bound_pk = bound.verifying_key();
        assert_ne!(jose_pk.to_bytes(), bound_pk.to_bytes());

        let ctx = SignatureContext::new(b"example/access-token/v1").unwrap();
        let jose_sig = jose.sign(INPUT).unwrap();
        let bound_sig = bound.sign(INPUT, ctx).unwrap();
        assert!(jose_pk.verify(INPUT, &jose_sig).is_ok());
        assert!(bound_pk.verify(INPUT, ctx, &bound_sig).is_ok());

        // Neither signature verifies under the other key, through either API.
        invalid(jose_pk.verify(INPUT, &bound_sig));
        invalid(bound_pk.verify(INPUT, ctx, &jose_sig));
        let jose_pk_as_bound = MlDsa87VerifyingKey::from_bytes(&jose_pk.to_bytes()).unwrap();
        invalid(jose_pk_as_bound.verify(INPUT, ctx, &jose_sig));
        let bound_pk_as_jose = JoseVerifyingKey::from_bytes(&bound_pk.to_bytes()).unwrap();
        invalid(bound_pk_as_jose.verify(INPUT, &bound_sig));

        // The same seed always makes the same JOSE key.
        assert_eq!(
            JoseSigningKey::from_seed(&seed)
                .unwrap()
                .verifying_key()
                .to_bytes(),
            jose_pk.to_bytes()
        );
    }

    #[test]
    fn only_text_of_the_form_is_signed_or_verified() {
        let key = JoseSigningKey::from_seed(&[8u8; SEED_LEN]).unwrap();
        let pk = key.verifying_key();
        let accepted: [&[u8]; 5] = [
            INPUT,
            b"eyJhbGciOiJNTC1EU0EtODcifQ.",
            b"a-_b.c-_d",
            b"abc.de",
            b"ab.abc",
        ];
        for good in accepted {
            assert!(has_signing_input_form(good), "{good:?}");
            let sig = key.sign(good).unwrap();
            assert!(pk.verify(good, &sig).is_ok());
        }

        let refused: [&[u8]; 17] = [
            b"",
            b".",
            b".e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ",
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e30.c2ln",
            b"eyJhbGciOiJNTC1EU0EtODcifQ..e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ==.e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e30=",
            b"eyJhbGciOiJNTC1EU0E+ODcifQ.e30",
            b"eyJhbGciOiJNTC1EU0E/ODcifQ.e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e30 ",
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e3\n0",
            // Five characters: no base64url encoding has a length of 4n + 1.
            b"eyJhb.e30",
            // An unencoded payload (RFC 7797) with bytes outside the alphabet. One without them
            // has the form, and is signed (`the_form_is_checked_not_the_header`).
            b"eyJhbGciOiJNTC1EU0EtODciLCJiNjQiOmZhbHNlfQ.{\"a\":1}",
            // DER, as an X.509 TBSCertificate begins (a SEQUENCE, then an INTEGER), with a dot.
            b"\x30\x82\x01\x0a\x02\x01.\x01",
            // A COSE Sig_structure (a CBOR array of four), with a dot.
            b"\x84\x6aSignature1.\x40",
            "ëyJ.e30".as_bytes(),
        ];
        let good_sig = key.sign(INPUT).unwrap();
        for bad in refused {
            assert!(!has_signing_input_form(bad), "{bad:?}");
            assert_eq!(
                key.sign(bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument,
                "{bad:?}"
            );
            invalid(pk.verify(bad, &good_sig));
            // A signature over those bytes made around the check is refused as well.
            invalid(pk.verify(bad, &sign_deterministic(&key, bad)));
        }
    }

    #[test]
    fn signing_is_hedged() {
        let key = JoseSigningKey::from_seed(&[3u8; SEED_LEN]).unwrap();
        let a = key.sign(INPUT).unwrap();
        let b = key.sign(INPUT).unwrap();
        assert_eq!(a.len(), SIGNATURE_LEN);
        assert_ne!(
            a, b,
            "two signatures of the same input must differ (hedged signing)"
        );
        assert!(key.verifying_key().verify(INPUT, &a).is_ok());
        assert!(key.verifying_key().verify(INPUT, &b).is_ok());
    }

    #[test]
    fn wrong_keys_and_lengths_are_refused() {
        let key = JoseSigningKey::from_seed(&[4u8; SEED_LEN]).unwrap();
        let pk = key.verifying_key();
        let sig = key.sign(INPUT).unwrap();
        let other = JoseSigningKey::from_seed(&[5u8; SEED_LEN])
            .unwrap()
            .verifying_key();
        invalid(other.verify(INPUT, &sig));
        invalid(pk.verify(INPUT, &sig[..SIGNATURE_LEN - 1]));
        invalid(pk.verify(INPUT, &[0u8; 3309]));
        invalid(pk.verify(INPUT, &[]));

        assert_eq!(JoseVerifyingKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        for len in [0, 1952, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
            assert_eq!(
                JoseVerifyingKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
        assert_eq!(ALG, "ML-DSA-87");
    }

    #[test]
    fn debug_shows_no_private_key_material() {
        // Canary: the seed is a recognisable pattern; Debug must not contain it in any form.
        let key = JoseSigningKey::from_seed(&[0xA5; SEED_LEN]).unwrap();
        let text = format!("{key:?}");
        assert!(text.starts_with("JoseSigningKey { public-key-sha384: "));
        assert!(!text.to_lowercase().contains("a5a5"));
        assert!(!text.contains("165, 165"));
        let pk_text = format!("{:?}", key.verifying_key());
        assert!(pk_text.starts_with("JoseVerifyingKey { sha384: "));
    }

    /// The limit `docs/known-limitations.md` records: ASR checks the form, not the header. Each of
    /// these is signed and verifies, though none is a JWS a product would want signed.
    #[test]
    fn the_form_is_checked_not_the_header() {
        let key = JoseSigningKey::from_seed(&[9u8; SEED_LEN]).unwrap();
        let pk = key.verifying_key();
        let signed: [&[u8]; 3] = [
            // A header that decodes to three zero bytes, not JSON.
            b"AAAA.AAAA",
            // `{"alg":"HS256"}`: a header that names another algorithm.
            b"eyJhbGciOiJIUzI1NiJ9.e30",
            // `{"alg":"ML-DSA-87","b64":false,"crit":["b64"]}` (RFC 7797) and an unencoded
            // payload whose bytes all happen to be in the alphabet.
            b"eyJhbGciOiJNTC1EU0EtODciLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ.abc",
        ];
        for input in signed {
            assert!(has_signing_input_form(input), "{input:?}");
            let sig = key.sign(input).unwrap();
            assert!(pk.verify(input, &sig).is_ok(), "{input:?}");
        }
    }

    /// A tripwire for the condition above: no key makes both empty-context and context-bound signatures. It reads the code of
    /// `sign.rs` and of this file, without their comments and tests, and fails on the plain ways to
    /// break the condition:
    ///
    /// - a second use of the primitive's signing methods or traits in either file, or a use with
    ///   another context than its own (a `SignatureContext`'s bytes there, the empty context here);
    /// - `ml-dsa`'s `signature` traits in `sign.rs`, whose `sign` uses the empty context;
    /// - a JOSE type in `sign.rs`, or a context-bound type here;
    /// - a conversion, `Deref` or public field that would let one key type act as the other.
    ///
    /// It is a check of the source text: it catches what such an edit would plainly write, not
    /// every way round it, so review stays the guard.
    #[test]
    fn the_two_key_types_stay_apart() {
        fn code(src: &str) -> String {
            let end = src.find("\nmod tests {").unwrap();
            src[..end]
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        let sign = code(include_str!("sign.rs"));
        let jose = code(include_str!("jose.rs"));

        // Every inherent signing method of `ml-dsa` 0.1.3 starts `sign_`, and its traits'
        // methods are `try_sign*`, `multipart_sign` and the `Signer` traits' `sign`.
        let uses = |src: &str| {
            ["sign_", "try_sign", "multipart_sign", "Signer"]
                .iter()
                .map(|name| src.matches(name).count())
                .sum::<usize>()
        };
        assert_eq!(uses(&sign), 1);
        assert!(sign.contains(".sign_randomized(message, context.0, &mut rng)"));
        assert_eq!(uses(&jose), 1);
        assert!(jose.contains(".sign_randomized(signing_input, EMPTY_CONTEXT, &mut rng)"));
        for empty_context in [
            ".sign(",
            "signature::",
            "EMPTY_CONTEXT",
            "&[]",
            "Self(b\"\")",
        ] {
            assert!(!sign.contains(empty_context), "sign.rs: {empty_context}");
        }

        for jose_type in ["JoseSigningKey", "JoseVerifyingKey", "jose::"] {
            assert!(!sign.contains(jose_type), "sign.rs: {jose_type}");
        }
        for bound_type in [
            "MlDsa87SigningKey",
            "MlDsa87VerifyingKey",
            "SignatureContext",
        ] {
            assert!(!jose.contains(bound_type), "jose.rs: {bound_type}");
        }
        for (file, src) in [("sign.rs", &sign), ("jose.rs", &jose)] {
            for bridge in [
                "impl From<",
                "impl TryFrom<",
                "impl Into<",
                "Deref",
                "AsRef<",
                "Borrow<",
                "pub inner",
                "pub(crate) inner",
            ] {
                assert!(!src.contains(bridge), "{file}: {bridge}");
            }
        }

        // And no `SignatureContext` is empty: ASR's own are not, and `new` refuses one.
        for ours in [
            SignatureContext::POLICY,
            SignatureContext::RELEASE_MANIFEST,
            SignatureContext::SELF_TEST,
        ] {
            assert!(!ours.as_bytes().is_empty());
        }
        assert!(SignatureContext::new(b"").is_err());
    }
}
