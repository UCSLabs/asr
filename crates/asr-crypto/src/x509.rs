// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ML-DSA-87 signatures for X.509 (RFC 9881, `id-ml-dsa-87`): certificates, revocation lists and
//! certification requests. Kept apart from the context-bound signatures of [`crate::sign`] and
//! from JOSE's ([`crate::jose`]).
//!
//! RFC 9881 (section 3) requires the empty FIPS 204 context, as RFC 9964 does for JOSE, so an X.509
//! signature cannot say what it is for the way a
//! [`SignatureContext`](crate::sign::SignatureContext) does. The same three rules as JOSE's take
//! the context's place, under the same condition (no key makes both
//! empty-context and context-bound signatures):
//!
//! - **Its own key type.** An [`X509SigningKey`] signs with the empty context and with nothing
//!   else. It converts into no other key type, and none converts into it.
//! - **Its own key pairs, even from the same seed.** [`X509SigningKey::from_seed`] derives the FIPS
//!   204 seed from the caller's with HKDF-SHA-384 under a label of its own
//!   (`x509-ml-dsa-87-seed`), so the same 32 bytes given to all three key types make three
//!   unrelated key pairs.
//! - **Only DER of the form of a signed X.509 body.** Signing and verifying take only one whole DER
//!   SEQUENCE (tag 0x30) of 128 to 65,535 content bytes with its length in the shortest form, and
//!   nothing after it. A `TBSCertificate`, a `TBSCertList` and a `CertificationRequestInfo` are
//!   each that. The second byte is then 0x81 or 0x82, which no base64url text holds, so it is never a
//!   JWS Signing Input; a COSE `Sig_structure` starts with 0x84 or 0x85, and what a TLS 1.3
//!   `CertificateVerify` signs starts with 64 spaces. So a certificate key cannot be made to sign a
//!   token, or to run a TLS handshake.
//!
//! The third rule checks a form, not a certificate. ASR does not decode what the SEQUENCE holds: it
//! signs any DER of that form. Which certificate is made, for whom and for how long is the
//! product's work, and so is every field in it (`docs/known-limitations.md`).
//!
//! Behind the `x509` feature, off by default: only a product that issues certificates takes it.
//! Signing is hedged, as in [`crate::sign`].

use asr_core::{Error, ErrorKind, Result};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature};
use zeroize::Zeroizing;

use crate::hash::{SHA384_LEN, sha384};
use crate::kdf;
use crate::sign::SEED_LEN;

/// The DER content bytes of the object identifier `id-ml-dsa-87`, 2.16.840.1.101.3.4.3.19 (RFC
/// 9881, section 2). In an `AlgorithmIdentifier` its parameters are absent.
pub const OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// The purpose in the HKDF label that derives a certificate key's FIPS 204 seed.
const SEED_LABEL: &str = "x509-ml-dsa-87-seed";

/// The empty FIPS 204 context that RFC 9881 requires.
const EMPTY_CONTEXT: &[u8] = &[];

/// Whether `input` is one whole DER SEQUENCE of 128 to 65,535 content bytes, its length in the
/// shortest form, with nothing after it. The content is not decoded.
fn has_signed_body_form(input: &[u8]) -> bool {
    match input {
        [0x30, 0x81, len, content @ ..] => *len >= 0x80 && usize::from(*len) == content.len(),
        [0x30, 0x82, high, low, content @ ..] => {
            *high != 0 && usize::from(u16::from_be_bytes([*high, *low])) == content.len()
        }
        _ => false,
    }
}

/// An ML-DSA-87 key that signs the body of a certificate, a revocation list or a certification
/// request with the empty context, and nothing else. Zeroised on drop by the primitive. It has no
/// method that returns its seed or expanded key, no `Clone`, and a `Debug` that prints only the
/// public key's fingerprint (INV-003).
pub struct X509SigningKey {
    inner: Box<ml_dsa::SigningKey<MlDsa87>>,
}

impl core::fmt::Debug for X509SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fp = self.verifying_key().fingerprint();
        write!(f, "X509SigningKey {{ public-key-sha384: ")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl X509SigningKey {
    /// The certificate key for `seed`. Its FIPS 204 seed is `HKDF-SHA-384(salt: none, ikm: seed,
    /// info: kdf::label("x509-ml-dsa-87-seed"))`, 32 bytes. The caller keeps `seed` in a secret
    /// buffer and zeroises its own copy.
    ///
    /// `seed` is ASR's, not the `seed` of an RFC 9881 private key, which is the FIPS 204 seed
    /// itself: given here, that is derived again and makes another key pair, with no error. ASR can
    /// neither import nor export such a key.
    ///
    /// What stays in memory is what
    /// [`JoseSigningKey::from_seed`](crate::jose::JoseSigningKey::from_seed) leaves: it derives the
    /// same way.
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

    /// The public key, as a certificate's `subjectPublicKey` holds it (RFC 9881, section 4).
    #[must_use]
    pub fn verifying_key(&self) -> X509VerifyingKey {
        X509VerifyingKey {
            inner: self.inner.expanded_key().verifying_key(),
        }
    }

    /// Sign the DER body of a certificate, a revocation list or a certification request with the
    /// empty context, hedged with OS randomness. ASR checks the body's form, not what it says.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `body` does not have the form (the module's documentation
    /// says what that is). [`ErrorKind::CryptoFailure`] if randomness fails or the primitive gives
    /// up.
    pub fn sign(&self, body: &[u8]) -> Result<Vec<u8>> {
        if !has_signed_body_form(body) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "not of the form of a signed x.509 body",
            ));
        }
        let mut rng = getrandom::SysRng;
        self.inner
            .expanded_key()
            .sign_randomized(body, EMPTY_CONTEXT, &mut rng)
            .map(|sig| sig.encode().to_vec())
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "ml-dsa-87 x.509 sign"))
    }
}

/// An ML-DSA-87 public key that verifies the signatures of X.509 bodies, made with the empty
/// context, and nothing else.
#[derive(Clone, PartialEq)]
pub struct X509VerifyingKey {
    inner: ml_dsa::VerifyingKey<MlDsa87>,
}

impl core::fmt::Debug for X509VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "X509VerifyingKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl X509VerifyingKey {
    /// Decode a public key, the raw bytes of a certificate's `subjectPublicKey`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly
    /// [`PUBLIC_KEY_LEN`](crate::sign::PUBLIC_KEY_LEN) bytes.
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

    /// Verify `signature` over the DER body of a certificate, a revocation list or a certification
    /// request, with the empty context.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if `body` does not have the form, if the signature has the
    /// wrong length, or if it does not verify with the empty context, which a signature made for a
    /// context never does.
    pub fn verify(&self, body: &[u8], signature: &[u8]) -> Result<()> {
        let invalid = || Error::new(ErrorKind::SignatureInvalid, "ml-dsa-87 x.509 signature");
        if !has_signed_body_form(body) {
            return Err(invalid());
        }
        let signature = Signature::<MlDsa87>::try_from(signature).map_err(|_| invalid())?;
        if self
            .inner
            .verify_with_context(body, EMPTY_CONTEXT, &signature)
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

/// The known answers that OpenSSL 4.0.4 made for this path (`vectors/x509_mldsa87_openssl.txt`; its
/// header says how). Only a build with the `x509` feature carries them.
pub(crate) const OPENSSL_VECTORS: &str = include_str!("vectors/x509_mldsa87_openssl.txt");

/// The names of a vector file's values, in the file's order.
const VECTOR_NAMES: [&str; 8] = [
    "seed",
    "info",
    "xi",
    "public-key",
    "tbs",
    "deterministic",
    "hedged",
    "context-bound",
];

/// Read a vector file: one `name=hex` a line, with exactly [`VECTOR_NAMES`], once each and in that
/// order. Lines that start with `#`, and empty lines, are comments. Anything else is an error, so a
/// truncated, reordered or padded file fails.
fn openssl_vectors(file: &str) -> Result<[Vec<u8>; 8]> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let mut lines = file
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut values: [Vec<u8>; 8] = Default::default();
    for (name, value) in VECTOR_NAMES.iter().zip(values.iter_mut()) {
        *value = lines
            .next()
            .and_then(|line| line.split_once('='))
            .filter(|(found, _)| found == name)
            .and_then(|(_, hex)| crate::decode_hex(hex))
            .ok_or_else(fail)?;
    }
    if lines.next().is_some() {
        return Err(fail());
    }
    Ok(values)
}

/// The X.509 path against the known answers in `file`, for the power-on self-test
/// ([`crate::self_test`]), with the checks of the JOSE path's: the derivation, the public key,
/// OpenSSL's two signatures verifying, a context-bound signature and one flipped bit of the
/// signature and of the body refused, and a round trip. A separate function so a test can pass it a
/// damaged file.
pub(crate) fn self_test(file: &str) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let [
        seed,
        info,
        xi,
        public_key,
        tbs,
        deterministic,
        hedged,
        context_bound,
    ] = openssl_vectors(file)?;
    let seed: [u8; SEED_LEN] = seed.try_into().map_err(|_| fail())?;

    let mut derived = [0u8; SEED_LEN];
    let label = kdf::label(SEED_LABEL, &[])?;
    kdf::hkdf_sha384(&seed, &[], &label, &mut derived)?;
    if label != info || derived.as_slice() != xi {
        return Err(fail());
    }
    let key = X509SigningKey::from_seed(&seed)?;
    let pk = key.verifying_key();
    if pk.to_bytes() != public_key {
        return Err(fail());
    }

    pk.verify(&tbs, &deterministic).map_err(|_| fail())?;
    pk.verify(&tbs, &hedged).map_err(|_| fail())?;
    let mut flipped = deterministic.clone();
    *flipped
        .get_mut(crate::sign::SIGNATURE_LEN / 2)
        .ok_or_else(fail)? ^= 1;
    // One bit of the last byte: the changed body still has the form, so its refusal is the
    // signature check's.
    let mut changed = tbs.clone();
    *changed.last_mut().ok_or_else(fail)? ^= 1;
    if !has_signed_body_form(&changed)
        || pk.verify(&tbs, &context_bound).is_ok()
        || pk.verify(&tbs, &flipped).is_ok()
        || pk.verify(&changed, &deterministic).is_ok()
    {
        return Err(fail());
    }

    let own = key.sign(&tbs).map_err(|_| fail())?;
    pk.verify(&tbs, &own).map_err(|_| fail())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::JoseSigningKey;
    use crate::sign::{
        MlDsa87SigningKey, MlDsa87VerifyingKey, PUBLIC_KEY_LEN, SIGNATURE_LEN, SignatureContext,
    };

    fn invalid(r: Result<()>) {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::SignatureInvalid);
    }

    /// A SEQUENCE of `len` zero bytes, its length in the shortest form.
    fn sequence(len: usize) -> Vec<u8> {
        let mut out = vec![0x30];
        match u8::try_from(len) {
            Ok(short) if short < 0x80 => out.push(short),
            Ok(one) => out.extend([0x81, one]),
            Err(_) => {
                out.push(0x82);
                out.extend(u16::try_from(len).unwrap().to_be_bytes());
            }
        }
        out.resize(out.len() + len, 0);
        out
    }

    /// Deterministic signing with the empty context and no check of the body: to compare with
    /// another implementation's answer, and to sign around the form check.
    fn sign_deterministic(key: &X509SigningKey, body: &[u8]) -> Vec<u8> {
        key.inner
            .expanded_key()
            .sign_deterministic(body, EMPTY_CONTEXT)
            .unwrap()
            .encode()
            .to_vec()
    }

    #[test]
    fn openssl_known_answers() {
        let v = openssl_vectors(OPENSSL_VECTORS).unwrap();
        for ((name, value), pin) in VECTOR_NAMES.iter().zip(&v).zip([
            "7ac88380e1e1f68af4f9e4d79089f5893a48613617072ec7d7bc17e855777190a2e53b36de195795eae11f8184d14b55",
            "95c946bc36bede8c5278bc14ba8dca4eafcc5812548751cb954ad6526c8b8cfb3d95e29fc02a044d157f7ee3ab39087d",
            "edff226c5e74313d0dbdfbc7413ed242604f36bdc5df413025f9cdc3bbbf14c859c59cb08dffc743d5b890c19098a108",
            "d387e86908baa6fedb6149dfee727cf57e669f4a729f7449c9287a6866cd17d931c7622881798761d24f54adc3615c56",
            "a6801959628b3daad13f84c2200a0e031b489665e73a409ed1efd28064f264cc50b2cd5255ac7e0a8ea74d03639126fd",
            "91f17bd9cddde4959abc4957310fd17436e2e4d8d217b9e6027faa19817b13f58f96ab6f74fa800a877a2616885633e7",
            "a7f9df8c1eaaf8826d68eb59ab8b0d202fbcf41de3399cde7ab57c1c82837a96681f004823d991ea6f131a712b84be98",
            "086c7f1053499bf8193290c1e6ad111b12cec985c9f00fe025ad1d0cecd15b975e83063f32ae026f18ad4237fc020d23",
        ]) {
            assert_eq!(sha384(value).to_vec(), crate::decode_hex(pin).unwrap(), "{name}");
        }
        let [seed, _, xi, public_key, tbs, deterministic, hedged, bound] = v;
        let seed: [u8; SEED_LEN] = seed.try_into().unwrap();
        let key = X509SigningKey::from_seed(&seed).unwrap();
        let pk = key.verifying_key();
        assert_eq!(pk.to_bytes(), public_key);
        assert_eq!(sign_deterministic(&key, &tbs), deterministic);
        assert!(pk.verify(&tbs, &hedged).is_ok());
        assert_eq!(X509VerifyingKey::from_bytes(&public_key).unwrap(), pk);

        // The same key pair's context-bound signature is refused here, and the context-bound API
        // accepts it and refuses the X.509 ones.
        invalid(pk.verify(&tbs, &bound));
        let ctx_pk = MlDsa87VerifyingKey::from_bytes(&public_key).unwrap();
        let ctx = SignatureContext::new(b"example/test").unwrap();
        assert!(ctx_pk.verify(&tbs, ctx, &bound).is_ok());
        invalid(ctx_pk.verify(&tbs, ctx, &hedged));

        // An RFC 9881 private key's seed is the file's `xi`: given to `from_seed` it makes another
        // key pair.
        let xi: [u8; SEED_LEN] = xi.try_into().unwrap();
        assert_ne!(X509SigningKey::from_seed(&xi).unwrap().verifying_key(), pk);
    }

    #[test]
    fn a_damaged_vector_file_fails_the_x509_self_test() {
        assert!(self_test(OPENSSL_VECTORS).is_ok());
        let lines: Vec<&str> = OPENSSL_VECTORS
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(lines.len(), 8);
        for dropped in 0..lines.len() {
            let mut short = lines.clone();
            short.remove(dropped);
            assert!(self_test(&short.join("\n")).is_err(), "line {dropped}");
        }
        assert!(self_test(&format!("{}\nxi=00", lines.join("\n"))).is_err());
        assert!(self_test("").is_err());
        // One hex digit changed in each value.
        for (at, line) in lines.iter().enumerate() {
            let (name, value) = line.split_once('=').unwrap();
            if name == "context-bound" {
                continue; // It must be refused, and a damaged one is too: the swap below shows it.
            }
            let first = if value.starts_with('0') { "1" } else { "0" };
            let changed = format!("{name}={first}{}", &value[1..]);
            let mut damaged = lines.clone();
            damaged[at] = &changed;
            assert!(self_test(&damaged.join("\n")).is_err(), "{name}");
        }
        let value = |at: usize| lines[at].split_once('=').unwrap().1;
        let (hedged, bound) = (value(6), value(7));
        let mut swapped = lines.clone();
        let as_hedged = format!("hedged={bound}");
        swapped[6] = &as_hedged;
        assert!(self_test(&swapped.join("\n")).is_err());
        let mut swapped = lines.clone();
        let as_bound = format!("context-bound={hedged}");
        swapped[7] = &as_bound;
        assert!(self_test(&swapped.join("\n")).is_err());
    }

    #[test]
    fn the_same_seed_makes_three_unrelated_key_pairs() {
        let seed = [7u8; SEED_LEN];
        let x509 = X509SigningKey::from_seed(&seed).unwrap().verifying_key();
        let jose = JoseSigningKey::from_seed(&seed).unwrap().verifying_key();
        let bound = MlDsa87SigningKey::from_seed(&seed).verifying_key();
        assert_ne!(x509.to_bytes(), jose.to_bytes());
        assert_ne!(x509.to_bytes(), bound.to_bytes());
        assert_eq!(
            X509SigningKey::from_seed(&seed).unwrap().verifying_key(),
            x509
        );
    }

    #[test]
    fn only_a_whole_der_sequence_is_signed_or_verified() {
        let key = X509SigningKey::from_seed(&[8u8; SEED_LEN]).unwrap();
        let pk = key.verifying_key();
        for len in [128, 255, 256, 40_000, 65_535] {
            let body = sequence(len);
            let sig = key.sign(&body).unwrap();
            assert!(pk.verify(&body, &sig).is_ok(), "{len}");
        }

        let good = sequence(300);
        let good_sig = key.sign(&good).unwrap();
        let mut longer = good.clone();
        longer.push(0);
        let mut set = good.clone();
        set[0] = 0x31;
        let mut long_form_of_a_short = vec![0x30, 0x82, 0x00, 0xc8];
        long_form_of_a_short.resize(4 + 200, 0);
        let mut one_byte_form_of_a_short = vec![0x30, 0x81, 0x7f];
        one_byte_form_of_a_short.resize(3 + 127, 0);
        let mut three_byte_length = vec![0x30, 0x83, 0x01, 0x00, 0x00];
        three_byte_length.resize(5 + 65_536, 0);
        let mut indefinite = vec![0x30, 0x80];
        indefinite.resize(200, 0);
        let mut handshake = vec![0x20; 64];
        handshake.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        handshake.resize(146, 1);
        for (what, bad) in [
            ("nothing", Vec::new()),
            ("a tag alone", vec![0x30]),
            ("a short sequence", sequence(127)),
            ("a byte missing", good[..good.len() - 1].to_vec()),
            ("a byte too many", longer),
            ("a SET", set),
            ("a length not in its shortest form", long_form_of_a_short),
            ("a one-byte length below 128", one_byte_form_of_a_short),
            ("a length of three bytes", three_byte_length),
            ("an indefinite length", indefinite),
            (
                "a JWS signing input",
                b"eyJhbGciOiJNTC1EU0EtODcifQ.e30".to_vec(),
            ),
            ("a JWS signing input that starts with 0", vec![b'0'; 200]),
            ("a COSE Sig_structure", b"\x84\x6aSignature1\x40".to_vec()),
            ("a TLS 1.3 handshake", handshake),
        ] {
            assert_eq!(
                key.sign(&bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument,
                "{what}"
            );
            invalid(pk.verify(&bad, &good_sig));
            invalid(pk.verify(&bad, &sign_deterministic(&key, &bad)));
        }
    }

    #[test]
    fn signing_is_hedged_and_wrong_keys_and_lengths_are_refused() {
        let key = X509SigningKey::from_seed(&[3u8; SEED_LEN]).unwrap();
        let pk = key.verifying_key();
        let body = sequence(200);
        let (a, b) = (key.sign(&body).unwrap(), key.sign(&body).unwrap());
        assert_eq!(a.len(), SIGNATURE_LEN);
        assert_ne!(a, b);
        let other = X509SigningKey::from_seed(&[4u8; SEED_LEN]).unwrap();
        invalid(other.verifying_key().verify(&body, &a));
        invalid(pk.verify(&body, &a[..SIGNATURE_LEN - 1]));
        invalid(pk.verify(&body, &[]));
        for len in [0, 1952, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
            assert_eq!(
                X509VerifyingKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
    }

    #[test]
    fn debug_shows_no_private_key_material() {
        let key = X509SigningKey::from_seed(&[0xA5; SEED_LEN]).unwrap();
        let text = format!("{key:?}");
        assert!(text.starts_with("X509SigningKey { public-key-sha384: "));
        assert!(!text.to_lowercase().contains("a5a5"));
        assert!(!text.contains("165, 165"));
        assert!(format!("{:?}", key.verifying_key()).starts_with("X509VerifyingKey { sha384: "));
    }

    /// The tripwire of `jose.rs` (`the_two_key_types_stay_apart`) for the third key type: this file
    /// makes one signing call, with the empty context, and neither names another key type nor
    /// offers a way to become one; and neither of the other two files names this one's.
    #[test]
    fn the_x509_key_type_stays_apart() {
        fn code(src: &str) -> String {
            let end = src.find("\nmod tests {").unwrap();
            src[..end]
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        let x509 = code(include_str!("x509.rs"));
        let calls: usize = ["sign_", "try_sign", "multipart_sign", "Signer"]
            .iter()
            .map(|name| x509.matches(name).count())
            .sum();
        assert_eq!(calls, 1);
        assert!(x509.contains(".sign_randomized(body, EMPTY_CONTEXT, &mut rng)"));
        for other in [
            "MlDsa87SigningKey",
            "MlDsa87VerifyingKey",
            "SignatureContext",
            "JoseSigningKey",
            "JoseVerifyingKey",
            "impl From<",
            "impl TryFrom<",
            "impl Into<",
            "Deref",
            "AsRef<",
            "Borrow<",
            "pub inner",
            "pub(crate) inner",
        ] {
            assert!(!x509.contains(other), "x509.rs: {other}");
        }
        for (file, src) in [
            ("sign.rs", code(include_str!("sign.rs"))),
            ("jose.rs", code(include_str!("jose.rs"))),
        ] {
            for ours in ["X509Signing", "X509Verifying", "x509::"] {
                assert!(!src.contains(ours), "{file}: {ours}");
            }
        }
    }
}
