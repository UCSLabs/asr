//! Checking ML-DSA-87 signatures by a key that a platform's key store holds, such as Android's.
//! Verify only. Kept apart from the context-bound signatures of [`crate::sign`] and from the other
//! uses of the empty context ([`crate::jose`] and `x509`).
//!
//! Android's key store signs with the empty FIPS 204 context and has no way to set another (JEP 497's
//! form). So such a signature cannot say what it is for the way a
//! [`SignatureContext`](crate::sign::SignatureContext) does. Three rules take the context's place:
//!
//! - **Its own key type.** A [`PlatformVerifyingKey`] checks with the empty context and with nothing
//!   else. It converts into no other key type, and none converts into it. The product records which
//!   type a key is when it first trusts it, and never tries both.
//! - **A label at the front of what is signed.** What is checked is the [`KeyLabel`], one zero byte,
//!   then the message. ASR puts the label there: a caller cannot ask about bytes without one.
//! - **A label that no other empty-context use can start with.** It starts with a lower-case letter and
//!   ends at a zero byte. A JWS Signing Input holds no zero byte, an X.509 body starts with 0x30, a
//!   COSE `Sig_structure` with 0x84 or 0x85, and what a TLS 1.3 `CertificateVerify` signs with 64
//!   spaces.
//!
//! This is weaker than a context in one way, and the module cannot mend it: FIPS 204 keeps contexts
//! apart whatever the key signs, and a label does so only while the key signs labelled bytes alone.
//! The key's owner answers for that (`docs/known-limitations.md`). A product that can use
//! [`crate::sign`] uses it.
//!
//! There is no signing key here: the platform holds it. Behind the `platform-key` feature, off by
//! default.

use asr_core::{Error, ErrorKind, Result};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature};

use crate::hash::{SHA384_LEN, sha384};

/// The empty FIPS 204 context, the only one such a key store signs with.
const EMPTY_CONTEXT: &[u8] = &[];

/// What a platform key signs for, put in front of every message. Written in source, so that no
/// runtime input can choose what a signature is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyLabel(&'static [u8]);

impl KeyLabel {
    /// The prefix of ASR's own contexts. [`Self::new`] refuses it.
    pub const RESERVED_PREFIX: &'static [u8] = b"ucslabs-asr/";

    /// A consumer's label, such as `b"example/device-approval/v1"`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] unless it is 1 to 255 bytes, starts with a lower-case letter,
    /// holds only lower-case letters, digits, `-`, `.` and `/`, and does not start with
    /// [`Self::RESERVED_PREFIX`].
    pub fn new(label: &'static [u8]) -> Result<Self> {
        let allowed = |b: &u8| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.' | b'/')
        };
        if label.len() > 255
            || !label.first().is_some_and(u8::is_ascii_lowercase)
            || !label.iter().all(allowed)
            || label.starts_with(Self::RESERVED_PREFIX)
        {
            return Err(Error::new(ErrorKind::InvalidArgument, "platform key label"));
        }
        Ok(Self(label))
    }

    /// The label's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.0
    }

    /// The bytes the key store signs for `message`: the label, one zero byte, the message. No label
    /// holds a zero byte, so two different pairs never give the same bytes.
    #[must_use]
    pub fn framed(&self, message: &[u8]) -> Vec<u8> {
        [self.0, &[0], message].concat()
    }
}

/// An ML-DSA-87 public key whose private half a platform's key store holds. It checks labelled
/// messages signed with the empty context, and nothing else.
#[derive(Clone, PartialEq)]
pub struct PlatformVerifyingKey {
    inner: ml_dsa::VerifyingKey<MlDsa87>,
}

impl core::fmt::Debug for PlatformVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PlatformVerifyingKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl PlatformVerifyingKey {
    /// Decode a public key.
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

    /// Verify `signature` over `label`, a zero byte and `message`, with the empty context.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if the signature has the wrong length or does not verify: one
    /// made for a context, for another label, or over the message without a label never does.
    pub fn verify(&self, label: KeyLabel, message: &[u8], signature: &[u8]) -> Result<()> {
        let invalid = || Error::new(ErrorKind::SignatureInvalid, "ml-dsa-87 platform signature");
        let signature = Signature::<MlDsa87>::try_from(signature).map_err(|_| invalid())?;
        if self
            .inner
            .verify_with_context(&label.framed(message), EMPTY_CONTEXT, &signature)
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

/// The known answers that OpenSSL 4.0.4 made for this path (its header says how). Only a build with
/// the `platform-key` feature carries them.
pub(crate) const OPENSSL_VECTORS: &str = include_str!("vectors/platform_key_mldsa87_openssl.txt");

/// The names of the file's values, in the file's order.
const VECTOR_NAMES: [&str; 7] = [
    "public-key",
    "label",
    "message",
    "signature",
    "deterministic",
    "context-bound",
    "unlabelled",
];

/// The label of the known answers, which must equal the file's.
const VECTOR_LABEL: KeyLabel = KeyLabel(b"ucslabs-asr-test/platform-key/v1");

/// Read the vector file: one `name=hex` a line, with exactly [`VECTOR_NAMES`], in that order. Lines
/// that start with `#`, and empty lines, are comments. Anything else is an error.
fn openssl_vectors(file: &str) -> Result<[Vec<u8>; 7]> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let mut lines = file
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut values: [Vec<u8>; 7] = Default::default();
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

/// This path against the known answers in `file`, for the power-on self-test
/// ([`crate::self_test`]): OpenSSL's two signatures verify; the same key's context-bound signature,
/// its signature over the message without a label, and one flipped bit of the signature and of the
/// message are refused. A separate function so a test can pass it a damaged file.
pub(crate) fn self_test(file: &str) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let [
        public_key,
        label,
        message,
        signature,
        deterministic,
        context_bound,
        unlabelled,
    ] = openssl_vectors(file)?;
    if label != VECTOR_LABEL.as_bytes() {
        return Err(fail());
    }
    let pk = PlatformVerifyingKey::from_bytes(&public_key).map_err(|_| fail())?;
    for good in [&signature, &deterministic] {
        pk.verify(VECTOR_LABEL, &message, good)
            .map_err(|_| fail())?;
    }
    let mut flipped = signature.clone();
    *flipped
        .get_mut(crate::sign::SIGNATURE_LEN / 2)
        .ok_or_else(fail)? ^= 1;
    let mut changed = message.clone();
    *changed.last_mut().ok_or_else(fail)? ^= 1;
    if pk.verify(VECTOR_LABEL, &message, &context_bound).is_ok()
        || pk.verify(VECTOR_LABEL, &message, &unlabelled).is_ok()
        || pk.verify(VECTOR_LABEL, &message, &flipped).is_ok()
        || pk.verify(VECTOR_LABEL, &changed, &signature).is_ok()
    {
        return Err(fail());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{JoseSigningKey, JoseVerifyingKey};
    use crate::sign::{MlDsa87SigningKey, MlDsa87VerifyingKey, SIGNATURE_LEN, SignatureContext};

    const LABEL: KeyLabel = KeyLabel(b"example/test-key/v1");

    fn invalid(r: Result<()>) {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::SignatureInvalid);
    }

    /// What a key store does: sign any bytes with the empty context.
    fn key_store_signs(seed: u8, bytes: &[u8]) -> (PlatformVerifyingKey, Vec<u8>) {
        let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&[seed; 32].into());
        let signature = key
            .expanded_key()
            .sign_deterministic(bytes, EMPTY_CONTEXT)
            .unwrap();
        (
            PlatformVerifyingKey {
                inner: key.expanded_key().verifying_key(),
            },
            signature.encode().to_vec(),
        )
    }

    #[test]
    fn openssls_answers_are_the_pinned_ones_and_a_damaged_file_fails() {
        let pins = [
            "b252cce51d5faf0aac69c914dba474eb8b8c20dbe2b22548d370cb953b04702808a0d4e2bf676e2825f5a26326b5b7a7",
            "dd9e794d948423fd2592cee28291700917d2f0a309ea454f85cec5796e0da773b71c8bfb313f67108660a6d69a4286cd",
            "7c465c67cc978844133d12af10849145ec3ad4dd8d117fe0f07be171f8cf97b4f8d676e4bf2a0277f577fa1a574952cd",
            "788faf3d6eb384a6b335cc7ab28ce9f2d5796defced3a060b090c7e24233941665fc65e117e9592fe49ce34c6ca1cda4",
            "1b69dd284d1e2bd5e7e3447df33a68572ec87606d1ccb102a292bda8a5082e771da1053d2218117556374b6b979c06b2",
            "21472ac06034bf348331868879815861b63923dbc6855e4cc53afb4c5d24b98d989dc5c535e9b1273a512a7050cafcd6",
            "8499988393087c4905d43303bfa7e620f87fa93c3f2d911388bf2f3b9e983c6fe04dd39f9f05bed81d7c6e2be2f364f0",
        ];
        let values = openssl_vectors(OPENSSL_VECTORS).unwrap();
        for ((name, value), pin) in VECTOR_NAMES.iter().zip(&values).zip(pins) {
            assert_eq!(
                sha384(value).to_vec(),
                crate::decode_hex(pin).unwrap(),
                "{name}"
            );
        }
        assert!(self_test(OPENSSL_VECTORS).is_ok());
        // Each value missing, and each signature exchanged for one that must be refused.
        for name in VECTOR_NAMES {
            let cut: String = OPENSSL_VECTORS
                .lines()
                .filter(|l| !l.starts_with(&format!("{name}=")))
                .map(|l| format!("{l}\n"))
                .collect();
            assert!(self_test(&cut).is_err(), "{name}");
        }
        assert!(self_test(&format!("{OPENSSL_VECTORS}more=00\n")).is_err());
        for (a, b) in [
            ("signature", "context-bound"),
            ("signature", "unlabelled"),
            ("deterministic", "unlabelled"),
        ] {
            let swapped: String = OPENSSL_VECTORS
                .lines()
                .map(|l| {
                    if let Some(v) = l.strip_prefix(&format!("{a}=")) {
                        format!("{b}={v}\n")
                    } else if let Some(v) = l.strip_prefix(&format!("{b}=")) {
                        format!("{a}={v}\n")
                    } else {
                        format!("{l}\n")
                    }
                })
                .collect();
            assert!(self_test(&swapped).is_err(), "{a} for {b}");
        }
    }

    #[test]
    fn a_label_is_short_plain_and_ours() {
        for good in [
            b"a".as_slice(),
            b"example/device-approval-platform/v1",
            &[b'a'; 255],
        ] {
            let good: &'static [u8] = Vec::leak(good.to_vec());
            assert_eq!(KeyLabel::new(good).unwrap().as_bytes(), good);
        }
        for bad in [
            b"".as_slice(),
            &[b'a'; 256],
            b"0abc",
            b"/abc",
            b"Abc",
            b"aBc",
            b"a b",
            b"a\0b",
            b"a\n",
            b"a_b",
            b"\x30\x82",
            b"ucslabs-asr/policy/v1",
            "é".as_bytes(),
        ] {
            let bad: &'static [u8] = Vec::leak(bad.to_vec());
            assert_eq!(
                KeyLabel::new(bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn only_the_label_and_message_that_were_signed_verify() {
        let message = b"approve/v2\0the rest";
        let (pk, sig) = key_store_signs(1, &LABEL.framed(message));
        assert!(pk.verify(LABEL, message, &sig).is_ok());
        invalid(pk.verify(KeyLabel(b"example/test-key/v2"), message, &sig));
        invalid(pk.verify(LABEL, b"approve/v2\0the resT", &sig));
        invalid(pk.verify(LABEL, b"", &sig));
        // The zero byte ends the label: moving bytes across it is another pair.
        invalid(pk.verify(KeyLabel(b"example/test-key/v"), b"1\0approve", &sig));
        // Over the message alone, with no label.
        let (_, bare) = key_store_signs(1, message);
        invalid(pk.verify(LABEL, message, &bare));
        // Another key, and lengths that ML-DSA-87 does not have.
        let (other, _) = key_store_signs(2, b"");
        invalid(other.verify(LABEL, message, &sig));
        for len in [0, 1, 3309, SIGNATURE_LEN - 1] {
            invalid(pk.verify(LABEL, message, &sig[..len]));
        }
        invalid(pk.verify(LABEL, message, &[sig.as_slice(), &[0]].concat()));
        for len in [0, 1952, 2591, 2593] {
            assert_eq!(
                PlatformVerifyingKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
        assert!(format!("{pk:?}").starts_with("PlatformVerifyingKey { sha384: "));
    }

    /// One key, both kinds of signature: neither verifies as the other, whatever the label or context.
    #[test]
    fn a_context_and_a_label_never_pass_for_each_other() {
        const SAME: &[u8] = b"example/test-key/v1";
        let message = b"approve/v2\0the rest";
        let bound = MlDsa87SigningKey::from_seed(&[1; 32]);
        let (pk, labelled) = key_store_signs(1, &LABEL.framed(message));
        assert_eq!(pk.to_bytes(), bound.verifying_key().to_bytes());
        let context = SignatureContext::new(SAME).unwrap();
        let contexted = bound.sign(message, context).unwrap();
        let framed = bound.sign(&LABEL.framed(message), context).unwrap();
        invalid(pk.verify(LABEL, message, &contexted));
        invalid(pk.verify(LABEL, message, &framed));
        let bound = MlDsa87VerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        invalid(bound.verify(message, context, &labelled));
        invalid(bound.verify(&LABEL.framed(message), context, &labelled));
        // JOSE has the empty context too, and refuses the form.
        let jose = JoseVerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        invalid(jose.verify(&LABEL.framed(message), &labelled));
        let token = JoseSigningKey::from_seed(&[1; 32]).unwrap();
        let signature = token.sign(b"eyJhbGciOiJNTC1EU0EtODcifQ.e30").unwrap();
        let pk = PlatformVerifyingKey::from_bytes(&token.verifying_key().to_bytes()).unwrap();
        invalid(pk.verify(LABEL, b"eyJhbGciOiJNTC1EU0EtODcifQ.e30", &signature));
    }

    /// The tripwire of `jose.rs` (`the_two_key_types_stay_apart`) for this type: this file signs
    /// nothing, names no other key type and offers no way to become one, and neither `sign.rs`, `jose.rs`
    /// nor `x509.rs` names it.
    #[test]
    fn the_platform_key_type_stays_apart() {
        fn code(src: &str) -> String {
            let end = src.find("\nmod tests {").unwrap();
            src[..end]
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        let ours = code(include_str!("platform_key.rs"));
        assert_eq!(ours.matches("verify_with_context(").count(), 1);
        assert!(ours.contains("(&label.framed(message), EMPTY_CONTEXT, &signature)"));
        for other in [
            "sign_",
            "try_sign",
            "multipart_sign",
            "Signer",
            "SigningKey",
            "MlDsa87VerifyingKey",
            "SignatureContext",
            "JoseVerifyingKey",
            "X509VerifyingKey",
            "impl From<",
            "impl TryFrom<",
            "impl Into<",
            "Deref",
            "AsRef<",
            "Borrow<",
            "pub inner",
            "pub(crate) inner",
        ] {
            assert!(!ours.contains(other), "platform_key.rs: {other}");
        }
        for (file, src) in [
            ("sign.rs", code(include_str!("sign.rs"))),
            ("jose.rs", code(include_str!("jose.rs"))),
            ("x509.rs", code(include_str!("x509.rs"))),
        ] {
            for name in ["PlatformVerifying", "KeyLabel", "platform_key"] {
                assert!(!src.contains(name), "{file}: {name}");
            }
        }
    }
}
