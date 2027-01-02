// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ML-KEM-1024 (FIPS 203) key encapsulation, and keys wrapped under it.
//!
//! NIST security category 5, the parameter set CNSA 2.0 names for key establishment. ML-KEM-512 and
//! ML-KEM-768 are not implemented: their keys and ciphertexts are the wrong length and are refused.
//!
//! - **Non-exportable decapsulation keys.** [`MlKem1024DecapsulationKey`] has no method that returns
//!   its seed or its expanded key, no `Clone`, and a `Debug` that prints only the encapsulation
//!   key's fingerprint (INV-003). A key is made from a 64-byte seed (`d || z`, FIPS 203) the caller
//!   keeps in protected storage.
//! - **Checked encapsulation keys.** [`MlKem1024EncapsulationKey::from_bytes`] runs the FIPS 203
//!   section 7.2 input check (the type check and the modulus check) and refuses a key that fails it.
//! - **Implicit rejection.** Decapsulating a ciphertext of the right length always gives 32 bytes:
//!   the shared secret, or for a ciphertext that was tampered with, a pseudorandom value that only
//!   the key's holder can compute (FIPS 203 Algorithm 18). So a raw decapsulation never says whether
//!   a ciphertext was genuine; a wrapped key says so through its AEAD tag.
//! - **Wrapping** ([`wrap`], [`unwrap_into`]). A key is sealed for the holder of a decapsulation key:
//!   ML-KEM-1024 encapsulates a fresh shared secret, HKDF-SHA-384 derives a one-time AES-256 key and
//!   nonce from it, bound to the format header, the [`WrapContext`], the recipient's encapsulation
//!   key and the ML-KEM ciphertext, and AES-256-GCM-SIV seals the key under them, with the header,
//!   the context and the caller's associated data authenticated. This is the KEM-DEM shape of HPKE
//!   (RFC 9180) and of CMS `KEMRecipientInfo` (RFC 9629), with ASR's one KDF and one AEAD.
//!
//! A wrapped key, format version 2, byte by byte (version 1 had the same layout under the earlier name
//! in the labels; it is refused, not read):
//!
//! ```text
//! magic        4   "ASRW"
//! version      1   2
//! kem          2   0x0401 ML-KEM-1024 (asr_crypto::AlgorithmId), big-endian
//! kdf          2   0x0103 HKDF-SHA-384
//! aead         2   0x0002 AES-256-GCM-SIV
//! ciphertext   1568  the ML-KEM-1024 ciphertext
//! tag          16  the AES-256-GCM-SIV tag
//! sealed key   n   the key, encrypted: 16 to 1024 bytes
//! ```
//!
//! ```text
//! okm   = HKDF-SHA-384(ikm = the shared secret, salt = empty,
//!                      info = label("ml-kem-1024-wrap/v1", [header, context,
//!                                   SHA-384(encapsulation key), ciphertext]), 44 bytes)
//! key   = okm[0..32], nonce = okm[32..44]
//! aad   = label("ml-kem-1024-wrap/v1/aad", [header, context, the caller's associated data])
//! ```
//!
//! `header` is the first 11 bytes and `label` is [`crate::kdf::label`]. Each shared secret is used
//! for one message only, so the derived nonce never repeats under its key.

use asr_core::{Error, ErrorKind, Result};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_1024::{DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Seed};
use zeroize::{Zeroize, Zeroizing};

use crate::AlgorithmId;
use crate::hash::{SHA384_LEN, sha384};
pub use crate::wrap_context::WrapContext;
use crate::{aead, kdf, random};

/// Length of an encoded ML-KEM-1024 encapsulation (public) key: 384 k + 32, k = 4.
pub const ENCAPSULATION_KEY_LEN: usize = 1568;
/// Length of an ML-KEM-1024 ciphertext.
pub const CIPHERTEXT_LEN: usize = 1568;
/// Length of an ML-KEM shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of an ML-KEM seed: `d || z`, 32 bytes each (FIPS 203 Algorithm 16).
pub const SEED_LEN: usize = 64;

/// The version of the wrapped-key format this module writes and the only one it reads.
pub const WRAP_FORMAT_VERSION: u8 = 2;
/// The magic bytes a wrapped key starts with.
pub const WRAP_MAGIC: [u8; 4] = *b"ASRW";
/// The shortest key [`wrap`] seals: 16 bytes. Nothing shorter is a key.
pub const MIN_WRAPPED_KEY_LEN: usize = 16;
/// The longest key [`wrap`] seals: 1024 bytes. Keys are short (an AES-256 key is 32 bytes, an
/// ML-KEM seed 64); the bound keeps what an unwrap reads from outside small.
pub const MAX_WRAPPED_KEY_LEN: usize = 1024;
/// The longest associated data [`wrap`] and [`unwrap_into`] take: one [`kdf::label`] part.
pub const MAX_WRAP_AAD_LEN: usize = 65_535;

/// Length of the header: magic, version and the three algorithm codes.
const HEADER_LEN: usize = 4 + 1 + 2 + 2 + 2;
/// What a wrapped key adds to the key it seals.
pub const WRAP_OVERHEAD: usize = HEADER_LEN + CIPHERTEXT_LEN + aead::TAG_LEN;

/// The purpose in the HKDF `info` of a wrap.
const WRAP_KDF_PURPOSE: &str = "ml-kem-1024-wrap/v1";
/// The purpose in the AEAD associated data of a wrap.
const WRAP_AAD_PURPOSE: &str = "ml-kem-1024-wrap/v1/aad";

/// The header of format version 2.
const fn header() -> [u8; HEADER_LEN] {
    let [m0, m1, m2, m3] = WRAP_MAGIC;
    let [k0, k1] = AlgorithmId::MlKem1024.code().to_be_bytes();
    let [f0, f1] = AlgorithmId::HkdfSha384.code().to_be_bytes();
    let [a0, a1] = AlgorithmId::Aes256GcmSiv.code().to_be_bytes();
    [m0, m1, m2, m3, WRAP_FORMAT_VERSION, k0, k1, f0, f1, a0, a1]
}

/// An ML-KEM-1024 decapsulation (private) key. Zeroised on drop by the primitive.
pub struct MlKem1024DecapsulationKey {
    inner: Box<DecapsulationKey>,
}

impl core::fmt::Debug for MlKem1024DecapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fp = self.encapsulation_key().fingerprint();
        write!(f, "MlKem1024DecapsulationKey {{ encapsulation-key-sha384: ")?;
        for b in fp.iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl MlKem1024DecapsulationKey {
    /// The key for this seed, `d || z` (FIPS 203 `ML-KEM.KeyGen_internal`). The caller keeps the
    /// seed in a secret buffer and zeroises its own copy.
    ///
    /// # What stays in memory (checked against `ml-kem` 0.3.7)
    ///
    /// - With the `alloc` feature, `ml_kem::DecapsulationKey` keeps `dk_pke`, `d` and `z` in its
    ///   own heap boxes (`module_lattice::MaybeBox`); ASR's `Box` holds that small struct. The
    ///   heap is not locked, so it can be swapped or dumped.
    /// - All three are wiped on drop (the crate's `zeroize` feature: `Drop for DecapsulationKey`).
    ///   The encapsulation key and its cached public matrix are public and are not wiped.
    /// - Not wiped, and not reachable from safe Rust: the stack. `from_seed` takes the seed by
    ///   value and splits it, and key generation builds the secret vector in locals. ASR wipes the
    ///   one copy of the seed it makes itself, after the call.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut copy = Seed::from(*seed);
        let inner = Box::new(DecapsulationKey::from_seed(copy));
        copy.as_mut_slice().zeroize();
        Self { inner }
    }

    /// The encapsulation (public) key.
    #[must_use]
    pub fn encapsulation_key(&self) -> MlKem1024EncapsulationKey {
        MlKem1024EncapsulationKey {
            inner: self.inner.encapsulation_key().clone(),
        }
    }

    /// Decapsulate `ciphertext` into `shared` (FIPS 203 `ML-KEM.Decaps`). A ciphertext of the right
    /// length always decapsulates: one that was changed gives the implicit rejection value, not an
    /// error, so the result alone says nothing about whether the ciphertext was genuine.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `ciphertext` is not [`CIPHERTEXT_LEN`] bytes (`shared` is
    /// zeroised).
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared: &mut [u8; SHARED_SECRET_LEN],
    ) -> Result<()> {
        let Ok(ct) = ml_kem::ml_kem_1024::Ciphertext::try_from(ciphertext) else {
            shared.zeroize();
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "ml-kem-1024 ciphertext length",
            ));
        };
        let mut k = self.inner.decapsulate(&ct);
        shared.copy_from_slice(k.as_slice());
        k.as_mut_slice().zeroize();
        Ok(())
    }
}

/// An ML-KEM-1024 encapsulation (public) key, checked as FIPS 203 section 7.2 requires.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024EncapsulationKey {
    inner: EncapsulationKey,
}

impl core::fmt::Debug for MlKem1024EncapsulationKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MlKem1024EncapsulationKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl MlKem1024EncapsulationKey {
    /// Decode an encapsulation key and run the FIPS 203 section 7.2 input check on it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly [`ENCAPSULATION_KEY_LEN`] bytes (the
    /// 800 and 1184 bytes of ML-KEM-512 and ML-KEM-768 included), or fails the modulus check: a
    /// coefficient encoded as 3329 or more.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = || Error::new(ErrorKind::InvalidArgument, "ml-kem-1024 encapsulation key");
        let encoded = ml_kem::Key::<EncapsulationKey>::try_from(bytes).map_err(|_| invalid())?;
        EncapsulationKey::new(&encoded)
            .map(|inner| Self { inner })
            .map_err(|_| invalid())
    }

    /// The encoded encapsulation key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    /// SHA-384 of the encoded encapsulation key: how a recipient's key is named.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; SHA384_LEN] {
        sha384(&self.to_bytes())
    }

    /// Encapsulate a fresh shared secret for this key's holder (FIPS 203 `ML-KEM.Encaps`): write it
    /// into `shared` and return the ciphertext. The 32-byte `m` comes from the OS random source.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the OS random source fails (`shared` is zeroised).
    pub fn encapsulate(&self, shared: &mut [u8; SHARED_SECRET_LEN]) -> Result<Vec<u8>> {
        let mut m = B32::default();
        if let Err(e) = random::fill(m.as_mut_slice()) {
            shared.zeroize();
            return Err(e);
        }
        let ciphertext = self.encapsulate_with(&m, shared);
        m.as_mut_slice().zeroize();
        Ok(ciphertext)
    }

    /// `ML-KEM.Encaps_internal` with a given `m`: the known-answer tests and [`wrap_with`].
    fn encapsulate_with(&self, m: &B32, shared: &mut [u8; SHARED_SECRET_LEN]) -> Vec<u8> {
        let (ct, mut k) = self.inner.encapsulate_deterministic(m);
        shared.copy_from_slice(k.as_slice());
        k.as_mut_slice().zeroize();
        ct.to_vec()
    }
}

/// Wrap `key` for the holder of `recipient`'s decapsulation key, for `context`, binding `aad`
/// (format version 2, above).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if `key` is shorter than [`MIN_WRAPPED_KEY_LEN`] or longer than
/// [`MAX_WRAPPED_KEY_LEN`], or `aad` longer than [`MAX_WRAP_AAD_LEN`]; [`ErrorKind::Platform`] if the
/// OS random source fails.
pub fn wrap(
    recipient: &MlKem1024EncapsulationKey,
    context: WrapContext,
    aad: &[u8],
    key: &[u8],
) -> Result<Vec<u8>> {
    let mut m = B32::default();
    random::fill(m.as_mut_slice())?;
    let wrapped = wrap_with(recipient, context, aad, key, &m);
    m.as_mut_slice().zeroize();
    wrapped
}

/// [`wrap`] with a given `m`: the regression test of the format, and the self-test.
fn wrap_with(
    recipient: &MlKem1024EncapsulationKey,
    context: WrapContext,
    aad: &[u8],
    key: &[u8],
    m: &B32,
) -> Result<Vec<u8>> {
    if !(MIN_WRAPPED_KEY_LEN..=MAX_WRAPPED_KEY_LEN).contains(&key.len()) {
        return Err(Error::new(ErrorKind::InvalidArgument, "wrapped key length"));
    }
    let header = header();
    let aead_aad = kdf::label(WRAP_AAD_PURPOSE, &[&header, context.as_bytes(), aad])?;
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    let ciphertext = recipient.encapsulate_with(m, &mut shared);
    let (aead_key, nonce) = derive(&shared, &header, context, recipient, &ciphertext)?;

    let mut out = Vec::with_capacity(WRAP_OVERHEAD + key.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&[0u8; aead::TAG_LEN]);
    out.resize(WRAP_OVERHEAD + key.len(), 0);
    let body = out
        .get_mut(WRAP_OVERHEAD..)
        .ok_or_else(|| Error::new(ErrorKind::CryptoFailure, "wrap layout"))?;
    let tag = aead::seal_into(&aead_key, &nonce, &aead_aad, key, body)?;
    out.get_mut(HEADER_LEN + CIPHERTEXT_LEN..WRAP_OVERHEAD)
        .ok_or_else(|| Error::new(ErrorKind::CryptoFailure, "wrap layout"))?
        .copy_from_slice(&tag);
    Ok(out)
}

/// The length of the key `wrapped` holds, read from its length alone: what the buffer given to
/// [`unwrap_into`] must hold. Nothing is authenticated yet.
///
/// # Errors
///
/// As [`unwrap_into`] for a wrapped key of the wrong form.
pub fn unwrapped_len(wrapped: &[u8]) -> Result<usize> {
    let parts = split(wrapped)?;
    if parts.header != header() {
        return Err(unsupported());
    }
    Ok(parts.body.len())
}

/// Unwrap `wrapped` with `key`, for `context` and `aad`, into `out`, which must be exactly
/// [`unwrapped_len`] bytes: normally a secret buffer.
///
/// # Errors
///
/// - [`ErrorKind::UnsupportedFormat`] if it does not start with [`WRAP_MAGIC`], or names another
///   version or other algorithms.
/// - [`ErrorKind::InvalidArgument`] if it is too short or too long to hold a key of
///   [`MIN_WRAPPED_KEY_LEN`] to [`MAX_WRAPPED_KEY_LEN`] bytes, `out` is not the length of the key
///   it holds, or `aad` is longer than [`MAX_WRAP_AAD_LEN`].
/// - [`ErrorKind::IntegrityFailure`] if it was not wrapped for this key, for this context and with
///   this associated data, or was changed.
///
/// On any error `out` is zeroised.
pub fn unwrap_into(
    key: &MlKem1024DecapsulationKey,
    context: WrapContext,
    aad: &[u8],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let result = unwrap_checked(key, context, aad, wrapped, out);
    if result.is_err() {
        out.zeroize();
    }
    result
}

fn unwrap_checked(
    key: &MlKem1024DecapsulationKey,
    context: WrapContext,
    aad: &[u8],
    wrapped: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let Parts {
        header,
        ciphertext,
        tag,
        body,
    } = split(wrapped)?;
    if header != self::header() {
        return Err(unsupported());
    }
    if out.len() != body.len() {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "unwrap output length",
        ));
    }
    let aead_aad = kdf::label(WRAP_AAD_PURPOSE, &[header, context.as_bytes(), aad])?;
    let tag: [u8; aead::TAG_LEN] = tag
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidArgument, "wrapped key length"))?;
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    key.decapsulate(ciphertext, &mut shared)?;
    let recipient = key.encapsulation_key();
    let (aead_key, nonce) = derive(&shared, header, context, &recipient, ciphertext)?;
    out.copy_from_slice(body);
    aead::open_in_place(&aead_key, &nonce, &aead_aad, out, &tag)
}

/// The parts of a wrapped key, found by length alone.
struct Parts<'a> {
    header: &'a [u8],
    ciphertext: &'a [u8],
    tag: &'a [u8],
    body: &'a [u8],
}

/// The parts of a wrapped key, by length alone; the magic is checked, the rest of the header not.
fn split(wrapped: &[u8]) -> Result<Parts<'_>> {
    let length = || Error::new(ErrorKind::InvalidArgument, "wrapped key length");
    let (header, rest) = wrapped.split_at_checked(HEADER_LEN).ok_or_else(length)?;
    if header.get(..WRAP_MAGIC.len()) != Some(&WRAP_MAGIC[..]) {
        return Err(unsupported());
    }
    let (ciphertext, rest) = rest.split_at_checked(CIPHERTEXT_LEN).ok_or_else(length)?;
    let (tag, body) = rest.split_at_checked(aead::TAG_LEN).ok_or_else(length)?;
    if !(MIN_WRAPPED_KEY_LEN..=MAX_WRAPPED_KEY_LEN).contains(&body.len()) {
        return Err(length());
    }
    Ok(Parts {
        header,
        ciphertext,
        tag,
        body,
    })
}

fn unsupported() -> Error {
    Error::new(ErrorKind::UnsupportedFormat, "wrapped key format")
}

/// The one-time AES-256 key and nonce of a wrap, from its shared secret.
fn derive(
    shared: &[u8; SHARED_SECRET_LEN],
    header: &[u8],
    context: WrapContext,
    recipient: &MlKem1024EncapsulationKey,
    ciphertext: &[u8],
) -> Result<(Zeroizing<[u8; aead::KEY_LEN]>, aead::Nonce)> {
    let info = kdf::label(
        WRAP_KDF_PURPOSE,
        &[
            header,
            context.as_bytes(),
            &recipient.fingerprint(),
            ciphertext,
        ],
    )?;
    let mut okm = Zeroizing::new([0u8; aead::KEY_LEN + aead::NONCE_LEN]);
    kdf::hkdf_sha384(shared, &[], &info, okm.as_mut_slice())?;
    let (k, n) = okm.split_at(aead::KEY_LEN);
    let mut key = Zeroizing::new([0u8; aead::KEY_LEN]);
    key.copy_from_slice(k);
    let nonce = aead::Nonce::from_bytes(
        n.try_into()
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "wrap nonce"))?,
    );
    Ok((key, nonce))
}

/// The ML-KEM-1024 self-test file: lines of the unit tests' file (source in its header).
pub(crate) const SELF_TEST_VECTORS: &str = include_str!("vectors/mlkem1024_selftest.txt");

/// How many lines of each kind the self-test file holds, in order: keygen, encap, ekcheck and
/// decap. The self-test fails on any other count, so a truncated file cannot pass.
pub(crate) const SELF_TEST_COUNTS: [(&str, usize); 4] =
    [("keygen", 1), ("encap", 1), ("ekcheck", 2), ("decap", 4)];

/// ML-KEM-1024 against the lines of `file`, and a wrap round trip. Every line gives its expected
/// answer; a decapsulation that must succeed stops giving its K when one ciphertext bit changes,
/// and the file holds exactly [`SELF_TEST_COUNTS`], each kind's lines in rising tcId order, so
/// neither a file short of a line nor one with a line repeated in place of another can pass. A
/// separate function so a test can pass it such a file.
///
/// | Check | Known answer |
/// |---|---|
/// | Key generation | ACVP keyGen: the whole encapsulation key from `d` and `z` |
/// | Encapsulation | ACVP encapsulation: the whole ciphertext and K from `ek` and `m` |
/// | Input check | ACVP encapsulationKeyCheck: one key passes, one is refused |
/// | Decapsulation | Wycheproof: K for a ciphertext that decrypts, for two that are rejected implicitly, and a short one refused; one bit flipped changes K |
/// | Wrap | a round trip, and a flipped ciphertext bit, another context and other associated data refused |
pub(crate) fn self_test(file: &str) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let mut counts = SELF_TEST_COUNTS.map(|(kind, _)| (kind, 0usize));
    let mut last = (0usize, 0u32);
    for line in file.lines().filter(|l| !l.starts_with('#')) {
        let v = Vector::parse(line).ok_or_else(fail)?;
        let at = counts
            .iter()
            .position(|(kind, _)| *kind == v.kind)
            .ok_or_else(fail)?;
        let tc: u32 = v.tc.parse().map_err(|_| fail())?;
        // Kinds in the order of SELF_TEST_COUNTS, and tcIds rising within a kind.
        if (at, tc) <= last {
            return Err(fail());
        }
        last = (at, tc);
        if let Some((_, n)) = counts.get_mut(at) {
            *n += 1;
        }
        if !v.check() {
            return Err(fail());
        }
    }
    if counts != SELF_TEST_COUNTS {
        return Err(fail());
    }

    // A wrap round trip with a fixed test key: it opens, and it refuses a changed ciphertext,
    // another context and other associated data.
    let dk = MlKem1024DecapsulationKey::from_seed(&[0x5a; SEED_LEN]);
    let ek = dk.encapsulation_key();
    let secret = [0xc3u8; 32];
    let wrapped = wrap(&ek, WrapContext::SELF_TEST, b"self-test", &secret)?;
    let mut out = [0u8; 32];
    unwrap_into(
        &dk,
        WrapContext::SELF_TEST,
        b"self-test",
        &wrapped,
        &mut out,
    )?;
    if out != secret {
        return Err(fail());
    }
    let mut changed = wrapped.clone();
    *changed.get_mut(HEADER_LEN + 1).ok_or_else(fail)? ^= 1;
    let other = WrapContext::SELF_TEST_OTHER;
    if unwrap_into(
        &dk,
        WrapContext::SELF_TEST,
        b"self-test",
        &changed,
        &mut out,
    )
    .is_ok()
        || unwrap_into(&dk, other, b"self-test", &wrapped, &mut out).is_ok()
        || unwrap_into(
            &dk,
            WrapContext::SELF_TEST,
            b"self-tesu",
            &wrapped,
            &mut out,
        )
        .is_ok()
    {
        return Err(fail());
    }
    out.zeroize();
    Ok(())
}

/// One line of a vector file (the format is in the files' headers).
pub(crate) struct Vector<'a> {
    pub(crate) kind: &'a str,
    pub(crate) tc: &'a str,
    pub(crate) expected: bool,
    pub(crate) fields: Vec<Vec<u8>>,
}

impl<'a> Vector<'a> {
    /// A line, or `None` if it does not have the shape of its kind: the field counts after the
    /// expected answer are keygen 3 (the self-test's, without dk) or 4, encap 4, ekcheck 1, decap 4.
    pub(crate) fn parse(line: &'a str) -> Option<Self> {
        let mut f = line.split(';');
        let kind = f.next()?;
        let tc = f.next()?;
        let expected = match f.next()? {
            "1" => true,
            "0" => false,
            _ => return None,
        };
        let fields = f.map(crate::decode_hex).collect::<Option<Vec<_>>>()?;
        let shape = match kind {
            "keygen" => fields.len() == 3 || fields.len() == 4,
            "encap" | "decap" => fields.len() == 4,
            "ekcheck" => fields.len() == 1,
            _ => false,
        };
        shape.then_some(Self {
            kind,
            tc,
            expected,
            fields,
        })
    }

    /// Whether ASR gives this line's answer.
    pub(crate) fn check(&self) -> bool {
        match (self.kind, self.fields.as_slice()) {
            ("keygen", [d, z, ek, ..]) => {
                let Some(seed) = seed(d, z) else {
                    return false;
                };
                let key = MlKem1024DecapsulationKey::from_seed(&seed);
                self.expected && key.encapsulation_key().to_bytes() == *ek
            }
            ("encap", [ek, m, c, k]) => {
                let (Ok(ek), Ok(m)) = (
                    MlKem1024EncapsulationKey::from_bytes(ek),
                    B32::try_from(m.as_slice()),
                ) else {
                    return false;
                };
                let mut shared = [0u8; SHARED_SECRET_LEN];
                let ct = ek.encapsulate_with(&m, &mut shared);
                self.expected && ct == *c && shared.as_slice() == k.as_slice()
            }
            ("ekcheck", [ek]) => MlKem1024EncapsulationKey::from_bytes(ek).is_ok() == self.expected,
            ("decap", [seed64, ek, c, k]) => {
                let Ok(seed) = <[u8; SEED_LEN]>::try_from(seed64.as_slice()) else {
                    return false;
                };
                let key = MlKem1024DecapsulationKey::from_seed(&seed);
                if key.encapsulation_key().to_bytes() != *ek {
                    return false;
                }
                let mut shared = [0u8; SHARED_SECRET_LEN];
                let result = key.decapsulate(c, &mut shared);
                if !self.expected {
                    return result.is_err() && shared == [0u8; SHARED_SECRET_LEN];
                }
                if result.is_err() || shared.as_slice() != k.as_slice() {
                    return false;
                }
                // One bit of the ciphertext flipped must give another K.
                let mut flipped = c.clone();
                let Some(byte) = flipped.get_mut(CIPHERTEXT_LEN / 2) else {
                    return false;
                };
                *byte ^= 1;
                let mut other = [0u8; SHARED_SECRET_LEN];
                key.decapsulate(&flipped, &mut other).is_ok() && other != shared
            }
            _ => false,
        }
    }
}

/// `d || z` from the two halves, if each is 32 bytes.
fn seed(d: &[u8], z: &[u8]) -> Option<[u8; SEED_LEN]> {
    let mut seed = [0u8; SEED_LEN];
    let (dd, zz) = seed.split_at_mut(32);
    dd.copy_from_slice(<&[u8; 32]>::try_from(d).ok()?);
    zz.copy_from_slice(<&[u8; 32]>::try_from(z).ok()?);
    Some(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("vectors/mlkem1024.txt");

    fn lines(file: &str) -> impl Iterator<Item = &str> {
        file.lines().filter(|l| !l.starts_with('#'))
    }

    #[test]
    fn every_known_answer_holds() {
        let mut seen = std::collections::BTreeMap::<(&str, bool), usize>::new();
        for line in lines(VECTORS) {
            let v = Vector::parse(line).unwrap_or_else(|| panic!("malformed: {line:.40}"));
            assert!(v.check(), "{} tcId {}", v.kind, v.tc);
            *seen.entry((v.kind, v.expected)).or_default() += 1;
        }
        // Every ML-KEM-1024 case of the ACVP groups the file names, and the Wycheproof cases it
        // keeps; a truncated file fails here.
        let want = [
            (("decap", false), 20),
            (("decap", true), 67),
            (("ekcheck", false), 5),
            (("ekcheck", true), 5),
            (("encap", true), 25),
            (("keygen", true), 25),
        ];
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), want);
    }

    #[test]
    fn keygen_gives_the_whole_expanded_key_too() {
        // The expanded dk of FIPS 203 is dk_pke || ek || H(ek) || z. ASR never exposes it, so this
        // checks the parts it can see: ek, and z at the end, against every ACVP keyGen line.
        for line in lines(VECTORS).filter(|l| l.starts_with("keygen;")) {
            let v = Vector::parse(line).unwrap();
            let [d, z, ek, dk] = v.fields.as_slice() else {
                panic!("keygen line without dk");
            };
            assert_eq!(dk.len(), 3168, "tcId {}", v.tc);
            assert_eq!(&dk[1536..1536 + ENCAPSULATION_KEY_LEN], ek.as_slice());
            assert_eq!(&dk[3168 - 32..], z.as_slice());
            let key = MlKem1024DecapsulationKey::from_seed(&seed(d, z).unwrap());
            assert_eq!(key.encapsulation_key().to_bytes(), *ek);
        }
    }

    #[test]
    fn the_self_test_file_is_lines_of_the_unit_test_file() {
        let full: Vec<&str> = lines(VECTORS).collect();
        for line in lines(SELF_TEST_VECTORS) {
            assert!(
                full.iter()
                    .any(|f| *f == line || f.starts_with(&format!("{line};"))),
                "not in mlkem1024.txt: {line:.40}"
            );
        }
        assert!(self_test(SELF_TEST_VECTORS).is_ok());
    }

    #[test]
    fn a_self_test_file_short_of_a_line_fails() {
        let cases: Vec<&str> = lines(SELF_TEST_VECTORS).collect();
        assert_eq!(cases.len(), 8);
        for dropped in 0..cases.len() {
            let short: Vec<&str> = cases
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != dropped)
                .map(|(_, l)| *l)
                .collect();
            assert!(
                self_test(&short.join("\n")).is_err(),
                "passed without {dropped}"
            );
        }
        // A line repeated in place of another of its kind, two lines swapped, and an answer turned
        // round.
        let mut repeated = cases.clone();
        repeated[3] = cases[2];
        assert!(self_test(&repeated.join("\n")).is_err());
        let mut repeated = cases.clone();
        repeated[5] = cases[4];
        assert!(self_test(&repeated.join("\n")).is_err());
        let mut swapped = cases.clone();
        swapped.swap(4, 5);
        assert!(self_test(&swapped.join("\n")).is_err());
        let mut repeated = cases.clone();
        repeated[1] = cases[0];
        assert!(self_test(&repeated.join("\n")).is_err());
        let mut wrong = cases.clone();
        let flipped = cases[2].replacen(";0;", ";1;", 1);
        wrong[2] = &flipped;
        assert!(self_test(&wrong.join("\n")).is_err());
        assert!(self_test("").is_err());
    }

    #[test]
    fn a_changed_known_answer_fails() {
        // One hex digit changed in a field of a self-test line makes that line fail. Not for
        // ekcheck lines: a changed first byte may leave a key as valid, or as invalid, as it was.
        // For a decapsulation that must be refused, only its seed and ek: a short ciphertext
        // changed is still short, and its K is empty. And not a keygen line's z, which ek does not
        // depend on: z is the implicit rejection seed, which the decap lines that are rejected
        // implicitly (tcIds 1 and 152) check.
        for line in lines(SELF_TEST_VECTORS) {
            let v = Vector::parse(line).unwrap();
            if v.kind == "ekcheck" {
                continue;
            }
            let checked = if v.expected { v.fields.len() } else { 2 };
            for i in (0..checked).filter(|&i| !(v.kind == "keygen" && i == 1)) {
                let mut fields = v.fields.clone();
                fields[i][0] ^= 0x10;
                let changed = Vector {
                    kind: v.kind,
                    tc: v.tc,
                    expected: v.expected,
                    fields,
                };
                assert!(!changed.check(), "{} tcId {} field {i}", v.kind, v.tc);
            }
        }
    }

    #[test]
    fn encapsulation_round_trips_and_is_fresh() {
        let dk = MlKem1024DecapsulationKey::from_seed(&[1u8; SEED_LEN]);
        let ek = dk.encapsulation_key();
        let (mut a, mut b, mut back) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        let ct_a = ek.encapsulate(&mut a).unwrap();
        let ct_b = ek.encapsulate(&mut b).unwrap();
        assert_eq!(ct_a.len(), CIPHERTEXT_LEN);
        assert_ne!(ct_a, ct_b);
        assert_ne!(a, b);
        dk.decapsulate(&ct_a, &mut back).unwrap();
        assert_eq!(back, a);
        // Another key decapsulates to something else (implicit rejection), not an error.
        let other = MlKem1024DecapsulationKey::from_seed(&[2u8; SEED_LEN]);
        other.decapsulate(&ct_a, &mut back).unwrap();
        assert_ne!(back, a);
    }

    #[test]
    fn other_parameter_sets_are_refused() {
        // ML-KEM-512 and ML-KEM-768: encapsulation keys of 800 and 1184 bytes, ciphertexts of 768
        // and 1088. None is a length ML-KEM-1024 has.
        for len in [
            800,
            1184,
            ENCAPSULATION_KEY_LEN - 1,
            ENCAPSULATION_KEY_LEN + 1,
            0,
        ] {
            assert_eq!(
                MlKem1024EncapsulationKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
        let dk = MlKem1024DecapsulationKey::from_seed(&[3u8; SEED_LEN]);
        for len in [768, 1088, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1, 0] {
            let mut shared = [0xffu8; 32];
            let err = dk.decapsulate(&vec![0u8; len], &mut shared).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidArgument, "{len}");
            assert_eq!(shared, [0u8; 32], "not wiped for {len}");
        }
    }

    #[test]
    fn encapsulation_keys_round_trip() {
        let ek = MlKem1024DecapsulationKey::from_seed(&[4u8; SEED_LEN]).encapsulation_key();
        let bytes = ek.to_bytes();
        assert_eq!(bytes.len(), ENCAPSULATION_KEY_LEN);
        assert_eq!(MlKem1024EncapsulationKey::from_bytes(&bytes).unwrap(), ek);
        assert_eq!(ek.fingerprint(), sha384(&bytes));
    }

    #[test]
    fn debug_shows_no_private_key_material() {
        // Canary: the seed is a recognisable pattern; Debug must not contain it in any form.
        let key = MlKem1024DecapsulationKey::from_seed(&[0xA5; SEED_LEN]);
        let text = format!("{key:?}");
        assert!(text.starts_with("MlKem1024DecapsulationKey { encapsulation-key-sha384: "));
        assert!(!text.to_lowercase().contains("a5a5"));
        assert!(!text.contains("165, 165"));
        assert!(format!("{:?}", key.encapsulation_key()).starts_with("MlKem1024EncapsulationKey"));
    }

    fn pair(byte: u8) -> (MlKem1024DecapsulationKey, MlKem1024EncapsulationKey) {
        let dk = MlKem1024DecapsulationKey::from_seed(&[byte; SEED_LEN]);
        let ek = dk.encapsulation_key();
        (dk, ek)
    }

    #[test]
    fn a_wrapped_key_round_trips() {
        let (dk, ek) = pair(6);
        for len in [MIN_WRAPPED_KEY_LEN, 32, 64, MAX_WRAPPED_KEY_LEN] {
            let key: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let wrapped = wrap(&ek, WrapContext::TEST, b"aad", &key).unwrap();
            assert_eq!(wrapped.len(), WRAP_OVERHEAD + len);
            assert_eq!(&wrapped[..4], b"ASRW");
            assert_eq!(unwrapped_len(&wrapped).unwrap(), len);
            let mut out = vec![0u8; len];
            unwrap_into(&dk, WrapContext::TEST, b"aad", &wrapped, &mut out).unwrap();
            assert_eq!(out, key);
            // The sealed body is not the key in the clear.
            assert_ne!(&wrapped[WRAP_OVERHEAD..], key.as_slice());
        }
    }

    #[test]
    fn two_wraps_of_one_key_differ() {
        let (_, ek) = pair(7);
        let a = wrap(&ek, WrapContext::TEST, b"", &[9u8; 32]).unwrap();
        let b = wrap(&ek, WrapContext::TEST, b"", &[9u8; 32]).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_wrapped_key_opens_only_as_it_was_made() {
        let (dk, ek) = pair(8);
        let (other_dk, _) = pair(9);
        let context = WrapContext::new(b"example/a").unwrap();
        let wrapped = wrap(&ek, context, b"aad", &[0x11; 32]).unwrap();
        let mut out = [0xeeu8; 32];
        let refused = |r: Result<()>, out: &[u8; 32], why: &str| {
            assert_eq!(r.unwrap_err().kind(), ErrorKind::IntegrityFailure, "{why}");
            assert_eq!(out, &[0u8; 32], "{why}: not wiped");
        };
        refused(
            unwrap_into(&other_dk, context, b"aad", &wrapped, &mut out),
            &out,
            "another key",
        );
        out = [0xee; 32];
        refused(
            unwrap_into(&dk, WrapContext::TEST, b"aad", &wrapped, &mut out),
            &out,
            "another context",
        );
        out = [0xee; 32];
        refused(
            unwrap_into(&dk, context, b"aae", &wrapped, &mut out),
            &out,
            "other associated data",
        );
        // Every byte after the header, flipped one at a time at a spread of places.
        for at in (HEADER_LEN..wrapped.len())
            .step_by(97)
            .chain([wrapped.len() - 1])
        {
            let mut changed = wrapped.clone();
            changed[at] ^= 0x01;
            out = [0xee; 32];
            refused(
                unwrap_into(&dk, context, b"aad", &changed, &mut out),
                &out,
                &format!("byte {at} flipped"),
            );
        }
    }

    #[test]
    fn the_header_is_checked() {
        let (dk, ek) = pair(10);
        let wrapped = wrap(&ek, WrapContext::TEST, b"", &[1u8; 32]).unwrap();
        let mut out = [0u8; 32];
        // Magic, version and each algorithm code.
        for at in [0, 3, 4, 5, 6, 7, 8, 9, 10] {
            let mut changed = wrapped.clone();
            changed[at] ^= 0x01;
            let err = unwrap_into(&dk, WrapContext::TEST, b"", &changed, &mut out).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::UnsupportedFormat, "byte {at}");
            assert_eq!(
                unwrapped_len(&changed).unwrap_err().kind(),
                ErrorKind::UnsupportedFormat
            );
        }
        // Version 1, 0 and any later one are refused, not read.
        for version in [0u8, 1, 3, 255] {
            let mut changed = wrapped.clone();
            changed[4] = version;
            assert_eq!(
                unwrap_into(&dk, WrapContext::TEST, b"", &changed, &mut out)
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnsupportedFormat
            );
        }
    }

    #[test]
    fn lengths_are_bounded() {
        let (dk, ek) = pair(11);
        for len in [0, 1, MIN_WRAPPED_KEY_LEN - 1, MAX_WRAPPED_KEY_LEN + 1] {
            assert_eq!(
                wrap(&ek, WrapContext::TEST, b"", &vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
        assert_eq!(
            wrap(
                &ek,
                WrapContext::TEST,
                &vec![0u8; MAX_WRAP_AAD_LEN + 1],
                &[0u8; 32]
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidArgument
        );
        assert!(
            wrap(
                &ek,
                WrapContext::TEST,
                &vec![0u8; MAX_WRAP_AAD_LEN],
                &[0u8; 32]
            )
            .is_ok()
        );

        let wrapped = wrap(&ek, WrapContext::TEST, b"", &[2u8; 32]).unwrap();
        // Cut short anywhere, or a body below the minimum or above the maximum.
        for cut in [
            0,
            3,
            HEADER_LEN,
            HEADER_LEN + CIPHERTEXT_LEN,
            WRAP_OVERHEAD,
            WRAP_OVERHEAD + 15,
        ] {
            let mut out = vec![0u8; 32];
            let err = unwrap_into(&dk, WrapContext::TEST, b"", &wrapped[..cut], &mut out);
            let kind = err.unwrap_err().kind();
            assert!(
                kind == ErrorKind::InvalidArgument || kind == ErrorKind::UnsupportedFormat,
                "{cut}: {kind:?}"
            );
        }
        let mut long = wrapped.clone();
        long.resize(WRAP_OVERHEAD + MAX_WRAPPED_KEY_LEN + 1, 0);
        assert_eq!(
            unwrapped_len(&long).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        // The output must be the key's length, and is wiped when it is not.
        for len in [31, 33] {
            let mut out = vec![0xffu8; len];
            assert_eq!(
                unwrap_into(&dk, WrapContext::TEST, b"", &wrapped, &mut out)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument
            );
            assert!(out.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn the_format_has_not_moved() {
        // A regression value, not a known answer from outside: ASR's own wrap of a fixed key with a
        // fixed m, by a fixed recipient. It changes only if the format, the labels or a primitive
        // does; a change is a new format version, never an edit of this value.
        let (dk, ek) = pair(12);
        let m = B32::from([0x42u8; 32]);
        let wrapped = wrap_with(&ek, WrapContext::TEST, b"aad", &[0x24u8; 32], &m).unwrap();
        assert_eq!(
            hex_string(&sha384(&wrapped)),
            FORMAT_REGRESSION_SHA384,
            "the wrap format changed"
        );
        let mut out = [0u8; 32];
        unwrap_into(&dk, WrapContext::TEST, b"aad", &wrapped, &mut out).unwrap();
        assert_eq!(out, [0x24; 32]);
    }

    const FORMAT_REGRESSION_SHA384: &str = "70654d6dd5caaf427bdfd9c4c5fbc45442531129be2e6f85016536dd431aa1e0ccde585b56d34f2c5cfd08999db13298";

    fn hex_string(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn reserved_context_prefix_is_refused() {
        for bad in [&b"ucslabs-asr/"[..], b"ucslabs-asr/kem-wrap/x", b""] {
            assert_eq!(
                WrapContext::new(bad).unwrap_err().kind(),
                ErrorKind::InvalidArgument
            );
        }
        assert!(WrapContext::new(&[b'a'; 256]).is_err());
        assert!(WrapContext::new(&[b'a'; 255]).is_ok());
        assert!(WrapContext::new(b"example/export-bundle/v1").is_ok());
        for ctx in [WrapContext::SELF_TEST, WrapContext::TEST] {
            assert!(ctx.as_bytes().starts_with(WrapContext::RESERVED_PREFIX));
        }
    }
}
