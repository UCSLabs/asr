// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR software cryptographic provider.
//!
//! Thin, typed wrappers over reviewed pure-Rust RustCrypto implementations. Nothing here
//! implements a primitive; every function names its algorithm, takes fixed-size keys, and
//! returns an [`asr_core::Error`] that carries no data.
//!
//! | Use | Algorithm | Crate |
//! |---|---|---|
//! | Authenticated encryption | AES-256-GCM-SIV (RFC 8452), 96-bit random nonces | `aes-gcm-siv` 0.12 |
//! | Hashing | SHA-384, from `asr-primitives` | `sha2` 0.11 |
//! | Message authentication | HMAC-SHA-384 | `hmac` 0.13 |
//! | Key derivation | HKDF-SHA-384 | `hkdf` 0.13 |
//! | Password derivation | Argon2id (RFC 9106), floor 64 MiB, 3 passes | `argon2` 0.6 |
//! | Signatures | ML-DSA-87 (FIPS 204), hedged, with a context string | `ml-dsa` 0.1.3 |
//! | Root signatures (policy keys) | SLH-DSA-SHA2-256s (FIPS 205), hedged, with a context string; the `slh-dsa` feature (`slh_dsa`) | `slh-dsa` 0.2.0 |
//! | A root's signature on an X.509 certificate or revocation list | SLH-DSA-SHA2-256s (RFC 9909), verify only, empty context; the `slh-dsa` feature (`x509_root`) | `slh-dsa` 0.2.0 |
//! | JOSE signatures | ML-DSA-87 (RFC 9964), hedged, empty context, JOSE keys only, and only text of the form of a JWS Signing Input, whose header ASR does not read ([`jose`]) | `ml-dsa` 0.1.3 |
//! | X.509 signatures | ML-DSA-87 (RFC 9881), hedged, empty context, certificate keys only, and only one whole DER SEQUENCE, whose content ASR does not read; the `x509` feature (`x509`) | `ml-dsa` 0.1.3 |
//! | Signatures by a key in a platform's key store | ML-DSA-87, verify only, empty context, with a label ASR puts at the front of the signed bytes; the `platform-key` feature (`platform_key`) | `ml-dsa` 0.1.3 |
//! | Key encapsulation | ML-KEM-1024 (FIPS 203), with the FIPS 203 input check on encapsulation keys; the `ml-kem` feature (`kem`) | `ml-kem` 0.3.7 |
//! | Key wrapping | ML-KEM-1024, then HKDF-SHA-384, then AES-256-GCM-SIV, bound to a purpose; the `ml-kem` feature (`kem::wrap`) | the three above |
//! | Randomness | the operating system's CSPRNG, no fallback, from `asr-primitives` | `getrandom` 0.4 |
//!
//! [`pcr`] is no algorithm: it says whether a TPM's PCR holds only values that every host has.
//!
//! Post-quantum only: no Ed25519, no ECDSA P-256, no XChaCha20-Poly1305, and SHA-384 rather than SHA-256.
//! ASR keeps one AEAD, AES-256-GCM-SIV, and one parameter set of each signature scheme: ML-DSA-87,
//! and SLH-DSA-SHA2-256s for keys that are roots (policy
//! keys). AES-256-GCM and ML-DSA-65 were removed before any product adopted ASR, and their algorithm codes stay reserved ([`alg::RETIRED`]).
//!
//! SLH-DSA is behind the `slh-dsa` feature, which ASR's policy crates turn on; a
//! product that takes this crate without the feature does not get it through this crate. The
//! self-test covers it whenever it is compiled in.
//! ML-KEM-1024 is behind the `ml-kem` feature: the same holds for it. Keys sealed under a symmetric key
//! that the caller holds elsewhere are behind the `key-wrap` feature.
//! `docs/crypto-design.md` records the choices and why.
//!
//! Key material is passed in by reference (`&[u8; 32]`) from storage the caller owns, normally
//! an `asr_memory::SecretBuf`, and outputs that are keys are written into caller buffers. So the
//! long-lived copy of a key stays in locked, zeroised memory, and this crate keeps only
//! short-lived copies inside the primitive (for example, the AES key schedule), which the
//! primitives zeroise on drop. Copies the compiler makes on the stack cannot be zeroised from safe
//! Rust; `docs/known-limitations.md` says so.

pub mod aead;
pub mod alg;
pub mod hash;
pub mod jose;
pub mod kdf;
#[cfg(feature = "ml-kem")]
pub mod kem;
#[cfg(feature = "key-wrap")]
pub mod key_wrap;
pub mod pcr;
#[cfg(feature = "platform-key")]
pub mod platform_key;
pub mod sign;
#[cfg(feature = "slh-dsa")]
pub mod slh_dsa;
#[cfg(any(feature = "ml-kem", feature = "key-wrap"))]
mod wrap_context;
#[cfg(feature = "x509")]
pub mod x509;
#[cfg(feature = "slh-dsa")]
pub mod x509_root;

pub use alg::AlgorithmId;
/// Randomness from the operating system, from `asr-primitives`.
pub use asr_primitives::random;

use asr_core::{Capability, CapabilityReport, CapabilityStatus, UnavailableReason};

/// Record the software provider's status. It is marked available only after a self-test of
/// every primitive against a known answer passes in this process.
pub fn probe(report: &mut CapabilityReport) {
    let status = if self_test().is_ok() {
        CapabilityStatus::Available
    } else {
        CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
    };
    report.set(Capability::SoftwareCrypto, status);
}

/// The ML-DSA-87 known-answer file: NIST ACVP sigVer cases, with their source in its header.
const MLDSA87_SIGVER: &str = include_str!("vectors/mldsa87_sigver.txt");

/// How many sigVer cases that file holds: 2 that must verify and 4 that must be refused. The
/// self-test fails on any other split, so a truncated file cannot pass; the known-answer test in
/// `sign.rs` checks the same numbers.
const MLDSA87_SIGVER_CASES: (usize, usize) = (2, 4);

/// The SLH-DSA-SHA2-256s known-answer file the self-test reads: NIST ACVP sigVer cases, with their
/// source in its header. Six of the fourteen of the group, because each carries a 29,792-byte
/// signature that every binary with this feature holds; the unit tests run the other eight too.
#[cfg(feature = "slh-dsa")]
const SLHDSA_SIGVER: &str = include_str!("vectors/slhdsa_sha2_256s_sigver.txt");

/// How many sigVer cases that file holds: 2 that must verify and 4 that must be refused, one of
/// each change NIST makes that keeps the length (the message, R, the FORS part and the hypertree
/// part of the signature). The self-test fails on any other split.
#[cfg(feature = "slh-dsa")]
const SLHDSA_SIGVER_CASES: (usize, usize) = (2, 4);

/// The AES-256-GCM-SIV known-answer file: RFC 8452 appendix C.2 and C.3, with its source and the
/// RFC's SHA-256 in its header.
const RFC8452_AES256GCMSIV: &str = include_str!("vectors/rfc8452_aes256gcmsiv.txt");

/// How many vectors the RFC 8452 file holds from appendix C.2: every AES-256 vector there.
const RFC8452_C2: usize = 24;

/// How many from appendix C.3, the counter-wrap tests. Their tags start `ffffffff`, and the CTR
/// layer's 32-bit block counter starts from the tag, so it wraps after the first block of their
/// 32- and 24-byte messages (`the_c3_vectors_wrap_the_block_counter` in `aead.rs`).
const RFC8452_C3: usize = 2;

/// How many vectors the RFC 8452 file holds. The self-test requires exactly these, by name and in
/// order (`C.2-1` to `C.2-24`, then `C.3-1` and `C.3-2`), so neither a truncated file nor a line
/// repeated in place of another can pass; the known-answer test in `aead.rs` checks this count.
#[cfg(test)]
const RFC8452_VECTORS: usize = RFC8452_C2 + RFC8452_C3;

/// The names the RFC 8452 file's vectors must have, in order.
fn rfc8452_names() -> impl Iterator<Item = String> {
    let c2 = (1..=RFC8452_C2).map(|i| format!("C.2-{i}"));
    c2.chain((1..=RFC8452_C3).map(|i| format!("C.3-{i}")))
}

/// One vector of the RFC 8452 file.
pub(crate) struct Rfc8452Vector<'a> {
    /// Its appendix and its place there, such as `C.2-17`.
    pub(crate) name: &'a str,
    pub(crate) key: [u8; aead::KEY_LEN],
    pub(crate) nonce: aead::Nonce,
    pub(crate) aad: Vec<u8>,
    pub(crate) plaintext: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) tag: [u8; aead::TAG_LEN],
}

/// The vectors of an RFC 8452 file: one a line, `name;key;nonce;aad;plaintext;result` in hex, the
/// result being the ciphertext and then the 16-byte tag; lines that start with `#` are comments.
/// A line that does not have exactly that shape is an error, never a panic. The self-test and the
/// known-answer test in `aead.rs` both read the file through this one parser.
pub(crate) fn rfc8452_vectors(file: &str) -> asr_core::Result<Vec<Rfc8452Vector<'_>>> {
    use asr_core::{Error, ErrorKind};
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    file.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|line| {
            let mut f = line.split(';');
            let name = f.next().ok_or_else(fail)?;
            let mut next = || f.next().and_then(decode_hex).ok_or_else(fail);
            let key = next()?.try_into().map_err(|_| fail())?;
            let nonce = aead::Nonce::from_bytes(next()?.try_into().map_err(|_| fail())?);
            let (aad, plaintext, result) = (next()?, next()?, next()?);
            if f.next().is_some() {
                return Err(fail());
            }
            let (ciphertext, tag) = result.split_at_checked(plaintext.len()).ok_or_else(fail)?;
            Ok(Rfc8452Vector {
                name,
                key,
                nonce,
                aad,
                ciphertext: ciphertext.to_vec(),
                tag: tag.try_into().map_err(|_| fail())?,
                plaintext,
            })
        })
        .collect()
}

/// Decode lower- or upper-case hex. `None` for odd length or a non-hex digit.
pub(crate) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|[hi, lo]| Some((nibble(*hi)? << 4) | nibble(*lo)?))
        .collect()
}

/// A power-on self-test: a complete known answer for every primitive, and the OS random source.
///
/// Every comparison is of the whole output, not a prefix. For ML-DSA-87 it checks that the NIST
/// ACVP signatures that must verify do, that the ones that must fail do, and that flipping one
/// bit of the message or of the signature of a good case makes verification fail, so a `verify`
/// that always said yes (or always no) cannot pass. For AES-256-GCM-SIV it seals every AES-256
/// vector of RFC 8452 appendix C and compares the whole ciphertext and tag. Takes a few
/// milliseconds.
///
/// | Primitive | Known answer |
/// |---|---|
/// | SHA-384 | FIPS 180-4 "abc" |
/// | HMAC-SHA-384 | RFC 4231 test case 1; `hmac_sha384_verify` refuses a flipped tag; `ct_eq` both ways |
/// | HKDF-SHA-384 | Wycheproof `hkdf_sha384_test.json` tcId 12 (commit `e0df04e0`) |
/// | AES-256-GCM-SIV | RFC 8452 appendix C.2 and C.3 (26 vectors: seal and open); open refuses a flipped tag and other AAD, and a flipped ciphertext for the 24 that have one |
/// | Argon2id | RFC 9106 section 5.3, 32 KiB (the primitive only; the cost floor is not applied) |
/// | ML-DSA-87 keygen | NIST ACVP keyGen tcId 51 (public key SHA-384) |
/// | ML-DSA-87 verify | NIST ACVP sigVer tcIds 61, 63, 65, 66, 72, 74 and bit flips |
/// | ML-DSA-87 for JOSE | OpenSSL 4.0.4's answers for one seed: the derived seed, the public key, a deterministic and a hedged signature that verify, the same key pair's context-bound signature and bit flips that are refused, and a round trip ([`jose`]) |
/// | ML-DSA-87 for X.509 (with the `x509` feature) | OpenSSL 4.0.4's answers for one seed: the same checks as for JOSE (`x509`) |
/// | ML-DSA-87 by a platform's key store (with the `platform-key` feature) | OpenSSL 4.0.4's answers for one key: a deterministic and a hedged signature that verify; the same key's context-bound and unlabelled signatures and bit flips that are refused (`platform_key`) |
/// | ML-KEM-1024 (with the `ml-kem` feature) | NIST ACVP keyGen tcId 51 and encapsulation tcId 51 (the whole key, ciphertext and K); encapsulationKeyCheck tcIds 156 (refused) and 158; Wycheproof decapsulation tcIds 1, 2, 112 (refused: too short) and 152, and a flipped ciphertext bit; a wrap round trip, refused when changed (`kem`) |
/// | Symmetric key wrap (with the `key-wrap` feature) | a round trip, refused when changed or under another key, context or associated data (`key_wrap`) |
/// | SLH-DSA-SHA2-256s keygen (with the `slh-dsa` feature) | NIST ACVP keyGen tcId 81 (the whole public key) |
/// | SLH-DSA-SHA2-256s verify (with the `slh-dsa` feature) | NIST ACVP sigVer tcIds 309, 310, 318, 319, 320, 321 and bit flips |
/// | SLH-DSA-SHA2-256s on X.509 (with the `slh-dsa` feature) | NIST ACVP sigGen tcIds 196 and 510, whose context is empty, verified, and bit flips (`x509_root`) |
///
/// SLH-DSA signing is not here: a product only verifies policies, and one signature takes about
/// 0.25 s. The offline signer runs its own known answer before it signs (`slh_dsa::signing_self_test`).
///
/// # Errors
///
/// [`asr_core::ErrorKind::CryptoFailure`] if any answer differs; the provider must not be used.
pub fn self_test() -> asr_core::Result<()> {
    use asr_core::{Error, ErrorKind};
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let want = |hex: &str| decode_hex(hex).ok_or_else(fail);

    // SHA-384("abc"), FIPS 180-4 example, and the random source works and is not stuck.
    asr_primitives::self_test()?;
    // HMAC-SHA-384, RFC 4231 test case 1.
    let mac = hash::hmac_sha384(&[0x0b; 20], &[b"Hi There"])?;
    if mac.as_slice()
        != want(
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
        )?
    {
        return Err(fail());
    }
    // The verifier must accept that tag and refuse it with one bit flipped, and `ct_eq` must
    // answer both ways: a check that always said yes would pass everything above.
    hash::hmac_sha384_verify(&[0x0b; 20], &[b"Hi There"], &mac)?;
    let mut flipped = mac;
    if let Some(byte) = flipped.last_mut() {
        *byte ^= 1;
    }
    if hash::hmac_sha384_verify(&[0x0b; 20], &[b"Hi There"], &flipped).is_ok()
        || !hash::ct_eq(&mac, &mac)
        || hash::ct_eq(&mac, &flipped)
    {
        return Err(fail());
    }
    // HKDF-SHA-384, Wycheproof hkdf_sha384_test.json tcId 12 (64 bytes out, salt and info set).
    let mut okm = [0u8; 64];
    kdf::hkdf_sha384(
        &want("7a00817689a3d79001825a864c69c120")?,
        &want("08bc01c053a6406c7c4a667c9b9b3894")?,
        &want("967ccd75395be6e96a67759f070487c9e2107791")?,
        &mut okm,
    )?;
    if okm.as_slice()
        != want(
            "bd02e16b6024f2c3b752d1c1d3047583697731915fbbb34418f479b0c9bf84a86bd8e715eca198da8f9b39b25a1229c311853f862340cdefe46ddf41dcf256d9",
        )?
    {
        return Err(fail());
    }
    aes_gcm_siv_self_test(RFC8452_AES256GCMSIV)?;
    // Argon2id, RFC 9106 section 5.3 (with secret and associated data), checked on the primitive
    // directly: ASR's wrapper takes neither, and its floor refuses 32 KiB.
    let argon_params = argon2::ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(argon2::AssociatedData::new(&[0x04; 12]).map_err(|_| fail())?)
        .output_len(32)
        .build()
        .map_err(|_| fail())?;
    let mut tag32 = [0u8; 32];
    argon2::Argon2::new_with_secret(
        &[0x03; 8],
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon_params,
    )
    .map_err(|_| fail())?
    .hash_password_into(&[0x01; 32], &[0x02; 16], &mut tag32)
    .map_err(|_| fail())?;
    if tag32.as_slice() != want("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")?
    {
        return Err(fail());
    }
    mldsa87_self_test()?;
    jose::self_test(jose::OPENSSL_VECTORS)?;
    #[cfg(feature = "x509")]
    x509::self_test(x509::OPENSSL_VECTORS)?;
    #[cfg(feature = "platform-key")]
    platform_key::self_test(platform_key::OPENSSL_VECTORS)?;
    #[cfg(feature = "ml-kem")]
    kem::self_test(kem::SELF_TEST_VECTORS)?;
    #[cfg(feature = "key-wrap")]
    key_wrap::self_test()?;
    #[cfg(feature = "slh-dsa")]
    slh_dsa::self_test()?;
    #[cfg(feature = "slh-dsa")]
    x509_root::self_test()?;
    Ok(())
}

/// AES-256-GCM-SIV against the RFC 8452 vectors in `file`: every vector seals to its published
/// ciphertext and tag, in place and into a separate buffer (`seal_into`, which `asr-secrets` seals
/// objects with), and opens again, and `open` refuses a flipped tag bit and other associated
/// data for every vector, and a flipped ciphertext bit for every vector that has a ciphertext (all
/// but C.2-1 and C.2-17, whose plaintext is empty), so an `open` that skipped its tag check fails
/// the self-test. The file must hold exactly the vectors [`rfc8452_names`] lists, by name and in
/// order, so a truncated file, or one with a line repeated in place of another, fails. A separate
/// function so a test can pass it such a file.
fn aes_gcm_siv_self_test(file: &str) -> asr_core::Result<()> {
    use asr_core::{Error, ErrorKind};
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");

    let vectors = rfc8452_vectors(file)?;
    if !vectors.iter().map(|v| v.name).eq(rfc8452_names()) {
        return Err(fail());
    }
    for v in &vectors {
        let mut buffer = v.plaintext.clone();
        let tag = aead::seal_in_place(&v.key, &v.nonce, &v.aad, &mut buffer)?;
        if buffer != v.ciphertext || tag != v.tag {
            return Err(fail());
        }
        let mut into = vec![0u8; v.plaintext.len()];
        let into_tag = aead::seal_into(&v.key, &v.nonce, &v.aad, &v.plaintext, &mut into)?;
        if into != v.ciphertext || into_tag != v.tag {
            return Err(fail());
        }
        aead::open_in_place(&v.key, &v.nonce, &v.aad, &mut buffer, &tag)?;
        if buffer != v.plaintext {
            return Err(fail());
        }

        // And it must refuse what does not authenticate.
        let mut bad_tag = tag;
        *bad_tag.first_mut().ok_or_else(fail)? ^= 1;
        let mut other_aad = v.aad.clone();
        other_aad.push(0);
        let mut refusals = vec![
            (v.ciphertext.clone(), v.aad.clone(), bad_tag),
            (v.ciphertext.clone(), other_aad, tag),
        ];
        // An empty ciphertext (C.2-1 and C.2-17) has no bit to flip; the two refusals above still
        // cover it.
        let mut bad_ciphertext = v.ciphertext.clone();
        if let Some(byte) = bad_ciphertext.first_mut() {
            *byte ^= 1;
            refusals.push((bad_ciphertext, v.aad.clone(), tag));
        }
        for (mut buffer, aad, tag) in refusals {
            if aead::open_in_place(&v.key, &v.nonce, &aad, &mut buffer, &tag).is_ok() {
                return Err(fail());
            }
        }
    }
    Ok(())
}

/// ML-DSA-87: key generation, a sign and verify round trip, and the NIST ACVP sigVer cases.
fn mldsa87_self_test() -> asr_core::Result<()> {
    use asr_core::{Error, ErrorKind};
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");

    // Key generation: NIST ACVP keyGen, tcId 51 (see `sign.rs` tests for the source).
    let seed: [u8; sign::SEED_LEN] =
        decode_hex("8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8")
            .and_then(|v| v.try_into().ok())
            .ok_or_else(fail)?;
    let key = sign::MlDsa87SigningKey::from_seed(&seed);
    if key.verifying_key().fingerprint().as_slice()
        != decode_hex(
            "5632aa2e66ad82d46ad1cbb9dbcfee6ccc0c00300897e1d13d3764a4abf8a4c9aabef3dcd0754d32f1502c8953b0b39f",
        )
        .ok_or_else(fail)?
    {
        return Err(fail());
    }
    // Sign and verify round trip with that key.
    let sig = key.sign(b"self-test", sign::SignatureContext::SELF_TEST)?;
    key.verifying_key()
        .verify(b"self-test", sign::SignatureContext::SELF_TEST, &sig)?;

    mldsa87_sigver(MLDSA87_SIGVER)
}

/// The ACVP sigVer cases of `file`, against ML-DSA-87: every case gives its expected answer, a
/// good case stops verifying when one message bit or one signature bit changes, and the file holds
/// exactly the [`MLDSA87_SIGVER_CASES`], so a truncated file fails. A separate function so a test
/// can pass it a truncated file.
fn mldsa87_sigver(file: &str) -> asr_core::Result<()> {
    use asr_core::{Error, ErrorKind};
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let (mut good, mut bad) = (0usize, 0usize);
    for line in file.lines().filter(|l| !l.starts_with('#')) {
        let mut f = line.split(';');
        let _tc = f.next().ok_or_else(fail)?;
        let expected = f.next().ok_or_else(fail)? == "1";
        let mut next = || f.next().and_then(decode_hex).ok_or_else(fail);
        let (pk, msg, ctx, sig) = (next()?, next()?, next()?, next()?);
        let pk = sign::MlDsa87VerifyingKey::from_bytes(&pk)?;
        if pk.verify_raw(&msg, &ctx, &sig).is_ok() != expected {
            return Err(fail());
        }
        if expected {
            good += 1;
            let (mut m, mut s) = (msg.clone(), sig.clone());
            *m.first_mut().ok_or_else(fail)? ^= 1;
            *s.get_mut(sign::SIGNATURE_LEN / 2).ok_or_else(fail)? ^= 1;
            if pk.verify_raw(&m, &ctx, &sig).is_ok() || pk.verify_raw(&msg, &ctx, &s).is_ok() {
                return Err(fail());
            }
        } else {
            bad += 1;
        }
    }
    if (good, bad) != MLDSA87_SIGVER_CASES {
        return Err(fail());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_passes_and_marks_the_provider_available() {
        assert!(self_test().is_ok());
        let mut report = CapabilityReport::baseline();
        probe(&mut report);
        assert_eq!(
            report.status(Capability::SoftwareCrypto),
            CapabilityStatus::Available
        );
    }

    #[test]
    fn self_test_is_fast() {
        let start = std::time::Instant::now();
        self_test().unwrap();
        let took = start.elapsed();
        eprintln!("self_test took {took:?}");
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    }

    #[test]
    fn a_truncated_sigver_file_fails_the_ml_dsa_87_self_test() {
        let cases: Vec<&str> = MLDSA87_SIGVER
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(cases.len(), MLDSA87_SIGVER_CASES.0 + MLDSA87_SIGVER_CASES.1);
        assert!(mldsa87_sigver(&cases.join("\n")).is_ok());
        // Dropping any one case, whichever kind, must fail: one case left of a kind is not enough.
        for dropped in 0..cases.len() {
            let short: Vec<&str> = cases
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != dropped)
                .map(|(_, line)| *line)
                .collect();
            assert!(
                mldsa87_sigver(&short.join("\n")).is_err(),
                "the self-test passed without case {dropped}"
            );
        }
        // And a file with no cases at all.
        assert!(mldsa87_sigver("").is_err());
    }

    #[test]
    fn a_truncated_rfc_8452_file_fails_the_aes_gcm_siv_self_test() {
        let vectors: Vec<&str> = RFC8452_AES256GCMSIV
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(vectors.len(), RFC8452_VECTORS);
        assert!(aes_gcm_siv_self_test(&vectors.join("\n")).is_ok());
        for dropped in 0..vectors.len() {
            let short: Vec<&str> = vectors
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != dropped)
                .map(|(_, line)| *line)
                .collect();
            assert!(
                aes_gcm_siv_self_test(&short.join("\n")).is_err(),
                "the self-test passed without vector {dropped}"
            );
        }
        assert!(aes_gcm_siv_self_test("").is_err());
    }

    #[test]
    fn a_rfc_8452_file_with_a_line_repeated_fails_the_aes_gcm_siv_self_test() {
        // Each copy keeps the count at 26 and every vector valid; only the names show the loss.
        let vectors: Vec<&str> = RFC8452_AES256GCMSIV
            .lines()
            .filter(|l| !l.starts_with('#'))
            .collect();
        assert_eq!(vectors.len(), RFC8452_VECTORS);
        for replaced in 0..vectors.len() {
            let copied = if replaced == 0 { 1 } else { replaced - 1 };
            let mut file = vectors.clone();
            file[replaced] = vectors[copied];
            assert!(
                aes_gcm_siv_self_test(&file.join("\n")).is_err(),
                "the self-test passed with vector {copied} in place of vector {replaced}"
            );
        }
        // And the same vectors in another order.
        let mut swapped = vectors.clone();
        swapped.swap(RFC8452_C2, RFC8452_C2 + 1);
        assert!(aes_gcm_siv_self_test(&swapped.join("\n")).is_err());
    }

    #[test]
    fn a_malformed_rfc_8452_line_is_an_error_not_a_panic() {
        let good = RFC8452_AES256GCMSIV
            .lines()
            .find(|l| !l.starts_with('#'))
            .unwrap();
        assert!(rfc8452_vectors(good).is_ok());
        let fields: Vec<&str> = good.split(';').collect();
        // The line cut short after each field, one field too many, a result shorter than its
        // plaintext, a tag that is not 16 bytes, and a bad hex digit.
        let mut bad: Vec<String> = (1..fields.len()).map(|n| fields[..n].join(";")).collect();
        bad.push(format!("{good};00"));
        let head = fields[..3].join(";");
        bad.push(format!("{head};;0102;0f"));
        bad.push(format!("{head};;01;0f00"));
        bad.push(good.replacen(';', ";zz", 1));
        for line in &bad {
            assert!(rfc8452_vectors(line).is_err(), "accepted: {line}");
        }
    }

    #[test]
    fn hex_decoding_is_strict() {
        assert_eq!(decode_hex("00fFa1"), Some(vec![0x00, 0xff, 0xa1]));
        assert_eq!(decode_hex(""), Some(vec![]));
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
    }
}
