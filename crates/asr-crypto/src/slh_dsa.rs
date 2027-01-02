// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! SLH-DSA-SHA2-256s (FIPS 205) signatures, for keys that are roots: keys with no expiry, or that
//! sign or certify other keys. ASR's policy keys are roots, so policies
//! are signed with this and nothing else. Compiled with the `slh-dsa` feature only.
//!
//! - **Hash-based.** Its security rests on SHA-256 and SHA-512 alone, so a break of the lattice
//!   problems under ML-DSA does not reach a key of this kind. NIST security category 5.
//! - **Non-exportable signing keys.** [`SlhDsaSha2_256sSigningKey`] has no method that returns its
//!   seeds, no `Clone`, and a `Debug` that prints only the public key's fingerprint (INV-003). A
//!   key is built from a [`SEED_LEN`]-byte seed that the caller keeps in protected storage.
//! - **Purpose-bound signatures.** Every signature carries a FIPS 205 context string, from the
//!   same [`SignatureContext`] constants as ML-DSA-87, so a signature made for one purpose never
//!   verifies for another.
//! - **Hedged signing.** Each signature takes fresh OS randomness as FIPS 205's `opt_rand`, so it
//!   does not depend on a perfect RNG, and signing the same policy again takes a new path through
//!   the hypertree: an attacker cannot get a second signature under the same one-time keys by
//!   asking for it, which the fault attack below needs.
//! - **Verified before it is returned, which is not a fault defence.** Each signature is checked
//!   with the key's own public key, about 0.3 ms, and one that fails is dropped with an error.
//!   That catches a fault in the top layer, a corrupted signature and a bug. It does not catch a
//!   fault in a lower layer: `slh-dsa`, as FIPS 205 does, derives each layer's root from the
//!   signature below it, so that signature is consistent with itself and verifies, while an upper
//!   layer's one-time key has signed a wrong root. With a second signature under that key, an
//!   attacker can forge (the grafting-tree attack on SPHINCS+). What stands against it is how the
//!   key is used: offline and rarely (`docs/known-limitations.md`).
//! - **One parameter set.** The SHA-2 variant at category 5, "small" (fewer, larger trees: a
//!   smaller signature, slower signing). Any other length of key or signature is refused.
//! - **Slow to sign, fast to verify.** About 15 ms to build a key from its seed, 0.25 s to sign
//!   and 0.3 ms to verify (our measurements of `slh-dsa` 0.2.0). Policies are signed offline and
//!   verified at start-up, so that is the right way round.

use asr_core::{Error, ErrorKind, Result};
use slh_dsa::{Sha2_256s, Signature, SigningKey, VerifyingKey};

use crate::hash::{SHA384_LEN, sha384};
use crate::sign::SignatureContext;

/// FIPS 205's `n` for this parameter set: the length of each seed, and of `opt_rand`.
pub const N: usize = 32;
/// Length of a seed: SK.seed, SK.prf and PK.seed, in that order, the three `n`-byte values FIPS 205
/// key generation draws (Algorithm 21) and builds a key from (Algorithm 18).
pub const SEED_LEN: usize = 3 * N;
/// Length of an encoded public key: PK.seed then PK.root.
pub const PUBLIC_KEY_LEN: usize = 2 * N;
/// Length of an encoded signature.
pub const SIGNATURE_LEN: usize = 29_792;

/// An SLH-DSA-SHA2-256s signing key. Its SK.seed and SK.prf are zeroised on drop by the
/// primitive (its `zeroize` feature).
pub struct SlhDsaSha2_256sSigningKey {
    inner: Box<SigningKey<Sha2_256s>>,
}

impl core::fmt::Debug for SlhDsaSha2_256sSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let fp = self.verifying_key().fingerprint();
        let short: [u8; 8] = core::array::from_fn(|i| fp.get(i).copied().unwrap_or(0));
        write!(f, "SlhDsaSha2_256sSigningKey {{ public-key-sha384: ")?;
        for b in short {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl SlhDsaSha2_256sSigningKey {
    /// The key for this seed: SK.seed, SK.prf and PK.seed, [`N`] bytes each (FIPS 205
    /// `slh_keygen_internal`, Algorithm 18, which computes PK.root). The caller keeps the seed in a
    /// secret buffer and zeroises its own copy. Takes about 15 ms.
    ///
    /// PK.root is never stored: it is computed from the seed each time, so a stored key cannot
    /// carry a root that disagrees with its seeds.
    ///
    /// # What stays in memory (checked against `slh-dsa` 0.2.0)
    ///
    /// - `slh_dsa::SigningKey` holds SK.seed, SK.prf and the public key inline; ASR boxes it, so
    ///   they sit in one ordinary heap allocation, which is not locked and can be swapped or
    ///   dumped. Its `Drop` (the `zeroize` feature) wipes SK.seed and SK.prf.
    /// - The crate marks `slh_keygen_internal` as published for known-answer tests and hides it
    ///   from its documentation. ASR uses it because it keeps seeds, as it does for ML-DSA, and
    ///   pins the crate's version exactly; the NIST keyGen vectors test this call.
    /// - Not wiped, and not reachable from safe Rust: stack copies. The crate copies each seed
    ///   into a fixed-size array before it builds the key, builds the hypertree's nodes in locals,
    ///   and returns the key by value into ASR's box. Those frames are left as they were.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        // Both cuts are at constant offsets inside a 96-byte array, so neither can fail.
        let (sk_seed, rest) = seed.split_at(N);
        let (sk_prf, pk_seed) = rest.split_at(N);
        Self {
            inner: Box::new(SigningKey::<Sha2_256s>::slh_keygen_internal(
                sk_seed, sk_prf, pk_seed,
            )),
        }
    }

    /// The public key.
    #[must_use]
    pub fn verifying_key(&self) -> SlhDsaSha2_256sVerifyingKey {
        let signing: &SigningKey<Sha2_256s> = &self.inner;
        let inner: &VerifyingKey<Sha2_256s> = signing.as_ref();
        SlhDsaSha2_256sVerifyingKey {
            inner: inner.clone(),
        }
    }

    /// Sign `message` for `context`, hedged with [`N`] bytes of OS randomness. Takes about 0.25 s.
    ///
    /// The signature is built on the stack (29,792 bytes, and as much again while it is encoded),
    /// so call this on a thread with a stack of at least 1 MiB; Rust's default for a spawned
    /// thread is 2 MiB.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`] if the OS random source fails; [`ErrorKind::CryptoFailure`] if the
    /// primitive refuses.
    pub fn sign(&self, message: &[u8], context: SignatureContext) -> Result<Vec<u8>> {
        let opt_rand = crate::random::array::<N>()?;
        self.sign_raw(message, context.as_bytes(), Some(&opt_rand))
    }

    /// [`Self::sign`] with the context as plain bytes and the randomness given, or none
    /// (deterministic: FIPS 205 then uses PK.seed). Private to this module: its known-answer tests
    /// give both, which the public API never lets a caller do. Like [`Self::sign`], it verifies the signature
    /// before it returns it.
    fn sign_raw(
        &self,
        message: &[u8],
        context: &[u8],
        opt_rand: Option<&[u8; N]>,
    ) -> Result<Vec<u8>> {
        let failed = || Error::new(ErrorKind::CryptoFailure, "slh-dsa-sha2-256s sign");
        let signature = self
            .inner
            .try_sign_with_context(message, context, opt_rand.map(<[u8; N]>::as_slice))
            .map_err(|_| failed())?;
        let public: &VerifyingKey<Sha2_256s> = self.inner.as_ref().as_ref();
        public
            .try_verify_with_context(message, context, &signature)
            .map_err(|_| failed())?;
        Ok(signature.to_bytes().to_vec())
    }
}

/// An SLH-DSA-SHA2-256s public key.
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaSha2_256sVerifyingKey {
    inner: VerifyingKey<Sha2_256s>,
}

impl core::fmt::Debug for SlhDsaSha2_256sVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhDsaSha2_256sVerifyingKey {{ sha384: ")?;
        for b in self.fingerprint().iter().take(8) {
            write!(f, "{b:02x}")?;
        }
        f.write_str("… }")
    }
}

impl SlhDsaSha2_256sVerifyingKey {
    /// Decode a public key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not exactly [`PUBLIC_KEY_LEN`] bytes. That includes
    /// an ML-DSA-87 key (2592 bytes) and an SLH-DSA key of a category 1 or 3 parameter set (32 or
    /// 48 bytes).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let inner = VerifyingKey::<Sha2_256s>::try_from(bytes).map_err(|_| {
            Error::new(
                ErrorKind::InvalidArgument,
                "slh-dsa-sha2-256s public key length",
            )
        })?;
        Ok(Self { inner })
    }

    /// The encoded public key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.inner.to_bytes().to_vec()
    }

    /// SHA-384 of the encoded public key: how a policy signature names its signer.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; SHA384_LEN] {
        sha384(&self.to_bytes())
    }

    /// Verify `signature` over `message` for `context`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::SignatureInvalid`] if it does not verify, is not [`SIGNATURE_LEN`] bytes, or
    /// was made for another context.
    pub fn verify(
        &self,
        message: &[u8],
        context: SignatureContext,
        signature: &[u8],
    ) -> Result<()> {
        self.verify_raw(message, context.as_bytes(), signature)
    }

    /// [`Self::verify`] with the context as plain bytes. Crate-private: it takes contexts that are
    /// not `'static` (known-answer vectors), which the public API never does.
    pub(crate) fn verify_raw(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let invalid = || Error::new(ErrorKind::SignatureInvalid, "slh-dsa-sha2-256s signature");
        let signature = Signature::<Sha2_256s>::try_from(signature).map_err(|_| invalid())?;
        self.inner
            .try_verify_with_context(message, context, &signature)
            .map_err(|_| invalid())
    }
}

/// The known answer the signer checks before it signs ([`signing_self_test`]): NIST ACVP sigGen,
/// test group 59 (hedged, external interface, pure), tcId 513, the shortest message of the group
/// and the longest context (255 bytes). It is the line of `vectors/slhdsa_sha2_256s_siggen.txt`
/// for that test, in that file's format (`tgId;tcId;private key;message;context;randomness;SHA-384
/// of the signature`; the private key is SK.seed, SK.prf, PK.seed and PK.root), and a test checks
/// that the two are the same line. That file is read by tests only, so the line is kept here too.
const SIGGEN_TC_513: &str = concat!(
    "59;513;",
    "161cc1dfacd21e089cc5b05513549a6a5a82ed88e008ce99290c14d71f02f4dc",
    "d7496042b817662e2c35608841bb160f84aba8dc0bd615ae1eef654f69a9cfa9",
    "4edc364de93a7c9a498ddb05c89c4e725fbfbad9406435ab040b1943b836f1b2",
    "49592c274695b2fdc30886e179bf1e21f3721d08bbef8f56f8a4494891441b44",
    ";cb;",
    "d49452a7fb622396e8775b94aad2fb03ce770416c63daf055aff951fbae97783",
    "4194b673e7174a8c5a481d14ce9d3fed2af7c94fd77c758b0739bf46ee7edf06",
    "8b2932eac025fb98c7dc933bc8b73f1945849e9aef02ad737e7799e2b01169ed",
    "84e5cb0db78572c891b95284f0f302a01b6f58586c64ec5637e96f33ee8c5119",
    "61832fcb585a899edc0bfedb59e45dedaa886e012bca71b4b1236840234fd48f",
    "94ac694de1ad298a718322de189d7a9f299282c21ce6c5cad1117881e5fa21ff",
    "e91779d48486802d4b8be8f09543c629a44d3a454ebda60d80edd462da741559",
    "74b721dfc71eed64d7d180c3f445b8a67452f5fb5396b60bf640f271eb58ff",
    ";",
    "b3b20333fb2400ff27ade9e377e349d2874482df64c8433f570a3ce0d8533be1",
    ";",
    "f5562ffd8759263385ec932f42f81b0692596918a5cd41f3fcd2f1c65b9ce35c",
    "d1a124bfcbd5991f631d998589eea7e5",
);

/// One sigGen known answer, in hex as the vector file has it.
pub(crate) struct SigGenCase<'a> {
    pub(crate) private_key: &'a str,
    pub(crate) message: &'a str,
    pub(crate) context: &'a str,
    /// Empty for a deterministic case.
    pub(crate) randomness: &'a str,
    pub(crate) signature_sha384: &'a str,
}

impl<'a> SigGenCase<'a> {
    /// One line of a sigGen vector file: its test group, test id and case. `None` if the line
    /// does not have the file's seven fields, or a number does not parse.
    pub(crate) fn parse(line: &'a str) -> Option<(u32, u32, Self)> {
        let mut fields = line.split(';');
        let mut next = || fields.next();
        let (tg, tc) = (next()?.parse().ok()?, next()?.parse().ok()?);
        let case = SigGenCase {
            private_key: next()?,
            message: next()?,
            context: next()?,
            randomness: next()?,
            signature_sha384: next()?,
        };
        next().is_none().then_some((tg, tc, case))
    }

    /// Build the key from the first three quarters of the private key (SK.seed, SK.prf, PK.seed),
    /// check that the public key it computes is the second half (PK.seed, PK.root), sign, and
    /// compare the SHA-384 of the whole signature with the one NIST's signature has. The signature must then verify, and stop
    /// verifying when one of its bits changes. Takes about 0.25 s.
    pub(crate) fn check(&self) -> Result<()> {
        let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
        let hex = |s: &str| crate::decode_hex(s).ok_or_else(fail);
        let private_key = hex(self.private_key)?;
        if private_key.len() != SEED_LEN + N {
            return Err(fail());
        }
        let seed: &[u8; SEED_LEN] = private_key
            .get(..SEED_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(fail)?;
        let public = private_key.get(2 * N..).ok_or_else(fail)?;
        let key = SlhDsaSha2_256sSigningKey::from_seed(seed);
        if key.verifying_key().to_bytes() != public {
            return Err(fail());
        }
        let randomness = hex(self.randomness)?;
        let opt_rand: Option<&[u8; N]> = if randomness.is_empty() {
            None
        } else {
            Some(randomness.as_slice().try_into().map_err(|_| fail())?)
        };
        let (message, context) = (hex(self.message)?, hex(self.context)?);
        let mut signature = key.sign_raw(&message, &context, opt_rand)?;
        if signature.len() != SIGNATURE_LEN
            || sha384(&signature).as_slice() != hex(self.signature_sha384)?
        {
            return Err(fail());
        }
        let pk = key.verifying_key();
        pk.verify_raw(&message, &context, &signature)?;
        *signature.get_mut(SIGNATURE_LEN / 2).ok_or_else(fail)? ^= 1;
        if pk.verify_raw(&message, &context, &signature).is_ok() {
            return Err(fail());
        }
        Ok(())
    }
}

/// The signer's own check, which `asr-policy keygen` and `sign` run before they use a key: one
/// NIST ACVP sigGen known answer (hedged, the path [`SlhDsaSha2_256sSigningKey::sign`] takes),
/// compared whole. It is not part of the start-up self-test ([`crate::self_test`]), because a
/// product only verifies policies and the check takes about 0.25 s.
///
/// # Errors
///
/// [`ErrorKind::CryptoFailure`] if the answer differs: do not sign with this build.
pub fn signing_self_test() -> Result<()> {
    match SigGenCase::parse(SIGGEN_TC_513) {
        Some((59, 513, case)) => case.check(),
        _ => Err(Error::new(ErrorKind::CryptoFailure, "self-test")),
    }
}

/// The start-up part: key generation and verification against NIST ACVP known answers. Run by
/// [`crate::self_test`] whenever this module is compiled in.
pub(crate) fn self_test() -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let hex = |s: &str| crate::decode_hex(s).ok_or_else(fail);
    // Key generation: NIST ACVP keyGen, test group 9, tcId 81 (SK.seed, SK.prf, PK.seed, and the
    // whole public key it gives). The same line is in `vectors/slhdsa_sha2_256s_keygen.txt`.
    let seed: [u8; SEED_LEN] = hex(concat!(
        "d4466e3880072adab7912c3f611586dfab5a1eb795ac29346dbb3ebc78a99886",
        "c5353a37929df10759c1563b51f6b220d9181f9fd048247038059561ec0b2c79",
        "350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e2",
    ))?
    .try_into()
    .map_err(|_| fail())?;
    let public = hex(concat!(
        "350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e2",
        "9306f92e3d8649facaab44b854c963e587cd93b9b7f146b678f3b1f0e74c9fdd",
    ))?;
    if SlhDsaSha2_256sSigningKey::from_seed(&seed)
        .verifying_key()
        .to_bytes()
        != public
    {
        return Err(fail());
    }
    sigver(crate::SLHDSA_SIGVER, crate::SLHDSA_SIGVER_CASES)
}

/// The ACVP sigVer cases of `file`: every case gives its expected answer, a good case stops
/// verifying when one message bit or one signature bit changes, and the file holds exactly
/// `cases` (must verify, must fail), so a truncated file fails. A separate function so a test can
/// pass it a truncated file.
pub(crate) fn sigver(file: &str, cases: (usize, usize)) -> Result<()> {
    let fail = || Error::new(ErrorKind::CryptoFailure, "self-test");
    let (mut good, mut bad) = (0usize, 0usize);
    for line in file.lines().filter(|l| !l.starts_with('#')) {
        let mut f = line.split(';');
        let _tc = f.next().ok_or_else(fail)?;
        let expected = match f.next().ok_or_else(fail)? {
            "1" => true,
            "0" => false,
            _ => return Err(fail()),
        };
        let mut next = || f.next().and_then(crate::decode_hex).ok_or_else(fail);
        let (pk, msg, ctx, sig) = (next()?, next()?, next()?, next()?);
        let pk = SlhDsaSha2_256sVerifyingKey::from_bytes(&pk)?;
        if pk.verify_raw(&msg, &ctx, &sig).is_ok() != expected {
            return Err(fail());
        }
        if expected {
            good += 1;
            let (mut m, mut s) = (msg.clone(), sig.clone());
            *m.first_mut().ok_or_else(fail)? ^= 1;
            *s.get_mut(SIGNATURE_LEN / 2).ok_or_else(fail)? ^= 1;
            if pk.verify_raw(&m, &ctx, &sig).is_ok() || pk.verify_raw(&msg, &ctx, &s).is_ok() {
                return Err(fail());
            }
        } else {
            bad += 1;
        }
    }
    if (good, bad) != cases {
        return Err(fail());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEYGEN: &str = include_str!("vectors/slhdsa_sha2_256s_keygen.txt");
    const SIGGEN: &str = include_str!("vectors/slhdsa_sha2_256s_siggen.txt");
    const SIGVER_REST: &str = include_str!("vectors/slhdsa_sha2_256s_sigver_rest.txt");

    const ACVP_COMMIT: &str = "c719d09ba78c58c8a2083f0967c23fafb2e088bc";

    fn hex(s: &str) -> Vec<u8> {
        crate::decode_hex(s).unwrap()
    }

    fn data(file: &str) -> impl Iterator<Item = &str> {
        file.lines().filter(|l| !l.starts_with('#'))
    }

    #[test]
    fn the_vector_files_name_the_nist_files_they_come_from() {
        // The SHA-256 of each NIST file, and of the sigVer internalProjection.json, whose reasons the sigVer files
        // carry (pinned here).
        for (file, hashes) in [
            (
                KEYGEN,
                &[
                    "20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6",
                    "d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092",
                ][..],
            ),
            (
                SIGGEN,
                &[
                    "b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a",
                    "4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf",
                ],
            ),
            (
                crate::SLHDSA_SIGVER,
                &[
                    "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0",
                    "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad",
                    "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe",
                ],
            ),
            (
                SIGVER_REST,
                &[
                    "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0",
                    "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad",
                    "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe",
                ],
            ),
        ] {
            assert!(file.contains(ACVP_COMMIT));
            for hash in hashes {
                assert!(file.contains(hash), "a header lacks {hash}");
            }
        }
    }

    #[test]
    fn acvp_keygen_known_answers() {
        // Every test of group 9: the seeds give the whole public key, and the private key NIST
        // lists is the seeds followed by that public key.
        let mut ids = Vec::new();
        for line in data(KEYGEN) {
            let f: Vec<&str> = line.split(';').collect();
            let [tc, sk_seed, sk_prf, pk_seed, sk, pk] = f.as_slice() else {
                panic!("a keyGen line has {} fields", f.len());
            };
            let seed: [u8; SEED_LEN] = hex(&format!("{sk_seed}{sk_prf}{pk_seed}"))
                .try_into()
                .unwrap();
            let public = SlhDsaSha2_256sSigningKey::from_seed(&seed)
                .verifying_key()
                .to_bytes();
            assert_eq!(public, hex(pk), "tcId {tc}");
            assert_eq!(
                hex(sk),
                [seed.as_slice(), &public[N..]].concat(),
                "tcId {tc}"
            );
            assert_eq!(&public[..N], &hex(pk_seed)[..], "tcId {tc}");
            ids.push(tc.parse::<u32>().unwrap());
        }
        assert_eq!(ids, (81..=90).collect::<Vec<u32>>());
    }

    #[test]
    fn the_start_up_keygen_answer_is_the_file_s_tcid_81() {
        // The self-test writes tcId 81 out in source; it must be the line in the file.
        let line = data(KEYGEN).find(|l| l.starts_with("81;")).unwrap();
        let f: Vec<&str> = line.split(';').collect();
        let source = include_str!("slh_dsa.rs");
        for value in [f[1], f[2], f[3]] {
            assert!(source.contains(value), "the self-test lacks {value}");
        }
        assert!(source.contains(&f[5][N * 2..]));
        assert!(self_test().is_ok());
    }

    fn siggen_cases() -> Vec<(u32, u32, SigGenCase<'static>)> {
        data(SIGGEN)
            .map(|line| SigGenCase::parse(line).expect("a sigGen line"))
            .collect()
    }

    #[test]
    fn acvp_siggen_known_answers_deterministic_and_hedged() {
        // Every test of group 23 (deterministic) and group 59 (hedged, the randomness given):
        // the whole signature, by its SHA-384. Takes a few seconds: each signature is about 0.25 s.
        let cases = siggen_cases();
        let ids: Vec<(u32, u32)> = cases.iter().map(|(tg, tc, _)| (*tg, *tc)).collect();
        let want: Vec<(u32, u32)> = (195..=201)
            .map(|tc| (23, tc))
            .chain((507..=513).map(|tc| (59, tc)))
            .collect();
        assert_eq!(ids, want);
        for (tg, tc, case) in &cases {
            assert_eq!(case.randomness.is_empty(), *tg == 23, "tcId {tc}");
            assert!(case.check().is_ok(), "ACVP sigGen tgId {tg} tcId {tc}");
        }
    }

    #[test]
    fn the_signing_self_test_is_the_file_s_tcid_513() {
        let line = data(SIGGEN).find(|l| l.starts_with("59;513;")).unwrap();
        assert_eq!(line, SIGGEN_TC_513);
        assert!(signing_self_test().is_ok());
        // A line of the wrong shape, or another test's, is refused, not checked.
        assert!(SigGenCase::parse(&format!("{SIGGEN_TC_513};00")).is_none());
        assert!(SigGenCase::parse("59;513;00;00;00;00").is_none());
        assert!(SigGenCase::parse(&SIGGEN_TC_513.replacen("59;", "x;", 1)).is_none());
    }

    #[test]
    fn a_siggen_answer_that_differs_fails() {
        // A wrong expected hash, other randomness, a deterministic run of a hedged case, and a
        // private key whose PK.root is not the one its seeds give: each must fail.
        let (_, _, base) = SigGenCase::parse(SIGGEN_TC_513).unwrap();
        let mut sha = base.signature_sha384.to_owned();
        sha.replace_range(..2, if sha.starts_with("00") { "01" } else { "00" });
        let mut rand = base.randomness.to_owned();
        rand.replace_range(..2, if rand.starts_with("00") { "01" } else { "00" });
        let mut sk = base.private_key.to_owned();
        let last = sk.len() - 2;
        sk.replace_range(last.., if sk.ends_with("00") { "01" } else { "00" });
        for case in [
            SigGenCase {
                signature_sha384: &sha,
                ..base
            },
            SigGenCase {
                randomness: &rand,
                ..base
            },
            SigGenCase {
                randomness: "",
                ..base
            },
            SigGenCase {
                private_key: &sk,
                ..base
            },
        ] {
            assert_eq!(case.check().unwrap_err().kind(), ErrorKind::CryptoFailure);
        }
    }

    #[test]
    fn acvp_sigver_known_answers_the_whole_group() {
        // The start-up file and the rest are, together, every test of group 23: 2 that must
        // verify and 12 that must fail.
        assert!(sigver(crate::SLHDSA_SIGVER, crate::SLHDSA_SIGVER_CASES).is_ok());
        assert!(sigver(SIGVER_REST, (0, 8)).is_ok());
        let mut ids: Vec<u32> = data(crate::SLHDSA_SIGVER)
            .chain(data(SIGVER_REST))
            .map(|l| l.split(';').next().unwrap().parse().unwrap())
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, (309..=322).collect::<Vec<u32>>());
        // Each kind of change NIST makes is refused somewhere: in the message, in R, in the FORS
        // and hypertree parts of the signature, and a signature one byte short or long.
        let reasons: Vec<&str> = data(crate::SLHDSA_SIGVER)
            .chain(data(SIGVER_REST))
            .filter_map(|l| l.rsplit(';').next())
            .collect();
        for reason in [
            "modified message",
            "modified signature - R",
            "modified signature - SIGFORS",
            "modified signature - SIGHT",
            "invalid signature - too small",
            "invalid signature - too large",
        ] {
            assert!(reasons.contains(&reason), "no case for {reason}");
        }
    }

    #[test]
    fn a_truncated_sigver_file_fails_the_self_test() {
        let cases: Vec<&str> = data(crate::SLHDSA_SIGVER).collect();
        let (good, bad) = crate::SLHDSA_SIGVER_CASES;
        assert_eq!(cases.len(), good + bad);
        for dropped in 0..cases.len() {
            let short: Vec<&str> = cases
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != dropped)
                .map(|(_, line)| *line)
                .collect();
            assert!(
                sigver(&short.join("\n"), crate::SLHDSA_SIGVER_CASES).is_err(),
                "the self-test passed without case {dropped}"
            );
        }
        assert!(sigver("", crate::SLHDSA_SIGVER_CASES).is_err());
        // A case whose expected answer is neither 0 nor 1 is an error, not a "must fail".
        let odd = cases[0].replacen(";1;", ";2;", 1);
        assert!(sigver(&odd, (0, 1)).is_err());
    }

    #[test]
    fn sign_verify_and_domain_separation() {
        let key = SlhDsaSha2_256sSigningKey::from_seed(&[1u8; SEED_LEN]);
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
        invalid(pk.verify(
            b"message",
            SignatureContext::TEST,
            &[sig.as_slice(), &[0u8][..]].concat(),
        ));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        invalid(pk.verify(b"message", SignatureContext::TEST, &bad));
        let other = SlhDsaSha2_256sSigningKey::from_seed(&[2u8; SEED_LEN]).verifying_key();
        invalid(other.verify(b"message", SignatureContext::TEST, &sig));
    }

    #[test]
    fn signing_is_hedged() {
        let key = SlhDsaSha2_256sSigningKey::from_seed(&[3u8; SEED_LEN]);
        let a = key.sign(b"m", SignatureContext::TEST).unwrap();
        let b = key.sign(b"m", SignatureContext::TEST).unwrap();
        assert_ne!(
            a, b,
            "two signatures of the same message must differ (hedged signing)"
        );
        // And neither is the deterministic signature.
        let deterministic = key
            .sign_raw(b"m", SignatureContext::TEST.as_bytes(), None)
            .unwrap();
        assert_ne!(a, deterministic);
        assert_ne!(b, deterministic);
    }

    #[test]
    fn each_seed_part_changes_the_key() {
        // SK.seed and PK.seed change the public key. SK.prf does not (it only randomises
        // signing), so it is checked through a deterministic signature instead.
        let base = [4u8; SEED_LEN];
        let pk = SlhDsaSha2_256sSigningKey::from_seed(&base)
            .verifying_key()
            .to_bytes();
        for part in [0, 2] {
            let mut seed = base;
            seed[part * N] ^= 1;
            let other = SlhDsaSha2_256sSigningKey::from_seed(&seed)
                .verifying_key()
                .to_bytes();
            assert_ne!(other, pk, "seed part {part}");
        }
        let mut prf = base;
        prf[N] ^= 1;
        let ctx = SignatureContext::TEST.as_bytes();
        let a = SlhDsaSha2_256sSigningKey::from_seed(&base);
        let b = SlhDsaSha2_256sSigningKey::from_seed(&prf);
        assert_eq!(a.verifying_key(), b.verifying_key());
        assert_ne!(
            a.sign_raw(b"m", ctx, None).unwrap(),
            b.sign_raw(b"m", ctx, None).unwrap()
        );
    }

    #[test]
    fn public_keys_round_trip_and_bad_lengths_are_refused() {
        let pk = SlhDsaSha2_256sSigningKey::from_seed(&[5u8; SEED_LEN]).verifying_key();
        let again = SlhDsaSha2_256sVerifyingKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(pk, again);
        assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN);
        // Other lengths, among them the keys of SLH-DSA categories 1 and 3 and of ML-DSA-87.
        for len in [0, 32, 48, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1, 2592] {
            assert_eq!(
                SlhDsaSha2_256sVerifyingKey::from_bytes(&vec![0u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidArgument,
                "{len}"
            );
        }
    }

    #[test]
    fn an_ml_dsa_87_signature_is_not_an_slh_dsa_one() {
        // The key types share the context constants and nothing else: a 4627-byte ML-DSA-87
        // signature is the wrong length here, whatever it signs.
        let ml = crate::sign::MlDsa87SigningKey::from_seed(&[6u8; 32]);
        let ml_sig = ml.sign(b"m", SignatureContext::POLICY).unwrap();
        let pk = SlhDsaSha2_256sSigningKey::from_seed(&[6u8; SEED_LEN]).verifying_key();
        assert_eq!(
            pk.verify(b"m", SignatureContext::POLICY, &ml_sig)
                .unwrap_err()
                .kind(),
            ErrorKind::SignatureInvalid
        );
    }

    #[test]
    fn debug_shows_no_private_key_material() {
        // Canary: the seed is a recognisable pattern; Debug must not contain it in any form.
        let key = SlhDsaSha2_256sSigningKey::from_seed(&[0xA5; SEED_LEN]);
        let text = format!("{key:?}");
        assert!(text.starts_with("SlhDsaSha2_256sSigningKey { public-key-sha384: "));
        assert!(!text.to_lowercase().contains("a5a5"));
        assert!(!text.contains("165, 165"));
        let public = format!("{:?}", key.verifying_key());
        assert!(public.starts_with("SlhDsaSha2_256sVerifyingKey { sha384: "));
    }
}
