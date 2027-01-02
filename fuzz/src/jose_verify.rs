// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A JWS Signing Input and a signature, as one input, against a JOSE key (`asr_crypto::jose`).

use std::sync::LazyLock;

use asr_core::ErrorKind;
use asr_crypto::jose::JoseSigningKey;
use asr_crypto::sign::SIGNATURE_LEN;

/// The seed of the one key this target uses. A test value: nothing else uses it, and the
/// `signed` seed in `corpus/jose_verify/` is a signature by this key.
pub const SEED: [u8; 32] = [0x4a; 32];

// `from_seed` fails only if HKDF-SHA-384 does, which it cannot for a 32-byte output; `check`
// asserts that it did not.
static KEY: LazyLock<Option<JoseSigningKey>> =
    LazyLock::new(|| JoseSigningKey::from_seed(&SEED).ok());

/// Split by the first two bytes (big-endian length of the signing input); the rest is the
/// signature.
///
/// - Verifying never panics, and accepts only input of the form of a JWS Signing Input. That is
///   the property the JOSE path's separation from COSE and X.509 rests on. [`has_the_form`] reads
///   the form a second way, byte by byte, so a mistake in `asr-crypto`'s own check does not repeat
///   here.
/// - Signing refuses, as an invalid argument, exactly the input not of the form; that refusal is
///   checked on every input.
/// - When the signature part is empty, signing an input of the form succeeds and its signature
///   verifies. A signature costs milliseconds, so the check signs only then, and the fuzzer
///   reaches the costly path only when it chooses to.
pub fn check(data: &[u8]) {
    assert!(KEY.is_some(), "a JOSE key from a fixed seed");
    let Some(key) = KEY.as_ref() else {
        return;
    };
    let Some((&[high, low], rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let cut = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (input, signature) = rest.split_at(cut);
    let form = has_the_form(input);
    let pk = key.verifying_key();

    if pk.verify(input, signature).is_ok() {
        assert!(form, "verified an input not of the form");
    }
    if !form {
        let refused = key.sign(input).map(|_| ()).map_err(|e| e.kind());
        assert_eq!(refused, Err(ErrorKind::InvalidArgument), "signed {input:?}");
    } else if signature.is_empty() {
        let signed = key.sign(input);
        assert!(signed.is_ok(), "refused an input of the form");
        if let Ok(own) = signed {
            assert_eq!(own.len(), SIGNATURE_LEN);
            assert!(pk.verify(input, &own).is_ok(), "own signature refused");
        }
    }
}

/// Whether `input` has the form of a compact JWS Signing Input, read independently of
/// `asr-crypto`: one dot; before it at least one character and after it any number, all from
/// `A`-`Z`, `a`-`z`, `0`-`9`, `-` and `_`; and neither part of a length of 4n + 1, which no
/// base64url encoding has.
pub fn has_the_form(input: &[u8]) -> bool {
    let mut dot = None;
    for (at, &byte) in input.iter().enumerate() {
        match byte {
            b'.' if dot.is_none() => dot = Some(at),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => {}
            _ => return false,
        }
    }
    let Some(header) = dot else {
        return false;
    };
    let payload = input.len().saturating_sub(header + 1);
    header > 0 && header % 4 != 1 && payload % 4 != 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_reading_agrees_with_the_cases_asr_crypto_tests() {
        for good in [
            &b"eyJhbGciOiJNTC1EU0EtODcifQ.e30"[..],
            b"eyJhbGciOiJNTC1EU0EtODcifQ.",
            b"a-_b.c-_d",
            b"abc.de",
            b"ab.abc",
            b"AAAA.AAAA",
        ] {
            assert!(has_the_form(good), "{good:?}");
        }
        for bad in [
            &b""[..],
            b".",
            b".e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ",
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e30.c2ln",
            b"eyJhbGciOiJNTC1EU0EtODcifQ..e30",
            b"eyJhbGciOiJNTC1EU0EtODcifQ==.e30",
            b"eyJhbGciOiJNTC1EU0E+ODcifQ.e30",
            b"eyJhb.e30",
            b"abc.defgh",
            b"\x30\x82\x01\x0a\x02\x01.\x01",
            b"\x84\x6aSignature1.\x40",
        ] {
            assert!(!has_the_form(bad), "{bad:?}");
        }
    }
}
