// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A wrapped key and its associated data, as one input, against one ML-KEM-1024 key
//! (`asr_crypto::kem`); and the same bytes as an encapsulation key.

use std::sync::LazyLock;

use asr_core::ErrorKind;
use asr_crypto::kem::{
    ENCAPSULATION_KEY_LEN, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey, SEED_LEN,
    WRAP_OVERHEAD, WrapContext, unwrap_into, unwrapped_len,
};

/// The seed of the one key this target uses. A test value: nothing else uses it, and the
/// `wrapped` seed in `corpus/kem_unwrap/` is a key wrapped for it.
pub const SEED: [u8; SEED_LEN] = [0x4c; SEED_LEN];

/// The context the target unwraps for, and its seeds were wrapped for.
pub const CONTEXT: &[u8] = b"asr-fuzz/kem-unwrap/v1";

static KEY: LazyLock<MlKem1024DecapsulationKey> =
    LazyLock::new(|| MlKem1024DecapsulationKey::from_seed(&SEED));

/// Split by the first two bytes (big-endian length of the associated data); the rest is the
/// wrapped key.
///
/// - Unwrapping never panics. It succeeds only when [`unwrapped_len`] gives the output's length,
///   and on any error the output is all zero.
/// - [`unwrapped_len`] refuses exactly the inputs of the wrong length or header, read a second way
///   here: [`has_the_shape`].
/// - The bytes as an encapsulation key: decoding never panics, and a key that decodes encodes back
///   to the same bytes (the FIPS 203 modulus check leaves only one encoding of each key).
pub fn check(data: &[u8]) {
    let Ok(context) = WrapContext::new(CONTEXT) else {
        return;
    };
    let Some((&[high, low], rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let cut = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (aad, wrapped) = rest.split_at(cut);

    let shape = has_the_shape(wrapped);
    let len = unwrapped_len(wrapped);
    assert_eq!(len.is_ok(), shape, "unwrapped_len and the shape disagree");
    // An output of the length the input claims, or of 32 bytes when it claims none.
    let mut out = vec![0xa5u8; *len.as_ref().unwrap_or(&32)];
    match unwrap_into(&KEY, context, aad, wrapped, &mut out) {
        Ok(()) => assert!(shape, "unwrapped a wrapped key of the wrong shape"),
        Err(e) => {
            assert!(
                out.iter().all(|&b| b == 0),
                "output not wiped: {:?}",
                e.kind()
            );
            if shape {
                assert_eq!(e.kind(), ErrorKind::IntegrityFailure);
            }
        }
    }

    if wrapped.len() == ENCAPSULATION_KEY_LEN
        && let Ok(ek) = MlKem1024EncapsulationKey::from_bytes(wrapped)
    {
        assert_eq!(
            ek.to_bytes(),
            wrapped,
            "an encapsulation key that does not round trip"
        );
    }
}

/// A key wrapped by the code of version 1, for this target's key, is refused for its version; called
/// version 2, it does not open either, as its key came from the earlier label.
#[cfg(test)]
#[test]
fn a_key_wrapped_under_the_earlier_label_is_refused() {
    let seed = include_bytes!("../corpus/kem_unwrap/wrapped-v1");
    let (&[high, low], rest) = seed.split_first_chunk::<2>().expect("framed");
    let (aad, wrapped) = rest.split_at(usize::from(u16::from_be_bytes([high, low])));
    let mut wrapped = wrapped.to_vec();
    let context = WrapContext::new(CONTEXT).expect("a context");
    let open = |wrapped: &[u8]| {
        let mut out = vec![0; wrapped.len() - WRAP_OVERHEAD];
        let refused = unwrap_into(&KEY, context, aad, wrapped, &mut out);
        refused.expect_err("opened").kind()
    };
    assert_eq!(wrapped[..5], *b"ASRW\x01");
    assert_eq!(open(&wrapped), ErrorKind::UnsupportedFormat);
    wrapped[4] = 2;
    assert!(has_the_shape(&wrapped));
    assert_eq!(open(&wrapped), ErrorKind::IntegrityFailure);
}

/// Whether `wrapped` has the shape of a wrapped key, read independently of `asr-crypto`: the
/// 11-byte version 2 header for ML-KEM-1024 (0x0401), HKDF-SHA-384 (0x0103) and AES-256-GCM-SIV
/// (0x0002), then a ciphertext and a tag, then 16 to 1024 bytes.
pub fn has_the_shape(wrapped: &[u8]) -> bool {
    const HEADER: [u8; 11] = *b"ASRW\x02\x04\x01\x01\x03\x00\x02";
    let body = wrapped.len().saturating_sub(WRAP_OVERHEAD);
    wrapped.starts_with(&HEADER) && wrapped.len() >= WRAP_OVERHEAD && (16..=1024).contains(&body)
}
