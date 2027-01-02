// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A wrapped key and its associated data, as one input, against one symmetric wrapping key
//! (`asr_crypto::key_wrap`).

use asr_core::ErrorKind;
use asr_crypto::key_wrap::{OVERHEAD, WRAPPING_KEY_LEN, WrapContext, unwrap_into, unwrapped_len};

/// The one wrapping key this target uses. A test value: nothing else uses it, and the `wrapped`
/// seed in `corpus/key_unwrap/` is sealed under it.
pub const WRAPPING_KEY: [u8; WRAPPING_KEY_LEN] = [0x4d; WRAPPING_KEY_LEN];

/// The context the target unwraps for, and its seeds were wrapped for.
pub const CONTEXT: &[u8] = b"asr-fuzz/key-unwrap/v1";

/// Split by the first two bytes (big-endian length of the associated data); the rest is the
/// wrapped key.
///
/// - Unwrapping never panics. It succeeds only when [`unwrapped_len`] gives the output's length,
///   and on any error the output is all zero.
/// - [`unwrapped_len`] refuses exactly the inputs of the wrong length or header, read a second way
///   here: [`has_the_shape`].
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
    let mut out = vec![0xa5u8; *len.as_ref().unwrap_or(&32)];
    match unwrap_into(&WRAPPING_KEY, context, aad, wrapped, &mut out) {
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
}

/// Whether `wrapped` has the shape of a wrapped key, read independently of `asr-crypto`: the
/// 9-byte version 2 header for HKDF-SHA-384 (0x0103) and AES-256-GCM-SIV (0x0002), then a 32-byte
/// salt and a 16-byte tag, then 16 to 8192 bytes.
fn has_the_shape(wrapped: &[u8]) -> bool {
    let body = wrapped.len().saturating_sub(9 + 32 + 16);
    assert_eq!(OVERHEAD, 9 + 32 + 16);
    wrapped.starts_with(b"ASRK\x02\x01\x03\x00\x02") && (16..=8192).contains(&body)
}
