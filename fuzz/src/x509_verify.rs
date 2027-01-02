// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A DER body and a signature, as one input, against a certificate key (`asr_crypto::x509`).

use std::sync::LazyLock;

use asr_core::ErrorKind;
use asr_crypto::sign::SIGNATURE_LEN;
use asr_crypto::x509::X509SigningKey;

/// The seed of the one key this target uses. A test value: nothing else uses it, and the
/// `signed` seed in `corpus/x509_verify/` is a signature by this key.
pub const SEED: [u8; 32] = [0x5a; 32];

// As in `jose_verify`: `from_seed` cannot fail here, and `check` asserts that it did not.
static KEY: LazyLock<Option<X509SigningKey>> =
    LazyLock::new(|| X509SigningKey::from_seed(&SEED).ok());

/// Split as `jose_verify` splits its input: two bytes of length, the body, then the signature.
///
/// Verifying never panics and accepts only one whole DER SEQUENCE, which is what keeps a
/// certificate key from signing a token or a handshake. [`has_the_form`] reads the form a second
/// way. Signing refuses exactly what does not have it, and is tried on the rest only when the
/// signature part is empty, because it is slow.
pub fn check(data: &[u8]) {
    assert!(KEY.is_some(), "a certificate key from a fixed seed");
    let Some(key) = KEY.as_ref() else {
        return;
    };
    let Some((&[high, low], rest)) = data.split_first_chunk::<2>() else {
        return;
    };
    let cut = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (body, signature) = rest.split_at(cut);
    let form = has_the_form(body);
    let pk = key.verifying_key();

    if pk.verify(body, signature).is_ok() {
        assert!(form, "verified a body not of the form");
    }
    if !form {
        let refused = key.sign(body).map(|_| ()).map_err(|e| e.kind());
        assert_eq!(refused, Err(ErrorKind::InvalidArgument), "signed {body:?}");
    } else if signature.is_empty() {
        let signed = key.sign(body);
        assert!(signed.is_ok(), "refused a body of the form");
        if let Ok(own) = signed {
            assert_eq!(own.len(), SIGNATURE_LEN);
            assert!(pk.verify(body, &own).is_ok(), "own signature refused");
        }
    }
}

/// Whether `body` is one whole DER SEQUENCE of 128 to 65,535 content bytes, read independently of
/// `asr-crypto`: the header that such a content has in DER, made here and compared.
pub fn has_the_form(body: &[u8]) -> bool {
    [3_usize, 4].into_iter().any(|header| {
        let Some(content) = body.len().checked_sub(header) else {
            return false;
        };
        let expected = match (header, content) {
            (3, 128..=255) => vec![
                0x30,
                0x81,
                content.to_be_bytes().last().copied().unwrap_or(0),
            ],
            (4, 256..=65_535) => {
                let mut out = vec![0x30, 0x82];
                out.extend(content.to_be_bytes().iter().rev().take(2).rev());
                out
            }
            _ => return false,
        };
        body.starts_with(&expected)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_reading_agrees_with_the_cases_asr_crypto_tests() {
        let body = |head: &[u8], content: usize| {
            let mut out = head.to_vec();
            out.resize(head.len() + content, 0);
            out
        };
        for good in [
            body(&[0x30, 0x81, 0x80], 128),
            body(&[0x30, 0x81, 0xff], 255),
            body(&[0x30, 0x82, 0x01, 0x00], 256),
            body(&[0x30, 0x82, 0xff, 0xff], 65_535),
        ] {
            assert!(has_the_form(&good), "{}", good.len());
        }
        for bad in [
            Vec::new(),
            body(&[0x30, 0x7f], 127),
            body(&[0x30, 0x81, 0x7f], 127),
            body(&[0x30, 0x81, 0x80], 127),
            body(&[0x30, 0x81, 0x80], 129),
            body(&[0x31, 0x81, 0x80], 128),
            body(&[0x30, 0x82, 0x00, 0xc8], 200),
            body(&[0x30, 0x80], 200),
            b"eyJhbGciOiJNTC1EU0EtODcifQ.e30".to_vec(),
        ] {
            assert!(!has_the_form(&bad), "{}", bad.len());
        }
    }
}
