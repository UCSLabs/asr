// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A policy and a detached signature file, as one input.

use std::sync::LazyLock;

use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};
use asr_policy::{RuntimeMode, TrustAnchors, load};

/// One trusted SLH-DSA-SHA2-256s key whose seed the fuzzer never sees, and the hex of its
/// fingerprint as a signature file's `key` line gives it.
static ANCHOR: LazyLock<(TrustAnchors, String)> = LazyLock::new(|| {
    let key = SlhDsaSha2_256sSigningKey::from_seed(&[0x5a; SEED_LEN]).verifying_key();
    let fingerprint = key
        .fingerprint()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (std::iter::once(key).collect(), fingerprint)
});

/// Split by the first three bytes (big-endian length of the policy). Three, not two, so the
/// policy part can be longer than `MAX_POLICY_BYTES` (64 KiB) and reach `load`'s own size check.
/// Loading must never panic, and must never accept: nothing the fuzzer writes is signed by the
/// anchor (INV-008).
///
/// Each input is loaded as it is, and again with its `key` line naming the anchor. The seeds'
/// `key` lines name no key (`seeds.rs`), and the fuzzer will not find the anchor's fingerprint by
/// itself, so as they are they stop at the key lookup. Named, a well-formed input reaches SLH-DSA
/// verification, which must refuse it. The fingerprint is put in here, at run time, because a
/// committed seed that holds it is what the repository's secret scan reports.
pub fn check(data: &[u8]) {
    let Some((&[high, middle, low], rest)) = data.split_first_chunk::<3>() else {
        return;
    };
    let len = u32::from_be_bytes([0, high, middle, low]);
    let cut = usize::try_from(len).map_or(rest.len(), |len| len.min(rest.len()));
    let (policy, signature) = rest.split_at(cut);
    let (anchors, fingerprint) = &*ANCHOR;
    refused(policy, signature, anchors);
    if let Some(named) = naming(signature, fingerprint) {
        refused(policy, &named, anchors);
    }
}

fn refused(policy: &[u8], signature: &[u8], anchors: &TrustAnchors) {
    assert!(load(policy, Some(signature), anchors, RuntimeMode::Production).is_err());
    assert!(load(policy, Some(signature), anchors, RuntimeMode::Development).is_err());
}

/// The signature file with the value of its first `key = "..."` replaced by `fingerprint`, or
/// `None` if it has none.
fn naming(signature: &[u8], fingerprint: &str) -> Option<Vec<u8>> {
    const FIELD: &[u8] = b"key = \"";
    let start = signature
        .windows(FIELD.len())
        .position(|window| window == FIELD)?
        + FIELD.len();
    let end = start + signature.get(start..)?.iter().position(|&b| b == b'"')?;
    let mut named = Vec::with_capacity(signature.len() + fingerprint.len());
    named.extend_from_slice(signature.get(..start)?);
    named.extend_from_slice(fingerprint.as_bytes());
    named.extend_from_slice(signature.get(end..)?);
    Some(named)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naming_replaces_only_the_key_value() {
        let file = b"format = 4\nkey = \"0000\"\nsignature = \"ab\"\n";
        assert_eq!(
            naming(file, "f00d").as_deref(),
            Some(&b"format = 4\nkey = \"f00d\"\nsignature = \"ab\"\n"[..])
        );
        assert_eq!(naming(b"format = 4\n", "f00d"), None);
        assert_eq!(naming(b"key = \"unclosed", "f00d"), None);
    }

    /// A signature file that the code of format 3 wrote, over a context with the earlier label. The
    /// policy before it is not the one it signed: the format is refused before the signature is checked.
    #[test]
    fn a_signature_of_format_3_is_refused() {
        let seed = include_bytes!("../corpus/policy_signature/format3-signed-example-client");
        let (&[high, middle, low], rest) = seed.split_first_chunk::<3>().expect("framed");
        let len = usize::try_from(u32::from_be_bytes([0, high, middle, low])).expect("usize");
        let (policy, signature) = rest.split_at(len);
        assert!(signature.windows(11).any(|w| w == b"format = 3\n"));
        let e = load(policy, Some(signature), &ANCHOR.0, RuntimeMode::Production)
            .expect_err("an earlier format");
        assert_eq!(e.context(), "unsupported signature file format");
    }

    /// A committed seed stops at the key lookup as it is; named for the anchor, it gets past it
    /// and SLH-DSA verification refuses it. That is what the second load puts in front of the
    /// fuzzer.
    #[test]
    fn a_named_seed_reaches_verification() {
        let seed = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("corpus/policy_signature/signed-example-client"),
        )
        .expect("read the seed");
        let (&[high, middle, low], rest) = seed.split_first_chunk::<3>().expect("framed");
        let len = usize::try_from(u32::from_be_bytes([0, high, middle, low])).expect("usize");
        let (policy, signature) = rest.split_at(len);
        let (anchors, fingerprint) = &*ANCHOR;
        let as_is = load(policy, Some(signature), anchors, RuntimeMode::Production)
            .expect_err("names no key");
        assert_eq!(as_is.context(), "signer is not a trust anchor");
        let named = naming(signature, fingerprint).expect("a key line");
        let e = load(policy, Some(&named), anchors, RuntimeMode::Production)
            .expect_err("not signed by the anchor");
        assert_eq!(e.context(), "slh-dsa-sha2-256s signature");
    }
}
