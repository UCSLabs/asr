// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use asr_core::ErrorKind;
use asr_crypto::sign::{MlDsa87SigningKey, SignatureContext};
use asr_crypto::slh_dsa::SlhDsaSha2_256sSigningKey;
use asr_policy::{
    MAX_SIGNATURE_FILE_BYTES, Policy, RuntimeMode, TrustAnchors, encode_signature_file, hex, load,
    sign_policy,
};

use crate::common::{BASE, TestResult, base_with, dev, key, mutate};

fn anchors(keys: &[&SlhDsaSha2_256sSigningKey]) -> TrustAnchors {
    keys.iter().map(|k| k.verifying_key()).collect()
}

fn sign(text: &str, key: &SlhDsaSha2_256sSigningKey) -> TestResult<String> {
    Ok(sign_policy(text.as_bytes(), key)?)
}

fn load_prod(
    text: &str,
    sig: Option<&str>,
    a: &TrustAnchors,
) -> asr_core::Result<asr_policy::VerifiedPolicy> {
    load(
        text.as_bytes(),
        sig.map(str::as_bytes),
        a,
        RuntimeMode::Production,
    )
}

#[test]
fn sign_and_load_round_trip() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    assert!(sig.contains(
        "format = 4
"
    ));
    assert!(sig.contains("algorithm = \"slh-dsa-sha2-256s\""));
    let v = load_prod(BASE, Some(&sig), &anchors(&[&k]))?;
    assert!(v.is_signed());
    assert_eq!(v.signer(), Some(&k.verifying_key().fingerprint()));
    assert_eq!(v.policy().id().as_str(), "example-server");
    assert_eq!(v.runtime_mode(), RuntimeMode::Production);
    Ok(())
}

#[test]
fn an_encoded_anchor_is_the_same_key_and_anything_else_is_refused() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    let mut encoded = TrustAnchors::new();
    encoded.add_encoded(&k.verifying_key().to_bytes())?;
    assert_eq!(encoded.len(), 1);
    assert!(load_prod(BASE, Some(&sig), &encoded)?.is_signed());
    // The same key twice is one anchor.
    encoded.add_encoded(&k.verifying_key().to_bytes())?;
    assert_eq!(encoded.len(), 1);
    // A short, long or ML-DSA-87-sized key is refused, and adds nothing.
    let good = k.verifying_key().to_bytes();
    let mut long = good.clone();
    long.push(0);
    for bad in [&[][..], &good[1..], &long[..], &[0u8; 2592][..]] {
        let e = encoded.add_encoded(bad).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    }
    assert_eq!(encoded.len(), 1);
    Ok(())
}

#[test]
fn production_requires_a_signature() -> TestResult {
    let k = key();
    let e = load_prod(BASE, None, &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn wrong_anchor_is_refused() -> TestResult {
    let (signer, other) = (key(), key());
    let sig = sign(BASE, &signer)?;
    let e = load_prod(BASE, Some(&sig), &anchors(&[&other])).unwrap_err();
    assert_eq!(
        (e.kind(), e.context()),
        (ErrorKind::SignatureInvalid, "signer is not a trust anchor")
    );
    let e = load_prod(BASE, Some(&sig), &TrustAnchors::new()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn a_signature_claiming_another_key_does_not_verify() -> TestResult {
    let (a, b) = (key(), key());
    let sig_by_b = b.sign(BASE.as_bytes(), SignatureContext::POLICY)?;
    let forged = encode_signature_file(&a.verifying_key(), &sig_by_b);
    let e = load_prod(BASE, Some(&forged), &anchors(&[&a, &b])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn tampered_policy_byte_is_refused() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    let tampered = base_with("version = 1\n\n[product]", "version = 9\n\n[product]")?;
    let e = load_prod(&tampered, Some(&sig), &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    // A trailing byte too.
    let e = load_prod(&format!("{BASE} "), Some(&sig), &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn a_policy_signature_does_not_verify_a_different_file() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    let other = base_with("id = \"example-server\"", "id = \"other-server\"")?;
    assert!(load_prod(&other, Some(&sig), &anchors(&[&k])).is_err());
    Ok(())
}

#[test]
fn signature_made_for_another_context_is_refused() -> TestResult {
    let k = key();
    for context in [
        SignatureContext::SELF_TEST,
        SignatureContext::RELEASE_MANIFEST,
    ] {
        let raw = k.sign(BASE.as_bytes(), context)?;
        let file = encode_signature_file(&k.verifying_key(), &raw);
        let e = load_prod(BASE, Some(&file), &anchors(&[&k])).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    }
    Ok(())
}

#[test]
fn tampered_signature_is_refused() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    let at = sig.find("signature = \"").ok_or("no signature field")? + "signature = \"".len();
    let mut bytes = sig.clone().into_bytes();
    let b = bytes.get_mut(at).ok_or("index")?;
    *b = if *b == b'0' { b'1' } else { b'0' };
    let flipped = String::from_utf8(bytes)?;
    assert_ne!(flipped, sig);
    let e = load_prod(BASE, Some(&flipped), &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn malformed_signature_files_are_refused() -> TestResult {
    let k = key();
    let a = anchors(&[&k]);
    let good = sign(BASE, &k)?;
    let cases = [
        mutate(
            &good,
            "algorithm = \"slh-dsa-sha2-256s\"",
            "algorithm = \"ml-dsa-87\"",
        )?,
        mutate(
            &good,
            "algorithm = \"slh-dsa-sha2-256s\"",
            "algorithm = \"slh-dsa-shake-256s\"",
        )?,
        mutate(&good, "format = 4", "format = 1")?,
        mutate(&good, "format = 4", "format = 2")?,
        mutate(&good, "format = 4", "format = 3")?,
        mutate(&good, "format = 4", "format = 5")?,
        format!("{good}extra = 1\n"),
        mutate(&good, "signature = \"", "signature = \"zz")?,
        mutate(&good, "key = \"", "key = \"00")?,
        good.replace("key = \"", "key = \"G"),
        "not toml at all [".to_owned(),
        String::new(),
    ];
    for case in &cases {
        let e = load_prod(BASE, Some(case), &a).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::SignatureInvalid, "{case:.80}");
    }
    let e = load(
        BASE.as_bytes(),
        Some(&[0xff, 0xfe]),
        &a,
        RuntimeMode::Production,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn a_signature_of_the_wrong_length_is_refused() -> TestResult {
    // Through the signature file, not only the primitive's ACVP too-short and too-long cases: a
    // signature one byte short or one byte long, empty, or the size of an ML-DSA-87 one, in an
    // otherwise good format 4 file from a trust anchor, is refused.
    use asr_crypto::slh_dsa::SIGNATURE_LEN;
    let k = key();
    let a = anchors(&[&k]);
    let good = sign(BASE, &k)?;
    let field = "signature = \"";
    let start = good.find(field).ok_or("no signature field")? + field.len();
    let end = start
        + good
            .get(start..)
            .ok_or("index")?
            .find('"')
            .ok_or("unclosed")?;
    let hex_sig = good.get(start..end).ok_or("index")?;
    assert_eq!(hex_sig.len(), SIGNATURE_LEN * 2);
    let with = |signature: &str| format!("{}{signature}{}", &good[..start], &good[end..]);
    let short = hex_sig.get(..hex_sig.len() - 2).ok_or("index")?;
    for (what, file) in [
        ("one byte short", with(short)),
        ("one byte long", with(&format!("{hex_sig}00"))),
        ("empty", with("")),
        ("ML-DSA-87's length", with(&"00".repeat(4627))),
    ] {
        let e = load_prod(BASE, Some(&file), &a).unwrap_err();
        assert_eq!(
            (e.kind(), e.context()),
            (ErrorKind::SignatureInvalid, "slh-dsa-sha2-256s signature"),
            "{what}"
        );
    }
    // The same file with the signature put back verifies, so the cases above differ only in it.
    assert!(load_prod(BASE, Some(&with(hex_sig)), &a)?.is_signed());
    Ok(())
}

#[test]
fn the_size_limit_is_exact() -> TestResult {
    // A good file padded with a comment to exactly MAX_SIGNATURE_FILE_BYTES is read and verifies;
    // one byte more is refused before it is parsed.
    let k = key();
    let a = anchors(&[&k]);
    let good = sign(BASE, &k)?;
    let pad = MAX_SIGNATURE_FILE_BYTES
        .checked_sub(good.len() + 3)
        .ok_or("a signature file is larger than the limit")?;
    let at_limit = format!("{good}# {}\n", "x".repeat(pad));
    assert_eq!(at_limit.len(), MAX_SIGNATURE_FILE_BYTES);
    assert!(load_prod(BASE, Some(&at_limit), &a)?.is_signed());
    let over = format!("{good}# {}\n", "x".repeat(pad + 1));
    let e = load_prod(BASE, Some(&over), &a).unwrap_err();
    assert_eq!(
        (e.kind(), e.context()),
        (ErrorKind::SignatureInvalid, "signature file is too large")
    );
    Ok(())
}

#[test]
fn a_format_2_ml_dsa_87_signature_file_is_refused_on_purpose() -> TestResult {
    // The format ASR wrote before policy keys moved to SLH-DSA: format 2, ML-DSA-87, a
    // real 4627-byte signature over this policy. No deployment holds one, so it is not read, even
    // when the key that made it is named.
    let ml = MlDsa87SigningKey::from_seed(&asr_crypto::random::array::<32>()?);
    let raw = ml.sign(BASE.as_bytes(), SignatureContext::POLICY)?;
    let ml_fingerprint = hex::encode(&ml.verifying_key().fingerprint());
    let old = format!(
        "format = 2\nalgorithm = \"ml-dsa-87\"\nkey = \"{ml_fingerprint}\"\nsignature = \"{}\"\n",
        hex::encode(&raw)
    );
    let k = key();
    let a = anchors(&[&k]);
    let refused = |file: &str| -> TestResult<(ErrorKind, &'static str)> {
        let e = load_prod(BASE, Some(file), &a).unwrap_err();
        Ok((e.kind(), e.context()))
    };
    assert_eq!(
        refused(&old)?,
        (
            ErrorKind::SignatureInvalid,
            "unsupported signature file format"
        )
    );
    // Brought up to format 4, the algorithm is refused; with that changed too, the ML-DSA key is
    // no anchor; and named as the anchor, 4627 bytes are not an SLH-DSA-SHA2-256s signature.
    let newer = old.replace("format = 2", "format = 4");
    assert_eq!(
        refused(&newer)?,
        (
            ErrorKind::SignatureInvalid,
            "unsupported signature algorithm"
        )
    );
    let newest = newer.replace("ml-dsa-87", "slh-dsa-sha2-256s");
    assert_eq!(
        refused(&newest)?,
        (ErrorKind::SignatureInvalid, "signer is not a trust anchor")
    );
    let anchored = newest.replace(
        &ml_fingerprint,
        &hex::encode(&k.verifying_key().fingerprint()),
    );
    assert_eq!(
        refused(&anchored)?,
        (ErrorKind::SignatureInvalid, "slh-dsa-sha2-256s signature")
    );
    Ok(())
}

#[test]
fn a_format_1_ml_dsa_65_signature_file_is_refused_on_purpose() -> TestResult {
    // The shape of the retired format: format 1, ML-DSA-65 and a
    // 3309-byte signature. No deployment holds one, so it is not read.
    let k = key();
    let a = anchors(&[&k]);
    let fingerprint = hex::encode(&k.verifying_key().fingerprint());
    let old = format!(
        "format = 1\nalgorithm = \"ml-dsa-65\"\nkey = \"{fingerprint}\"\nsignature = \"{}\"\n",
        hex::encode(&[0u8; 3309])
    );
    let refused = |file: &str| -> TestResult<(ErrorKind, &'static str)> {
        let e = load_prod(BASE, Some(file), &a).unwrap_err();
        Ok((e.kind(), e.context()))
    };
    assert_eq!(
        refused(&old)?,
        (
            ErrorKind::SignatureInvalid,
            "unsupported signature file format"
        )
    );
    // With the format brought up to date the algorithm is still refused, and with that changed
    // too the 3309 bytes are not an SLH-DSA-SHA2-256s signature.
    let newer = old.replace("format = 1", "format = 4");
    assert_eq!(
        refused(&newer)?,
        (
            ErrorKind::SignatureInvalid,
            "unsupported signature algorithm"
        )
    );
    let newest = newer.replace("ml-dsa-65", "slh-dsa-sha2-256s");
    assert_eq!(
        refused(&newest)?,
        (ErrorKind::SignatureInvalid, "slh-dsa-sha2-256s signature")
    );
    Ok(())
}

#[test]
fn production_refuses_a_development_mode_policy_even_if_signed() -> TestResult {
    let k = key();
    let text = dev(BASE)?;
    let sig = sign(&text, &k)?;
    let e = load_prod(&text, Some(&sig), &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyViolation);
    Ok(())
}

#[test]
fn signed_but_invalid_policy_is_still_refused() -> TestResult {
    let k = key();
    let text = base_with(
        "allow-implicit-downgrade = false",
        "allow-implicit-downgrade = true",
    )?;
    let sig = sign(&text, &k)?;
    let e = load_prod(&text, Some(&sig), &anchors(&[&k])).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyViolation);
    Ok(())
}

#[test]
fn development_runtime_accepts_unsigned_but_a_present_signature_must_verify() -> TestResult {
    let (k, other) = (key(), key());
    let a = anchors(&[&k]);
    let unsigned = load(BASE.as_bytes(), None, &a, RuntimeMode::Development)?;
    assert!(!unsigned.is_signed());
    assert!(unsigned.signer().is_none());
    let dev_text = dev(BASE)?;
    assert!(load(dev_text.as_bytes(), None, &a, RuntimeMode::Development).is_ok());

    let good = sign(&dev_text, &k)?;
    assert!(
        load(
            dev_text.as_bytes(),
            Some(good.as_bytes()),
            &a,
            RuntimeMode::Development
        )?
        .is_signed()
    );
    let bad = sign(&dev_text, &other)?;
    let e = load(
        dev_text.as_bytes(),
        Some(bad.as_bytes()),
        &a,
        RuntimeMode::Development,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    let e = load(
        BASE.as_bytes(),
        Some(good.as_bytes()),
        &a,
        RuntimeMode::Development,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::SignatureInvalid);
    Ok(())
}

#[test]
fn oversized_policy_is_refused_before_anything_else() {
    let big = vec![b'#'; 70_000];
    let e = load(&big, None, &TrustAnchors::new(), RuntimeMode::Development).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PolicyInvalid);
}

#[test]
fn anchors_deduplicate_and_look_up_by_fingerprint() {
    let k = key();
    let mut a = TrustAnchors::new();
    assert!(a.is_empty());
    a.add(k.verifying_key());
    a.add(k.verifying_key());
    assert_eq!(a.len(), 1);
    assert!(a.lookup(&k.verifying_key().fingerprint()).is_some());
    assert!(a.lookup(&[0u8; 48]).is_none());
}

#[test]
fn signature_file_names_the_signer_by_sha384() -> TestResult {
    let k = key();
    let sig = sign(BASE, &k)?;
    assert!(sig.contains(&format!(
        "key = \"{}\"",
        hex::encode(&k.verifying_key().fingerprint())
    )));
    assert_eq!(hex::encode(&k.verifying_key().fingerprint()).len(), 96);
    Ok(())
}

fn signed(
    text: &str,
    k: &SlhDsaSha2_256sSigningKey,
    mode: RuntimeMode,
) -> TestResult<asr_policy::VerifiedPolicy> {
    let sig = sign(text, k)?;
    Ok(load(
        text.as_bytes(),
        Some(sig.as_bytes()),
        &anchors(&[k]),
        mode,
    )?)
}

#[test]
fn rollback_and_replay_are_refused() -> TestResult {
    let k = key();
    let v1 = signed(BASE, &k, RuntimeMode::Production)?;
    let v2_text = base_with("version = 1\n\n[product]", "version = 2\n\n[product]")?;
    let v2 = signed(&v2_text, &k, RuntimeMode::Production)?;
    let v3_text = base_with("version = 1\n\n[product]", "version = 3\n\n[product]")?;

    let current = v1.accept_update(v2.clone())?;
    assert_eq!(current.policy().version(), 2);
    let msg = |r: asr_core::Result<asr_policy::VerifiedPolicy>| r.unwrap_err();
    let e = msg(current.accept_update(v2));
    assert_eq!(
        (e.kind(), e.context()),
        (
            ErrorKind::PolicyViolation,
            "update version is not greater (rollback refused)"
        )
    );
    let e = msg(current.accept_update(v1));
    assert_eq!(
        e.context(),
        "update version is not greater (rollback refused)"
    );
    let v3 = signed(&v3_text, &k, RuntimeMode::Production)?;
    assert_eq!(current.accept_update(v3)?.policy().version(), 3);
    Ok(())
}

#[test]
fn update_must_be_for_the_same_policy_and_mode() -> TestResult {
    let k = key();
    let v1 = signed(BASE, &k, RuntimeMode::Production)?;
    for (from, to) in [
        ("id = \"example-server\"", "id = \"other-server\""),
        ("name = \"example-server\"", "name = \"other-server\""),
        (
            "trust-domain = \"identity\"",
            "trust-domain = \"communications\"",
        ),
    ] {
        let text = mutate(
            &base_with("version = 1\n\n[product]", "version = 2\n\n[product]")?,
            from,
            to,
        )?;
        let other = signed(&text, &k, RuntimeMode::Production)?;
        assert_eq!(
            v1.accept_update(other).unwrap_err().kind(),
            ErrorKind::PolicyViolation,
            "{to}"
        );
    }
    let v2 = base_with("version = 1\n\n[product]", "version = 2\n\n[product]")?;
    let dev_runtime = signed(&v2, &k, RuntimeMode::Development)?;
    let e = v1.accept_update(dev_runtime).unwrap_err();
    assert_eq!(
        e.context(),
        "update was loaded under a different runtime mode"
    );
    Ok(())
}

#[test]
fn an_unsigned_update_cannot_replace_a_signed_policy() -> TestResult {
    let k = key();
    let v1 = signed(BASE, &k, RuntimeMode::Development)?;
    let v2_text = base_with("version = 1\n\n[product]", "version = 2\n\n[product]")?;
    let unsigned = load(
        v2_text.as_bytes(),
        None,
        &TrustAnchors::new(),
        RuntimeMode::Development,
    )?;
    let e = v1.accept_update(unsigned).unwrap_err();
    assert_eq!(
        e.context(),
        "update is unsigned but the current policy is signed"
    );
    // Unsigned to unsigned in development is fine.
    let u1 = load(
        BASE.as_bytes(),
        None,
        &TrustAnchors::new(),
        RuntimeMode::Development,
    )?;
    let u2 = load(
        v2_text.as_bytes(),
        None,
        &TrustAnchors::new(),
        RuntimeMode::Development,
    )?;
    assert!(u1.accept_update(u2).is_ok());
    // A signed update may weaken: signing is the authorisation.
    let weaker = mutate(
        &v2_text,
        "authentication-failure-limit = 5",
        "authentication-failure-limit = 50",
    )?;
    let k2 = key();
    let signed_weaker = signed(&weaker, &k2, RuntimeMode::Production)?;
    let prod_v1 = signed(BASE, &k2, RuntimeMode::Production)?;
    assert!(prod_v1.accept_update(signed_weaker).is_ok());
    let _ = Policy::parse(BASE.as_bytes())?;
    Ok(())
}
