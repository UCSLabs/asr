// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Makes the seeds in `corpus/`. Run it by hand, from this folder:
//!
//! ```text
//! cargo test --locked --lib -- --ignored regenerate_seeds
//! ```
//!
//! It rewrites the seeds of `policy_parse`, `policy_signature`, `object_open`, `keyring_open`,
//! `storage_records`, `jose_verify`, `kem_unwrap`, `release_files`, `vault_frames`, `tpm_answers` and
//! `attest_messages`
//! and leaves `corpus/artefact_inspect/` and `corpus/artefact_requirements/` alone (those seeds
//! are made by hand). The object and keyring seeds it writes are in the current formats: object
//! version 2 and keyring version 4. The `object-v1-*`, `keyring-v1-*` and `keyring-v2-*` seeds
//! (AES-256-GCM before the move to AES-256-GCM-SIV), and
//! `keyring-v3-*`, `format3-*`, `host-file-v3`, `wrapped-v1`, `question-v1` and `evidence-v1` (ASR's earlier label), are kept from
//! formats ASR now refuses: they put the version refusal in front of the fuzzer, and this test
//! cannot remake them, so it leaves them alone.
//!
//! The signing key of the `policy_signature` seeds is generated here from OS randomness and
//! dropped at the end of the test; it is never written down, so the signature seeds change on
//! every run. Their `key` line names no key: its fingerprint is written as zeros (see
//! [`unnamed`]); the fuzz target names its anchor there itself, so they still reach SLH-DSA
//! verification. They are in signature file format 4 (SLH-DSA-SHA2-256s). The
//! `format2-*` seeds are kept from format 2 (ML-DSA-87), which ASR now refuses: they put that
//! refusal in front of the fuzzer, and this test cannot remake them, so it leaves them alone. In them
//! and in `format3-*`, the signature file is the one that code wrote, and the policy before it was
//! replaced since: ASR refuses the format before it checks a signature.
//!
//! `policy_parse` seeds copy the two example profiles in `../profiles/` as they are today.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use asr_core::NullSink;
use asr_crypto::sign::MlDsa87SigningKey;
use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};
use asr_policy::{RuntimeMode, TrustAnchors, load, sign_policy};
use asr_secrets::{SecretClass, Vault};

use crate::object_open::{PASSPHRASE, config, memory};

const PROFILES: [&str; 2] = ["example-client", "example-server"];

fn corpus(target: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target);
    fs::create_dir_all(&dir).expect("create the corpus folder");
    dir
}

fn write(target: &str, name: &str, bytes: &[u8]) {
    assert!(bytes.len() < 70_000, "{target}/{name} is too large");
    fs::write(corpus(target).join(name), bytes).expect("write a seed");
}

fn profile(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("profiles")
        .join(format!("{name}.toml"));
    fs::read(path).expect("read a shipped profile")
}

fn unlocked_vault() -> Vault {
    let new = Vault::create(
        config().expect("config"),
        memory(),
        Arc::new(NullSink),
        PASSPHRASE,
    )
    .expect("create the vault");
    new.vault.unlock(PASSPHRASE).expect("unlock the vault");
    new.vault
}

fn policy_parse_seeds() {
    for name in PROFILES {
        write(
            "policy_parse",
            &format!("profile-{name}.toml"),
            &profile(name),
        );
    }
    let client = profile("example-client");
    // Neither example asks for a hardware key store or is in this trust domain, so one seed does both.
    let text = String::from_utf8(client.clone()).expect("a profile is UTF-8");
    let mut hardware = text;
    for (from, to) in [
        (
            "\"dma-protection\"]",
            "\"dma-protection\", \"hardware-key-storage\"]",
        ),
        (
            "trust-domain = \"personal-secrets\"",
            "trust-domain = \"network-access\"",
        ),
    ] {
        assert_eq!(hardware.matches(from).count(), 1, "{from}");
        hardware = hardware.replace(from, to);
    }
    write(
        "policy_parse",
        "hardware-key-storage.toml",
        hardware.as_bytes(),
    );
    write("policy_parse", "empty", b"");
    write("policy_parse", "schema-only.toml", b"schema = 1\n");
    write("policy_parse", "not-utf8", &[0xff, 0xfe, 0x00, 0x80]);
    write(
        "policy_parse",
        "truncated.toml",
        &client[..client.len() / 2],
    );
    let mut unknown = client.clone();
    unknown.extend_from_slice(b"\n[nonsense]\nkey = 1\n");
    write("policy_parse", "unknown-table.toml", &unknown);
    let mut wrong_schema = b"schema = 99\n".to_vec();
    wrong_schema.extend_from_slice(
        client
            .split_at(client.iter().position(|&b| b == b'\n').map_or(0, |i| i + 1))
            .1,
    );
    write("policy_parse", "wrong-schema.toml", &wrong_schema);
}

fn framed(policy: &[u8], signature: &[u8]) -> Vec<u8> {
    let len = u32::try_from(policy.len()).expect("policy fits the 3-byte length");
    let [zero, high, middle, low] = len.to_be_bytes();
    assert_eq!(zero, 0, "policy fits the 3-byte length");
    let mut out = vec![high, middle, low];
    out.extend_from_slice(policy);
    out.extend_from_slice(signature);
    out
}

/// The signature file with the fingerprint on its `key` line written as zeros.
///
/// The throwaway key is not the fuzz target's anchor, so `load` refuses at the key lookup with
/// either fingerprint. The fuzz target loads each input again with the anchor's fingerprint put
/// on this line, which takes it on to SLH-DSA verification (`policy_signature::check`). A random
/// hex value after `key =` is what the repository's secret scan (gitleaks, `generic-api-key`)
/// reports, although a fingerprint of a public key is no secret; zeros carry nothing to report.
fn unnamed(signature: &str) -> String {
    let mut replaced = 0;
    let mut out = String::new();
    for line in signature.lines() {
        match line
            .strip_prefix("key = \"")
            .and_then(|rest| rest.strip_suffix('"'))
        {
            Some(fingerprint) => {
                replaced += 1;
                out.push_str("key = \"");
                out.push_str(&"0".repeat(fingerprint.len()));
                out.push('"');
            }
            None => out.push_str(line),
        }
        out.push('\n');
    }
    assert_eq!(replaced, 1, "a signature file has one key line");
    out
}

fn policy_signature_seeds() {
    let seed = asr_crypto::random::array::<SEED_LEN>().expect("random seed");
    let key = SlhDsaSha2_256sSigningKey::from_seed(&seed);
    let anchors: TrustAnchors = std::iter::once(key.verifying_key()).collect();
    for name in PROFILES {
        let policy = profile(name);
        let signature = sign_policy(&policy, &key).expect("sign");
        // The seed is structurally valid: under its own key it loads (not under the fuzz anchor).
        assert!(
            load(
                &policy,
                Some(signature.as_bytes()),
                &anchors,
                RuntimeMode::Production
            )
            .is_ok(),
            "{name} must load under the throwaway key"
        );
        let signature = unnamed(&signature);
        assert!(
            load(
                &policy,
                Some(signature.as_bytes()),
                &anchors,
                RuntimeMode::Production
            )
            .is_err(),
            "{name} names no key once its fingerprint is zeros"
        );
        write(
            "policy_signature",
            &format!("signed-{name}"),
            &framed(&policy, signature.as_bytes()),
        );
        let mut tampered = policy.clone();
        if let Some(b) = tampered.get_mut(40) {
            *b ^= 1;
        }
        write(
            "policy_signature",
            &format!("tampered-{name}"),
            &framed(&tampered, signature.as_bytes()),
        );
    }
    let policy = profile("example-client");
    let signature = unnamed(&sign_policy(&policy, &key).expect("sign"));
    write("policy_signature", "no-signature", &framed(&policy, b""));
    write(
        "policy_signature",
        "no-policy",
        &framed(b"", signature.as_bytes()),
    );
    write("policy_signature", "length-only", &[0, 0, 0]);
    write(
        "policy_signature",
        "length-too-long",
        &[0xff, 0xff, 0xff, b's', b'c'],
    );
    // One byte over `MAX_POLICY_BYTES`: `load` refuses it before parsing.
    write(
        "policy_signature",
        "policy-too-large",
        &framed(&vec![b'#'; asr_policy::MAX_POLICY_BYTES + 1], b""),
    );
}

fn object_open_seeds() {
    let vault = unlocked_vault();
    for (i, class) in SecretClass::ALL.into_iter().enumerate() {
        // `encrypt` refuses both non-exportable classes: only the vault creates such keys.
        let object = match class {
            SecretClass::NonExportableSigningKey => {
                vault
                    .generate_signing_key()
                    .expect("generate a signing key")
                    .0
            }
            // No vault operation creates a non-exportable encryption key yet. Its seed,
            // `object-01`, was written while `encrypt` still accepted the class, and is kept.
            SecretClass::NonExportableEncryptionKey => continue,
            _ => vault.encrypt(class, b"seed secret").expect("encrypt"),
        };
        write("object_open", &format!("object-{i:02}"), &object);
    }
    let empty = vault
        .encrypt(SecretClass::PublicMaterial, b"")
        .expect("encrypt");
    write("object_open", "object-empty-plaintext", &empty);
    let mut cut = empty.clone();
    cut.truncate(cut.len() / 2);
    write("object_open", "object-truncated", &cut);
    write("object_open", "empty", b"");
}

fn keyring_open_seeds() {
    let vault = unlocked_vault();
    write("keyring_open", "keyring-fresh", &vault.stored_keyring());
    vault.rotate_key().expect("rotate");
    write("keyring_open", "keyring-rotated", &vault.stored_keyring());
    let stored = vault.stored_keyring();
    write(
        "keyring_open",
        "keyring-truncated",
        &stored[..stored.len() / 2],
    );
    write("keyring_open", "empty", b"");
}

fn storage_records_seeds() {
    use std::collections::BTreeMap;

    use asr_core::{Identifier, SecurityScope, TrustDomain};
    use asr_secrets::VaultCounters;
    use asr_storage::{FloorRecord, StateRecord};

    let id = |s: &str| Identifier::new(s).expect("identifier");
    let fresh = StateRecord {
        scope: SecurityScope::new(TrustDomain::PersonalSecrets, id("fuzz")),
        vault: id("fuzz"),
        generation: 1,
        number: None,
        keyring: [0x11; 48],
        pending: None,
        counters: VaultCounters::default(),
    };
    let bytes = fresh.encode().expect("encode");
    write("storage_records", "state-fresh", &bytes);
    write(
        "storage_records",
        "state-truncated",
        &bytes[..bytes.len() / 2],
    );
    let busy = StateRecord {
        generation: 7,
        pending: Some([0x22; 48]),
        counters: VaultCounters {
            failures: 2,
            quarantined: true,
            wraps: BTreeMap::from([(1, 1_000), (2, 3)]),
        },
        ..fresh
    };
    write(
        "storage_records",
        "state-pending-quarantined",
        &busy.encode().expect("encode"),
    );
    let anchored = StateRecord {
        number: Some(41),
        ..busy
    };
    write(
        "storage_records",
        "state-anchored",
        &anchored
            .encode_for(Some(&crate::storage_records::Constant))
            .expect("encode"),
    );
    let floor = FloorRecord {
        product: id("example-server"),
        policy: id("example-server-production"),
        floor: 3,
    };
    write("storage_records", "floor", &floor.encode().expect("encode"));
    write("storage_records", "empty", b"");
}

/// A signing input and a signature as `jose_verify` reads them: the input's length in two bytes,
/// the input, then the signature.
fn jose_framed(input: &[u8], signature: &[u8]) -> Vec<u8> {
    let len = u16::try_from(input.len()).expect("the input fits the 2-byte length");
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(input);
    out.extend_from_slice(signature);
    out
}

/// The `signed` seed is a hedged signature by the target's own key, so it changes on every run;
/// the key's seed is a fixed test value ([`crate::jose_verify::SEED`]).
fn jose_verify_seeds() {
    use asr_crypto::jose::JoseSigningKey;
    use asr_crypto::kdf;
    use asr_crypto::sign::{SIGNATURE_LEN, SignatureContext};

    use crate::jose_verify::SEED;

    let key = JoseSigningKey::from_seed(&SEED).expect("the target's key");
    let pk = key.verifying_key();
    // `{"alg":"ML-DSA-87"}` and `{}`, base64url-encoded.
    let input: &[u8] = b"eyJhbGciOiJNTC1EU0EtODcifQ.e30";
    let signed = key.sign(input).expect("sign");
    assert!(pk.verify(input, &signed).is_ok());
    write("jose_verify", "signed", &jose_framed(input, &signed));
    write("jose_verify", "sign-only", &jose_framed(input, b""));
    let mut flipped = signed.clone();
    flipped[SIGNATURE_LEN / 2] ^= 1;
    write("jose_verify", "flipped", &jose_framed(input, &flipped));
    let other = JoseSigningKey::from_seed(&[0x4b; 32]).expect("another key");
    write(
        "jose_verify",
        "other-key",
        &jose_framed(input, &other.sign(input).expect("sign")),
    );

    // The same key pair's signature for a context, which the JOSE path refuses: derive the JOSE
    // key's FIPS 204 seed as `asr_crypto::jose` does, and sign with the context-bound type.
    let label = kdf::label("jose-ml-dsa-87-seed", &[]).expect("label");
    let mut xi = [0u8; 32];
    kdf::hkdf_sha384(&SEED, &[], &label, &mut xi).expect("hkdf");
    let bound = MlDsa87SigningKey::from_seed(&xi);
    assert_eq!(bound.verifying_key().to_bytes(), pk.to_bytes());
    let context = SignatureContext::new(b"example/test").expect("context");
    let bound_signature = bound.sign(input, context).expect("sign");
    assert!(pk.verify(input, &bound_signature).is_err());
    write(
        "jose_verify",
        "context-bound",
        &jose_framed(input, &bound_signature),
    );

    // Inputs not of the form, with no signature, so that signing is tried too.
    for (name, bad) in [
        (
            "rfc7797",
            &b"eyJhbGciOiJNTC1EU0EtODciLCJiNjQiOmZhbHNlLCJjcml0IjpbImI2NCJdfQ.{\"a\":1}"[..],
        ),
        ("padded", b"eyJhbGciOiJNTC1EU0EtODcifQ==.e30"),
        ("three-parts", b"eyJhbGciOiJNTC1EU0EtODcifQ.e30.c2ln"),
        ("der", b"\x30\x82\x01\x0a\x02\x01.\x01"),
        ("cose", b"\x84\x6aSignature1.\x40"),
    ] {
        write("jose_verify", name, &jose_framed(bad, b""));
    }
    write("jose_verify", "length-only", &[0, 0]);
    write("jose_verify", "empty", b"");
}

#[test]
#[ignore = "writes the seeds in corpus/; run it by hand"]
fn regenerate_seeds() {
    policy_parse_seeds();
    policy_signature_seeds();
    object_open_seeds();
    keyring_open_seeds();
    storage_records_seeds();
    jose_verify_seeds();
    kem_unwrap_seeds();
    key_unwrap_seeds();
    frame_open_seeds();
    x509_verify_seeds();
    release_files_seeds();
    vault_frames_seeds();
    tpm_answers_seeds();
    attest_messages_seeds();
}

/// The text files of the Release that OpenSSL signed for `asr-release`'s tests, and a list with one
/// path twice.
fn release_files_seeds() {
    let set =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../crates/asr-release/tests/fixtures/gen1");
    for (seed, name) in [
        ("root", "release-root.txt"),
        ("certificate", "SHA384SUMS-demo.cert"),
        ("manifest", "SHA384SUMS-demo"),
        ("binaries", "BINARIES-demo"),
    ] {
        write(
            "release_files",
            seed,
            &fs::read(set.join(name)).expect("a fixture"),
        );
    }
    let mut twice = String::from("format: ucslabs-release-binaries-v1\nproject: a-1\n");
    for digit in ["0", "f"] {
        twice.push_str(&format!("binary: {} /usr/bin/a\n", digit.repeat(96)));
    }
    write("release_files", "one-path-twice", twice.as_bytes());
}

/// A header of each kind, a key row that holds no key, and a list of users.
fn vault_frames_seeds() {
    use asr_vault_protocol::frame::{Operation, Reply, Request, Status};
    use asr_vault_protocol::row::{HEADER_LEN, ROW_LEN, header};

    for operation in Operation::ALL {
        let request = Request {
            operation,
            kind: u16::from(operation == Operation::Make),
            handle: 0,
            label: 0,
            body: 0,
        };
        write(
            "vault_frames",
            &format!("request-{}", operation.name()),
            &request.encode().expect("a request"),
        );
    }
    for (name, status, first) in [
        ("done", Status::Done, 4627),
        ("refused", Status::Refused, 0),
    ] {
        let reply = Reply {
            status,
            first,
            second: 0,
        };
        write(
            "vault_frames",
            &format!("reply-{name}"),
            &reply.encode().expect("a reply"),
        );
    }
    let mut row = header(3, 7).to_vec();
    row.resize(ROW_LEN, 0x61);
    write("vault_frames", "row", &row);
    write("vault_frames", "row-cut-short", &row[..HEADER_LEN + 1]);
    let users = b"root:x:0:0::/root:/bin/sh\napp:x:981:981::/:/sbin/nologin\n";
    write("vault_frames", "users", users);
}

/// An answer of each form, by the specification, and a host's file that no TPM sealed.
fn tpm_answers_seeds() {
    let refused = [0x80, 1, 0, 0, 0, 10, 0, 0, 9, 0x9d];
    write("tpm_answers", "refused", &refused);
    let handle = [0x80, 1, 0, 0, 0, 16, 0, 0, 0, 0, 0x80, 0, 0, 1, 0, 0];
    write("tpm_answers", "handle", &handle);
    let session = [
        &[0x80, 2, 0, 0, 0, 0x7c, 0, 0, 0, 0][..], // tag, 124 bytes, success
        &[0, 0, 0, 10, 0, 8, 0, 0, 0, 0, 0, 0, 0, 5], // the parameters: a counter's number
        &[0, 48],
        &[1; 48],
        &[0],
        &[0, 47],
        &[2; 47],
    ]
    .concat();
    assert_eq!(session.len(), 0x7c);
    write("tpm_answers", "session", &session);
    let pcr = [
        &[
            0, 0, 0, 9, 0, 0, 0, 1, 0, 0x0c, 3, 0x80, 0, 0, 0, 0, 0, 1, 0, 48,
        ][..],
        &[3; 48],
    ]
    .concat();
    write("tpm_answers", "pcr", &pcr);
    write("tpm_answers", "created", &[0, 2, 1, 1, 0, 3, 2, 2, 2]);
    // Two counters, and more to come; and the TPM's maker.
    let handles = [1, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0x80, 0, 1, 1, 0x80, 0, 2];
    write("tpm_answers", "handles", &handles);
    let maker = [0, 0, 0, 0, 6, 0, 0, 0, 1, 0, 0, 1, 5, b'I', b'B', b'M', 0];
    write("tpm_answers", "properties", &maker);
    let object = [0, 2, 1, 1, 0, 2, 2, 2];
    let number = [0, 0, 0, 0, 0, 0, 0, 6];
    let file = [
        b"ASRT\x04",
        &[4; 32][..],
        &object,
        &[1, 0x80, 0, 2],
        &number,
        &[1, 0x80, 0, 3],
        &number,
        &[1, 1, 0x80, 0, 1],
        &number,
        &[1],
        &number,
        &object,
        &[5; 48],
    ]
    .concat();
    assert_eq!(asr_tpm::host_file_form(&file), Some(true));
    write("tpm_answers", "host-file", &file);
}

/// A question, evidence, a TPM's statement by the specification, and a kernel's list of two programs.
fn attest_messages_seeds() {
    use asr_attest::message::{Evidence, Purpose, Question};

    let question = Question {
        purpose: Purpose::Start,
        programs: true,
        nonce: [7; 32],
    };
    write("attest_messages", "question", &question.encode());
    let statement = [
        &[0xff, b'T', b'C', b'G', 0x80, 0x18, 0, 2, 1, 1, 0, 48][..],
        &[2; 48],
        &[3; 25],
        &[0, 0, 0, 1, 0, 0x0c, 3, 0x95, 0x5b, 0, 0, 48],
        &[4; 48],
    ]
    .concat();
    assert!(asr_attest::statement::Statement::parse(&statement).is_ok());
    write("attest_messages", "statement", &statement);
    let field = |bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).expect("a short field");
        [&len.to_le_bytes(), bytes].concat()
    };
    let mut list = Vec::new();
    for (form, path) in [("ima-ng", "boot_aggregate\0"), ("ima-sig", "/usr/bin/sh\0")] {
        let digest = field(&[&b"sha384:\0"[..], &[5; 48]].concat());
        let mut data = [digest, field(path.as_bytes())].concat();
        if form == "ima-sig" {
            data.extend(field(b""));
        }
        list.extend(10u32.to_le_bytes());
        list.extend([1; 20]);
        list.extend(field(form.as_bytes()));
        list.extend(field(&data));
    }
    write("attest_messages", "list", &list);
    let evidence = Evidence {
        public_key: &[1; asr_crypto::kem::ENCAPSULATION_KEY_LEN],
        statement: &statement,
        tag: &[6; 48],
        pcrs: &[[7; 48]; 10],
        list: &list,
    };
    let evidence = evidence.encode().expect("evidence within its bounds");
    write("attest_messages", "evidence", &evidence);
}

/// A body and a signature as `x509_verify` reads them, framed as `jose_verify`'s are. The `signed`
/// seed is hedged, so it changes on every run.
fn x509_verify_seeds() {
    use asr_crypto::sign::SIGNATURE_LEN;
    use asr_crypto::x509::X509SigningKey;

    let key = X509SigningKey::from_seed(&crate::x509_verify::SEED).expect("the target's key");
    // A SEQUENCE of one OCTET STRING of 200 bytes.
    let mut body = vec![0x30, 0x81, 203, 0x04, 0x81, 200];
    body.resize(6 + 200, 0x61);
    let signed = key.sign(&body).expect("sign");
    write("x509_verify", "signed", &jose_framed(&body, &signed));
    write("x509_verify", "sign-only", &jose_framed(&body, b""));
    let mut flipped = signed;
    flipped[SIGNATURE_LEN / 2] ^= 1;
    write("x509_verify", "flipped", &jose_framed(&body, &flipped));
    write("x509_verify", "cut-short", &jose_framed(&body[..200], b""));
    write(
        "x509_verify",
        "short-sequence",
        &jose_framed(b"\x30\x03\x02\x01\x01", b""),
    );
    write(
        "x509_verify",
        "jws",
        &jose_framed(b"eyJhbGciOiJNTC1EU0EtODcifQ.e30", b""),
    );
    write("x509_verify", "empty", b"");
}

/// Associated data and a wrapped key as `kem_unwrap` reads them: the data's length in two bytes,
/// the data, then the wrapped key.
fn kem_framed(aad: &[u8], wrapped: &[u8]) -> Vec<u8> {
    let len = u16::try_from(aad.len()).expect("the data fits the 2-byte length");
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(aad);
    out.extend_from_slice(wrapped);
    out
}

/// The `frame_open` seeds: steps of three bytes ([`crate::frame_open::check`]).
fn frame_open_seeds() {
    let steps: [(&str, &[u8]); 8] = [
        ("in-order", &[0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0]),
        ("repeated", &[0, 0, 0, 0, 0, 0, 1, 0, 0]),
        ("dropped", &[0, 0, 0, 2, 0, 0]),
        ("reordered", &[1, 0, 0, 0, 0, 0]),
        ("changed-header", &[0, 2, 1]),
        ("changed-body", &[0, 0, 0, 1, 7, 0x80]),
        ("changed-tag", &[0, 0, 0, 1, 0, 0, 2, 38, 1]),
        ("short", &[0, 0]),
    ];
    for (name, step) in steps {
        write("frame_open", name, step);
    }
    let mut raw = vec![0xff, 0, 0];
    raw.extend_from_slice(&[0x5a; 16 + 20]);
    write("frame_open", "raw", &raw);
}

/// The wraps are made with fresh randomness, so these seeds change on every run; the wrapping key is
/// a fixed test value ([`crate::key_unwrap::WRAPPING_KEY`]).
fn key_unwrap_seeds() {
    use asr_crypto::key_wrap::{OVERHEAD, WrapContext, wrap};

    use crate::key_unwrap::{CONTEXT, WRAPPING_KEY};

    let context = WrapContext::new(CONTEXT).expect("the target's context");
    let aad: &[u8] = b"device-0001";
    let wrapped = wrap(&WRAPPING_KEY, context, aad, &[0x6b; 54]).expect("wrap");
    write("key_unwrap", "wrapped", &kem_framed(aad, &wrapped));
    write(
        "key_unwrap",
        "other-aad",
        &kem_framed(b"device-0002", &wrapped),
    );
    for (name, at) in [("flipped-salt", 9), ("flipped-tag", 41), ("version-1", 4)] {
        let mut flipped = wrapped.clone();
        flipped[at] ^= 3;
        write("key_unwrap", name, &kem_framed(aad, &flipped));
    }
    let longest = wrap(&WRAPPING_KEY, context, b"", &[0x6c; 8192]).expect("wrap");
    write("key_unwrap", "longest", &kem_framed(b"", &longest));
    write(
        "key_unwrap",
        "short",
        &kem_framed(aad, &wrapped[..OVERHEAD + 15]),
    );
    write("key_unwrap", "empty", b"");
}

/// The wraps are made with fresh randomness, so these seeds change on every run; the key's seed
/// is a fixed test value ([`crate::kem_unwrap::SEED`]).
fn kem_unwrap_seeds() {
    use asr_crypto::kem::{
        CIPHERTEXT_LEN, MlKem1024DecapsulationKey, WRAP_OVERHEAD, WrapContext, wrap,
    };

    use crate::kem_unwrap::{CONTEXT, SEED};

    let key = MlKem1024DecapsulationKey::from_seed(&SEED);
    let ek = key.encapsulation_key();
    let context = WrapContext::new(CONTEXT).expect("the target's context");
    let aad: &[u8] = b"installation-0001";
    let wrapped = wrap(&ek, context, aad, &[0x6b; 32]).expect("wrap");
    write("kem_unwrap", "wrapped", &kem_framed(aad, &wrapped));
    write(
        "kem_unwrap",
        "other-aad",
        &kem_framed(b"installation-0002", &wrapped),
    );
    let mut flipped = wrapped.clone();
    flipped[11 + CIPHERTEXT_LEN / 2] ^= 1;
    write(
        "kem_unwrap",
        "flipped-ciphertext",
        &kem_framed(aad, &flipped),
    );
    let mut flipped = wrapped.clone();
    flipped[WRAP_OVERHEAD] ^= 1;
    write("kem_unwrap", "flipped-body", &kem_framed(aad, &flipped));
    let other = WrapContext::new(b"asr-fuzz/kem-unwrap/other").expect("a context");
    write(
        "kem_unwrap",
        "other-context",
        &kem_framed(aad, &wrap(&ek, other, aad, &[0x6b; 32]).expect("wrap")),
    );
    let longest = wrap(&ek, context, b"", &[0x6c; 1024]).expect("wrap");
    write("kem_unwrap", "longest", &kem_framed(b"", &longest));
    let mut version1 = wrapped.clone();
    version1[4] = 1;
    write("kem_unwrap", "version-1", &kem_framed(aad, &version1));
    write(
        "kem_unwrap",
        "short",
        &kem_framed(aad, &wrapped[..WRAP_OVERHEAD + 15]),
    );
    write(
        "kem_unwrap",
        "encapsulation-key",
        &kem_framed(b"", &ek.to_bytes()),
    );
    write("kem_unwrap", "empty", b"");
}
