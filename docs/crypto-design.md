# Cryptographic design

What ASR's software provider (`crates/asr-crypto`) does, which algorithm serves which purpose,
how keys are separated, nonce and lifetime rules, and how the primitives are tested. The byte
layouts of the object and keyring formats are in [secret-lifecycle.md](secret-lifecycle.md).
ASR writes no cryptography of its own: every primitive comes from a reviewed crate
(the versions are in `Cargo.lock`). The formats and the key hierarchy are ours.

## Algorithms

ASR uses post-quantum algorithms only, and SHA-384 or stronger. The second column is what an early
draft of its design had:

| Purpose | The first draft had | ASR uses | Algorithm id | Crate |
|---|---|---|---|---|
| Authenticated encryption | AES-256-GCM or XChaCha20-Poly1305 | AES-256-GCM-SIV (RFC 8452), nonce-misuse resistant | `0x0002` | aes-gcm-siv 0.12.1, with aes 0.9.4 and polyval 0.7.3 |
| Integrity hash | SHA-256 | SHA-384 | `0x0101` | sha2 0.11.3 |
| Message authentication | HMAC-SHA-256 | HMAC-SHA-384 | `0x0102` | hmac 0.13.0 |
| Key derivation | HKDF-SHA-256 | HKDF-SHA-384 | `0x0103` | hkdf 0.13.0 |
| Password derivation | Argon2id | Argon2id (v1.3) | `0x0201` | argon2 0.6.0 |
| Software signatures | Ed25519 | ML-DSA-87 (FIPS 204, NIST category 5, the CNSA 2.0 parameter set), hedged | `0x0302` | ml-dsa 0.1.3 |
| Root signatures: policy keys | nothing | SLH-DSA-SHA2-256s (FIPS 205, NIST category 5), hedged, because a policy key is a root. Outside CNSA 2.0 on purpose, so that a break of lattice cryptography does not reach a root | `0x0311` | slh-dsa 0.2.0, only behind `asr-crypto`'s `slh-dsa` feature, which `asr-policy` turns on |
| JOSE token signatures (JWS) | nothing | ML-DSA-87 as RFC 9964 defines it (`alg` `"ML-DSA-87"`, empty context), hedged, with keys of their own (`asr_crypto::jose`) | none: ASR stores no JWS | ml-dsa 0.1.3 |
| X.509 signatures: certificates, revocation lists, requests | nothing | ML-DSA-87 as RFC 9881 defines it (`id-ml-dsa-87`, empty context), hedged, with keys of their own (`asr_crypto::x509`) | none: ASR stores no certificate | ml-dsa 0.1.3, only behind `asr-crypto`'s `x509` feature |
| Signatures by a key in a platform's key store | nothing | ML-DSA-87 with the empty context, which is all such a store signs with, over a label, a zero byte and the message (`asr_crypto::platform_key`). Verify only | none: ASR stores no such key | ml-dsa 0.1.3, only behind `asr-crypto`'s `platform-key` feature |
| A root's signature on a certificate or revocation list | nothing | SLH-DSA-SHA2-256s as RFC 9909 defines it (`id-slh-dsa-sha2-256s`, empty context; `asr_crypto::x509_root`). Verify only | none: ASR stores no such key | slh-dsa 0.2.0, only behind `asr-crypto`'s `slh-dsa` feature |
| A Release's signatures, checked when a program starts | nothing | Two: SLH-DSA-SHA2-256s on the certificate (context `ucslabs-release-cert-v1`) and ML-DSA-87 on the manifest (`ucslabs-release-manifest-v1`), then SHA-384 of the list of programs and of the program (`asr-release`). Verify only. A public key is read as the one DER form its algorithm has | none: ASR stores none of it | slh-dsa 0.2.0 and ml-dsa 0.1.3, as above |
| Key encapsulation | nothing | ML-KEM-1024 (FIPS 203, NIST category 5, the CNSA 2.0 parameter set), keys from a 64-byte seed only, encapsulation keys checked as FIPS 203 section 7.2 requires (`asr_crypto::kem`) | `0x0401` | ml-kem 0.3.7, with sha3 0.12.0, only behind `asr-crypto`'s `ml-kem` feature |
| Key wrapping | nothing | ML-KEM-1024, then HKDF-SHA-384 (one-time key and nonce, bound to the header, a purpose, the recipient and the ciphertext), then AES-256-GCM-SIV: format `ASRW` version 2 (`kem::wrap`) | `0x0401`, `0x0103`, `0x0002` in its header | the three above |
| Key wrapping under a symmetric key | nothing | HKDF-SHA-384 (one-time key and nonce, from a 256-bit key the caller keeps and a fresh 32-byte salt, bound to the header and a purpose), then AES-256-GCM-SIV: format `ASRK` version 2 (`asr_crypto::key_wrap`) | `0x0103`, `0x0002` in its header | the two above, only behind `asr-crypto`'s `key-wrap` feature |
| Sealed frames of a channel between two processes | nothing | AES-256-GCM-SIV, one 256-bit key for each direction, drawn by whoever makes the channel. Nonce: the direction, three zero bytes and a 64-bit counter that is not sent (`asr-seal`) | none: nothing is stored | aes-gcm-siv 0.12.1, as above |
| A key row of a vault process | nothing | `ASRK` as above, under the vault's root, bound to the row's first bytes (kind and root number), the name of the kind and the caller's context, behind those 11 bytes: format `ASRB` version 2 (`asr-vault-service`) | as `ASRK` | as `ASRK` |
| Data sealed by a vault process | nothing | The construction of `ASRK` for data: HKDF-SHA-384 (one-time key and nonce, from the vault's key and a fresh 32-byte salt, bound to the header and the purpose), then AES-256-GCM-SIV with the caller's label authenticated: format `ASRD` version 2 (`asr-vault-service`) | `0x0103`, `0x0002` in its header | the two above |
| A root key sealed to a host's TPM | nothing | Two random 32-byte halves, one sealed in the TPM and one in a file. HKDF-SHA-384 over both, and over a verifier's part where there is one, makes the wrapping key of an `ASRK`. The TPM gives its half only for PCR 7, the host's secret and one number of each of two counters: one goes up when the half is sealed again, and one before each attempt to do so. So neither an older sealed half opens nor one that a stopped attempt left. PCR 7 is not taken if it holds only what every host has (`asr_crypto::pcr`). The TPM's side: an AES-256 storage key (CFB mode, in the TPM), SHA-384 names and PCRs, sessions with HMAC-SHA-384 and the XOR method of the TPM specification, whose pad is HMAC-SHA-384 in counter mode. No RSA or ECC key is made or used. It rests on AES-256, HMAC and SHA-384, **and on the maker of the TPM: how it made its seed, and that it keeps it** (`asr-tpm`) | `0x0103`, `0x0002` in `ASRK`'s header | none: plain bytes to the TPM, and the two above |
| A host's quote to a verifier of ours, and the part it gets | nothing | The TPM signs its statement with HMAC-SHA-384 under 48 random bytes that this host's TPM and this verifier have. The statement holds SHA-384 of a label, both names, the question and a fresh ML-KEM-1024 public key. The part, 32 random bytes, is wrapped to that key (`ASRW`) with both names and the nonce as associated data. It rests on HMAC, SHA-384, ML-KEM-1024 and AES-256, and on the TPM. **The verifier can make such a quote itself** (`asr-attest`) | those of `ASRW` | none: the wrapped key's |
| The record of a store with an anchor | nothing | HMAC-SHA-384 over the state record, under a key that HKDF-SHA-384 makes from the same two halves with a label of its own: state record version 2 (`asr-storage`) | none: the version says it | hmac, sha2, as above |
| Hardware-compatible signatures | ECDSA P-256 | **not implemented**, and withdrawn as an exception: classical, so hardware-held signing waits for hardware that signs with ML-DSA or SLH-DSA | none | none |
| Random generation | OS CSPRNG | OS CSPRNG, no fallback | n/a | getrandom 0.4.4 |
| Transport | TLS 1.3 | ASR does no transport | n/a | n/a |

The algorithm ids (`crates/asr-crypto/src/alg.rs`) are stable and written into stored formats;
they are never renumbered. `0x030x` is ML-DSA, `0x031x` SLH-DSA and `0x040x` ML-KEM. ASR stores no SLH-DSA key in a
vault: `0x0311` names the algorithm of a policy signature, which carries it by name
(`slh-dsa-sha2-256s`). XChaCha20-Poly1305 is left out so that there is one AEAD to review;
`deny.toml` bans `chacha20poly1305`.

Two ids are **retired**: `0x0001` (AES-256-GCM) and `0x0301` (ML-DSA-65), both replaced on
2026-12-07. They stay reserved, so no later algorithm can take
them, and a reader refuses them: `AlgorithmId::from_code` returns nothing for a code in
`alg::RETIRED` (`retired_codes_stay_reserved_and_are_refused`), an object that names one is an
unsupported version, and nothing is kept to read what they wrote, because nothing was stored.

## Key separation

- **No master key.** Each vault has its own random keyring key and random vault keys
  (`crates/asr-secrets/src/keyring.rs`). Nothing derives one vault's keys from another's, or
  from anything shared by two products or two trust domains (INV-014).
- **Binding.** Every keyring and object names its trust domain, product and vault, and those
  bytes are authenticated: a keyring or object moved to another scope fails to open
  ([secret-lifecycle.md](secret-lifecycle.md)).
- **Labels.** Every HKDF `info` and every AAD built by ASR starts with `ucslabs-asr/v1` and a
  purpose, then each part with a 16-bit length prefix (`kdf::label`). The purposes in use are
  `recovery-key`, `keyring-wrap` (with the credential, `passphrase` or `recovery`),
  `keyring-body`, `jose-ml-dsa-87-seed` and `x509-ml-dsa-87-seed` (both below), and
  `symmetric-key-wrap/v1` and `symmetric-key-wrap/v1/aad` (`key_wrap`). The length prefixes make two different part
  lists encode differently (`labels_are_unambiguous`).
- **Signature contexts.** ML-DSA-87 and SLH-DSA sign with a context string (FIPS 204 and FIPS
  205 take one the same way), so a signature for one purpose never verifies for another: `ucslabs-asr/policy/v1`, `ucslabs-asr/release-manifest/v1`
  (reserved, unused), `ucslabs-asr/self-test/v1` (`sign_verify_and_domain_separation`,
  `signature_made_for_another_context_is_refused`). The prefix `ucslabs-asr/` is ASR's own:
  `SignatureContext::new` refuses any caller context that starts with it, so a product's context
  cannot collide with ASR's (`reserved_context_prefix_is_refused_but_builtins_work`).
- **JOSE signatures have no context, so their keys are kept apart instead** (`asr_crypto::jose`). RFC 9964 requires the empty context for a JWS. One condition
  holds: no key can make both empty-context and
  context-bound signatures. ASR meets it three ways:
  - Only `JoseSigningKey` signs with the empty context, and it signs with nothing else;
    `MlDsa87SigningKey` never does. Neither type converts into the other.
  - `JoseSigningKey::from_seed` does not use the caller's seed as the FIPS 204 seed. It derives
    that seed with HKDF-SHA-384 under the label `jose-ml-dsa-87-seed`, so the same 32 bytes given
    to both types make two unrelated key pairs (`the_same_seed_makes_two_unrelated_key_pairs`).
    For the same reason its seed is not RFC 9964's `priv`, which is the FIPS 204 seed itself:
    ASR can neither import nor export a private JWK (`the_seed_is_not_rfc_9964s_priv`,
    [known-limitations.md](known-limitations.md)).
  - It signs and verifies only text of the form `A.B`, the form of a compact JWS Signing Input:
    a non-empty first part, one dot and a second part, in the base64url alphabet without
    padding. The other uses of ML-DSA with the empty context sign DER (X.509) or CBOR (COSE),
    which always hold bytes outside that alphabet (a COSE `Sig_structure` starts with 0x84 or
    0x85, and DER's tags, such as 0x02 for a certificate's serial number, are control
    characters), so a JOSE key cannot be made to sign one
    (`only_text_of_the_form_is_signed_or_verified`).

  The third rule checks a form, not a JWS. ASR does not decode the header, so it signs any text of
  the form: `AAAA.AAAA`, a header that names another `alg`, or an unencoded payload (RFC 7797)
  whose bytes happen to be in the alphabet (`the_form_is_checked_not_the_header`). The JWS's own
  header and claims say what kind of token it is and which algorithm signed it; the product checks
  them, not ASR ([known-limitations.md](known-limitations.md)).

  A tripwire test, `the_two_key_types_stay_apart`, reads the code of `sign.rs` and `jose.rs` and
  fails if either gains a second signing call, a call with another context, `ml-dsa`'s `Signer`
  traits, the other's key types, or a conversion between the two. It catches what such an edit
  would plainly write, not every way round it.
- **X.509 signatures have no context either** (`asr_crypto::x509`, behind the `x509` feature). RFC 9881 requires the empty one. The same three rules as JOSE's: `X509SigningKey` is its
  own type, its FIPS 204 seed is derived under the label `x509-ml-dsa-87-seed`, and it signs and
  verifies only one whole DER SEQUENCE of 128 to 65,535 content bytes, which is never a JWS Signing
  Input, a COSE structure or a TLS 1.3 `CertificateVerify`. ASR does not decode what is in it
  ([known-limitations.md](known-limitations.md)).
- **A platform's key store gives no context either** (`asr_crypto::platform_key`, behind the `platform-key`
  feature). Android's signs with the empty one alone. ASR only verifies: with a key type
  of its own, over a label from the caller's source, one zero byte and the message. No labelled message has
  the form of a JWS Signing Input, an X.509 body, a COSE structure or a TLS 1.3 `CertificateVerify`. The label
  separates only while that key signs nothing without one ([known-limitations.md](known-limitations.md)).
- **A root's X.509 signature has no context either** (`asr_crypto::x509_root`, behind the `slh-dsa`
  feature). RFC 9909 requires the empty one. ASR only verifies, with a key type of its
  own: `SlhDsaSha2_256sVerifyingKey` takes a context that is never empty, so a policy signature does not pass
  for a certificate's, nor the other way round. ASR does not check what the signed bytes are.
- **Persistent keys and sessions are separate.** Vault keys are stored only wrapped. A session
  (from unlock to seal) holds them in locked memory; sealing drops them and invalidates every
  handle (`state-machine.md`).

## Nonces

AES-256-GCM-SIV (RFC 8452) is nonce-misuse resistant. A repeated nonce under one key does not
break it the way it breaks AES-GCM, where two messages under one nonce leak the XOR of their
plaintexts and the authentication key. Under GCM-SIV a repeat shows only that the same
plaintext, with the same associated data, was sealed twice (RFC 8452 section 9;
`a_repeated_nonce_reveals_only_that_the_message_repeated`). ASR still gives every message a fresh
random 96-bit nonce, as RFC 8452 recommends, and still bounds the messages under one key. The
bound now limits how much a random-nonce collision can ever expose; it is no longer the only
guard against a repeat.

- **Object data:** each object has a fresh random 256-bit data key used for exactly one message,
  so its data nonce cannot repeat under that key.
- **Data-key wraps:** a vault key wraps many data keys, each with a random 96-bit nonce. RFC 8452
  section 9 allows random nonces up to 2^32 messages per key (each of at most 8 GiB; ASR's wraps
  are 32 bytes). The vault refuses to wrap more than the policy's `max-wraps-per-key` under one
  vault-key version (profiles: 1,000,000) and asks for rotation. With a counter store attached
  (`asr_storage::StoredVault`), each wrap is counted on disk before the key is used, so a restart
  does not reset it ([storage.md](storage.md)). **Gap:** a vault used without one keeps the count
  per process, and someone who can write the store can lower it (`known-limitations.md`). Under
  GCM-SIV either gap costs far less than it would under GCM: a repeated nonce reveals a repeated
  wrap, not a key.
- **Keyring:** the body is sealed under a fresh random nonce each time the keyring is written,
  and each credential wrap each time it is made (creation, a credential change, a passphrase cost
  upgrade): a handful of messages per key. A credential change also makes a new keyring key.
- **No plaintext before the tag.** GCM-SIV decrypts first and checks the tag afterwards. ASR's
  `open_in_place` wipes the buffer when the tag is wrong, so a caller never sees unauthenticated
  plaintext (RFC 8452 section 9; INV-004). The primitive itself puts the ciphertext back on
  failure; ASR wipes it instead.

## Passwords

Argon2id with a floor of 64 MiB, 3 passes, 1 lane; below the floor is a policy violation,
above 4 GiB, 64 passes or 16 lanes a resource-limit error (`kdf.rs`). The 4 GiB ceiling only
bounds what a policy can ask for; it does not stop the operating system killing the process when
memory is overcommitted. So before each derivation the vault also refuses a memory cost above what
the host has free (`ResourceLimit`; on Linux only, `known-limitations.md`). The 16-byte salt is random
per keyring. A vault refuses a stored keyring whose cost is above its policy's, so a stored file
cannot make an unlock cost more than the policy allows. A stored cost between the floor and the
policy's is accepted and raised to the policy's at the next unlock (`secret-lifecycle.md`). The recovery secret is 32 random bytes, so
HKDF-SHA-384 is enough to turn it into a key.

## Key lifetimes and rotation

- **Vault keys:** a new version on `rotate_key`; objects move with `rewrap` (the data key is
  re-wrapped, the ciphertext is unchanged); an old version is dropped with `retire_key` once
  nothing uses it. At most 256 versions are kept.
- **Session:** sealed after the policy's idle time or maximum session length, whichever comes
  first.
- **Credentials**: every credential change makes a new random keyring key, seals
  the body again under it, and wraps it under both credentials, so an older stored keyring and the
  credential that opened it open no newer keyring. The vault keys are kept, so objects stay
  readable to anyone who already took them from an older keyring until they are rotated,
  rewrapped and retired ([known-limitations.md](known-limitations.md)). `Vault::reset_passphrase` sets
  a new passphrase with the recovery secret, which is kept; `change_recovery_secret` makes a new
  recovery secret with the passphrase, which is kept; `reset_passphrase_and_recovery_secret`
  makes both new with the recovery secret (the vault does not keep the passphrase, so a new key
  cannot be wrapped under it without it). A new recovery secret is lent to the caller before the
  change is committed. The vault keys are kept: what an older keyring carried, it still carries,
  so after a leak rotate, rewrap and retire them too (`known-limitations.md`). The passphrase
  cost upgrade an unlock makes is not a credential change and keeps the key.
- **Algorithm migration:** the version byte and algorithm id in every format let a reader refuse
  what it does not know. A second algorithm means a new id and a new format version, with tests
  that the old version is still read or refused on purpose. The move to AES-256-GCM-SIV and
  ML-DSA-87 (2026-12-07) did this and removed the old versions, since nothing was stored in
  them: the keyring went to version 3 and the object to version 2. The move of policy keys to
  SLH-DSA-SHA2-256s did the same, with signature file format 3.
  ASR's own name in every label changed on 2026-12-30, and with it every format that holds
  something made under a label: the keyring is at version 4, the signature file at format 4, wrapped
  keys (`ASRW`, `ASRK`), vault rows and data and the messages of `asr-attest` at version 2, and the
  TPM's host file at version 4. Every earlier version is refused ([secret-lifecycle.md](secret-lifecycle.md),
  [policy-schema.md](policy-schema.md)). Committed fixtures of the old versions stay, to prove
  each is refused.

## FIPS

Not met. The RustCrypto crates are not FIPS-validated modules. A FIPS deployment needs a
validated provider behind the same interface; none exists (`known-limitations.md`).

**Dated gap: no FIPS 140-3 validated provider.**

- **What it covers:** every primitive in the table above. The NSA advisory of 2026-12-02 asks for
  validated products; ASR's crates are not validated modules.
- **Why:** the validated options found so far (aws-lc-rs) are C and assembly, and
  ASR's cryptography is pure Rust.
- **Review by:** 2027-06.
- **Exit:** a validated provider behind the same interface. AES-256-GCM-SIV is not
  a NIST-approved mode, so a validated provider could offer only AES-GCM, and would also mean
  another format version and a decision about the mode.

## Testing the primitives

`asr-crypto` checks every primitive against values from outside our code:

| Primitive | Known answers | Source |
|---|---|---|
| AES-256-GCM-SIV | Every AES-256 vector of RFC 8452 appendix C.2 (24) and the two counter-wrap vectors of C.3, 26 in all (`rfc_8452_vectors_seal_and_open`; and with `seal_into`, from the plaintext into a separate buffer, `rfc_8452_vectors_seal_into_a_separate_buffer`). C.3's tags start `ffffffff`, so the 32-bit block counter, which starts from the tag, wraps at their second block (`the_c3_vectors_wrap_the_block_counter`) | RFC 8452, `https://www.rfc-editor.org/rfc/rfc8452.txt`, SHA-256 `ca48ec466b401ce5d68d6d1628127a1800adcc16f2573646aaa3d7df284d3c17`; extracted into `asr-crypto/src/vectors/rfc8452_aes256gcmsiv.txt`, whose header names the hash. Each vector was also checked against Python `cryptography` 47.0.0 (`AESGCMSIV`) when the file was made |
| SHA-384 | FIPS 180-4 examples | FIPS 180-4, confirmed with Python `hashlib` |
| HMAC-SHA-384 | RFC 4231 test case 1 | RFC 4231 |
| HKDF-SHA-384 | Wycheproof `hkdf_sha384_test.json` tcId 12 (salt and info set, 64 bytes out); a second vector computed independently | `C2SP/wycheproof` at commit `e0df04e0c033f2d25c5051dd06230336c7822358`; Python `cryptography` 47.0.0 |
| Argon2id | RFC 9106 section 5.3 vector | RFC 9106 |
| ML-DSA-87 | NIST ACVP keyGen, test group 3, tcIds 51 and 52; ACVP sigVer, test group 5 (ML-DSA-87, external interface, pure), tcIds 63 and 65 that must verify and 61, 66, 72 and 74 that must fail (a modified signature `z`, a modified message, a modified commitment and a modified hint) | `usnistgov/ACVP-Server` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. The keyGen files are pinned by SHA-256 when they were fetched; the sigVer cases are extracted unchanged from `internalProjection.json` (SHA-256 `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`) into `asr-crypto/src/vectors/mldsa87_sigver.txt`, whose header names the file and its SHA-256 |
| SLH-DSA-SHA2-256s | NIST ACVP keyGen, test group 9, tcIds 81 to 90, the whole public and private key compared (`acvp_keygen_known_answers`). ACVP sigGen, external interface, pure, every test of group 23 (deterministic, 195 to 201) and group 59 (hedged, 507 to 513), each whole signature compared by its SHA-384, then verified and refused with one bit flipped (`acvp_siggen_known_answers_deterministic_and_hedged`). ACVP sigVer, group 23, all 14 tests: 309 and 318 that must verify, and twelve that must fail (a modified message, `R`, `SIG_FORS` or `SIG_HT`, and a signature too short or too long) (`acvp_sigver_known_answers_the_whole_group`) | `usnistgov/ACVP-Server` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. The keyGen and sigGen files are pinned by SHA-256 when they were fetched, and the sigVer cases come from `internalProjection.json` (SHA-256 `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`), each field checked against the pinned prompt and expected results. Extracted unchanged into the four `asr-crypto/src/vectors/slhdsa_sha2_256s_*.txt` files, whose headers name each source and its SHA-256 |
| SLH-DSA-SHA2-256s on X.509 | NIST ACVP sigGen, external interface, pure, the two tests of groups 23 and 59 whose context is empty (196 and 510): each signature verifies, and is refused with one bit of it or of the message flipped, under another key, at another length and by the context-bound check. The two sigVer cases that verify with a context (309 and 318) are refused (`x509_root`) | The sigGen files above (`prompt.json` and `expectedResults.json`), extracted unchanged into `asr-crypto/src/vectors/slhdsa_sha2_256s_x509.txt`, whose header names each file and its SHA-256; a test pins each line by SHA-384 (`the_vector_file_is_the_pinned_one`) |
| ML-KEM-1024 (the `ml-kem` feature) | NIST ACVP: every ML-KEM-1024 test of keyGen (group 3, tcIds 51 to 75: the whole encapsulation key from `d` and `z`), encapsulation (group 3, 51 to 75: the whole ciphertext and K from `ek` and `m`) and encapsulationKeyCheck (group 12, 156 to 165: five keys that pass, five refused). Wycheproof `mlkem_1024_test.json`: 87 decapsulation tests by seed, the encapsulation key from the seed compared, then K: ciphertexts that decrypt, ones rejected implicitly (a bit flipped, random, CCTV's strcmp case, the implicit-rejection set of `007bsd/mlkem-implicit-rejection`, unusual matrices) and 20 of the wrong length refused (`every_known_answer_holds`). Left out: ACVP's decapsulation groups, whose keys are expanded, and 20 Wycheproof tests of a seed of the wrong length, which ASR's API cannot express, and 95 of its round 3 seeds. The wrap format by a regression value of ASR's own, not an outside answer (`the_format_has_not_moved`) | `usnistgov/ACVP-Server` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, `internalProjection.json`) and `C2SP/wycheproof` at commit `3fa63dd0344abb611f1fb1d77e119938603ea230`, extracted unchanged into `asr-crypto/src/vectors/mlkem1024.txt`, whose header names each file and its SHA-256 |
| ML-DSA-87 for JOSE | From one seed (ACVP keyGen tcId 51's): the derived FIPS 204 seed (OpenSSL's HKDF-SHA-384 over ASR's label), the public key, a deterministic empty-context signature of a JWS Signing Input that ASR reproduces byte for byte, a hedged one that verifies, and a context-bound one by the same key pair that the JOSE path refuses and the context-bound path accepts (`openssl_known_answers`); the derived seed given to `JoseSigningKey::from_seed` as if it were ASR's makes another key pair (`the_seed_is_not_rfc_9964s_priv`). The start-up self-test reads the same file (below) | Made by OpenSSL 3.5.4 on 2026-12-10, which verified each signature itself, into `asr-crypto/src/vectors/jose_mldsa87_openssl.txt`; its header gives the commands, and `jose.rs` pins each of its eight values by SHA-384. The same day OpenSSL also verified a hedged signature made by `JoseSigningKey::sign`, and refused it with a context; that was a check by hand, not a committed test |

ML-DSA signing is hedged (randomised), so signatures have no fixed known answer: the tests sign
and verify, check that two signatures of one message differ (`signing_is_hedged`), and check
domain separation and tampering. Verification has known answers: the sigVer cases above
(`acvp_sigver_known_answers`). The file with those six cases is 131 KB, and every binary that
links `asr-crypto` carries it, because the self-test runs the cases at start-up. The JOSE
vector file adds about 35 KB, for the same reason. With the `slh-dsa` feature, the six SLH-DSA
sigVer cases the self-test runs add 392 KB (each signature is 29,792 bytes); the other eight
sigVer cases (559 KB), the keyGen file and the sigGen file (with each signature as its SHA-384) are
read by tests only. The two empty-context signatures of the X.509 check add about 120 KB under the same
feature. With the `ml-kem` feature, the eight ML-KEM-1024 lines the self-test runs add
41 KB (`mlkem1024_selftest.txt`); the full file, 976 KB, is read by tests only. SLH-DSA signing is hedged too, but unlike ML-DSA it has known answers, because
FIPS 205 takes the randomness as an input: ACVP's hedged group gives it, and the module-private
`sign_raw` lets a test pass it in, which the public API does not. A key or
signature of the retired ML-DSA-65 sizes (1952 and 3309 bytes) is refused
(`ml_dsa_65_keys_and_signatures_are_refused`).

**Start-up self-test.** `self_test()` runs before the provider is reported `Available`, and any
mismatch is an error. It compares complete outputs, not prefixes: SHA-384 (FIPS 180-4 "abc"),
HMAC-SHA-384 (RFC 4231 case 1), HKDF-SHA-384 (Wycheproof tcId 12), AES-256-GCM-SIV ciphertext
and tag (all 26 RFC 8452 vectors above, each sealed in place and with `seal_into` into a separate
buffer, then opened again), Argon2id (RFC 9106 section 5.3)
ML-DSA-87 key generation (ACVP keyGen tcId 51) and, with the `slh-dsa` feature,
SLH-DSA-SHA2-256s key generation (ACVP keyGen tcId 81, the whole public key compared), and the two
empty-context signatures of the X.509 check above (`x509_root`). It also checks that the checks refuse: HMAC
verification refuses a tag with one bit flipped, the constant-time comparison answers both ways,
and AES-GCM-SIV open refuses a flipped tag bit and other associated data for every vector, and a
flipped ciphertext bit for every vector that has a ciphertext (all but C.2-1 and C.2-17, whose
plaintext is empty), so an `open` that skipped its tag check fails the self-test. It requires
exactly the 26 vectors by name and in order, so a file with one missing, or with a line repeated
in place of another, fails it. For ML-DSA
verification it runs every sigVer case above, and for each one that must verify it also checks
that one flipped message bit and one flipped signature bit are refused, so a `verify` that
always answers yes, or always no, fails the self-test. SLH-DSA verification gets the same, with
the six SLH-DSA sigVer cases above: the two that must verify (309 and 318) and one of each kind
of change that keeps the length (`a_truncated_sigver_file_fails_the_self_test`). SLH-DSA signing
is not in the start-up self-test, since one signature takes about 0.25 s and a product only
verifies. The offline signer checks it instead: `asr-policy keygen` and `sign` run the self-test
and `slh_dsa::signing_self_test` (ACVP sigGen tcId 513, hedged, the whole signature compared)
before they make or use a key. For the JOSE path it reads the OpenSSL
file above and checks the label and the derived seed, the whole public key that
`JoseSigningKey::from_seed` makes, and that OpenSSL's deterministic and hedged signatures verify
with the empty context, while the same key pair's context-bound signature, a flipped signature
bit and a flipped input bit are refused; then it signs once and verifies that. The file must hold
its eight values by name and in order (`a_damaged_vector_file_fails_the_jose_self_test`). With the
`ml-kem` feature it runs eight ML-KEM-1024 lines (`kem::self_test`): ACVP keyGen tcId 51 and
encapsulation tcId 51, whole outputs compared; encapsulationKeyCheck 156, refused, and 158; and
Wycheproof decapsulations 1 (strcmp), 2, 112 (too short, refused) and 152 (a bit flipped), each K
compared and, for each that must decapsulate, changed when one more ciphertext bit is flipped. The
file must hold that many of each kind, in that order, tcIds rising
(`a_self_test_file_short_of_a_line_fails`). Then a wrap round trip, which must refuse a flipped
ciphertext bit, another context and other associated data. On 2026-12-21 (Fedora, Linux x86-64,
release build, three runs of `self_test_is_fast`) it took 7.2, 10.5 and 9.8 ms with the feature
and 7.3, 6.3 and 8.6 ms without. It ends
with a sign and verify round trip and a check of the OS random source. In a release build it
takes about 7 ms on the development machine (Windows, three runs of `self_test_is_fast` on
2026-12-11: 7.1, 7.0 and 7.0 ms). The JOSE
check is about 3 ms of that: without it, the same day, 3.6, 4.1 and 4.1 ms, as before it was
added (4.0, 4.0 and 5.0 ms on 2026-12-07). It was about 3 ms before the move to ML-DSA-87 and the
26 AEAD vectors. With the `slh-dsa` feature it takes about 27 ms (26, 27 and 27 ms, the same
day, against 7, 8 and 5 ms without, before the two X.509 signatures; the time with them is in
[benchmarks.md](benchmarks.md)): most of the difference is the SLH-DSA key generation. The Argon2id check runs the `argon2`
primitive at the RFC's cost (32 KiB, with a secret and associated data); ASR's own `argon2id`
wrapper takes neither and refuses that cost, so the wrapper itself is checked by tests, not by a
published vector.

**SLH-DSA signing is checked before a signature leaves, which is not a fault defence.**
`SlhDsaSha2_256sSigningKey::sign` verifies each signature with its own public key, about 0.3 ms,
and returns an error instead of one that fails. That catches a fault in the top layer, a
corrupted signature and a bug. It does not catch the fault the grafting-tree attack on SPHINCS+
uses. `slh-dsa` 0.2.0, as FIPS 205 does, derives each layer's root from the signature below it
(`ht_sign` calls `xmss_pk_from_sig`, and the FORS public key comes from the FORS signature), so a
fault in a lower layer gives a signature that is consistent with itself and verifies, while an
upper layer's one-time key has signed a wrong root. With a second signature under that key, an
attacker can forge. Hedging means the attacker cannot get that second signature by asking for the
same policy again, and a policy key signs offline and rarely; nothing in the software closes it
([known-limitations.md](known-limitations.md)).

Not tested: constant-time behaviour of any primitive. We rely on the crates; RUSTSEC-2025-0144
(ML-DSA signing timing) is fixed in the `ml-dsa` version used, as `cargo deny check advisories` shows.
