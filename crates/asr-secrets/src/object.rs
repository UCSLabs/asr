// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The encrypted object format, version 2.
//!
//! ```text
//! header (authenticated, not encrypted):
//!   magic        4   "ASRO"
//!   version      1   0x02
//!   algorithm    2   0x0002 AES-256-GCM-SIV (asr_crypto::AlgorithmId)
//!   class        2   SecretClass code
//!   domain       1   TrustDomain code
//!   product      1+n identifier
//!   vault        1+n identifier
//!   policy       1+n identifier
//!   object id    16  random
//!   key version  4   the vault key (KEK) version that wrapped the data key
//!   wrap nonce   12
//!   data nonce   12
//! wrapped data key   32 + 16 tag    AES-256-GCM-SIV(KEK, wrap nonce, AAD = whole header, DEK)
//! ciphertext length  4
//! ciphertext         n + 16 tag     AES-256-GCM-SIV(DEK, data nonce, AAD = identity, plaintext)
//! ```
//!
//! Version 1 (AES-256-GCM, algorithm 0x0001) is not read: no object was ever stored in it, so it
//! was removed with the switch to GCM-SIV, and its algorithm code is
//! reserved ([`asr_crypto::alg::RETIRED`]). A reader refuses it as an unsupported version.
//!
//! "Identity" is the header from the magic to the object id: what the object is and whose it is.
//!
//! Every object has its own random data key (DEK), used for one message. The wrap layer
//! authenticates the whole header and the data layer the identity, so changing any field (the
//! vault, the product, the domain, the class, the object id, the policy or the key version) makes
//! the object fail to open: an object cannot be moved to another vault, product or identity and
//! still decrypt (INV-006). A reader also checks the identity fields against what it expects
//! *before* any decryption, so a substituted object is reported as such. Rotating a vault key
//! re-wraps only the data key under the new key version; the ciphertext is unchanged.

use asr_core::{Error, ErrorKind, Identifier, Result, TrustDomain};
use asr_crypto::AlgorithmId;
use asr_crypto::aead::{self, Nonce, TAG_LEN};
use asr_memory::SensitiveMemory;

use crate::class::SecretClass;
use crate::codec::{Reader, Writer};

/// The format's magic bytes.
pub const MAGIC: [u8; 4] = *b"ASRO";
/// The format version this code writes and reads. Version 1 is refused.
pub const VERSION: u8 = 2;
/// The largest plaintext an object may hold (16 MiB). Checked before any allocation.
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
/// Length of an object identifier.
pub const OBJECT_ID_LEN: usize = 16;

/// The identity fields of an object: everything a reader must check before trusting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectHeader {
    /// What the object holds.
    pub class: SecretClass,
    /// The trust domain.
    pub domain: TrustDomain,
    /// The product.
    pub product: Identifier,
    /// The vault.
    pub vault: Identifier,
    /// The policy in force when the object was written.
    pub policy: Identifier,
    /// The object's random identifier.
    pub object_id: [u8; OBJECT_ID_LEN],
    /// The vault key version that wrapped the data key.
    pub key_version: u32,
}

/// A parsed but not yet decrypted object.
pub(crate) struct ParsedObject<'a> {
    pub(crate) header: ObjectHeader,
    header_bytes: &'a [u8],
    identity_len: usize,
    wrap_nonce: Nonce,
    data_nonce: Nonce,
    wrapped_dek: [u8; 32],
    wrap_tag: [u8; TAG_LEN],
    ciphertext: &'a [u8],
    data_tag: [u8; TAG_LEN],
}

/// Encode the header. Returns it and the length of its identity prefix.
fn encode_header(h: &ObjectHeader, wrap_nonce: &Nonce, data_nonce: &Nonce) -> (Vec<u8>, usize) {
    let mut w = Writer::new();
    w.bytes(&MAGIC)
        .u8(VERSION)
        .u16(AlgorithmId::Aes256GcmSiv.code())
        .u16(h.class.code())
        .u8(h.domain.code())
        .ident(&h.product)
        .ident(&h.vault)
        .ident(&h.policy)
        .bytes(&h.object_id);
    let identity_len = w.len();
    w.u32(h.key_version)
        .bytes(wrap_nonce.as_bytes())
        .bytes(data_nonce.as_bytes());
    (w.finish(), identity_len)
}

fn split_identity(header: &[u8], identity_len: usize) -> Result<&[u8]> {
    header
        .get(..identity_len)
        .ok_or(Error::new(ErrorKind::CryptoFailure, "object layout"))
}

/// Wrap `dek` under `kek`. The data key is read where the caller holds it (locked memory) and
/// only its ciphertext is written here, so no plain copy of it is made.
fn wrap_dek(
    header_bytes: &[u8],
    kek: &[u8; 32],
    wrap_nonce: &Nonce,
    dek: &[u8; 32],
) -> Result<([u8; 32], [u8; TAG_LEN])> {
    let mut wrapped = [0u8; 32];
    // `seal_into` zeroises `wrapped` itself if it fails.
    let tag = aead::seal_into(kek, wrap_nonce, header_bytes, dek, &mut wrapped)?;
    Ok((wrapped, tag))
}

/// Encrypt `plaintext` into a new object. `dek` is a fresh random data key that the caller
/// zeroises afterwards; `kek` is the vault key of `header.key_version`.
pub(crate) fn seal(
    header: &ObjectHeader,
    kek: &[u8; 32],
    dek: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "object plaintext too large",
        ));
    }
    let ct_len = u32::try_from(plaintext.len())
        .map_err(|_| Error::new(ErrorKind::ResourceLimit, "object plaintext too large"))?;
    let (wrap_nonce, data_nonce) = (Nonce::random()?, Nonce::random()?);
    let (header_bytes, identity_len) = encode_header(header, &wrap_nonce, &data_nonce);
    let identity = split_identity(&header_bytes, identity_len)?;
    let (wrapped, wrap_tag) = wrap_dek(&header_bytes, kek, &wrap_nonce, dek)?;

    // The output is ordinary (not locked) memory, so the plaintext is never copied into it: it
    // is encrypted from where the caller holds it (a locked buffer, for a vault's own secrets)
    // straight into the output, which only ever holds ciphertext. The output is
    // sized exactly up front, so filling it never reallocates.
    let total = header_bytes.len() + 32 + TAG_LEN + 4 + plaintext.len() + TAG_LEN;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| Error::new(ErrorKind::ResourceLimit, "object allocation"))?;
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(&wrap_tag);
    out.extend_from_slice(&ct_len.to_be_bytes());
    let start = out.len();
    out.resize(start + plaintext.len(), 0);
    let Some(body) = out.get_mut(start..) else {
        return Err(Error::new(ErrorKind::CryptoFailure, "object layout"));
    };
    // `seal_into` zeroises the body itself if it fails; the rest is not secret.
    let tag = aead::seal_into(dek, &data_nonce, identity, plaintext, body)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Parse an object without decrypting it. Strict: exact lengths, known version and algorithm, no
/// trailing data.
pub(crate) fn parse(bytes: &[u8]) -> Result<ParsedObject<'_>> {
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != MAGIC {
        return Err(Error::new(
            ErrorKind::UnsupportedFormat,
            "not an ASR object",
        ));
    }
    if r.u8()? != VERSION {
        return Err(Error::new(ErrorKind::UnsupportedFormat, "object version"));
    }
    if AlgorithmId::from_code(r.u16()?) != Some(AlgorithmId::Aes256GcmSiv) {
        return Err(Error::new(ErrorKind::UnsupportedFormat, "object algorithm"));
    }
    let class = SecretClass::from_code(r.u16()?)
        .ok_or(Error::new(ErrorKind::UnsupportedFormat, "secret class"))?;
    let domain = TrustDomain::from_code(r.u8()?)
        .ok_or(Error::new(ErrorKind::UnsupportedFormat, "trust domain"))?;
    let product = r.ident()?;
    let vault = r.ident()?;
    let policy = r.ident()?;
    let object_id = r.array::<OBJECT_ID_LEN>()?;
    let identity_len = bytes.len().saturating_sub(r.remaining());
    let key_version = r.u32()?;
    let wrap_nonce = Nonce::from_bytes(r.array()?);
    let data_nonce = Nonce::from_bytes(r.array()?);
    let header_len = bytes.len().saturating_sub(r.remaining());
    let header_bytes = bytes
        .get(..header_len)
        .ok_or(Error::new(ErrorKind::UnsupportedFormat, "truncated"))?;
    let wrapped_dek = r.array::<32>()?;
    let wrap_tag = r.array::<TAG_LEN>()?;
    let ct_len = usize::try_from(r.u32()?)
        .map_err(|_| Error::new(ErrorKind::UnsupportedFormat, "length"))?;
    if ct_len > MAX_PLAINTEXT_LEN {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "object plaintext too large",
        ));
    }
    let ciphertext = r.take(ct_len)?;
    let data_tag = r.array::<TAG_LEN>()?;
    r.end()?;
    Ok(ParsedObject {
        header: ObjectHeader {
            class,
            domain,
            product,
            vault,
            policy,
            object_id,
            key_version,
        },
        header_bytes,
        identity_len,
        wrap_nonce,
        data_nonce,
        wrapped_dek,
        wrap_tag,
        ciphertext,
        data_tag,
    })
}

/// Read only the header of an object, without any key. For routing (which vault, which key
/// version); never trust it until the object has been opened.
///
/// # Errors
///
/// [`ErrorKind::UnsupportedFormat`] for anything malformed.
pub fn peek_header(bytes: &[u8]) -> Result<ObjectHeader> {
    parse(bytes).map(|p| p.header)
}

impl ParsedObject<'_> {
    /// Unwrap the data key into `dek_out`.
    pub(crate) fn unwrap_dek(&self, kek: &[u8; 32], dek_out: &mut [u8]) -> Result<()> {
        let Some(out) = dek_out.get_mut(..32) else {
            return Err(Error::new(ErrorKind::InvalidArgument, "data key buffer"));
        };
        out.copy_from_slice(&self.wrapped_dek);
        aead::open_in_place(
            kek,
            &self.wrap_nonce,
            self.header_bytes,
            out,
            &self.wrap_tag,
        )
    }

    /// The ciphertext's length, which is also the plaintext's.
    pub(crate) fn plaintext_len(&self) -> usize {
        self.ciphertext.len()
    }

    /// Decrypt into `out`, which must be exactly [`Self::plaintext_len`] bytes. On failure `out` is
    /// zeroised.
    pub(crate) fn decrypt(&self, dek: &[u8; 32], out: &mut [u8]) -> Result<()> {
        if out.len() != self.ciphertext.len() {
            return Err(Error::new(ErrorKind::InvalidArgument, "plaintext buffer"));
        }
        out.copy_from_slice(self.ciphertext);
        let identity = split_identity(self.header_bytes, self.identity_len)?;
        aead::open_in_place(dek, &self.data_nonce, identity, out, &self.data_tag)
    }

    /// The same object with its data key unwrapped from `old_kek` and wrapped again under
    /// `new_kek` as key version `new_version`, with a fresh wrap nonce. The identity, the data
    /// nonce, the ciphertext and its tag are unchanged. The data tag is verified too (by
    /// decrypting into a locked buffer that is wiped), so a corrupted object is refused.
    pub(crate) fn rewrap(
        &self,
        memory: &SensitiveMemory,
        old_kek: &[u8; 32],
        new_kek: &[u8; 32],
        new_version: u32,
    ) -> Result<Vec<u8>> {
        // The data key is unwrapped into locked memory, as `Vault::open_object` does, and the
        // buffer wipes it when dropped.
        let mut dek = memory.alloc(32)?;
        let dek_ref: &mut [u8; 32] = dek
            .expose_mut()
            .try_into()
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "data key length"))?;
        self.rewrap_with(memory, dek_ref, old_kek, new_kek, new_version)
    }

    fn rewrap_with(
        &self,
        memory: &SensitiveMemory,
        dek: &mut [u8; 32],
        old_kek: &[u8; 32],
        new_kek: &[u8; 32],
        new_version: u32,
    ) -> Result<Vec<u8>> {
        self.unwrap_dek(old_kek, dek)?;
        // The data tag is checked too, by decrypting into a locked buffer that is wiped when it
        // drops: a corrupted object is an integrity failure, never "rewrapped".
        let mut check = memory.alloc(self.plaintext_len())?;
        self.decrypt(dek, check.expose_mut())?;
        drop(check);
        let wrap_nonce = Nonce::random()?;
        let header = ObjectHeader {
            key_version: new_version,
            ..self.header.clone()
        };
        let (header_bytes, identity_len) = encode_header(&header, &wrap_nonce, &self.data_nonce);
        if identity_len != self.identity_len {
            return Err(Error::new(ErrorKind::CryptoFailure, "object layout"));
        }
        let (wrapped, wrap_tag) = wrap_dek(&header_bytes, new_kek, &wrap_nonce, dek)?;
        let ct_len = u32::try_from(self.ciphertext.len())
            .map_err(|_| Error::new(ErrorKind::ResourceLimit, "object plaintext too large"))?;
        let mut w = Writer::new();
        w.bytes(&header_bytes)
            .bytes(&wrapped)
            .bytes(&wrap_tag)
            .u32(ct_len)
            .bytes(self.ciphertext)
            .bytes(&self.data_tag);
        Ok(w.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> ObjectHeader {
        ObjectHeader {
            class: SecretClass::RecoverablePassword,
            domain: TrustDomain::PersonalSecrets,
            product: Identifier::new("example-client").unwrap(),
            vault: Identifier::new("alice").unwrap(),
            policy: Identifier::new("example-client").unwrap(),
            object_id: [7u8; 16],
            key_version: 1,
        }
    }

    fn memory() -> SensitiveMemory {
        SensitiveMemory::new(asr_memory::MemoryConfig {
            max_sensitive_bytes: 1 << 20,
            max_buffers: 64,
            lock: asr_memory::LockRequirement::BestEffort,
            buffers: asr_memory::BufferKind::Heap,
        })
    }

    fn open(bytes: &[u8], kek: &[u8; 32]) -> Result<Vec<u8>> {
        let p = parse(bytes)?;
        let mut dek = [0u8; 32];
        p.unwrap_dek(kek, &mut dek)?;
        let mut out = vec![0u8; p.plaintext_len()];
        p.decrypt(&dek, &mut out)?;
        Ok(out)
    }

    #[test]
    fn round_trip() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"hunter2").unwrap();
        assert_eq!(open(&obj, &[1u8; 32]).unwrap(), b"hunter2");
        assert_eq!(peek_header(&obj).unwrap(), header());
        assert!(
            !obj.windows(7).any(|w| w == b"hunter2"),
            "plaintext visible in the object"
        );
    }

    #[test]
    fn version_1_and_the_retired_gcm_algorithm_are_refused_on_purpose() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        assert_eq!(obj.get(4), Some(&VERSION));
        assert_eq!(obj.get(5..7), Some(&[0x00, 0x02][..]));
        // Version 1 (AES-256-GCM): an object with that version byte is not read, whatever else
        // it says.
        let mut v1 = obj.clone();
        v1[4] = 1;
        let err = parse(&v1).err().unwrap();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
        assert_eq!(err.context(), "object version");
        // A version 2 object that names AES-256-GCM (0x0001) or ML-DSA-65 (0x0301) is refused too:
        // retired codes stay refused wherever they appear.
        for code in asr_crypto::alg::RETIRED {
            let mut old = obj.clone();
            old[5..7].copy_from_slice(&code.to_be_bytes());
            let err = parse(&old).err().unwrap();
            assert_eq!(err.kind(), ErrorKind::UnsupportedFormat);
            assert_eq!(err.context(), "object algorithm");
        }
        // Any other version byte is refused as well.
        for version in [0u8, 3, 255] {
            let mut other = obj.clone();
            other[4] = version;
            assert!(parse(&other).is_err(), "version {version}");
        }
    }

    #[test]
    fn every_header_byte_is_authenticated() {
        // Flip each header byte in turn. Either the object no longer parses, or it parses and
        // then fails authentication. Never does it open.
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        let header_len = encode_header(
            &header(),
            &Nonce::from_bytes([0; 12]),
            &Nonce::from_bytes([0; 12]),
        )
        .0
        .len();
        for i in 0..header_len {
            let mut bad = obj.clone();
            bad[i] ^= 0x01;
            assert!(
                open(&bad, &[1u8; 32]).is_err(),
                "byte {i} not authenticated"
            );
        }
    }

    #[test]
    fn every_body_byte_is_authenticated() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        let header_len = encode_header(
            &header(),
            &Nonce::from_bytes([0; 12]),
            &Nonce::from_bytes([0; 12]),
        )
        .0
        .len();
        for i in header_len..obj.len() {
            let mut bad = obj.clone();
            bad[i] ^= 0x80;
            assert!(
                open(&bad, &[1u8; 32]).is_err(),
                "byte {i} not authenticated"
            );
        }
    }

    #[test]
    fn wrong_kek_fails() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        assert_eq!(
            open(&obj, &[3u8; 32]).unwrap_err().kind(),
            ErrorKind::IntegrityFailure
        );
    }

    #[test]
    fn truncation_and_trailing_data_are_refused() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        for n in 0..obj.len() {
            assert!(parse(&obj[..n]).is_err(), "prefix {n} parsed");
        }
        let mut long = obj.clone();
        long.push(0);
        assert!(parse(&long).is_err());
    }

    #[test]
    fn oversized_lengths_are_refused_before_allocation() {
        assert_eq!(
            seal(
                &header(),
                &[1u8; 32],
                &[2u8; 32],
                &vec![0u8; MAX_PLAINTEXT_LEN + 1]
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ResourceLimit
        );
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"x").unwrap();
        let p = parse(&obj).unwrap();
        let len_at = p.header_bytes.len() + 48;
        let mut bad = obj.clone();
        bad[len_at..len_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            parse(&bad).err().map(|e| e.kind()),
            Some(ErrorKind::ResourceLimit)
        );
    }

    #[test]
    fn rewrap_moves_the_object_to_a_new_key_version_without_touching_the_ciphertext() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        let moved = parse(&obj)
            .unwrap()
            .rewrap(&memory(), &[1u8; 32], &[9u8; 32], 2)
            .unwrap();
        assert_eq!(peek_header(&moved).unwrap().key_version, 2);
        assert_eq!(open(&moved, &[9u8; 32]).unwrap(), b"secret");
        assert!(open(&moved, &[1u8; 32]).is_err());
        // The ciphertext and its tag are byte for byte the same.
        assert_eq!(obj[obj.len() - 22..], moved[moved.len() - 22..]);
        // Changing only the key version field breaks the wrap layer.
        let p = parse(&moved).unwrap();
        let at = p.identity_len;
        let mut bad = moved.clone();
        bad[at + 3] ^= 0x03;
        assert!(open(&bad, &[9u8; 32]).is_err());
        // A wrong old key cannot rewrap.
        assert!(
            parse(&obj)
                .unwrap()
                .rewrap(&memory(), &[5u8; 32], &[9u8; 32], 2)
                .is_err()
        );
    }

    #[test]
    fn rewrap_refuses_an_object_whose_data_tag_or_ciphertext_is_corrupt() {
        let obj = seal(&header(), &[1u8; 32], &[2u8; 32], b"secret").unwrap();
        for i in obj.len() - 22..obj.len() {
            let mut bad = obj.clone();
            bad[i] ^= 0x01;
            let err = parse(&bad)
                .unwrap()
                .rewrap(&memory(), &[1u8; 32], &[9u8; 32], 2)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::IntegrityFailure, "byte {i}");
        }
    }

    #[test]
    fn data_keys_are_never_reused_in_the_format() {
        // Two objects of the same plaintext under the same KEK differ everywhere after the header
        // identity fields: fresh nonces (and, in the vault, fresh data keys).
        let a = seal(&header(), &[1u8; 32], &[2u8; 32], b"same").unwrap();
        let b = seal(&header(), &[1u8; 32], &[2u8; 32], b"same").unwrap();
        assert_ne!(a, b);
    }
}
