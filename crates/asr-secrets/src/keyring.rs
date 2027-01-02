// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A vault's key hierarchy and its stored form.
//!
//! ```text
//! passphrase --Argon2id(salt, params)--> unlock key  --+
//!                                                      +--> keyring key (random) --> vault keys v1..vn (random)
//! recovery secret --HKDF-SHA-384(salt)--> recovery key --+                             |
//!                                                                                      +--> each object's data key
//! ```
//!
//! The keyring key is wrapped twice, once under each credential, so either can open the vault.
//! Every credential change (a passphrase reset, a new recovery secret) makes a new random keyring
//! key, seals the body again under it and wraps it under both credentials, so an
//! older stored keyring and the credential that opened it yield a key that opens no newer
//! keyring. The vault keys in the body are kept: whoever took them from an older keyring keeps
//! them until they are rotated, rewrapped and retired.
//! Vault keys are independent random keys, not derived from each other, so retiring a version is
//! real. Nothing in this hierarchy is shared with any other vault, product or trust domain
//! (INV-014).
//!
//! Stored form, version 4. Every seal below is AES-256-GCM-SIV (RFC 8452):
//!
//! ```text
//! header:  "ASRK" | version | domain | product | vault | Argon2id m, t, p (u32 each) | salt 16
//! passphrase wrap: nonce 12 | keyring key 32 | tag 16    AAD = label("keyring-wrap", header, "passphrase")
//! recovery wrap:   nonce 12 | keyring key 32 | tag 16    AAD = label("keyring-wrap", bound, "recovery")
//! body:            nonce 12 | length u32 | ciphertext | tag 16
//!                  AAD = label("keyring-body", header, passphrase wrap, recovery wrap)
//! body plaintext:  current version u32 | count u16 | count x (version u32 | key 32)
//! ```
//!
//! `bound` is the header with the three Argon2id cost fields set to zero, so the passphrase cost
//! can change (an upgrade after the policy raises it) by re-wrapping the passphrase slot alone:
//! the recovery wrap stays as it is. The body binds every byte before it, the whole header and
//! both wraps as stored, so either credential authenticates the whole keyring, and a wrap from
//! another keyring cannot be put beside this body. Every encode seals the body again under a fresh
//! nonce, so a change to a wrap or to the cost costs nothing more. The passphrase wrap covers the
//! whole header, so the cost is authenticated by the passphrase too. The salt never changes,
//! because the recovery key is derived from it.
//!
//! Versions 1 to 3 are not read: no product stored a keyring in them. Versions 1 and 2 were
//! AES-256-GCM, removed with the switch to GCM-SIV. Version 3 had this
//! layout under ASR's earlier name in every label. Inside version 3 the body's associated
//! data was changed once in place on 2026-12-17, the one time that a
//! format change was not a new version, because nothing was stored in it: before that the body
//! bound only `bound`.
//! The version byte is part of the header, so it is authenticated, and a keyring cannot be opened
//! as another version by changing it.

use std::collections::BTreeMap;

use asr_core::{Error, ErrorKind, Identifier, Result, SecurityScope, TrustDomain};
use asr_crypto::aead::{self, Nonce, TAG_LEN};
use asr_crypto::kdf::{self, ARGON2_SALT_LEN, Argon2idParams};
use asr_memory::{SecretBuf, SensitiveMemory};
use zeroize::Zeroize;

use crate::codec::{Reader, Writer};

const MAGIC: [u8; 4] = *b"ASRK";
/// The version this code writes and reads. Versions 1 to 3 are refused.
const VERSION: u8 = 4;
/// The most vault-key versions a keyring holds. Retire old versions after re-wrapping.
pub const MAX_KEY_VERSIONS: usize = 256;
/// Length of the recovery secret given to the user at creation.
pub const RECOVERY_SECRET_LEN: usize = 32;

fn unsupported(context: &'static str) -> Error {
    Error::new(ErrorKind::UnsupportedFormat, context)
}

fn key_ref(buf: &SecretBuf) -> Result<&[u8; 32]> {
    buf.expose()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "key length"))
}

/// The authenticated public part of a stored keyring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyringHeader {
    pub(crate) domain: TrustDomain,
    pub(crate) product: Identifier,
    pub(crate) vault: Identifier,
    pub(crate) kdf: Argon2idParams,
    pub(crate) salt: [u8; ARGON2_SALT_LEN],
}

impl KeyringHeader {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&MAGIC)
            .u8(VERSION)
            .u8(self.domain.code())
            .ident(&self.product)
            .ident(&self.vault)
            .u32(self.kdf.memory_kib)
            .u32(self.kdf.iterations)
            .u32(self.kdf.parallelism)
            .bytes(&self.salt);
        w.finish()
    }
}

/// The parts of a stored keyring that a credential change rewrites.
#[derive(Clone)]
pub(crate) struct Slots {
    pub(crate) header: KeyringHeader,
    passphrase_wrap: Wrap,
    recovery_wrap: Wrap,
}

/// A stored keyring, parsed but not opened.
pub(crate) struct StoredKeyring<'a> {
    pub(crate) header: KeyringHeader,
    slots: Slots,
    body_nonce: Nonce,
    body_ct: &'a [u8],
    body_tag: [u8; TAG_LEN],
}

#[derive(Clone, Copy)]
struct Wrap {
    nonce: Nonce,
    key: [u8; 32],
    tag: [u8; TAG_LEN],
}

impl Wrap {
    /// The stored bytes: nonce, wrapped key, tag.
    fn encode(&self) -> [u8; 12 + 32 + TAG_LEN] {
        let mut out = [0u8; 12 + 32 + TAG_LEN];
        let (nonce, rest) = out.split_at_mut(12);
        let (key, tag) = rest.split_at_mut(32);
        nonce.copy_from_slice(self.nonce.as_bytes());
        key.copy_from_slice(&self.key);
        tag.copy_from_slice(&self.tag);
        out
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            nonce: Nonce::from_bytes(r.array()?),
            key: r.array()?,
            tag: r.array()?,
        })
    }
}

#[derive(Clone, Copy)]
enum Credential {
    Passphrase,
    Recovery,
}

impl Credential {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Passphrase => b"passphrase",
            Self::Recovery => b"recovery",
        }
    }
}

/// Parse a stored keyring. Strict: known version, valid names, no trailing data. The KDF
/// parameters it names must pass [`Argon2idParams::validate`] (floor and ceilings), so a stored
/// keyring cannot lower the cost or demand unbounded memory.
pub(crate) fn parse(bytes: &[u8]) -> Result<StoredKeyring<'_>> {
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != MAGIC {
        return Err(unsupported("not an ASR keyring"));
    }
    if r.u8()? != VERSION {
        return Err(unsupported("keyring version"));
    }
    let domain = TrustDomain::from_code(r.u8()?).ok_or(unsupported("trust domain"))?;
    let product = r.ident()?;
    let vault = r.ident()?;
    let kdf = Argon2idParams {
        memory_kib: r.u32()?,
        iterations: r.u32()?,
        parallelism: r.u32()?,
    };
    kdf.validate()?;
    let salt = r.array()?;
    let header_len = bytes.len().saturating_sub(r.remaining());
    let passphrase_wrap = Wrap::read(&mut r)?;
    let recovery_wrap = Wrap::read(&mut r)?;
    let body_nonce = Nonce::from_bytes(r.array()?);
    let len = usize::try_from(r.u32()?).map_err(|_| unsupported("length"))?;
    if len > 4 + 2 + MAX_KEY_VERSIONS * 36 {
        return Err(unsupported("keyring body too large"));
    }
    let body_ct = r.take(len)?;
    let body_tag = r.array()?;
    r.end()?;
    let header = KeyringHeader {
        domain,
        product,
        vault,
        kdf,
        salt,
    };
    // The AADs are built from the header re-encoded, not from the stored bytes, so the stored
    // header must be exactly that encoding: otherwise a second spelling of the same header would
    // be accepted unauthenticated.
    if bytes.get(..header_len) != Some(header.encode().as_slice()) {
        return Err(unsupported("keyring header is not canonical"));
    }
    Ok(StoredKeyring {
        slots: Slots {
            header: header.clone(),
            passphrase_wrap,
            recovery_wrap,
        },
        header,
        body_nonce,
        body_ct,
        body_tag,
    })
}

/// What a wrap's AAD binds: the whole header (the passphrase wrap), or the header without its
/// passphrase cost (the recovery wrap).
fn aad_base(header: &KeyringHeader, with_cost: bool) -> Vec<u8> {
    if with_cost {
        header.encode()
    } else {
        KeyringHeader {
            kdf: Argon2idParams {
                memory_kib: 0,
                iterations: 0,
                parallelism: 0,
            },
            ..header.clone()
        }
        .encode()
    }
}

fn wrap_aad(header: &KeyringHeader, credential: Credential) -> Result<Vec<u8>> {
    let base = aad_base(header, matches!(credential, Credential::Passphrase));
    kdf::label("keyring-wrap", &[&base, credential.label()])
}

/// The body's AAD: every stored byte before it, the whole header and both wraps.
fn body_aad(slots: &Slots) -> Result<Vec<u8>> {
    kdf::label(
        "keyring-body",
        &[
            &slots.header.encode(),
            &slots.passphrase_wrap.encode(),
            &slots.recovery_wrap.encode(),
        ],
    )
}

/// A copy of `src` in locked memory. `src` is the caller's to wipe.
fn locked_copy(memory: &SensitiveMemory, src: &[u8]) -> Result<SecretBuf> {
    let mut buf = memory.alloc(src.len())?;
    buf.expose_mut().copy_from_slice(src);
    Ok(buf)
}

/// Read a 32-byte key into locked memory, wiping the stack copy on every path.
fn take_key(memory: &SensitiveMemory, r: &mut Reader<'_>) -> Result<SecretBuf> {
    let mut raw = r.array::<32>()?;
    let key = memory.alloc_from(&mut raw);
    raw.zeroize();
    key
}

/// Seal the keyring key under `wrapping`.
fn wrap_key(
    memory: &SensitiveMemory,
    keyring_key: &SecretBuf,
    wrapping: &SecretBuf,
    aad: &[u8],
) -> Result<Wrap> {
    let nonce = Nonce::random()?;
    let mut wrapped = locked_copy(memory, keyring_key.expose())?;
    let tag = aead::seal_in_place(key_ref(wrapping)?, &nonce, aad, wrapped.expose_mut())?;
    Ok(Wrap {
        nonce,
        key: *key_ref(&wrapped)?,
        tag,
    })
}

fn derive_unlock_key(
    memory: &SensitiveMemory,
    header: &KeyringHeader,
    passphrase: &[u8],
) -> Result<SecretBuf> {
    derive_unlock_key_with(memory, header, passphrase, asr_memory::host::free_memory())
}

/// [`derive_unlock_key`] with the host's free memory given, so a test can name it.
fn derive_unlock_key_with(
    memory: &SensitiveMemory,
    header: &KeyringHeader,
    passphrase: &[u8],
    free: Option<u64>,
) -> Result<SecretBuf> {
    // A refusal is `ResourceLimit`, which an unlock never counts as a failed attempt: a host short
    // of memory does not move a vault towards quarantine.
    header.kdf.check_free_memory(free)?;
    let mut uk = memory.alloc(32)?;
    kdf::argon2id(passphrase, &header.salt, &header.kdf, uk.expose_mut())?;
    Ok(uk)
}

fn derive_recovery_key(
    memory: &SensitiveMemory,
    header: &KeyringHeader,
    secret: &[u8],
) -> Result<SecretBuf> {
    if secret.len() != RECOVERY_SECRET_LEN {
        return Err(Error::new(
            ErrorKind::AuthenticationFailed,
            "recovery secret",
        ));
    }
    let scope = SecurityScope::new(header.domain, header.product.clone()).encode();
    let info = kdf::label("recovery-key", &[&scope, header.vault.as_str().as_bytes()])?;
    let mut rk = memory.alloc(32)?;
    kdf::hkdf_sha384(secret, &header.salt, &info, rk.expose_mut())?;
    Ok(rk)
}

/// An opened keyring: the keyring key and every vault key, in locked, zeroised memory.
pub(crate) struct Keyring {
    keyring_key: SecretBuf,
    keys: BTreeMap<u32, SecretBuf>,
    current: u32,
    /// The stored header and both wraps: re-encoding replaces only the body, unless a credential
    /// change replaces the slots.
    slots: Slots,
}

impl Keyring {
    /// A new keyring with one vault key (version 1), its stored form, and the recovery secret,
    /// which the caller shows to the user once and never stores beside the keyring.
    pub(crate) fn create(
        memory: &SensitiveMemory,
        scope: &SecurityScope,
        vault: &Identifier,
        kdf_params: Argon2idParams,
        passphrase: &[u8],
    ) -> Result<(Self, Vec<u8>, SecretBuf)> {
        kdf_params.validate()?;
        let header = KeyringHeader {
            domain: scope.domain(),
            product: scope.product().clone(),
            vault: vault.clone(),
            kdf: kdf_params,
            salt: asr_crypto::random::array()?,
        };

        let mut keyring_key = memory.alloc(32)?;
        asr_crypto::random::fill(keyring_key.expose_mut())?;
        let mut recovery_secret = memory.alloc(RECOVERY_SECRET_LEN)?;
        asr_crypto::random::fill(recovery_secret.expose_mut())?;

        let uk = derive_unlock_key(memory, &header, passphrase)?;
        let rk = derive_recovery_key(memory, &header, recovery_secret.expose())?;
        let passphrase_wrap = wrap_key(
            memory,
            &keyring_key,
            &uk,
            &wrap_aad(&header, Credential::Passphrase)?,
        )?;
        let recovery_wrap = wrap_key(
            memory,
            &keyring_key,
            &rk,
            &wrap_aad(&header, Credential::Recovery)?,
        )?;

        let mut first = memory.alloc(32)?;
        asr_crypto::random::fill(first.expose_mut())?;
        let mut keys = BTreeMap::new();
        keys.insert(1, first);
        let keyring = Self {
            keyring_key,
            keys,
            current: 1,
            slots: Slots {
                header,
                passphrase_wrap,
                recovery_wrap,
            },
        };
        let stored = keyring.encode(memory)?;
        Ok((keyring, stored, recovery_secret))
    }

    /// Open a stored keyring with the passphrase.
    pub(crate) fn open_with_passphrase(
        memory: &SensitiveMemory,
        stored: &StoredKeyring<'_>,
        passphrase: &[u8],
    ) -> Result<Self> {
        let uk = derive_unlock_key(memory, &stored.header, passphrase)?;
        Self::open_with(memory, stored, &uk, Credential::Passphrase)
    }

    /// Open a stored keyring with the recovery secret.
    pub(crate) fn open_with_recovery(
        memory: &SensitiveMemory,
        stored: &StoredKeyring<'_>,
        secret: &[u8],
    ) -> Result<Self> {
        let rk = derive_recovery_key(memory, &stored.header, secret)?;
        Self::open_with(memory, stored, &rk, Credential::Recovery)
    }

    fn open_with(
        memory: &SensitiveMemory,
        stored: &StoredKeyring<'_>,
        key: &SecretBuf,
        credential: Credential,
    ) -> Result<Self> {
        let slots = &stored.slots;
        let wrap = match credential {
            Credential::Passphrase => slots.passphrase_wrap,
            Credential::Recovery => slots.recovery_wrap,
        };
        let mut keyring_key = locked_copy(memory, &wrap.key)?;
        aead::open_in_place(
            key_ref(key)?,
            &wrap.nonce,
            &wrap_aad(&slots.header, credential)?,
            keyring_key.expose_mut(),
            &wrap.tag,
        )
        // A wrong passphrase or recovery secret looks exactly like this.
        .map_err(|_| Error::new(ErrorKind::AuthenticationFailed, "vault credential"))?;

        let mut body = locked_copy(memory, stored.body_ct)?;
        aead::open_in_place(
            key_ref(&keyring_key)?,
            &stored.body_nonce,
            &body_aad(slots)?,
            body.expose_mut(),
            &stored.body_tag,
        )
        // The credential was right, so this is tampering or corruption: of the body, of the other
        // wrap or of the header, which the body binds.
        .map_err(|_| Error::new(ErrorKind::IntegrityFailure, "keyring body"))?;

        let mut r = Reader::new(body.expose());
        let current = r.u32()?;
        let count = usize::from(r.u16()?);
        if count == 0 || count > MAX_KEY_VERSIONS {
            return Err(unsupported("keyring key count"));
        }
        let mut keys = BTreeMap::new();
        for _ in 0..count {
            let version = r.u32()?;
            let key = take_key(memory, &mut r)?;
            if keys.insert(version, key).is_some() {
                return Err(unsupported("duplicate key version"));
            }
        }
        r.end()?;
        if !keys.contains_key(&current) {
            return Err(unsupported("current key version missing"));
        }
        Ok(Self {
            keyring_key,
            keys,
            current,
            slots: slots.clone(),
        })
    }

    /// The stored form, with a fresh body under the keyring key.
    pub(crate) fn encode(&self, memory: &SensitiveMemory) -> Result<Vec<u8>> {
        self.encode_with(memory, &self.keyring_key, &self.slots)
    }

    /// The stored form: this keyring's vault keys in a body sealed under `keyring_key`, beside
    /// `slots`, which must wrap that key. The keyring adopts neither (see [`Self::adopt`]).
    fn encode_with(
        &self,
        memory: &SensitiveMemory,
        keyring_key: &SecretBuf,
        slots: &Slots,
    ) -> Result<Vec<u8>> {
        let count = u16::try_from(self.keys.len()).map_err(|_| unsupported("keyring key count"))?;
        let body_len = 4 + 2 + self.keys.len() * 36;
        // Written straight into locked memory: a growing Vec could leave copies of the vault keys
        // behind in freed heap when it reallocates.
        let mut body = memory.alloc(body_len)?;
        {
            let out = body.expose_mut();
            let mut at = 0usize;
            let mut put = |bytes: &[u8]| -> Result<()> {
                let end = at
                    .checked_add(bytes.len())
                    .ok_or(unsupported("keyring layout"))?;
                out.get_mut(at..end)
                    .ok_or(unsupported("keyring layout"))?
                    .copy_from_slice(bytes);
                at = end;
                Ok(())
            };
            put(&self.current.to_be_bytes())?;
            put(&count.to_be_bytes())?;
            for (version, key) in &self.keys {
                put(&version.to_be_bytes())?;
                put(key.expose())?;
            }
            if at != body_len {
                return Err(Error::new(ErrorKind::CryptoFailure, "keyring layout"));
            }
        }
        let header = slots.header.encode();
        let nonce = Nonce::random()?;
        let tag = aead::seal_in_place(
            key_ref(keyring_key)?,
            &nonce,
            &body_aad(slots)?,
            body.expose_mut(),
        )?;
        let len = u32::try_from(body_len).map_err(|_| unsupported("length"))?;
        let mut w = Writer::new();
        w.bytes(&header)
            .bytes(slots.passphrase_wrap.nonce.as_bytes())
            .bytes(&slots.passphrase_wrap.key)
            .bytes(&slots.passphrase_wrap.tag)
            .bytes(slots.recovery_wrap.nonce.as_bytes())
            .bytes(&slots.recovery_wrap.key)
            .bytes(&slots.recovery_wrap.tag)
            .bytes(nonce.as_bytes())
            .u32(len)
            .bytes(body.expose())
            .bytes(&tag);
        Ok(w.finish())
    }

    /// Slots and stored form for the same passphrase at cost `kdf_params`, leaving the keyring as
    /// it is; call [`Self::adopt`] with the slots once the stored form is safe to keep. This is the
    /// cost upgrade an unlock makes, not a credential change: the keyring key is kept, because the
    /// recovery secret, which a new key would have to be wrapped under too, is not at hand. The
    /// recovery wrap does not bind the passphrase cost, so it is kept as it is, byte for byte. The
    /// passphrase wrap is made again under the new cost, and the body sealed again over both.
    pub(crate) fn with_new_cost(
        &self,
        memory: &SensitiveMemory,
        passphrase: &[u8],
        kdf_params: Argon2idParams,
    ) -> Result<(Slots, Vec<u8>)> {
        kdf_params.validate()?;
        let header = KeyringHeader {
            kdf: kdf_params,
            ..self.slots.header.clone()
        };
        let uk = derive_unlock_key(memory, &header, passphrase)?;
        let passphrase_wrap = wrap_key(
            memory,
            &self.keyring_key,
            &uk,
            &wrap_aad(&header, Credential::Passphrase)?,
        )?;
        let slots = Slots {
            header,
            passphrase_wrap,
            recovery_wrap: self.slots.recovery_wrap,
        };
        let stored = self.encode_with(memory, &self.keyring_key, &slots)?;
        Ok((slots, stored))
    }

    /// The stored form after a credential change: a new random keyring key, wrapped under
    /// `passphrase` at cost `kdf_params` and under `recovery_secret`, and the same vault keys in a
    /// body sealed under it. The keyring itself is left as it is; a vault that holds
    /// it opens the stored form again. The old keyring key opens nothing in the result, so an
    /// older stored keyring and the credential that opened it no longer reach any newer keyring.
    /// The vault keys stay: what an old keyring already held, it still holds, and with them every
    /// object wrapped under them, older or newer.
    ///
    /// The caller has proved one credential by opening this keyring with it, and passes both the
    /// credentials the result is to open with: a reset passes the new passphrase and the recovery
    /// secret it was proved with, a new recovery secret the passphrase and the new secret.
    pub(crate) fn rekeyed(
        &self,
        memory: &SensitiveMemory,
        passphrase: &[u8],
        kdf_params: Argon2idParams,
        recovery_secret: &[u8],
    ) -> Result<Vec<u8>> {
        kdf_params.validate()?;
        let header = KeyringHeader {
            kdf: kdf_params,
            ..self.slots.header.clone()
        };
        let mut keyring_key = memory.alloc(32)?;
        asr_crypto::random::fill(keyring_key.expose_mut())?;
        let rk = derive_recovery_key(memory, &header, recovery_secret)?;
        let recovery_wrap = wrap_key(
            memory,
            &keyring_key,
            &rk,
            &wrap_aad(&header, Credential::Recovery)?,
        )?;
        drop(rk);
        let uk = derive_unlock_key(memory, &header, passphrase)?;
        let passphrase_wrap = wrap_key(
            memory,
            &keyring_key,
            &uk,
            &wrap_aad(&header, Credential::Passphrase)?,
        )?;
        let slots = Slots {
            header,
            passphrase_wrap,
            recovery_wrap,
        };
        self.encode_with(memory, &keyring_key, &slots)
    }

    /// The Argon2id cost the passphrase slot uses now.
    pub(crate) fn kdf(&self) -> Argon2idParams {
        self.slots.header.kdf
    }

    /// Take the slots from [`Self::with_new_cost`].
    pub(crate) fn adopt(&mut self, slots: Slots) {
        self.slots = slots;
    }

    /// The current vault-key version.
    pub(crate) fn current(&self) -> u32 {
        self.current
    }

    /// The vault key of `version`, if the keyring still holds it.
    pub(crate) fn key(&self, version: u32) -> Option<Result<&[u8; 32]>> {
        self.keys.get(&version).map(key_ref)
    }

    /// Add a new random vault key and make it current, and return its version and the new stored
    /// form. Older versions stay, for reading and re-wrapping, until retired. On any error the
    /// keyring is exactly as it was.
    pub(crate) fn rotate(&mut self, memory: &SensitiveMemory) -> Result<(u32, Vec<u8>)> {
        if self.keys.len() >= MAX_KEY_VERSIONS {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "retire old key versions first",
            ));
        }
        let previous = self.current;
        let next = previous.checked_add(1).ok_or(Error::new(
            ErrorKind::ResourceLimit,
            "key version space exhausted",
        ))?;
        if self.keys.contains_key(&next) {
            // Unreachable while `current` is the highest version, but the rollback below removes
            // `next`, so it must never be a key that was already there.
            return Err(Error::new(
                ErrorKind::InvalidState,
                "key version already exists",
            ));
        }
        let mut key = memory.alloc(32)?;
        asr_crypto::random::fill(key.expose_mut())?;
        self.keys.insert(next, key);
        self.current = next;
        match self.encode(memory) {
            Ok(stored) => Ok((next, stored)),
            Err(error) => {
                self.keys.remove(&next);
                self.current = previous;
                Err(error)
            }
        }
    }

    /// Remove an old vault key and return the new stored form. Objects still wrapped under it can
    /// no longer be opened, so the caller re-wraps them first. The current version cannot be
    /// retired. On any error the keyring is exactly as it was.
    pub(crate) fn retire(&mut self, memory: &SensitiveMemory, version: u32) -> Result<Vec<u8>> {
        if version == self.current {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "cannot retire the current key",
            ));
        }
        let removed = self.keys.remove(&version).ok_or(Error::new(
            ErrorKind::InvalidArgument,
            "unknown key version",
        ))?;
        match self.encode(memory) {
            Ok(stored) => Ok(stored),
            Err(error) => {
                self.keys.insert(version, removed);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asr_core::TrustDomain;
    use asr_memory::{LockRequirement, MemoryConfig};

    const PASS: &[u8] = b"unit test passphrase";

    fn memory() -> SensitiveMemory {
        SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: 1 << 20,
            max_buffers: 512,
            lock: LockRequirement::BestEffort,
            buffers: asr_memory::BufferKind::Heap,
        })
    }

    /// A fresh keyring, its stored form and its recovery secret.
    fn fresh(memory: &SensitiveMemory) -> (Keyring, Vec<u8>, Vec<u8>) {
        let scope = SecurityScope::new(TrustDomain::PersonalSecrets, Identifier::new("p").unwrap());
        let vault = Identifier::new("v").unwrap();
        let (keyring, stored, secret) =
            Keyring::create(memory, &scope, &vault, Argon2idParams::FLOOR, PASS).unwrap();
        (keyring, stored, secret.expose().to_vec())
    }

    #[test]
    fn a_cost_the_host_cannot_hold_is_refused_before_deriving() {
        let floor = Argon2idParams::FLOOR;
        let need = u64::from(floor.memory_kib) * 1024;
        let refused = floor.check_free_memory(Some(need - 1)).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ResourceLimit);
        assert_eq!(
            refused.context(),
            "argon2id memory above what the host has free"
        );
        assert_eq!(
            floor.check_free_memory(Some(0)).unwrap_err().kind(),
            ErrorKind::ResourceLimit
        );
        // Exactly what is free fits, and more does.
        assert!(floor.check_free_memory(Some(need)).is_ok());
        assert!(floor.check_free_memory(Some(u64::MAX)).is_ok());
        // At the 4 GiB ceiling the figure is taken in u64, so it cannot overflow.
        let ceiling = Argon2idParams {
            memory_kib: Argon2idParams::MAX_MEMORY_KIB,
            ..floor
        };
        assert!(ceiling.check_free_memory(Some(4 << 30)).is_ok());
        assert!(ceiling.check_free_memory(Some((4 << 30) - 1)).is_err());
    }

    #[test]
    fn where_free_memory_is_unknown_the_derivation_goes_ahead() {
        assert!(Argon2idParams::FLOOR.check_free_memory(None).is_ok());
    }

    #[test]
    fn the_unlock_key_is_derived_only_after_the_check() {
        let memory = memory();
        let (_, stored, _) = fresh(&memory);
        let header = parse(&stored).unwrap().header;
        let need = u64::from(header.kdf.memory_kib) * 1024;
        let refused = derive_unlock_key_with(&memory, &header, PASS, Some(need - 1)).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ResourceLimit);
        // Refused before it took its locked buffer, so nothing is left counted.
        assert_eq!(memory.stats().live_buffers, 0);
        let derived = derive_unlock_key_with(&memory, &header, PASS, Some(need)).unwrap();
        assert_eq!(
            derived.expose(),
            derive_unlock_key_with(&memory, &header, PASS, None)
                .unwrap()
                .expose()
        );
    }

    #[test]
    fn a_new_keyring_is_version_4() {
        let (_, stored, _) = fresh(&memory());
        assert_eq!(stored.get(..4), Some(&MAGIC[..]));
        assert_eq!(stored.get(4), Some(&4));
        assert_eq!(VERSION, 4);
        assert!(parse(&stored).is_ok());
    }

    #[test]
    fn versions_1_to_3_and_every_other_version_are_refused_on_purpose() {
        let (_, stored, _) = fresh(&memory());
        // Versions 1 and 2 were AES-256-GCM keyrings, and
        // version 3 was made under another label. They are not read, whatever else the
        // bytes say; nor is any version this code has never written.
        for version in [0u8, 1, 2, 3, 5, 255] {
            let mut old = stored.clone();
            old[4] = version;
            let err = parse(&old).err().unwrap();
            assert_eq!(
                err.kind(),
                ErrorKind::UnsupportedFormat,
                "version {version}"
            );
            assert_eq!(err.context(), "keyring version", "version {version}");
        }
    }

    #[test]
    fn a_cost_upgrade_changes_only_the_passphrase_slot_and_keeps_the_key() {
        let memory = memory();
        let (keyring, stored, secret) = fresh(&memory);
        // A different cost from the one the keyring was made at, so the header changes: the kept
        // recovery wrap still opening shows its associated data does not bind the cost.
        let dearer = Argon2idParams {
            iterations: Argon2idParams::FLOOR.iterations + 1,
            ..Argon2idParams::FLOOR
        };
        let (slots, rewritten) = keyring.with_new_cost(&memory, PASS, dearer).unwrap();
        // The recovery wrap is kept byte for byte, so the recovery secret still opens it.
        let before = parse(&stored).unwrap().slots;
        assert_eq!(before.header.kdf, Argon2idParams::FLOOR);
        assert_eq!(slots.recovery_wrap.encode(), before.recovery_wrap.encode());
        let parsed = parse(&rewritten).unwrap();
        assert_eq!(parsed.slots.header.kdf, dearer);
        let by_recovery = Keyring::open_with_recovery(&memory, &parsed, &secret).unwrap();
        let by_passphrase = Keyring::open_with_passphrase(&memory, &parsed, PASS).unwrap();
        // Not a credential change: the keyring key is the same.
        assert_eq!(
            by_recovery.keyring_key.expose(),
            keyring.keyring_key.expose()
        );
        assert_eq!(
            by_passphrase.keyring_key.expose(),
            keyring.keyring_key.expose()
        );
    }

    /// The vault keys a keyring holds, by version.
    fn vault_keys(keyring: &Keyring) -> Vec<(u32, Vec<u8>)> {
        keyring
            .keys
            .iter()
            .map(|(v, k)| (*v, k.expose().to_vec()))
            .collect()
    }

    #[test]
    fn a_credential_change_makes_a_new_keyring_key_and_keeps_the_vault_keys() {
        let memory = memory();
        let (mut keyring, _, secret) = fresh(&memory);
        keyring.rotate(&memory).unwrap();
        let rekeyed = keyring
            .rekeyed(&memory, b"new", Argon2idParams::FLOOR, &secret)
            .unwrap();
        let parsed = parse(&rekeyed).unwrap();
        let by_passphrase = Keyring::open_with_passphrase(&memory, &parsed, b"new").unwrap();
        let by_recovery = Keyring::open_with_recovery(&memory, &parsed, &secret).unwrap();
        for opened in [&by_passphrase, &by_recovery] {
            assert_ne!(opened.keyring_key.expose(), keyring.keyring_key.expose());
            assert_eq!(vault_keys(opened), vault_keys(&keyring));
            assert_eq!(opened.current(), 2);
        }
        assert_eq!(
            by_passphrase.keyring_key.expose(),
            by_recovery.keyring_key.expose()
        );
        let old = Keyring::open_with_passphrase(&memory, &parsed, PASS)
            .err()
            .unwrap();
        assert_eq!(old.kind(), ErrorKind::AuthenticationFailed);
        // Two changes never make the same key.
        let again = keyring
            .rekeyed(&memory, b"new", Argon2idParams::FLOOR, &secret)
            .unwrap();
        let again = Keyring::open_with_recovery(&memory, &parse(&again).unwrap(), &secret).unwrap();
        assert_ne!(again.keyring_key.expose(), by_recovery.keyring_key.expose());
    }

    #[test]
    fn a_new_recovery_secret_replaces_the_old_one() {
        let memory = memory();
        let (keyring, _, old_secret) = fresh(&memory);
        let new_secret = [7u8; RECOVERY_SECRET_LEN];
        let rekeyed = keyring
            .rekeyed(&memory, PASS, Argon2idParams::FLOOR, &new_secret)
            .unwrap();
        let parsed = parse(&rekeyed).unwrap();
        Keyring::open_with_recovery(&memory, &parsed, &new_secret).unwrap();
        Keyring::open_with_passphrase(&memory, &parsed, PASS).unwrap();
        let old = Keyring::open_with_recovery(&memory, &parsed, &old_secret)
            .err()
            .unwrap();
        assert_eq!(old.kind(), ErrorKind::AuthenticationFailed);
    }

    /// Byte ranges of a stored keyring: the header, each wrap (60 bytes), and the rest.
    fn split(stored: &[u8]) -> (usize, usize, usize) {
        let header = parse(stored).unwrap().header.encode().len();
        (header, header + 60, header + 120)
    }

    #[test]
    fn a_wrap_from_an_older_keyring_does_not_open_the_new_body() {
        let memory = memory();
        let (keyring, before, secret) = fresh(&memory);
        let after = keyring
            .rekeyed(&memory, b"new", Argon2idParams::FLOOR, &secret)
            .unwrap();
        let (p, r, end) = split(&after);
        // The old passphrase wrap, beside the new recovery wrap and body: the old passphrase
        // opens the old keyring key from it, and that key does not open the new body.
        let mut spliced = after.clone();
        spliced[p..r].copy_from_slice(&before[p..r]);
        let err = Keyring::open_with_passphrase(&memory, &parse(&spliced).unwrap(), PASS)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
        // The same for the old recovery wrap.
        let mut spliced = after.clone();
        spliced[r..end].copy_from_slice(&before[r..end]);
        let err = Keyring::open_with_recovery(&memory, &parse(&spliced).unwrap(), &secret)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
        // The old body beside the new wraps: the new key does not open it.
        let mut spliced = after[..end].to_vec();
        spliced.extend_from_slice(&before[end..]);
        let err = Keyring::open_with_passphrase(&memory, &parse(&spliced).unwrap(), b"new")
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
    }

    #[test]
    fn the_body_binds_both_wraps_and_the_cost() {
        let memory = memory();
        let (keyring, stored, secret) = fresh(&memory);
        // A wrap re-sealed under the same key and AAD but a fresh nonce is a valid wrap of the
        // same keyring key: only the body's binding refuses it.
        let (p, r, _) = split(&stored);
        let mut rewrapped = stored.clone();
        let fresh_wrap = wrap_key(
            &memory,
            &keyring.keyring_key,
            &derive_recovery_key(&memory, &keyring.slots.header, &secret).unwrap(),
            &wrap_aad(&keyring.slots.header, Credential::Recovery).unwrap(),
        )
        .unwrap();
        rewrapped[r..r + 60].copy_from_slice(&fresh_wrap.encode());
        let parsed = parse(&rewrapped).unwrap();
        let err = Keyring::open_with_recovery(&memory, &parsed, &secret)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
        let err = Keyring::open_with_passphrase(&memory, &parsed, PASS)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
        // A cost changed in storage, to one the parser accepts: the recovery wrap does not bind
        // it, but the body does, so the recovery secret no longer opens a keyring whose cost was
        // changed under it.
        let mut dearer = stored.clone();
        let at = p - ARGON2_SALT_LEN - 8;
        dearer[at..at + 4].copy_from_slice(&(Argon2idParams::FLOOR.iterations + 1).to_be_bytes());
        let parsed = parse(&dearer).unwrap();
        assert_eq!(
            parsed.header.kdf.iterations,
            Argon2idParams::FLOOR.iterations + 1
        );
        let err = Keyring::open_with_recovery(&memory, &parsed, &secret)
            .err()
            .unwrap();
        assert_eq!(err.kind(), ErrorKind::IntegrityFailure);
    }

    #[test]
    fn rotate_refuses_a_version_that_exists_and_changes_nothing() {
        let memory = memory();
        let (mut keyring, _, _) = fresh(&memory);
        // A keyring whose next version is taken (cannot happen through the API).
        let mut extra = memory.alloc(32).unwrap();
        asr_crypto::random::fill(extra.expose_mut()).unwrap();
        keyring.keys.insert(2, extra);
        let before = keyring.keys.get(&2).unwrap().expose().to_vec();
        let err = keyring.rotate(&memory).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidState);
        assert_eq!(keyring.current(), 1);
        assert_eq!(keyring.keys.get(&2).unwrap().expose(), before.as_slice());
        assert_eq!(keyring.keys.len(), 2);
    }
}
