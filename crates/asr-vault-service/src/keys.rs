// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The vault's root keys, and the key rows wrapped under them.

use std::fmt;

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::sign::MlDsa87SigningKey;
use asr_crypto::{kdf, key_wrap, random};
use asr_memory::{SecretBuf, SensitiveMemory};
use asr_vault_protocol::row::{HEADER_LEN, KEY_LEN, Row, header};

use crate::log::Reason;
use crate::policy::{KeyKind, Policy, Purpose};

/// A root key and its number.
pub struct Root {
    number: u32,
    key: SecretBuf,
}

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Root")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

impl Root {
    /// A root from the bytes that the host keeps for the vault: a credential that is sealed to the
    /// host. `key` is wiped. `number` is what key rows call it: give each new root a number that no
    /// root of this product had.
    ///
    /// `memory` is to be what `asr_runtime::start` gave, the same that the vault gets. **Nothing here or
    /// in the vault checks its kind:** a root taken from another kind of memory stays there.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the number is zero or the key is all zero, which is a
    /// placeholder; and as [`SensitiveMemory::alloc`].
    pub fn take(memory: &SensitiveMemory, number: u32, key: &mut [u8; KEY_LEN]) -> Result<Self> {
        let key = memory.alloc_from(key)?;
        if number == 0 || key.ct_eq(&[0; KEY_LEN]) {
            return Err(Error::new(ErrorKind::InvalidArgument, "vault root"));
        }
        Ok(Self { number, key })
    }
}

/// The present root, which every new row is wrapped under, and while rows move to it, the one before.
///
/// **When the old root goes:** once no stored row names it ([`Row`]'s `root`), start the vault without
/// it, and then destroy it. No request makes the vault forget a root: a product that was broken into
/// could otherwise lose every key that was not moved yet.
///
/// **What a new root does not do.** It does not change the keys: whoever has the old root and the rows
/// has them still, and only new keys help. And it ends a retired key only if nobody had its row wrapped
/// again while both roots were here.
#[derive(Debug)]
pub struct Roots {
    present: Root,
    before: Option<Root>,
}

/// 32 bytes of a key, where they stand: a row's is in secret memory, a root's where [`Root::take`] put it.
pub(crate) fn bytes(key: &SecretBuf) -> core::result::Result<&[u8; KEY_LEN], Reason> {
    key.expose().try_into().map_err(|_| Reason::Failed)
}

impl Roots {
    /// The vault's roots.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if both have one number, or are one key.
    pub fn new(present: Root, before: Option<Root>) -> Result<Self> {
        let same = |b: &Root| b.number == present.number || b.key.ct_eq(present.key.expose());
        if before.as_ref().is_some_and(same) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "two vault roots with one number or key",
            ));
        }
        Ok(Self { present, before })
    }

    fn numbered(&self, number: u32) -> Option<&Root> {
        core::iter::once(&self.present)
            .chain(&self.before)
            .find(|r| r.number == number)
    }
}

/// What a row is bound to, besides the product's own purpose: its first bytes, the name of its kind,
/// and where the product says it belongs.
fn bound(head: &[u8; HEADER_LEN], kind: &KeyKind, context: &[u8]) -> Result<Vec<u8>> {
    kdf::label("vault-row/v1", &[head, kind.name.as_bytes(), context])
}

/// Make a new key of this kind: its row, and its public key if it has one.
pub(crate) fn make(
    policy: &Policy,
    roots: &Roots,
    memory: &SensitiveMemory,
    kind: &KeyKind,
    context: &[u8],
) -> core::result::Result<(Vec<u8>, Vec<u8>), Reason> {
    let mut key = memory.alloc(KEY_LEN).map_err(|_| Reason::Failed)?;
    random::fill(key.expose_mut()).map_err(|_| Reason::Failed)?;
    let public = match kind.purpose {
        Purpose::Sign(_) => MlDsa87SigningKey::from_seed(bytes(&key)?)
            .verifying_key()
            .to_bytes(),
        Purpose::Seal(_) => Vec::new(),
    };
    Ok((wrap(policy, roots, kind, context, &key)?, public))
}

/// `key` in a row under the present root.
pub(crate) fn wrap(
    policy: &Policy,
    roots: &Roots,
    kind: &KeyKind,
    context: &[u8],
    key: &SecretBuf,
) -> core::result::Result<Vec<u8>, Reason> {
    let head = header(kind.number, roots.present.number);
    let wrapped = bound(&head, kind, context)
        .and_then(|aad| {
            let root = roots.present.key.expose().try_into();
            let root = root.map_err(|_| Error::new(ErrorKind::CryptoFailure, "vault root"))?;
            key_wrap::wrap(root, policy.rows, &aad, key.expose())
        })
        .map_err(|_| Reason::Failed)?;
    Ok([&head[..], &wrapped].concat())
}

/// Open a row, into secret memory.
pub(crate) fn unwrap(
    policy: &Policy,
    roots: &Roots,
    memory: &SensitiveMemory,
    kind: &KeyKind,
    context: &[u8],
    row: &Row<'_>,
) -> core::result::Result<SecretBuf, Reason> {
    let root = roots.numbered(row.root).ok_or(Reason::Root)?;
    let aad = bound(&row.header(), kind, context).map_err(|_| Reason::Failed)?;
    let mut key = memory.alloc(KEY_LEN).map_err(|_| Reason::Failed)?;
    key_wrap::unwrap_into(
        bytes(&root.key)?,
        policy.rows,
        &aad,
        row.wrapped,
        key.expose_mut(),
    )
    .map_err(|_| Reason::Row)?;
    Ok(key)
}
