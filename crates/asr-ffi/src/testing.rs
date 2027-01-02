// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the tests share: a product installed with the shipped example-client profile, signed with
//! a throwaway SLH-DSA key, in a folder of its own.

use std::path::PathBuf;
use std::sync::Arc;

use asr_core::{EventSink, MemorySink, Result};
use asr_crypto::slh_dsa::{SEED_LEN, SlhDsaSha2_256sSigningKey};

use crate::ops;

pub(crate) const PRODUCT: &str = "example-client";
pub(crate) const DOMAIN: u8 = 6;
pub(crate) const PASSPHRASE: &[u8] = b"correct horse battery staple";
pub(crate) const CONTEXT: &[u8] = b"asr-ffi-test/sign";
pub(crate) const PASSWORD_CLASS: u16 = 0x0010;

/// A folder of its own, removed when dropped.
pub(crate) struct Folder(pub(crate) PathBuf);

impl Folder {
    pub(crate) fn new(name: &str) -> Result<Self> {
        let tag = u64::from_be_bytes(asr_crypto::random::array()?);
        let path = std::env::temp_dir().join(format!("asr-ffi-{name}-{tag:016x}"));
        std::fs::create_dir_all(&path)
            .map_err(|_| asr_core::Error::new(asr_core::ErrorKind::Platform, "test folder"))?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &str {
        self.0.to_str().unwrap_or_default()
    }

    pub(crate) fn sub(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An installed product: its policy, signature, anchor and floor.
pub(crate) struct Product {
    pub(crate) policy: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) anchor: Vec<u8>,
    pub(crate) folder: Folder,
}

impl Product {
    pub(crate) fn install(name: &str) -> Result<Self> {
        let policy = include_bytes!("../../../profiles/example-client.toml").to_vec();
        let seed: [u8; SEED_LEN] = asr_crypto::random::array()?;
        let key = SlhDsaSha2_256sSigningKey::from_seed(&seed);
        let signature = asr_policy::sign_policy(&policy, &key)?.into_bytes();
        let folder = Folder::new(name)?;
        ops::create_floor(folder.path(), PRODUCT, PRODUCT)?;
        Ok(Self {
            policy,
            signature,
            anchor: key.verifying_key().to_bytes(),
            folder,
        })
    }

    pub(crate) fn args(&self) -> ops::OpenArgs<'_> {
        ops::OpenArgs {
            product: PRODUCT,
            trust_domain: DOMAIN,
            policy_id: PRODUCT,
            policy: &self.policy,
            signature: Some(&self.signature),
            anchors: vec![&self.anchor],
            floor_dir: self.folder.path(),
            harden: 0,
            contexts: vec![CONTEXT],
            windows_core_dumps: crate::abi::windows_core_dumps(),
        }
    }

    /// Start it, with a sink the test can read.
    pub(crate) fn open(&self) -> Result<(u64, Arc<MemorySink>)> {
        let sink = Arc::new(MemorySink::new(256));
        let events: Arc<dyn EventSink> = sink.clone();
        Ok((ops::open(&self.args(), events)?, sink))
    }
}
