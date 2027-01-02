// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR secrets: the Hardened Secret Protection System (HSPS).
//!
//! - [`SecretClass`]: what a secret is, and whether its plaintext may ever leave the vault.
//! - [`object`]: the authenticated encrypted object format, bound to its vault, product, trust
//!   domain, class and key version.
//! - [`Vault`]: a per-product, per-domain key hierarchy behind the security state machine, with
//!   opaque handles, operation-only keys, sealing, quarantine, recovery and key rotation.
//!
//! - [`CounterStore`]: where a vault keeps its failure count, quarantine and wrap counts across
//!   restarts. `asr-storage` provides one, with the folder that holds the keyring and objects.
//!
//! What this does not do yet: rollback protection against someone who can write the whole store,
//! hardware-backed unlock, TOTP and SSH operations.

pub mod class;
mod codec;
mod keyring;
pub mod object;
mod vault;

/// What a vault signature is for ([`Vault::sign`]), re-exported so that a caller of the vault
/// (the C ABI, `asr-ffi`) need not depend on `asr-crypto`.
pub use asr_crypto::sign::SignatureContext;
pub use class::SecretClass;
pub use keyring::{MAX_KEY_VERSIONS, RECOVERY_SECRET_LEN};
pub use object::{OBJECT_ID_LEN, ObjectHeader, peek_header};
pub use vault::{
    CounterStore, IntegrityResponse, MAX_WRAPS_PER_KEY, NewVault, SecretHandle, Vault, VaultConfig,
    VaultCounters,
};
