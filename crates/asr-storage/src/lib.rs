// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! ASR storage: where a product keeps its vaults and its policy floor.
//!
//! - [`StoredVault`]: one vault in one folder. It writes the keyring before any object under a
//!   new key, keeps the vault's failure count, quarantine and wrap counts in a state record so
//!   that a restart or a second instance cannot reset them, holds the folder's lock so no second
//!   instance can open it meanwhile, refuses to retire a key version a stored object still uses,
//!   and opens each object by the id it is stored under.
//! - [`state`]: the state record format. It names the committed keyring by its SHA-384 digest,
//!   so a keyring restored or replaced on its own is refused at open.
//! - [`PolicyFloor`]: the highest policy version a product has accepted, which
//!   `asr_runtime::start` applies and raises.
//!
//! With an [`asr_core::StoreAnchor`], such as a counter in the host's TPM, the record is authenticated
//! and an older copy of the whole folder is refused ([`StoredVault::open_anchored`]).
//!
//! What it does not do (`docs/known-limitations.md`): stop someone who can write the folder of a store
//! with no anchor from restoring all of it together, or authenticate the record of one; flush a folder on Windows; delete anything.

mod codec;
pub mod floor;
mod fs;
pub mod state;
mod stored;

pub use floor::{FloorRecord, PolicyFloor};
pub use state::StateRecord;
pub use stored::{NewStoredVault, ObjectId, RestoreAnchor, StoredVault};
