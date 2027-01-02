// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes as a stored object.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use asr_core::{Identifier, NullSink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{
    IntegrityResponse, MAX_WRAPS_PER_KEY, SecretClass, Vault, VaultConfig, peek_header,
};

const DAY: Duration = Duration::from_secs(86_400);

/// The passphrase of the test vault. Not a secret: it protects nothing.
pub(crate) const PASSPHRASE: &[u8] = b"fuzz";

/// The configuration of the test vault; the seed generator uses it too.
pub(crate) fn config() -> Option<VaultConfig> {
    let id = || Identifier::new("fuzz").ok();
    Some(VaultConfig {
        scope: SecurityScope::new(TrustDomain::PersonalSecrets, id()?),
        vault: id()?,
        policy: id()?,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: MAX_WRAPS_PER_KEY,
        auth_failure_limit: 3,
        idle_timeout: DAY,
        max_session: DAY,
        on_integrity_failure: IntegrityResponse::Reject,
    })
}

pub(crate) fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 64 << 20,
        max_buffers: 64,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

// One unlocked vault for the whole run (Argon2id runs once, here). `None` only if the test
// vault itself cannot be made, which the checks report as a failure.
static VAULT: LazyLock<Option<Vault>> = LazyLock::new(|| {
    let new = Vault::create(config()?, memory(), Arc::new(NullSink), PASSPHRASE).ok()?;
    new.vault.unlock(PASSPHRASE).ok()?;
    Some(new.vault)
});

/// Parsing must never panic, and opening must never succeed: nothing the fuzzer writes is
/// authenticated under the vault's key (INV-004). A refusal leaves the vault working and holding
/// nothing.
pub fn check(data: &[u8]) {
    let vault = VAULT.as_ref();
    assert!(vault.is_some(), "the test vault could not be made");
    let Some(vault) = vault else { return };
    let _ = peek_header(data);
    for class in SecretClass::ALL {
        assert!(vault.open_object(data, class, None).is_err());
    }
    assert_eq!(vault.state(), State::Operational);
    assert_eq!(vault.live_handles(), 0);
}
