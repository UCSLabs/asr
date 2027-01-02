// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Any bytes as a stored keyring.

use std::sync::Arc;
use std::time::Duration;

use asr_core::{Identifier, NullSink, SecurityScope, State, TrustDomain};
use asr_crypto::kdf::Argon2idParams;
use asr_memory::{LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, Vault, VaultConfig};

/// Opening parses and checks the keyring without running Argon2id; it must never panic, and a
/// vault it returns is sealed.
pub fn check(data: &[u8]) {
    let (Ok(product), Ok(vault), Ok(policy)) = (
        Identifier::new("fuzz"),
        Identifier::new("fuzz"),
        Identifier::new("fuzz"),
    ) else {
        return;
    };
    let config = VaultConfig {
        scope: SecurityScope::new(TrustDomain::PersonalSecrets, product),
        vault,
        policy,
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1,
        auth_failure_limit: 1,
        idle_timeout: Duration::from_secs(1),
        max_session: Duration::from_secs(1),
        on_integrity_failure: IntegrityResponse::Reject,
    };
    let memory = SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 16,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    });
    if let Ok(v) = Vault::open(config, memory, Arc::new(NullSink), data) {
        assert_eq!(v.state(), State::Sealed);
    }
}
