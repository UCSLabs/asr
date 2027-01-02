// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Non-sensitive security events.
//!
//! A [`SecurityEvent`] is built only from enums and `&'static str`, so it cannot carry a key, a
//! password, a token or any caller data (INV-005, INV-017). The consumer supplies an
//! [`EventSink`] that forwards events to its own audit log. Some products ban logging
//! crates, so ASR depends on none and never prints.

use std::sync::{Mutex, PoisonError};

use crate::capability::Capability;
use crate::error::ErrorKind;
use crate::lifecycle::State;

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventKind {
    /// The runtime moved from one lifecycle state to another.
    StateChanged {
        /// The state before.
        from: State,
        /// The state after.
        to: State,
    },
    /// A requested transition was refused.
    TransitionRefused {
        /// The state the runtime stayed in.
        state: State,
    },
    /// An operation was refused (wrong state, policy, missing capability).
    OperationRefused,
    /// A capability probe reported a capability unavailable.
    CapabilityUnavailable,
    /// A policy was loaded and verified.
    PolicyAccepted,
    /// A policy was refused (bad signature, weakening, invalid).
    PolicyRefused,
    /// Authenticated data failed its check.
    IntegrityFailure,
    /// Authentication failed.
    AuthenticationFailed,
    /// Handles were invalidated (sealing, quarantine, shutdown).
    HandlesInvalidated,
    /// A vault's passphrase was reset with the recovery secret (the vault is `SEALED` after it).
    PassphraseReset,
    /// A vault's recovery secret was replaced; the old one no longer opens it (the vault is
    /// `SEALED` after it).
    RecoverySecretChanged,
    /// The program is the one its signed Release lists, but today is outside the dates of the
    /// certificate the Release was signed under. The start goes on: install a
    /// newer Release.
    ReleaseCertificateOutOfDate,
    /// `debugger-protection` is available, but this host gave ASR no way to wait for a debugger that was
    /// attaching when it hardened the process: it only paused, so a slow one may have been missed. The
    /// start goes on.
    AttachWaitUnavailable,
}

/// One security event. Every field is non-sensitive by type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityEvent {
    /// What happened.
    pub kind: EventKind,
    /// The capability involved, if any.
    pub capability: Option<Capability>,
    /// The error kind involved, if any.
    pub error: Option<ErrorKind>,
    /// Where, as a fixed string from the source.
    pub context: &'static str,
}

impl SecurityEvent {
    /// A new event with no capability or error attached.
    #[must_use]
    pub const fn new(kind: EventKind, context: &'static str) -> Self {
        Self {
            kind,
            capability: None,
            error: None,
            context,
        }
    }
}

/// Where events go. Implementations must not block for long and must not panic.
///
/// A sink must not call back into the lifecycle (or any vault or runtime built on it): events of a
/// transition are recorded while the lifecycle's exclusive lock is held, so that they arrive in
/// transition order, and a sink that waits for that lock deadlocks. A sink that panics poisons the
/// lock and the runtime fails closed.
pub trait EventSink: Send + Sync {
    /// Record one event.
    fn record(&self, event: &SecurityEvent);
}

/// A sink that drops every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSink;

impl EventSink for NullSink {
    fn record(&self, _event: &SecurityEvent) {}
}

/// A sink that keeps events in memory, for tests and diagnostics. Bounded: past `capacity` the
/// oldest events are dropped and counted.
#[derive(Debug)]
pub struct MemorySink {
    inner: Mutex<MemorySinkInner>,
}

#[derive(Debug)]
struct MemorySinkInner {
    events: std::collections::VecDeque<SecurityEvent>,
    capacity: usize,
    dropped: u64,
}

impl MemorySink {
    /// A sink that keeps up to `capacity` events.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(MemorySinkInner {
                events: std::collections::VecDeque::with_capacity(capacity.min(1024)),
                capacity,
                dropped: 0,
            }),
        }
    }

    /// A copy of the events kept so far, oldest first.
    #[must_use]
    pub fn events(&self) -> Vec<SecurityEvent> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.events.iter().copied().collect()
    }

    /// How many events were dropped because the sink was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dropped
    }
}

impl EventSink for MemorySink {
    fn record(&self, event: &SecurityEvent) {
        // A poisoned lock only means another thread panicked while recording; the queue itself is
        // still consistent, so keep recording rather than lose audit events.
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.capacity == 0 {
            inner.dropped = inner.dropped.saturating_add(1);
            return;
        }
        if inner.events.len() >= inner.capacity {
            inner.events.pop_front();
            inner.dropped = inner.dropped.saturating_add(1);
        }
        inner.events.push_back(*event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_sink_is_bounded() {
        let sink = MemorySink::new(2);
        for _ in 0..5 {
            sink.record(&SecurityEvent::new(EventKind::OperationRefused, "test"));
        }
        assert_eq!(sink.events().len(), 2);
        assert_eq!(sink.dropped(), 3);
    }
}
