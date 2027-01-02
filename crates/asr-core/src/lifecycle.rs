// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The security state machine.
//!
//! ```text
//! UNINITIALISED --begin-initialisation--> INITIALISING
//! INITIALISING  --initialisation-succeeded--> SEALED
//! INITIALISING  --initialisation-failed--> SHUTDOWN            (fail closed)
//! SEALED        --begin-unlock--> AUTHENTICATING
//! AUTHENTICATING --authentication-succeeded--> OPERATIONAL
//! AUTHENTICATING --authentication-failed--> SEALED
//! OPERATIONAL   --lock | expire--> SEALED
//! SEALED | AUTHENTICATING | OPERATIONAL --verified-critical-failure--> QUARANTINED
//! QUARANTINED   --authorised-recovery--> SEALED
//! any state but SHUTDOWN --shutdown--> SHUTDOWN                (terminal)
//! ```
//!
//! Every other pair is refused, and the refusal is recorded as an event.
//!
//! # Concurrency and in-flight operations
//!
//! A protected operation runs under an [`OperationGuard`], which holds a shared lock on the
//! state and is granted only in `OPERATIONAL`. A transition takes the lock exclusively, so it
//! waits for operations already in flight to finish; none is cut off halfway. As soon as a
//! transition is requested, a flag refuses *new* operations, so sealing cannot be starved by a
//! stream of new work (INV-007).
//!
//! # Epochs and handle invalidation
//!
//! The runtime counts an [`Epoch`]. It advances every time the state leaves `OPERATIONAL`. A
//! handle records the epoch it was issued in and is valid only while the operation guard shows
//! the same epoch, so a handle from before a seal can never be used again, even after a new
//! unlock (INV-009).
//!
//! The work a transition must do before anyone can observe the new state, such as zeroising the
//! keys of a session, runs inside [`Lifecycle::apply_with`], under the exclusive lock. If that work
//! panics, the lock is poisoned and every later operation is refused: the runtime fails closed
//! and only `SHUTDOWN` remains possible.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard};

use crate::error::{Error, ErrorKind, Result};
use crate::telemetry::{EventKind, EventSink, SecurityEvent};

/// A state of the runtime or of one session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Created, nothing done.
    Uninitialised,
    /// Probing capabilities, loading and verifying the policy.
    Initialising,
    /// Ready, holding no usable keys. Protected operations are refused.
    Sealed,
    /// An unlock is in progress.
    Authenticating,
    /// Unlocked. Protected operations are allowed.
    Operational,
    /// A verified critical failure. Operations are refused until an authorised recovery.
    Quarantined,
    /// Terminal.
    Shutdown,
}

impl State {
    /// The state's name in events and reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Uninitialised => "UNINITIALISED",
            Self::Initialising => "INITIALISING",
            Self::Sealed => "SEALED",
            Self::Authenticating => "AUTHENTICATING",
            Self::Operational => "OPERATIONAL",
            Self::Quarantined => "QUARANTINED",
            Self::Shutdown => "SHUTDOWN",
        }
    }
}

/// A request to change state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transition {
    /// Start initialisation.
    BeginInitialisation,
    /// Initialisation finished and every mandatory requirement was met.
    InitialisationSucceeded,
    /// Initialisation failed: a capability, the policy or the integrity check.
    InitialisationFailed,
    /// An authorised caller starts an unlock.
    BeginUnlock,
    /// The unlock proved the credential.
    AuthenticationSucceeded,
    /// The unlock failed.
    AuthenticationFailed,
    /// An explicit lock.
    Lock,
    /// The session lifetime ran out.
    Expire,
    /// A critical security failure that was verified, not merely suspected.
    VerifiedCriticalFailure,
    /// A recovery that the caller has authorised (the session layer checks the credential).
    AuthorisedRecovery,
    /// Controlled shutdown.
    Shutdown,
}

/// The transition table. `None` means the transition is refused.
#[must_use]
pub const fn next_state(from: State, transition: Transition) -> Option<State> {
    use State as S;
    use Transition as T;
    match (from, transition) {
        (S::Shutdown, _) => None,
        (_, T::Shutdown) => Some(S::Shutdown),
        (S::Uninitialised, T::BeginInitialisation) => Some(S::Initialising),
        (S::Initialising, T::InitialisationSucceeded) => Some(S::Sealed),
        (S::Initialising, T::InitialisationFailed) => Some(S::Shutdown),
        (S::Sealed, T::BeginUnlock) => Some(S::Authenticating),
        (S::Authenticating, T::AuthenticationSucceeded) => Some(S::Operational),
        (S::Authenticating, T::AuthenticationFailed) => Some(S::Sealed),
        (S::Operational, T::Lock | T::Expire) => Some(S::Sealed),
        (S::Sealed | S::Authenticating | S::Operational, T::VerifiedCriticalFailure) => {
            Some(S::Quarantined)
        }
        (S::Quarantined, T::AuthorisedRecovery) => Some(S::Sealed),
        _ => None,
    }
}

/// A count of operational periods. Handles are bound to the epoch they were issued in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Epoch(u64);

impl Epoch {
    /// The raw value, for binding into handles.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

#[derive(Debug)]
struct Inner {
    state: State,
    epoch: u64,
}

/// Lowers the pending-transitions count when dropped, whether the transition ended or unwound.
struct PendingGuard<'a>(&'a AtomicUsize);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A thread-safe state machine with in-flight operation tracking.
pub struct Lifecycle {
    inner: RwLock<Inner>,
    /// How many allowed transitions are waiting for in-flight operations; while non-zero, new
    /// operations are refused. Lowered by a drop guard, so an unwind lowers it too; a commit that
    /// panics poisons the lock, which keeps the runtime closed.
    transitions_pending: AtomicUsize,
    sink: Arc<dyn EventSink>,
}

impl core::fmt::Debug for Lifecycle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lifecycle")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Lifecycle {
    /// A new state machine in `UNINITIALISED`, sending events to `sink`.
    #[must_use]
    pub fn new(sink: Arc<dyn EventSink>) -> Self {
        Self {
            inner: RwLock::new(Inner {
                state: State::Uninitialised,
                epoch: 0,
            }),
            transitions_pending: AtomicUsize::new(0),
            sink,
        }
    }

    /// The current state. After a poisoned transition this still reads the last committed
    /// state, but [`Self::begin_operation`] refuses everything.
    #[must_use]
    pub fn state(&self) -> State {
        match self.inner.read() {
            Ok(inner) => inner.state,
            Err(poisoned) => poisoned.into_inner().state,
        }
    }

    /// Whether a transition panicked and the runtime is failed closed.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    /// Apply a transition.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the table refuses it, or if an earlier transition panicked
    /// (then only `Shutdown` is accepted).
    pub fn apply(&self, transition: Transition, context: &'static str) -> Result<State> {
        self.apply_with(transition, context, || {})
    }

    /// Apply a transition, running `commit` under the exclusive lock after the transition is
    /// known to be allowed and before the new state is visible. Use it to clear secrets when
    /// sealing. `commit` must not panic; if it does, the runtime fails closed.
    ///
    /// A refused transition returns at once and does not hold up other operations. The events of
    /// a transition are recorded while the exclusive lock is held, and a refusal found by the
    /// pre-check is recorded while the shared lock is held, so the sink sees all events in
    /// transition order; the sink (see `EventSink`) must therefore be quick and must not call
    /// back into this lifecycle.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`].
    pub fn apply_with<F: FnOnce()>(
        &self,
        transition: Transition,
        context: &'static str,
        commit: F,
    ) -> Result<State> {
        self.try_apply_with(transition, context, || {
            commit();
            Ok(())
        })
    }

    /// As [`Self::apply_with`], but `commit` may refuse. If it returns an error, the transition is
    /// not applied: the state and the epoch stay as they were, no state-change event is recorded,
    /// and the error is returned. `commit` runs under the exclusive lock, so what it checks cannot
    /// change before the new state is visible. A refusing `commit` must change nothing.
    ///
    /// # Errors
    ///
    /// As [`Self::apply`]; `commit`'s error.
    pub fn try_apply_with<F: FnOnce() -> Result<()>>(
        &self,
        transition: Transition,
        context: &'static str,
        commit: F,
    ) -> Result<State> {
        // Ask first, under a shared lock, whether the table allows it. A refused or doubled
        // request must not raise the pending flag, or it would turn away every operation for as
        // long as it waits for the write lock.
        if let Some(refused) = self.refusal_before_locking(transition, context) {
            return Err(refused);
        }
        self.transitions_pending.fetch_add(1, Ordering::SeqCst);
        // Lowered when this goes out of scope, also on unwind.
        let _pending = PendingGuard(&self.transitions_pending);
        self.apply_locked(transition, context, commit)
    }

    /// The refusal for a transition the table (or a poisoned lock) rules out now, else `None`.
    /// Only a pre-check: [`Self::apply_locked`] validates again under the write lock. The refusal
    /// is recorded while the shared lock is held, so it reaches the sink before any later
    /// transition can commit; the sink must not call back into this lifecycle.
    fn refusal_before_locking(
        &self,
        transition: Transition,
        context: &'static str,
    ) -> Option<Error> {
        let (inner, poisoned) = match self.inner.read() {
            Ok(inner) => (inner, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        let state = inner.state;
        if Self::allowed(state, poisoned, transition).is_some() {
            return None;
        }
        // Record while the shared lock is still held. No writer can commit meanwhile, so the
        // sink never sees a refusal naming a state that has already been left.
        self.sink.record(&SecurityEvent {
            kind: EventKind::TransitionRefused { state },
            capability: None,
            error: Some(ErrorKind::InvalidState),
            context,
        });
        drop(inner);
        Some(Error::new(ErrorKind::InvalidState, "transition refused"))
    }

    /// After a panic inside a commit, the secrets it was clearing may be half cleared. Accept
    /// nothing but shutdown then.
    fn allowed(from: State, poisoned: bool, transition: Transition) -> Option<State> {
        if poisoned && transition != Transition::Shutdown {
            None
        } else {
            next_state(from, transition)
        }
    }

    /// Apply under the write lock. Events are recorded before the lock is released, so they
    /// reach the sink in the order the transitions happened. A sink that panics poisons the lock,
    /// and the runtime fails closed.
    fn apply_locked<F: FnOnce() -> Result<()>>(
        &self,
        transition: Transition,
        context: &'static str,
        commit: F,
    ) -> Result<State> {
        let (mut inner, poisoned) = match self.inner.write() {
            Ok(inner) => (inner, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        let from = inner.state;
        let Some(to) = Self::allowed(from, poisoned, transition) else {
            self.sink.record(&SecurityEvent {
                kind: EventKind::TransitionRefused { state: from },
                capability: None,
                error: Some(ErrorKind::InvalidState),
                context,
            });
            return Err(Error::new(ErrorKind::InvalidState, "transition refused"));
        };
        commit()?;
        let invalidated = from == State::Operational && to != State::Operational;
        if invalidated {
            inner.epoch = inner.epoch.saturating_add(1);
        }
        inner.state = to;
        self.sink.record(&SecurityEvent::new(
            EventKind::StateChanged { from, to },
            context,
        ));
        if invalidated {
            self.sink
                .record(&SecurityEvent::new(EventKind::HandlesInvalidated, context));
        }
        Ok(to)
    }

    /// Start a protected operation. Granted only in `OPERATIONAL`, with no transition pending and
    /// no earlier transition poisoned. Hold the guard for the whole operation.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] otherwise.
    pub fn begin_operation(&self, context: &'static str) -> Result<OperationGuard<'_>> {
        if self.transitions_pending.load(Ordering::SeqCst) != 0 {
            return Err(self.refuse(context));
        }
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(_) => return Err(self.refuse(context)),
        };
        if guard.state != State::Operational {
            drop(guard);
            return Err(self.refuse(context));
        }
        Ok(OperationGuard { guard })
    }

    fn refuse(&self, context: &'static str) -> Error {
        self.sink.record(&SecurityEvent {
            kind: EventKind::OperationRefused,
            capability: None,
            error: Some(ErrorKind::InvalidState),
            context,
        });
        Error::new(ErrorKind::InvalidState, "operation refused in this state")
    }

    /// The event sink, for layers above that record their own events.
    #[must_use]
    pub fn sink(&self) -> &Arc<dyn EventSink> {
        &self.sink
    }
}

/// Proof that the runtime is `OPERATIONAL` for as long as this guard lives.
pub struct OperationGuard<'a> {
    guard: RwLockReadGuard<'a, Inner>,
}

impl core::fmt::Debug for OperationGuard<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OperationGuard")
            .field("epoch", &self.epoch())
            .finish()
    }
}

impl OperationGuard<'_> {
    /// The epoch this operation runs in.
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        Epoch(self.guard.epoch)
    }

    /// Check that a handle issued in `issued` is still valid in this epoch.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::HandleInvalid`] if the runtime left `OPERATIONAL` since the handle was issued.
    pub fn check_epoch(&self, issued: Epoch) -> Result<()> {
        if issued.0 == self.guard.epoch {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::HandleInvalid,
                "handle from an earlier session",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::MemorySink;

    const STATES: [State; 7] = [
        State::Uninitialised,
        State::Initialising,
        State::Sealed,
        State::Authenticating,
        State::Operational,
        State::Quarantined,
        State::Shutdown,
    ];
    const TRANSITIONS: [Transition; 11] = [
        Transition::BeginInitialisation,
        Transition::InitialisationSucceeded,
        Transition::InitialisationFailed,
        Transition::BeginUnlock,
        Transition::AuthenticationSucceeded,
        Transition::AuthenticationFailed,
        Transition::Lock,
        Transition::Expire,
        Transition::VerifiedCriticalFailure,
        Transition::AuthorisedRecovery,
        Transition::Shutdown,
    ];

    fn operational() -> (Lifecycle, Arc<MemorySink>) {
        let sink = Arc::new(MemorySink::new(64));
        let lc = Lifecycle::new(sink.clone());
        for t in [
            Transition::BeginInitialisation,
            Transition::InitialisationSucceeded,
            Transition::BeginUnlock,
            Transition::AuthenticationSucceeded,
        ] {
            lc.apply(t, "test").unwrap();
        }
        (lc, sink)
    }

    #[test]
    fn only_operational_is_reachable_through_authentication() {
        // Exhaustive: the only transition into OPERATIONAL is a successful authentication from
        // AUTHENTICATING.
        for from in STATES {
            for t in TRANSITIONS {
                if next_state(from, t) == Some(State::Operational) {
                    assert_eq!(
                        (from, t),
                        (State::Authenticating, Transition::AuthenticationSucceeded)
                    );
                }
            }
        }
    }

    #[test]
    fn shutdown_is_terminal_and_reachable_from_everywhere_else() {
        for t in TRANSITIONS {
            assert_eq!(next_state(State::Shutdown, t), None);
        }
        for from in STATES {
            if from != State::Shutdown {
                assert_eq!(
                    next_state(from, Transition::Shutdown),
                    Some(State::Shutdown)
                );
            }
        }
    }

    #[test]
    fn quarantine_leaves_only_by_authorised_recovery_or_shutdown() {
        for t in TRANSITIONS {
            match t {
                Transition::AuthorisedRecovery => {
                    assert_eq!(next_state(State::Quarantined, t), Some(State::Sealed));
                }
                Transition::Shutdown => {
                    assert_eq!(next_state(State::Quarantined, t), Some(State::Shutdown));
                }
                _ => assert_eq!(next_state(State::Quarantined, t), None),
            }
        }
    }

    #[test]
    fn required_transitions() {
        assert_eq!(
            next_state(State::Initialising, Transition::InitialisationSucceeded),
            Some(State::Sealed)
        );
        assert_eq!(
            next_state(State::Sealed, Transition::BeginUnlock),
            Some(State::Authenticating)
        );
        assert_eq!(
            next_state(State::Authenticating, Transition::AuthenticationFailed),
            Some(State::Sealed)
        );
        assert_eq!(
            next_state(State::Operational, Transition::Expire),
            Some(State::Sealed)
        );
        assert_eq!(
            next_state(State::Operational, Transition::VerifiedCriticalFailure),
            Some(State::Quarantined)
        );
    }

    #[test]
    fn operations_are_refused_outside_operational() {
        let sink = Arc::new(MemorySink::new(64));
        let lc = Lifecycle::new(sink.clone());
        assert_eq!(
            lc.begin_operation("test").unwrap_err().kind(),
            ErrorKind::InvalidState
        );
        lc.apply(Transition::BeginInitialisation, "test").unwrap();
        lc.apply(Transition::InitialisationSucceeded, "test")
            .unwrap();
        assert_eq!(
            lc.begin_operation("test").unwrap_err().kind(),
            ErrorKind::InvalidState
        );
        assert!(
            sink.events()
                .iter()
                .any(|e| e.kind == EventKind::OperationRefused)
        );
    }

    #[test]
    fn refused_transition_is_recorded() {
        let sink = Arc::new(MemorySink::new(64));
        let lc = Lifecycle::new(sink.clone());
        let err = lc
            .apply(Transition::AuthenticationSucceeded, "test")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidState);
        assert_eq!(lc.state(), State::Uninitialised);
        assert!(sink.events().iter().any(|e| matches!(
            e.kind,
            EventKind::TransitionRefused {
                state: State::Uninitialised
            }
        )));
    }

    #[test]
    fn a_refusing_commit_applies_nothing() {
        let (lc, sink) = operational();
        let epoch = lc.begin_operation("test").unwrap().epoch();
        let before = sink.events().len();
        let err = lc
            .try_apply_with(Transition::Lock, "test", || {
                Err(Error::new(ErrorKind::InvalidState, "refused by commit"))
            })
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidState);
        assert_eq!(lc.state(), State::Operational);
        assert_eq!(sink.events().len(), before);
        // Nothing is left pending, and the epoch is the same: handles still work.
        let op = lc.begin_operation("test").unwrap();
        assert!(op.check_epoch(epoch).is_ok());
        drop(op);
        assert_eq!(
            lc.try_apply_with(Transition::Lock, "test", || Ok(()))
                .unwrap(),
            State::Sealed
        );
    }

    #[test]
    fn sealing_invalidates_the_epoch_even_after_a_new_unlock() {
        let (lc, sink) = operational();
        let old = lc.begin_operation("test").unwrap().epoch();
        lc.apply(Transition::Lock, "test").unwrap();
        lc.apply(Transition::BeginUnlock, "test").unwrap();
        lc.apply(Transition::AuthenticationSucceeded, "test")
            .unwrap();
        let op = lc.begin_operation("test").unwrap();
        assert_eq!(
            op.check_epoch(old).unwrap_err().kind(),
            ErrorKind::HandleInvalid
        );
        assert!(op.check_epoch(op.epoch()).is_ok());
        assert!(
            sink.events()
                .iter()
                .any(|e| e.kind == EventKind::HandlesInvalidated)
        );
    }

    #[test]
    fn a_transition_waits_for_in_flight_operations() {
        use std::sync::mpsc;
        let (lc, _sink) = operational();
        let lc = Arc::new(lc);
        let guard = lc.begin_operation("test").unwrap();
        let (tx, rx) = mpsc::channel();
        let lc2 = Arc::clone(&lc);
        let sealer = std::thread::spawn(move || {
            let state = lc2.apply(Transition::Lock, "test");
            tx.send(()).unwrap();
            state
        });
        // While the guard lives the seal cannot complete...
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(100))
                .is_err()
        );
        // ...and new operations are refused once it is pending.
        for _ in 0..100 {
            if lc.transitions_pending.load(Ordering::SeqCst) != 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(lc.begin_operation("test").is_err());
        drop(guard);
        assert_eq!(sealer.join().unwrap().unwrap(), State::Sealed);
        assert_eq!(lc.state(), State::Sealed);
    }

    #[test]
    fn a_panic_while_sealing_fails_closed() {
        let (lc, _sink) = operational();
        let lc = Arc::new(lc);
        let lc2 = Arc::clone(&lc);
        let result = std::thread::spawn(move || {
            let _ = lc2.apply_with(Transition::Lock, "test", || panic!("commit failed"));
        })
        .join();
        assert!(result.is_err());
        assert!(lc.is_poisoned());
        assert!(lc.begin_operation("test").is_err());
        assert!(lc.apply(Transition::BeginUnlock, "test").is_err());
        assert_eq!(
            lc.apply(Transition::Shutdown, "test").unwrap(),
            State::Shutdown
        );
    }

    struct PanicSink;
    impl EventSink for PanicSink {
        fn record(&self, event: &SecurityEvent) {
            if matches!(event.kind, EventKind::StateChanged { .. }) {
                panic!("sink failed");
            }
        }
    }

    #[test]
    fn a_refused_transition_does_not_refuse_other_operations() {
        use std::sync::mpsc;
        let (lc, sink) = operational();
        let lc = Arc::new(lc);
        // An operation in flight: a granted transition would wait for it.
        let guard = lc.begin_operation("test").unwrap();
        let (tx, rx) = mpsc::channel();
        let lc2 = Arc::clone(&lc);
        let refused = std::thread::spawn(move || {
            // BeginUnlock is not allowed in OPERATIONAL.
            let r = lc2.apply(Transition::BeginUnlock, "test");
            tx.send(()).unwrap();
            r
        });
        // It returns without waiting for the guard; the generous timeout only bounds a regression.
        rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(
            refused.join().unwrap().unwrap_err().kind(),
            ErrorKind::InvalidState
        );
        assert_eq!(lc.transitions_pending.load(Ordering::SeqCst), 0);
        assert!(lc.begin_operation("test").is_ok());
        assert!(sink.events().iter().any(|e| matches!(
            e.kind,
            EventKind::TransitionRefused {
                state: State::Operational
            }
        )));
        drop(guard);
    }

    /// Checks, when it sees a refusal, that no writer can take the lock.
    struct LockProbeSink {
        lifecycle: std::sync::OnceLock<std::sync::Weak<Lifecycle>>,
        checked: AtomicUsize,
    }
    impl EventSink for LockProbeSink {
        fn record(&self, event: &SecurityEvent) {
            if !matches!(event.kind, EventKind::TransitionRefused { .. }) {
                return;
            }
            let lc = self
                .lifecycle
                .get()
                .and_then(std::sync::Weak::upgrade)
                .unwrap();
            let blocked = matches!(
                lc.inner.try_write(),
                Err(std::sync::TryLockError::WouldBlock)
            );
            assert!(blocked, "the shared lock was released before recording");
            self.checked.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_refusal_is_recorded_while_the_shared_lock_is_held() {
        let sink = Arc::new(LockProbeSink {
            lifecycle: std::sync::OnceLock::new(),
            checked: AtomicUsize::new(0),
        });
        let lc = Arc::new(Lifecycle::new(sink.clone()));
        assert!(sink.lifecycle.set(Arc::downgrade(&lc)).is_ok());
        // BeginUnlock is not allowed in UNINITIALISED.
        let err = lc.apply(Transition::BeginUnlock, "test").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidState);
        assert_eq!(sink.checked.load(Ordering::SeqCst), 1);
        // The lock is free again afterwards.
        assert!(lc.inner.try_write().is_ok());
    }

    #[test]
    fn a_panicking_sink_does_not_leave_transitions_pending() {
        let lc = Lifecycle::new(Arc::new(PanicSink));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = lc.apply(Transition::BeginInitialisation, "test");
        }));
        assert!(result.is_err());
        assert_eq!(lc.transitions_pending.load(Ordering::SeqCst), 0);
        // The lock is poisoned, so the runtime is closed all the same.
        assert!(lc.is_poisoned());
        assert!(lc.begin_operation("test").is_err());
    }

    #[test]
    fn events_follow_the_order_of_the_transitions() {
        let sink = Arc::new(MemorySink::new(100_000));
        let lc = Arc::new(Lifecycle::new(sink.clone()));
        lc.apply(Transition::BeginInitialisation, "test").unwrap();
        lc.apply(Transition::InitialisationSucceeded, "test")
            .unwrap();
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let lc = Arc::clone(&lc);
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        if lc.apply(Transition::BeginUnlock, "test").is_ok() {
                            let _ = lc.apply(Transition::AuthenticationFailed, "test");
                        }
                    }
                })
            })
            .collect();
        for w in workers {
            w.join().unwrap();
        }
        // Each recorded change must start where the previous one ended.
        let mut at = State::Sealed;
        let mut changes = 0;
        // The first two changes are the initialisation, before the threads started.
        for e in sink.events() {
            if let EventKind::StateChanged { from, to } = e.kind {
                changes += 1;
                if changes <= 2 {
                    continue;
                }
                assert_eq!(from, at);
                at = to;
            }
        }
        assert!(changes > 2);
        assert_eq!(at, lc.state());
    }
}
