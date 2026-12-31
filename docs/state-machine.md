# ASR state machine

The security state machine is `asr_core::Lifecycle` (`crates/asr-core/src/lifecycle.rs`). It has
seven states and eleven transitions, and one pure function, `next_state`, decides which pairs are
allowed. This document reproduces that function as a table, then describes epochs, in-flight
operations, poisoning, and how `asr_secrets::Vault` maps its operations onto transitions. Every
vault has its own `Lifecycle`; there is no process-wide instance.

## States

| State | Meaning (from the code) |
|---|---|
| `UNINITIALISED` | Created, nothing done. |
| `INITIALISING` | Probing capabilities, loading and verifying the policy. |
| `SEALED` | Ready, holding no usable keys. Protected operations are refused. |
| `AUTHENTICATING` | An unlock is in progress. |
| `OPERATIONAL` | Unlocked. Protected operations are allowed. |
| `QUARANTINED` | A verified critical failure. Operations are refused until an authorised recovery. |
| `SHUTDOWN` | Terminal. |

## Transitions

| Transition | Meaning |
|---|---|
| `BeginInitialisation` | Start initialisation. |
| `InitialisationSucceeded` | Initialisation finished and every mandatory requirement was met. |
| `InitialisationFailed` | A capability, the policy or the integrity check failed. |
| `BeginUnlock` | An authorised caller starts an unlock. |
| `AuthenticationSucceeded` | The unlock proved the credential. |
| `AuthenticationFailed` | The unlock failed. |
| `Lock` | An explicit lock. |
| `Expire` | The session lifetime ran out. |
| `VerifiedCriticalFailure` | A critical failure that was verified, not merely suspected. |
| `AuthorisedRecovery` | A recovery the caller has authorised (the session layer checks the credential). |
| `Shutdown` | Controlled shutdown. |

## The full table

The table gives the state reached, or a dash where `next_state` returns `None` (the transition is
refused). It is produced from the `match` in `next_state`. Its arms are, in order: any transition
from `SHUTDOWN` is refused; `Shutdown` from any other state goes to `SHUTDOWN`; then nine
more arms (one of them covers `Lock` and `Expire`, one covers three source states); every other
pair is refused.

| From \ Transition | BeginInit | InitOK | InitFail | BeginUnlock | AuthOK | AuthFail | Lock | Expire | VerifiedCritical | Recovery | Shutdown |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `UNINITIALISED` | INITIALISING | - | - | - | - | - | - | - | - | - | SHUTDOWN |
| `INITIALISING` | - | SEALED | SHUTDOWN | - | - | - | - | - | - | - | SHUTDOWN |
| `SEALED` | - | - | - | AUTHENTICATING | - | - | - | - | QUARANTINED | - | SHUTDOWN |
| `AUTHENTICATING` | - | - | - | - | OPERATIONAL | SEALED | - | - | QUARANTINED | - | SHUTDOWN |
| `OPERATIONAL` | - | - | - | - | - | - | SEALED | SEALED | QUARANTINED | - | SHUTDOWN |
| `QUARANTINED` | - | - | - | - | - | - | - | - | - | SEALED | SHUTDOWN |
| `SHUTDOWN` | - | - | - | - | - | - | - | - | - | - | - |

That is 18 allowed pairs out of 77. The unit tests in the same file check four properties
exhaustively over all 77 pairs:

- The only transition into `OPERATIONAL` is `AuthenticationSucceeded` from `AUTHENTICATING`.
- `SHUTDOWN` is terminal and `Shutdown` is accepted from every other state.
- `QUARANTINED` leaves only by `AuthorisedRecovery` (to `SEALED`) or `Shutdown`.
- The five transitions that the design requires (initialised, begin unlock, failed authentication,
  expiry, verified critical failure) exist.

Notes on the table:

- `Lock` and `Expire` are accepted only from `OPERATIONAL`. Locking a vault that is already
  `SEALED` is refused with `ErrorKind::InvalidState`.
- A failed unlock returns to `SEALED`, not to a counting state. Counting failures is the vault's
  job (below).
- `INITIALISING` fails closed: `InitialisationFailed` goes to `SHUTDOWN`, not to `SEALED`.
- There is no transition from `QUARANTINED` to `AUTHENTICATING`. Recovery goes through `SEALED`
  and then a normal unlock.

A refused transition returns `ErrorKind::InvalidState` and records an
`EventKind::TransitionRefused { state }` event, where `state` is the state the machine stayed in.

## Protected operations and in-flight work

`Lifecycle` holds an `RwLock` around the state and the epoch, and an `AtomicUsize` named
`transitions_pending`.

- A protected operation calls `begin_operation`, which returns an `OperationGuard` holding the
  **shared** lock. It is granted only if `transitions_pending` is 0, the lock is not poisoned and
  the state is `OPERATIONAL`. Otherwise it returns `InvalidState` and records
  `EventKind::OperationRefused`.
- A transition (`apply` or `apply_with`) increments `transitions_pending` first, then takes the
  **exclusive** lock, which waits for every guard to drop. While it waits, new operations are
  refused. So a stream of new work cannot starve a seal, and no operation in flight is cut off
  half way (INV-007).
- `apply_with(transition, context, commit)` runs `commit` under the exclusive lock, after the
  table has allowed the transition and before the new state is visible. This is where the vault
  drops its keyring and decrypted secrets. `commit` must not panic.
- `try_apply_with(transition, context, commit)` is the same with a `commit` that may refuse: if it
  returns an error, nothing is applied (the state and the epoch stay, no `StateChanged` event) and
  the error is returned (`a_refusing_commit_applies_nothing`). A refusing `commit` changes nothing.
  The vault uses it for the commits that must check, under the lock, that what they were built
  from is still current.
- After the commit, the state is set and a `StateChanged { from, to }` event is recorded, both
  under the exclusive lock; then the lock is released. A refusal found by the pre-check is
  recorded while the shared lock is held, so no transition can commit between the check and the
  event (`a_refusal_is_recorded_while_the_shared_lock_is_held`).

## Epochs and handle invalidation

The epoch is a `u64` counter starting at 0. It advances (saturating) whenever a transition leaves
`OPERATIONAL`: that is `Lock`, `Expire`, `VerifiedCriticalFailure` and `Shutdown` taken from
`OPERATIONAL`. Transitions from other states (for example `Shutdown` from `SEALED`, or
`VerifiedCriticalFailure` from `SEALED`) do not advance it. When it advances, a
`HandlesInvalidated` event is recorded as well as `StateChanged`.

A handle records the epoch it was issued in. `OperationGuard::check_epoch(issued)` returns
`ErrorKind::HandleInvalid` unless `issued` equals the current epoch. Because the epoch never
returns to an earlier value, a handle from before a seal stays invalid after a later unlock
(INV-009). `Vault` checks the epoch twice: against the guard, and against the epoch stored in the
slot.

## `transitions_pending` and poisoning

- Before raising `transitions_pending`, `apply_with` asks under the shared lock whether the
  table allows the transition now. A refused transition returns at once and never raises the
  counter, so a stream of refused requests cannot turn other operations away
  (`a_refused_transition_does_not_refuse_other_operations`).
- An allowed transition increments `transitions_pending` before the exclusive lock is requested,
  and a drop guard decrements it when the transition ends, also when it unwinds
  (`a_panicking_sink_does_not_leave_transitions_pending`). The table is checked again under the
  exclusive lock.
- A panic inside `commit`, or in the `EventSink` (events are recorded while the exclusive guard is
  held, so they reach the sink in transition order:
  `events_follow_the_order_of_the_transitions`), poisons the `RwLock`. After that:
  - `is_poisoned()` returns true.
  - `state()` still returns the last committed state.
  - `begin_operation` returns `InvalidState` (a poisoned lock and a non-zero counter each refuse).
  - `apply` and `apply_with` accept only `Transition::Shutdown`; every other transition is
    refused with `InvalidState` and a `TransitionRefused` event. `Shutdown` is accepted from any
    state except `SHUTDOWN`.
- The reason is that secrets being cleared by the failed commit may be half cleared, so the
  runtime does nothing but shut down. The test `a_panic_while_sealing_fails_closed` covers this.

## How `Vault` uses the machine

`Vault` (`crates/asr-secrets/src/vault.rs`) owns a `Lifecycle` and a `Mutex<Inner>` holding the
keyring, the decrypted-secret slots, the failure count and two timestamps. Every state change that
drops secrets goes through `seal_with`, which is `apply_with` with a commit that calls
`Inner::clear_session` (drop the keyring and every slot, clear both timestamps). Dropping them
zeroises their `SecretBuf`s.

`Inner` also holds a **generation**, raised by every write of the stored keyring (create, open,
an unlock that raises the cost, a credential change, `rotate_key`, `retire_key`), by every
quarantine, by every recovery from one, and whenever a call enters `AUTHENTICATING`. A call that
enters `AUTHENTICATING` reads the generation and the stored keyring in the commit of `BeginUnlock`
itself, so nothing can come between the two. `unlock`, the credential changes and `recover` then
work without the lock (Argon2id, the caller's `deliver`), and commit with `try_apply_with` only if
the generation is unchanged. The state alone cannot tell: it can leave and come back
(`AUTHENTICATING` to `QUARANTINED` by a quarantine, then to `SEALED` by a reset or a recovery,
then to `AUTHENTICATING` by another call), and a commit that checked only the state would install
the keyring the reset replaced, dropping key versions added since and bringing back revoked
credentials. Every way a call leaves `AUTHENTICATING` is such a commit, a failure as much as a
success: a wrong credential, an error that judged nothing, a failed delivery, an attempt that could
not be counted. A refused commit returns `InvalidState`, records an `OperationRefused` event under
the call's context and changes nothing: the call that overtook it stands, and so do its
`AUTHENTICATING` and the attempt it has counted (a stopped process still finds it counted). One
thing is still answered: a keyring body that fails authentication is verified tampering, whichever
call found it, so it is handled as `on_integrity_failure` says, and a quarantine then ends the
other call's `AUTHENTICATING` too. The
overtaken call's own failure is not counted: a quarantine and a reset or recovery came in between,
and recovery clears the count anyway
(`a_reset_overtaken_by_recovery_and_rotation_fails`,
`a_sealed_change_overtaken_by_a_quarantine_and_a_reset_fails`,
`an_unlock_overtaken_by_a_quarantine_and_a_reset_fails`,
`a_sealed_change_cannot_commit_onto_a_wrong_guess`, `a_recovery_overtaken_by_a_revocation_fails`,
`a_wrong_guess_overtaken_by_a_quarantine_and_a_reset_leaves_the_next_call_alone`,
`a_failed_delivery_overtaken_by_a_quarantine_and_a_reset_leaves_the_next_call_alone`,
`an_unlock_overtaken_as_it_begins_fails`; `a_slow_change_with_nothing_in_between_commits` is the
legitimate case). The generation is held in memory only; no stored format changes. The lock order
is the lifecycle's lock, then `Inner`'s, as for every commit.

| Vault call | Transitions |
|---|---|
| `Vault::create`, `Vault::open` | `BeginInitialisation`, then `InitialisationSucceeded` or, if setup failed, `InitialisationFailed` (the vault is then `SHUTDOWN` and the error is returned). Both commit with `clear_session`. The vault is returned `SEALED`. `open` refuses a keyring for another domain, product or vault (`IntegrityFailure`) and a keyring whose KDF cost exceeds the config's (`PolicyViolation`). |
| `Vault::unlock(passphrase)` | `BeginUnlock` first (so a second concurrent unlock gets `InvalidState`). Argon2id and the keyring open run outside the exclusive lock. On success: `AuthenticationSucceeded`, whose commit installs the keyring, resets the failure count, sets both timestamps and, if the passphrase slot was re-wrapped at a higher policy cost, the new stored keyring, if the keyring's generation has not moved (else `InvalidState`, nothing installed). On a wrong passphrase: the failure count is incremented, and the vault leaves `AUTHENTICATING` in one transition, `AuthenticationFailed` to `SEALED`, or `VerifiedCriticalFailure` straight to `QUARANTINED` once the count reaches `auth_failure_limit`, so no other unlock can fit a guess in between (`reaching_the_failure_limit_leaves_no_room_for_an_extra_guess`). |
| `Vault::reset_passphrase(secret, new)` | From `SEALED`: `BeginUnlock`, then (secret checked and the new keyring, under a new keyring key, built outside the exclusive lock) `AuthenticationFailed` back to `SEALED`, whose commit installs the new stored keyring and resets the failure count if the keyring's generation has not moved (else `InvalidState`, nothing changed); the `StateChanged` event carries the context "reset passphrase". A wrong secret is handled exactly like a wrong passphrase, failure limit included. From `QUARANTINED`: the secret is checked, then `AuthorisedRecovery` to `SEALED` with the same commit plus `clear_session`; a wrong secret records `AuthenticationFailed` and changes nothing. Any other state: `InvalidState`. |
| `Vault::reset_passphrase_and_recovery_secret(secret, new, deliver)` | As `reset_passphrase`, with the context "reset passphrase and recovery secret". The new recovery secret is lent to `deliver` after the secret is checked and before the commit. If `deliver` fails: from `SEALED`, the attempt is taken back as for an error that is not about the credential (`AuthenticationFailed` to `SEALED`, not counted, an `OperationRefused` event); from `QUARANTINED`, an `OperationRefused` event and no transition. |
| `Vault::change_recovery_secret(passphrase, deliver)` | From `SEALED` only, as `reset_passphrase` from `SEALED`, with the passphrase as the credential and the context "change recovery secret", and `deliver` as above. A wrong passphrase is handled exactly as in `unlock`, failure limit included. From `QUARANTINED` or any other state: `InvalidState`, and the passphrase is not tried. |
| `Vault::lock` | `Lock`. |
| `Vault::enforce_expiry` | `Expire`, if the idle time since `last_used` is at least `idle_timeout` or the time since unlock is at least `max_session`, each measured as the larger of the monotonic and the wall clock (so time asleep counts; a wall clock set back counts as zero). Every operation calls it first (through `begin`). |
| `Vault::quarantine(context)` | `VerifiedCriticalFailure`. |
| `Vault::recover(secret)` | Refused unless the state is `QUARANTINED`. The recovery secret must open the keyring; then `AuthorisedRecovery` (commit: `clear_session` and reset the failure count), if the keyring's generation has not moved (else `InvalidState`, and the vault stays `QUARANTINED`). The vault is `SEALED`; recovery does not unlock it. A wrong secret records an `AuthenticationFailed` event and returns the error without changing state. |
| `Vault::shutdown` | `Shutdown`. Then, if the last write to the counter store failed, the counters are written again; if that fails too, the store's error is returned with the vault already `SHUTDOWN` ([storage.md](storage.md)). |
| `Vault::attach_counter_store(store, stored)` | Refused unless `SEALED`. If the merged counters say quarantined, or the failure count has reached `auth_failure_limit`, `VerifiedCriticalFailure` to `QUARANTINED` (context "stored quarantine"). |
| Integrity failure (below) | `Lock` or `VerifiedCriticalFailure`, or none. |
| All other calls | No transition. They take an `OperationGuard` and so need `OPERATIONAL`. |

### Details of `unlock` failure handling

- Only a judgement on the credential counts as a failed attempt: `AuthenticationFailed` (a wrap
  that does not open) or `IntegrityFailure` (below). Any other error, such as a resource limit or
  a refused memory lock, returns the vault to `SEALED`, records `OperationRefused` with the error
  kind, and does not count
  (`unlock_errors_that_are_not_authentication_failures_never_count_or_quarantine`).
- Without a counter store, the count is held in memory, per `Vault` instance: a process restart,
  or a second `Vault::open` of the same stored keyring, starts from zero
  ([known-limitations.md](known-limitations.md)). With one (`asr_storage::StoredVault`), the
  attempt is written as a failure right after `BeginUnlock` and before the credential is tried; if
  that write fails, the vault goes back to `SEALED` with nothing tried. A success writes the count
  back to 0, and entering `QUARANTINED` is written as it happens, so a restart neither resets the
  count nor lifts the quarantine ([storage.md](storage.md)). A write that failed is tried again
  at the start of `unlock`, `reset_passphrase`, `lock`, `quarantine`, `recover` and
  `enforce_expiry` (so every operation), before any transition, and by `Vault::write_counters`.
- If the passphrase wrap opened but the keyring body failed authentication
  (`ErrorKind::IntegrityFailure`), the vault goes back to `SEALED`, the error is answered with the
  configured integrity response, and the failure-limit check is skipped for that attempt.
  `Reject` and `Seal` both leave the vault `SEALED` (it already is); `Quarantine` quarantines it.
- `recover` is not rate limited and does not count failures.

### Integrity responses

A verified integrity failure is an `ErrorKind::IntegrityFailure` from `open_object`, `rewrap` or
the keyring body. Causes include a failed tag, an object for another vault, product or trust
domain, an unexpected class or object id, and an unknown key version. `Vault::respond` records an
`EventKind::IntegrityFailure` event and then, per `VaultConfig::on_integrity_failure`:

| Response | Transition attempted |
|---|---|
| `Reject` | none; the call fails and the vault stays `OPERATIONAL` |
| `Seal` | `Lock` (to `SEALED`) |
| `Quarantine` | `VerifiedCriticalFailure` (to `QUARANTINED`) |

The vault never deletes stored objects or the keyring in response (INV-010). If the transition is
refused (for example the vault is already `SEALED`), the result is ignored and the original error
is returned.

Because the expected class and expected object id passed to `open_object` are checked against the
header and a mismatch is reported as `IntegrityFailure`, a caller that passes the wrong
`expected_class` triggers the configured response. With `Seal` or `Quarantine` that is a lock or
quarantine of the whole vault, not only a refused call.

## The rule for `with_plaintext`

`Vault::with_plaintext(handle, f)` runs `f` while holding an `OperationGuard` (and not the vault's
own mutex). The same is true of `sign` and `describe`.

**`f` must not call the vault.** Reasons, from the doc comment on `with_plaintext`:

- `f` runs inside an operation. A `lock`, `quarantine`, `shutdown` or expiry-driven seal called
  from `f` takes the exclusive lock, which waits for `f` itself to return, so it never returns.
- A nested operation (`encrypt`, `open_object`, `with_plaintext` and so on) takes the shared lock
  again. If a transition has started on another thread in the meantime, the nested request can
  deadlock against it.
- Other threads are not held up: the vault's own mutex is not held while `f` runs, so other vault
  calls proceed, and a transition simply waits for `f` to finish.

Keep `f` short, make no vault calls from it, and do not block in it on something another thread
will do through the vault. The type system does not enforce this; it is a contract
(see `secret-lifecycle.md`).

## Events

`Lifecycle` sends every event to the `EventSink` the consumer gave it: `StateChanged`,
`TransitionRefused`, `OperationRefused`, `HandlesInvalidated`. The vault adds `AuthenticationFailed`,
`IntegrityFailure`, `PassphraseReset` (recorded after the state change of a successful
`reset_passphrase` or `reset_passphrase_and_recovery_secret`, from either state) and
`RecoverySecretChanged` (after that of a successful `change_recovery_secret` or
`reset_passphrase_and_recovery_secret`, after its `PassphraseReset`). A transition's events are recorded under the exclusive lock, so a sink
must be quick and must not call back into the lifecycle or the vault: it would deadlock. A sink
that panics poisons the lock and the runtime fails closed. Events are built from enums and `&'static str` only, so they cannot carry a
key or caller data. `MemorySink` keeps a bounded queue for tests; `NullSink` drops everything.
