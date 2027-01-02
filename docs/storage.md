# Storage (`asr-storage`)

How a product keeps a vault, and the highest signed policy version recorded for it, on disk. It is implemented and tested by us; nothing here is
validated. The formats are taken from
`crates/asr-storage/src/state.rs` and `floor.rs`; all integers are big-endian.

## What it is for

Before this crate, a product persisted `Vault::stored_keyring()` and each object itself, in an
order it had to get right, and the vault's counters lived only in memory. So:

- a restart, or a second `Vault::open` of the same keyring, started with no failed attempts
  counted, so `authentication-failure-limit` bounded guesses per instance, not in total;
- a restart lifted a quarantine (now only one whose write fails until the vault
  is gone: below, "A write that failed");
- a restart reset the per-key wrap counts;
- an object written under a new key version before the keyring was saved was lost on a restart;
- retiring a key version that a stored object still used made that object unreadable;
- the highest accepted policy version had nowhere to live, so a product that passed 0 as the
  minimum version to `start` accepted an older, validly signed policy (now `start`
  takes the floor itself and there is no minimum version to pass).

`StoredVault` and `PolicyFloor` close each of these for an attacker who can neither read nor
write the vault's folder. They do not stop someone who can write it, and a keyring copied out of
the folder by someone who can read it still opens with `Vault::open` with nothing counted (below,
"What it does not protect", and [known-limitations.md](known-limitations.md)).

## A vault in a folder

```text
<folder>/
  lock                 held exclusively while a StoredVault has the folder open
  keyring              the stored keyring (secret-lifecycle.md)
  state                the state record (below)
  objects/<id>.asro    one object per file, named by its 16-byte object id in lowercase hex
```

`StoredVault::create(dir, config, memory, sink, passphrase)` makes the folder (and its parents),
refuses one that already holds a `keyring`, a `state` or anything in `objects/`, such as another
vault's objects left behind (`InvalidState`; ASR never overwrites a vault, and never creates one
over objects it cannot open: `create_refuses_a_folder_that_still_holds_objects`), creates the
vault, writes the keyring, then the state record, and returns the vault `SEALED` with the recovery
secret. `StoredVault::open(dir, config, memory, sink)` reads the state
record, checks it is for this vault, product and trust domain (`IntegrityFailure` if not), checks
the keyring against it (below), opens the vault and attaches its counters.

`StoredVault` owns its `Vault` and does not hand it out: every operation goes through it, so none
can skip a write. It writes:

- the keyring after `unlock` (when the unlock raised the passphrase cost), `reset_passphrase`,
  `reset_passphrase_and_recovery_secret`, `change_recovery_secret`, `rotate_key` and
  `retire_key`. A new recovery secret is lent to the caller before the vault commits the change,
  so a keyring write that fails afterwards never loses it: the caller holds both secrets, and
  keeps the old one until the call returns `Ok`, since either keyring may then be the stored one;
- the keyring **before** any object, whatever changed it, so an object is never on disk under a
  key the stored keyring lacks. Each operation that changes the keyring writes it at once
  (`the_keyring_is_written_before_any_object_under_a_new_key`). A keyring write has three
  steps, and each can fail. If the first write of the state record (the one naming the new
  keyring as pending) fails, nothing else was written, and the next object write does the whole
  keyring write again, record and keyring, before the object
  (`an_object_write_first_writes_a_keyring_left_unwritten`, a unit test in
  `crates/asr-storage/src/stored.rs` that makes that write fail). If replacing the keyring itself
  fails, every later keyring or object write is refused until the vault is opened again
  ("The keyring and the record", below). If only the last write, the record that commits the
  new keyring, fails, the new keyring is on disk and the stored record still names it as
  pending; later writes go ahead (the keyring an object needs is already stored). The record in
  memory is already committed, so the next successful write of the record, a counter write
  included, commits it on disk, and `open` commits it too
  (`a_failed_commit_write_is_committed_by_the_next_record_write`, a unit test in the same file);
- each object under its own id. `open_object(id, class)` passes that id to `Vault::open_object`,
  so a file copied over another's name is an integrity failure, answered as the policy says
  (`an_object_opens_only_under_its_own_id`);
- the vault's counters, through the `CounterStore` it attaches (below).

`rewrap_all` moves every object not under the current key version to it and writes each back;
an interrupted run is safe to repeat. `retire_key(version)` reads every stored object first and
refuses with `InvalidState` while any is still under `version`; the current version is refused
with `InvalidArgument` (`a_key_version_in_use_is_not_retired`, which also checks that the
retirement is stored). An object that cannot be read fails the call with that read's own error,
and nothing is retired: `UnsupportedFormat` for a malformed object, `IntegrityFailure` for one
stored under another object's id, `ResourceLimit` for one too large, `Platform` for one the system
cannot read (`an_object_that_cannot_be_read_stops_a_retirement`). Both `rewrap_all` and
`retire_key` answer an object stored under another id as the vault answers its own integrity
failures (`Vault::report_integrity_failure`: an event, then reject, seal or quarantine as the
policy says). `open_object` holds the same storage lock as `rewrap_all` and `retire_key`, so a
version is never retired under bytes a reader has already read.

There is no delete. ASR never removes a stored file (INV-010). It does remove the temporary files
of its own writes that never reached their rename ("Writing a file", below), which are not stored
data.

### Writing a file

Every file is replaced whole: the bytes go to a new temporary file in the same folder (named with
a leading dot and a random tag, created exclusively), which is flushed to disk and renamed over
the target. On Unix the folder is then flushed, so the rename survives a power cut. A reader sees
the old file or the new one, never a mix.

A write stopped before its rename leaves its temporary file, which nothing reads. A temporary
keyring still opens with the passphrase and recovery secret it was made for, so none is kept, or a
credential changed later would still open it. While it holds the folder's lock, ASR removes every
regular file with exactly such a name (`.keyring.`, `.state.` or, in `objects/`,
`.<id>.asro.`, then 16 lowercase hex digits and `.tmp`) and no other:

- when it creates a vault, and when it opens one, once the keyring and the record agree
  (`an_unfinished_write_is_removed_when_the_vault_is_opened`). If one cannot be removed, the vault
  opens all the same and an `OperationRefused` event says so ("unfinished write not removed");
- before `reset_passphrase`, `reset_passphrase_and_recovery_secret`, `change_recovery_secret` and
  `retire_key` change anything
  (`an_unfinished_write_is_removed_before_a_credential_or_key_is_taken_away`). If one cannot be
  removed, the call fails with nothing changed
  (`an_unfinished_write_that_cannot_be_removed_is_never_passed_over`).

Removing a file does not overwrite it on the disk. A backup or a snapshot of the folder, or the
disk's free space, may still hold an old keyring, temporary or not, which its old passphrase opens.

On Unix, folders ASR creates are `0700` and files `0600`
(`files_and_folders_are_owner_only`). On Windows the folder's ACL decides, which is the operator's
to set, and there is no safe-Rust way to flush a folder, so a rename may be lost in a power cut:
the folder then holds the previous file, which `open` accepts or refuses as below.

### One instance at a time

`create` and `open` take an exclusive lock on `lock` (`File::try_lock`: `flock` on Unix,
`LockFileEx` on Windows) and hold it until the `StoredVault` is dropped. A second `StoredVault` on
the same folder, in this process or another, fails with `InvalidState` at once
(`a_folder_is_open_once_at_a_time`). Two instances counting failures and wraps on their own would
each allow the full limit.

A child process made by `fork` shares the lock and gets a copy of the open vault, so it would be
such a second instance. It is refused: every call that takes a passphrase or a recovery secret for
a change, reads or writes an object, or writes the record fails there with `InvalidState`, and the
folder stays as it was (`an_open_vault_works_only_in_the_process_that_opened_it`, and
`forked_child` in `asr-ffi`'s C test program with a real `fork`). Open the vault after the last
fork. The check compares process ids, so it does not see a child that has the same one in a PID
namespace of its own; and a secret the vault had already decrypted can still be read in the child.
The folder stays locked until the child, too, has ended or closed its copy.

A product that bypasses `StoredVault` and calls `Vault::open` on the keyring bytes gets none of
this; that is a product choice, not something ASR can prevent.

## The state record (format version 1)

| Field | Size | Meaning |
|---|---|---|
| magic | 4 | `41 53 52 53` ("ASRS") |
| version | 1 | 0x01 |
| domain | 1 | `TrustDomain` code |
| product | 1 + n | length byte, identifier |
| vault | 1 + n | length byte, identifier |
| generation | 8 | `u64`: keyrings committed, 1 at creation |
| keyring digest | 48 | SHA-384 of the committed keyring |
| pending | 1 | 0 or 1: a keyring write is under way |
| pending digest | 48 | SHA-384 of the keyring being written; zeros when pending is 0 |
| failures | 4 | `u32`, failed attempts, an attempt in progress counted |
| quarantined | 1 | 0 or 1 |
| wrap entries | 2 | `u16`, at most 256 (`MAX_KEY_VERSIONS`) |
| entries | 12 each | key version (`u32`), wraps (`u64`); versions strictly ascending |
| checksum | 48 | SHA-384 of every byte before it |

At most 3,368 bytes; a file over 4 KiB is refused before it is read (`ResourceLimit`). The parser
is strict: one encoding per record (a flag of 2, a digest with no pending write, versions out of
order, too many entries, an unknown version or domain, truncation and trailing bytes are all
`UnsupportedFormat`), so `parse` then `encode` gives back the same bytes. The `storage_records`
fuzz target asserts exactly that. A checksum that does not match is `IntegrityFailure`.

**The checksum finds damage; it is not authentication.** Anyone who can write the file can write
a new checksum. Nothing in the record is secret, and a key to authenticate it would have to be
available while the vault is sealed (to count failures), which no key is.

### The keyring and the record

A keyring write is three steps: write the record with the new keyring's digest as `pending`,
replace the keyring, then write the record with it as the committed digest and the generation
one higher. `open` accepts:

| Stored keyring | Record | `open` |
|---|---|---|
| the committed one | no pending write | opens |
| the committed one | a pending write | the write never replaced the keyring: clears it, opens |
| the pending one | a pending write | the process stopped before the commit: commits it (generation + 1), opens |
| anything else, or none | | `IntegrityFailure`, and an `IntegrityFailure` event |
| a keyring over 16 KiB, or a record over 4 KiB | | the same: nothing this code writes is that large |

So a stop at any point opens with the old keyring or the new one
(`a_stop_between_the_keyring_writes_opens_either_way`), and a keyring restored from a backup,
copied from another folder, replaced or removed on its own is refused
(`a_keyring_out_of_step_with_its_record_is_refused`). If replacing the keyring itself fails,
`StoredVault` cannot know which keyring is on disk (the rename may have happened), so it refuses
every later keyring or object write until the vault is opened again, which settles it by the
table above.

The state record is `create`'s commit. Once it is stored, `create` succeeds, so a stored vault's
recovery secret is never thrown away. Attaching the counters writes nothing more: they are the
ones just stored, and the store skips a write of what it already holds
(`create_writes_nothing_after_its_state_record`, a unit test in
`crates/asr-storage/src/stored.rs` that makes every later write fail). A failed folder flush after
the record's rename (Unix) is checked by reading the record back, then recorded as an
`OperationRefused` event; no test makes a folder flush fail. If `create` stops, or a
write fails, before the record is stored, the folder holds at most a keyring and no record. `open`
and `create` both refuse it. The recovery secret was never returned, so that vault was never
usable; remove the folder by hand.

## Counters

`asr-secrets` defines `CounterStore` and `VaultCounters` (failures, quarantined, wraps per key
version); `StoredVault` is the store, writing them into the state record. `Vault::attach_counter_store`
takes the counters last stored and merges them with the vault's, never lowering any: the larger
failure count, the larger count per key version, quarantined if either is. If the result is
quarantined, or the failure count has reached `auth_failure_limit`, the vault moves to
`QUARANTINED` (`a_stored_quarantine_or_a_count_at_the_limit_quarantines_on_attach`). The merged
counters are written before the store is attached; if that write fails, nothing is attached.

When the vault writes them:

| Event | Written | If the write fails |
|---|---|---|
| An unlock, or a credential change (`reset_passphrase`, `reset_passphrase_and_recovery_secret`, `change_recovery_secret`) from `SEALED`, starts | `failures + 1`, **before** the credential is tried | the attempt is refused (the store's error), the vault stays `SEALED`, and nothing is tried (`an_attempt_the_store_cannot_count_is_never_tried`) |
| The attempt fails on the credential | nothing new: the store already counts it; at the limit, the quarantine | (as for a quarantine) |
| The attempt succeeds | `failures = 0` | recorded as an `OperationRefused` event; the store keeps the count one higher |
| The attempt ends with an error that is not about the credential, or a credential change's new recovery secret was not taken | the count without the attempt | recorded; the store keeps the count one higher |
| The credential was right, but another thread quarantined or shut down the vault before the success was applied | nothing: that transition already stored the counters, the attempt counted | (nothing written; the store keeps the count one higher until the vault's next write) |
| A wrap (`encrypt`, `rewrap`, `generate_signing_key`) | the version's count + 1, **before** the key is used | the wrap is refused; the count in memory stays raised (`a_wrap_the_store_cannot_count_does_not_happen`) |
| The vault enters `QUARANTINED` (failure limit, an integrity failure under `quarantine`, `Vault::quarantine`) | `quarantined = true` | the quarantine still happens; recorded (`a_quarantine_the_store_cannot_write_still_happens_and_is_recorded`). The stored flag stays false until a later write succeeds (below, "A write that failed"): until then a restart would open the vault quarantined only if its stored failure count had reached the limit |
| `recover`, or `reset_passphrase` or `reset_passphrase_and_recovery_secret` from `QUARANTINED` | `failures = 0`, `quarantined = false` | recorded; the stored vault opens quarantined again after a restart |
| `retire_key`, once the keyring without the version is stored (`Vault::prune_wrap_counts`; `StoredVault` calls it after the keyring write, and after each unlock) | the retired version's count removed | recorded; the count stays in memory and in the store, and the next prune removes it |

Counting the attempt before it is judged is what makes the count hold against an attacker who can
restart the product: stopping the process in the middle of an attempt, once its result is known,
does not hide the guess. A count is raised on disk before the thing it limits happens, and
lowered after, and a retired version's count only once no stored keyring can hold that version
again. A failed write that would lower a count leaves the stored count higher than the real one.
A failed write that would raise one (an unlock attempt, a wrap) leaves the stored count where it
was, below the one in memory, and the operation it was for does not happen, so the stored count
still covers every attempt tried and every wrap made. The quarantine flag is the exception: a
failed write of it leaves the store saying not quarantined, which is why it is written again
(next). The vault writes while holding its own lock, so writes reach the store in the order the
counts changed.

**A write that failed** is written again, with the counters as the vault holds them then, by the
first of these to succeed:

- the next call that changes the vault's state or starts an operation (`unlock`,
  `reset_passphrase`, `reset_passphrase_and_recovery_secret`, `change_recovery_secret`, `lock`, `quarantine`, `recover`, `enforce_expiry`, and through it every
  operation). The call tries it first and goes on whatever happens: it is refused as before if the
  vault is quarantined, and a retry that fails again is neither returned nor recorded, since the
  first failure was;
- `write_counters`, which returns the store's error, for a product to call until it succeeds;
- `shutdown`, after the vault is shut down: it returns the store's error if the write fails
  again, and the vault is `SHUTDOWN` all the same;
- dropping the `StoredVault`, which tries once more before the folder's lock is released.

`counters_stored` says whether the record holds the vault's counters.

**What a retry costs.** While writes keep failing, every call in the first point retries on its
way in, the reads included (`with_plaintext`, `sign`, `describe`, through the operation guard).
Each retry is one flushed write of the state record, made with the vault's lock held, so calls
wait for it one at a time, and a store that is slow to fail slows every one of them. Once a
write succeeds, a call writes nothing more than before. This trades speed on failing storage for
not losing a quarantine; nothing is measured ([benchmarks.md](benchmarks.md)). A product that
writes its own `CounterStore` gets the same retries, with the counters the vault holds at the
time, which may be lower than those of the write that failed (an attempt refused untried, a
reset). Retrying is safe at any time: the record in memory only ever errs high, and any keyring write under way in it is one
`open` accepts (above). A quarantine whose write fails until the vault is gone, through
`shutdown`'s error and the drop, is still lost on a restart: a product that gets that error from
`shutdown`, or sees the "quarantine not stored" event, should not start the vault again until
`write_counters` has succeeded (`a_quarantine_never_stored_is_lifted_by_a_restart` pins that
gap; [known-limitations.md](known-limitations.md)).

Tests: `crates/asr-secrets/tests/counters.rs` (the vault's side, with a recording store:
`a_quarantine_the_store_missed_is_written_by_the_next_call`,
`write_counters_and_shutdown_say_when_the_store_still_misses_them`,
`counters_the_store_holds_are_not_written_again`), `crates/asr-storage/tests/stored.rs`
(`failures_and_quarantine_survive_a_restart`, `wrap_counts_survive_a_restart`), and unit tests in
`crates/asr-storage/src/stored.rs` that make the state write fail and then open the folder again
(`a_quarantine_whose_write_failed_is_stored_by_the_next_call`,
`shutdown_stores_a_quarantine_whose_write_failed_or_says_it_could_not`,
`dropping_the_vault_stores_a_quarantine_whose_write_failed`,
`a_quarantine_never_stored_is_lifted_by_a_restart`).

Each wrap and each unlock attempt is one synchronous write of the state record (a few hundred
bytes, flushed). Nothing is measured yet ([benchmarks.md](benchmarks.md)).

## The policy floor (format version 1)

`PolicyFloor` keeps the highest signed version of one policy recorded for a product, in
`policy-<policy id>.floor` in a folder the product chooses:

| Field | Size | Meaning |
|---|---|---|
| magic | 4 | `41 53 52 50` ("ASRP") |
| version | 1 | 0x01 |
| product | 1 + n | length byte, identifier |
| policy | 1 + n | length byte, identifier |
| floor | 8 | `u64`, the highest signed version recorded |
| checksum | 48 | SHA-384 of every byte before it (damage, not authentication) |

At most 191 bytes; over 256 is refused unread. The product creates the floor once, at installation
(`PolicyFloor::create`, at 0; it refuses an existing one). `PolicyFloor::open` never creates one: a
floor that has gone missing is `InvalidState`, never quietly 0. At every start the product passes
the floor to `asr_runtime::start`, which applies it itself: it refuses a policy below
`min_version` before accepting it, and once start-up has passed every other check it calls `record`
with a signed policy's version, and stops if `record` fails. A policy this host cannot run never
raises the floor. An unsigned policy (development only) is compared with `min_version` and never
raises it. A signed policy the product takes later, while it runs, with `accept_update` is not
recorded by `start`: the product calls `record` with its version before it uses it, or the next
start accepts the version it replaced. `min_version` and `record` both take the file's lock and read
the stored floor again, so a floor another process raised is seen. `record` is the check that
counts: it refuses a version below the stored floor (`PolicyViolation`), including one another
process moved past since this one opened the floor, and two processes cannot lower the floor between
them. A floor for another product or policy, even under the right name, is `IntegrityFailure`
(`the_policy_floor_only_rises`). `crates/asr-runtime/tests/reference_product.rs`
(`a_product_keeps_its_vault_and_policy_floor_across_restarts`) is the reference, and its floor tests
show `start` applying it: a rollback refused (`a_rolled_back_policy_version_is_refused`), a floor
another process raised (`a_floor_another_process_raised_is_seen`), a foreign, missing or damaged
floor (malformed, or with a bad checksum) refusing a signed or an unsigned policy, a version another
process recorded while `start` ran refused when the floor is raised
(`a_floor_raised_during_start_stops_it`), an unsigned policy never raising it, and a policy this
host cannot run never raising it (`a_policy_this_host_cannot_run_never_raises_the_floor`).

The floor never goes down, and nothing in ASR lowers it. To go back to an earlier policy's
settings once a newer version has started, sign those settings again under a version above the
floor and ship that.

## A store with an anchor

`StoredVault::create_anchored`, `open_anchored`, `anchor_existing` and `restore` take an `asr_core::StoreAnchor`: something outside the folder that authenticates the record and holds a number.
`asr_tpm::HostSeal` is one, with a counter in the host's TPM ([tpm.md](tpm.md)). No product uses it for a store.

- The record is format version 2: it has the anchor's number, and HMAC-SHA-384 in place of the checksum. A store with an anchor refuses a version 1 record, and one without refuses version 2.
- **A commit:** the record that names the old and the new keyring, still with the old number; the new keyring; the record with the new one alone and the number plus one; then the anchor goes up by one. No other commit begins before
  that. After an error the vault must be opened again.
- **On opening:** the authentication first, then the keyring's digest, then the number. The anchor's number opens. One higher is a commit that stopped before the anchor: the anchor goes up, and it opens. Anything else is
  refused as an older copy. A record that is not authentic is recorded as an event too.
- **An anchor serves one store.** `create_anchored` and `anchor_existing` refuse one that was ever raised. If the anchor does not go up at the end of `create_anchored`, the store and its recovery secret are given out all the same,
  with an event, and the vault does not unlock until it is opened again. After a stop in `anchor_existing`, `open_anchored` completes it; do not put the files from before it back. Two stores that are made at the same time both see a new anchor: make one at a time.
- **The anchor moves only when the keyring changes,** so the count of failed unlocks can still be put back, together with a record that has the same number.
- **A backup comes back only by `restore`,** which needs the recovery secret, and the caller says which anchor it means (`RestoreAnchor`): `Same`, the one that the backup's store had, whose tag must then fit the backup's record; or `New`, one that was never raised. **Either is checked before anything changes,** and neither is tried when the other fails: another store's anchor would go up in the place of the right one. For the same reason an anchor of which nobody said which one it is (`StoreAnchor::named`) is refused: for a TPM, a host opened as `Expected::Any`. A backup from before `anchor_existing` has no such tag, and needs a new anchor.
  After a stop, call `restore` again on the folder as it was left. If a new anchor "served a store already" then, call it with `Same`: before a new anchor first moves, `restore` stores a record that this anchor authenticates and that no number of it opens.
  What the first call wrote does not open after the second. If the backup was put back in the folder once the anchor had moved, neither is accepted: make a new anchor and begin again.
  **Make or restore no other store with that anchor before this one is complete:** nothing shows that another store took it meanwhile, and a call with `Same` would lock that one out.
  With `RestoreAnchor::None`, a backup of a store that had an anchor comes back without one, and nothing is ended on that anchor: the replaced store still opens with it. An event says so.
  The anchor goes up by two: a commit of the replaced store that stopped before the anchor has the next number already, so that one is given to nobody.
  **Close the replaced store first and never use it again.** One that is still open can be read until it is closed, and commits nothing more. With a new anchor, on a host made anew, the old anchor must be ended too, or the replaced store still opens there.
- **A vault whose folder was renamed, with another in its place, is refused** ("the vault folder was replaced"): it writes neither a keyring, a record nor an object into the new one. ASR compares the `lock` file at the path with the one that it holds,
  just before each use, so a rename between the two is not seen, nor one while `create`, `open` or `restore` runs. On Unix only: stable Rust gives a file no number on Windows. This holds for a store without an anchor too.

## What it does not protect

- **Someone who can write the folder.** They can restore all of it together, record and all, and
  `open` accepts the older state: an old keyring with a key since retired, older objects, lower
  counters, no quarantine. They can also edit the record and write a new checksum. Telling a
  restored folder from the real one needs a counter they cannot reset, kept outside the folder:
  a store opened with `StoredVault::open_anchored` has one, in the host's TPM (below).
- **The policy floor against someone who can write its file**, for the same reason. An anchor does not cover it.
- **Durability of a rename on Windows** (above).
- **An object deleted from the folder.** `open_object` says there is no such object; nothing
  notices it went missing. A list of the objects and their digests in the state record would
  notice a deletion, or an older copy put back, by anyone who cannot rewrite the record; it is
  not implemented. Against someone who can write the folder it would not help on its own: the
  record is not authenticated, so they could change the list too.
- **A product that does not use it.** `Vault` still works without a counter store, as before.

See [known-limitations.md](known-limitations.md) for each, with what would close it.
