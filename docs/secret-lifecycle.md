# Secret lifecycle

This document describes how a secret lives in ASR: its class, the stored object that holds it, the
keyring and key hierarchy behind that object, the handle that refers to it once decrypted, and
what rotation and retirement do. The byte layouts are taken from the writer and reader functions in
`crates/asr-secrets/src/object.rs` and `crates/asr-secrets/src/keyring.rs`. All integers are
big-endian. The object format is version 2 and the keyring format is version 4. Both seal with
AES-256-GCM-SIV (RFC 8452). Earlier versions (object 1, keyrings 1 and 2) used AES-256-GCM; they
are not read, and a reader refuses each on purpose, because nothing was ever stored in them. The related state machine is in `state-machine.md`.

## Secret classes

`SecretClass` (`crates/asr-secrets/src/class.rs`) is fixed when the object is written, is
authenticated in its header, and decides whether plaintext may leave the vault.
`releases_plaintext()` is false for exactly four classes.

| Class | Code | Plaintext released by `with_plaintext` | Note |
|---|---|---|---|
| `NonExportableSigningKey` | 0x0001 | no | ML-DSA-87 seed; use `Vault::sign` |
| `NonExportableEncryptionKey` | 0x0002 | no | symmetric key for use inside the vault; no vault operation uses it yet |
| `RecoverablePassword` | 0x0010 | yes | |
| `TemporaryCredential` | 0x0011 | yes | |
| `OAuthAccessToken` | 0x0012 | yes | |
| `OAuthRefreshToken` | 0x0013 | yes | "rotate on use" is the caller's job |
| `TotpSeed` | 0x0020 | no | code generation inside the vault is not implemented |
| `SshPrivateKey` | 0x0021 | no | signing is not implemented; SSH keys are classical, and the exception was withdrawn |
| `MatrixEncryptionKey` | 0x0030 | yes | |
| `MediaSessionKey` | 0x0031 | yes | |
| `RecoveryMaterial` | 0x0040 | yes | |
| `PublicMaterial` | 0x0050 | yes | integrity-protected, but still encrypted like the rest |

For the four non-releasing classes `with_plaintext` fails with `ErrorKind::PolicyViolation`. Only
`NonExportableSigningKey` has an operation, `Vault::sign`; it fails with `PolicyViolation` for
any other class. `TotpSeed` and `SshPrivateKey` can be stored and opened to a handle, and an object of
class `NonExportableEncryptionKey` can be opened to one, but nothing can use them: they are not
implemented as operations. `Vault::encrypt` refuses both non-exportable classes with `PolicyViolation`: a key the
caller chose is known to the caller, and no vault operation creates a non-exportable encryption key
yet. Only `generate_signing_key` creates a signing key.

## Key hierarchy

```text
passphrase --Argon2id(salt, m/t/p)--------------------> unlock key (32 B) --+
                                                                            +--> keyring key
recovery secret (32 B, random) --HKDF-SHA-384(salt)--> recovery key (32 B) -+    (32 B, random,
                                                                                  wrapped twice)
keyring key --encrypts--> keyring body: vault keys v1..vn (each 32 B, random, independent)
vault key vN --AES-256-GCM-SIV wrap--> per-object data key (DEK, 32 B, random, one message)
DEK --AES-256-GCM-SIV--> object ciphertext
```

- The keyring key is wrapped once under each credential, so either opens the vault. Every
  credential change replaces the keyring key and both wraps (below), so a reset
  serves a leaked passphrase as well as a forgotten one. The vault keys stay, so a keyring that
  leaked with its credential still carries them ([known-limitations.md](known-limitations.md)).
- Vault keys are independent random keys, not derived from each other, so retiring a version is
  real.
- Nothing is shared between vaults, products or trust domains. The scope (domain code, product)
  is in the keyring header, in the HKDF `info`, and in every object header.
- Randomness comes only from the OS (`asr_crypto::random`); there is no fallback.
- Keys and decrypted secrets are held in `SecretBuf`s (locked, zeroised, counted). Argon2id's
  64 MiB or larger working memory is allocated by `asr_crypto::kdf::argon2id` and wiped after
  each derivation (the `argon2` crate's own allocation path frees it unwiped). It is not locked
  and not counted by `SensitiveMemory`.

Algorithm numbers (`asr_crypto::AlgorithmId`): AES-256-GCM-SIV 0x0002, SHA-384 0x0101,
HMAC-SHA-384 0x0102, HKDF-SHA-384 0x0103, Argon2id 0x0201, ML-DSA-87 0x0302,
SLH-DSA-SHA2-256s 0x0311 (policy signatures only, which name it as `slh-dsa-sha2-256s`; a vault
holds no SLH-DSA key), ML-KEM-1024 0x0401 (in the header of a key wrapped by `asr_crypto::kem`, with
0x0103 and 0x0002; a vault holds no ML-KEM key yet). Only 0x0002 appears in the object format. The keyring format has no algorithm field. The numbers 0x0001 (AES-256-GCM)
and 0x0301 (ML-DSA-65) are retired and reserved: never reused, and refused if a stored object
names one.

### Labels

`asr_crypto::kdf::label(purpose, parts)` builds the unambiguous strings used as HKDF `info` and as
AEAD associated data (AAD): the byte strings `"ucslabs-asr/v1"`, then the purpose, then each part,
each preceded by its length as a `u16`. Purposes used by the vault are `"keyring-wrap"`,
`"keyring-body"` and `"recovery-key"`.

## Object format v2

An object is a header (authenticated by the key wrap), a wrapped data key, and the encrypted
secret. Constants: magic `ASRO`, version 2, maximum plaintext 16 MiB (`MAX_PLAINTEXT_LEN`).
Version 2 has the same layout and lengths as version 1; it differs in the version byte, the
algorithm code and the cipher (GCM-SIV for GCM). Version 1 is refused with `UnsupportedFormat`
(`object_version_1_is_refused_on_purpose`, with committed version 1 objects as the input).

| Offset | Field | Size | Value or meaning |
|---|---|---|---|
| 0 | magic | 4 | `41 53 52 4F` ("ASRO") |
| 4 | version | 1 | 0x02 |
| 5 | algorithm | 2 | 0x0002, AES-256-GCM-SIV |
| 7 | class | 2 | `SecretClass` code |
| 9 | domain | 1 | `TrustDomain` code (identity 1, infrastructure 2, communications 3, network-access 4, privileged-management 5, personal-secrets 6) |
| 10 | product | 1 + n | length byte, then the identifier (1 to 64 bytes of `a-z0-9-`) |
| | vault | 1 + n | same encoding |
| | policy | 1 + n | same encoding; the policy id in force when the object was written |
| | object id | 16 | random |
| | key version | 4 | `u32`, the vault-key version that wrapped the DEK |
| | wrap nonce | 12 | random |
| | data nonce | 12 | random |
| | wrapped DEK | 32 | AES-256-GCM-SIV ciphertext of the 32-byte DEK |
| | wrap tag | 16 | |
| | ciphertext length | 4 | `u32`, at most 16 MiB |
| | ciphertext | n | encrypted secret, same length as the plaintext |
| | data tag | 16 | |

Total length is `125 + |product| + |vault| + |policy| + plaintext length` bytes.

Two layers, two AADs:

- **Wrap layer.** `wrapped DEK, wrap tag = AES-256-GCM-SIV(key = vault key of key-version, nonce =
  wrap nonce, AAD = the whole header, plaintext = DEK)`. The header is every byte from the magic
  to the end of the data nonce. Changing any header field makes the unwrap fail.
- **Data layer.** `ciphertext, data tag = AES-256-GCM-SIV(key = DEK, nonce = data nonce, AAD =
  identity, plaintext = secret)`. The identity is the header from the magic to the end of the
  object id (class, domain, product, vault, policy, id). It excludes the key version and both
  nonces, which is what lets a rewrap leave the ciphertext untouched.

The reader (`object::parse`) is strict. It refuses an unknown magic, version, algorithm, class or
domain, a malformed identifier, a ciphertext length over 16 MiB (`ResourceLimit`, checked before
any allocation), a truncated object and trailing bytes. Format errors are
`ErrorKind::UnsupportedFormat`. `peek_header` returns the identity fields without any key; its
result must not be trusted until the object has been opened.

Before decrypting, `Vault::open_object` checks that domain, product and vault equal the vault's
and that the class equals the caller's `expected_class` (and the object id equals `expected_id` if
given). A mismatch is `IntegrityFailure` ("object belongs elsewhere"), answered as the policy says.
With `expected_id` `None`, any object of that class in this vault is accepted, so a caller that
stores more than one object of a class must pass the id, or someone who can write storage can
swap one for another. `StoredVault` always passes it, and the C ABI requires it of its caller.
Then it looks up the key version (`IntegrityFailure` if the keyring no longer holds it), unwraps
the DEK, decrypts into a locked buffer, and drops the DEK. `open_in_place` zeroises the buffer on
any tag failure, so no unauthenticated plaintext is ever readable.

Each object has its own DEK, used for one message, with a random 96-bit nonce. The keyring wrap
nonces are also random; the wrap counter (below) bounds how many wraps one vault key makes. A
repeated nonce would reveal only that one message was sealed twice, because GCM-SIV is nonce-misuse
resistant ([crypto-design.md](crypto-design.md)); the counter stays as a bound on exposure.

### Rewrap

`Vault::rewrap(bytes)` checks domain, product and vault (not class), unwraps the DEK under the
object's old vault key, and checks the data tag by decrypting into a locked buffer that is wiped
at once, so a corrupted object is an `IntegrityFailure` (answered as the policy says), never a
rewrapped one (`rewrap_refuses_a_corrupted_object`). It then wraps the DEK under the current vault
key with a fresh wrap nonce and writes the header again with the new key version. The data nonce,
ciphertext and data tag are copied unchanged. The result is a new byte string: ASR never edits storage, and the caller stores it.
Rewrap counts as one wrap against the current key version. An object that is already at the current
version is still rewrapped.

## Keyring format v4

The stored keyring is a header, two wraps of the keyring key, and an encrypted body. Constants:
magic `ASRK`, version 4 written and read, at most 256 key versions (`MAX_KEY_VERSIONS`),
recovery secret length 32. Versions 1 and 2 used AES-256-GCM. Version 3 had the layout and the
cipher of version 4, under ASR's earlier name in every label. All three are refused with
`UnsupportedFormat` (`keyring_versions_1_to_3_are_refused_on_purpose`, on committed keyrings of
each). Changing the version byte of an old keyring to 4 does not make it open: its wraps were sealed
over a header with another version byte, under another label
(`an_old_keyring_does_not_pass_as_version_4`). Objects hold no label, so the object format did not
change: the committed objects of version 2 open under the version 4 keyring that holds their key.

| Offset | Field | Size | Value or meaning |
|---|---|---|---|
| 0 | magic | 4 | `41 53 52 4B` ("ASRK") |
| 4 | version | 1 | 0x04 |
| 5 | domain | 1 | `TrustDomain` code |
| 6 | product | 1 + n | length byte, identifier |
| | vault | 1 + n | length byte, identifier |
| | Argon2id memory | 4 | `u32`, KiB |
| | Argon2id passes | 4 | `u32` |
| | Argon2id lanes | 4 | `u32` |
| | salt | 16 | random; used for Argon2id and as the HKDF salt |
| | passphrase wrap nonce | 12 | |
| | passphrase wrap key | 32 | the keyring key, encrypted under the unlock key |
| | passphrase wrap tag | 16 | |
| | recovery wrap nonce | 12 | |
| | recovery wrap key | 32 | the keyring key, encrypted under the recovery key |
| | recovery wrap tag | 16 | |
| | body nonce | 12 | fresh at every encode |
| | body length | 4 | `u32`, at most `4 + 2 + 256 * 36` = 9 222 |
| | body ciphertext | n | |
| | body tag | 16 | |

The header is every byte from the magic to the end of the salt. The AADs are built from the
header re-encoded from its parsed fields, so `parse` refuses a stored header that is not exactly
that encoding: no second spelling of a header can get past the tags. A key rotation or
retirement replaces only the body; a passphrase cost upgrade replaces the header's cost and the
passphrase wrap as well; a credential change replaces both wraps, the cost and the body, under a
new keyring key.

AADs (all built with `kdf::label`, so each part carries a `u16` length). `header` is the whole
header; `bound` is the header with its three Argon2id cost fields set to zero:

- Passphrase wrap: `label("keyring-wrap", [header, "passphrase"])`.
- Recovery wrap: `label("keyring-wrap", [bound, "recovery"])`.
- Body: `label("keyring-body", [header, passphrase wrap, recovery wrap])`, each wrap as its 60
  stored bytes (nonce, wrapped key, tag).

Every part is bound to the domain, product, vault, version and salt. Leaving the passphrase cost
out of the recovery wrap is what lets an unlock raise the cost without the recovery secret: the
passphrase wrap is made again, the recovery wrap kept byte for byte, and the body, which the
keyring key seals again at every encode, sealed over both. The salt never changes, because the
recovery key is derived from it.

The body binds every byte before it, so either credential authenticates the whole keyring: an
unlock refuses a changed recovery wrap, and recovery a changed passphrase wrap or cost, as an
integrity failure after their own wrap opened. A wrap from another keyring, an older copy of this
one included, cannot be put beside a body: it was sealed over other wraps. Neither credential
checks that the other's wrap opens; that is found only when the other credential is used.
`tests/keyring_flips.rs` flips every bit of a fresh version 4 keyring and of the committed one,
and asserts that every path refuses every flip.

**Changed in place (2026-12-17).** Before that day the body bound `bound`
alone, and the keyring key never changed, so an older passphrase wrap beside a newer body still
opened it. The body's binding was changed inside version 3 rather than in a version 4, the
one exception to the rule that a format change is a new version, because no product had
stored an ASR keyring. A keyring of the earlier form is refused, as every version 3 keyring is now;
the committed fixture `keyring-v3-before-2026-12-17.bin` is one.

Body plaintext (encrypted with the keyring key, AES-256-GCM-SIV): `current version` (`u32`),
`count` (`u16`, 1 to 256), then `count` entries of `version` (`u32`) and `key` (32 bytes). A
duplicate version, or a current version that is not among the entries, is refused. The body is
assembled directly in a locked buffer so that a growing `Vec` cannot leave copies of vault keys in
freed heap.

Key derivation:

- Unlock key = `Argon2id(passphrase, salt, memory, passes, lanes)`, version 0x13, 32 bytes.
- Recovery key = `HKDF-SHA-384(ikm = recovery secret, salt = the keyring salt, info =
  label("recovery-key", [scope bytes, vault name]))`, 32 bytes. Scope bytes are
  `SecurityScope::encode()`: domain code, product length byte, product. A recovery secret that is
  not exactly 32 bytes is `AuthenticationFailed`.

Argon2id parameters are checked on read and on write against `Argon2idParams::validate`: floor 64
MiB, 3 passes, 1 lane (`PolicyViolation` below it), ceilings 4 GiB, 64 passes, 16 lanes
(`ResourceLimit` above them). `Vault::open` also refuses a keyring whose memory, or whose memory
times passes, is above the `VaultConfig`'s (`PolicyViolation`), so a stored keyring cannot make one
unlock allocate or run longer than the policy allows. Before each derivation of the unlock key,
the vault also refuses a memory cost above what the host has free (`ResourceLimit`):
on Linux the smaller of `MemAvailable` and the cgroup v2 headroom, elsewhere not known and not
checked (`known-limitations.md`). A `ResourceLimit` is not a failed attempt, so a host short of
memory never moves a vault towards quarantine. Lanes are not compared: the `argon2` crate
is built without its `parallel` feature, so the lanes run one after another, and they change
neither the peak memory nor the time. A stored cost that passes this check is accepted, so
raising `password-kdf` in a signed policy does not lock existing vaults out, even when the policy
trades one axis for another (64 MiB and 4 passes to 128 MiB and 3 passes): the next successful
unlock re-wraps the passphrase slot at the policy's cost, whatever differs
(passes, memory or lanes), and changes `stored_keyring()`. If that re-wrap fails, the unlock still
succeeds and the keyring stays as it was
(`a_stronger_policy_cost_opens_older_vaults_and_upgrades_them_on_unlock`,
`a_mixed_cost_change_that_costs_no_more_to_unlock_opens_and_upgrades`,
`a_stored_cost_differing_only_in_parallelism_opens_and_upgrades`,
`a_stored_cost_above_the_policys_memory_or_work_is_refused`,
`a_stored_cost_outside_the_policy_range_is_refused`).

A policy that lowers the memory, or the memory times passes, below a stored keyring's cannot open
that keyring. `Vault::open` fails closed with `PolicyViolation` until the earlier policy is
restored. `asr-policy`'s weakening check calls any lowered axis a weakening, so a signed update
that does this is also refused as a weakening.

Errors on open: a wrap that does not authenticate is `AuthenticationFailed` ("a wrong passphrase
looks exactly like this"); a body that fails after a wrap succeeded is `IntegrityFailure`
(tampering or corruption); everything structural is `UnsupportedFormat`.

## Creating and opening a vault

- `Vault::create` generates the salt, the keyring key, the recovery secret and the first vault
  key (version 1) from OS randomness, derives both wrapping keys, and builds the stored keyring.
  It returns the vault `SEALED` and `NewVault::recovery_secret` (a `SecretBuf`). Show the recovery
  secret to the user once. Never store it beside the keyring. Persist `Vault::stored_keyring()`.
- `Vault::open` takes the stored bytes and checks scope and KDF cost. The vault is `SEALED`.
- `unlock` and `recover` are described in `state-machine.md`.
- **A forgotten or leaked passphrase:** `Vault::reset_passphrase(recovery_secret,
  new_passphrase)`, from `SEALED` or `QUARANTINED`. The recovery secret must open the keyring; a
  new random keyring key is then made, the body sealed again under it, and the key wrapped under
  the new passphrase at the policy's cost and under the same recovery secret. The
  failure count is reset and the vault is left `SEALED`. Objects are untouched.
  From `SEALED` a wrong recovery secret counts as a failed attempt, as a wrong passphrase does;
  from `QUARANTINED` it is recorded and refused (`the_recovery_secret_resets_a_forgotten_passphrase`,
  `a_wrong_recovery_secret_counts_toward_quarantine_and_quarantine_still_resets`). Each successful
  reset records a `PassphraseReset` event.
- **A new recovery secret**, with a new keyring key as above:
  - `Vault::change_recovery_secret(passphrase, deliver)`, from `SEALED` only (lock an unlocked
    vault first). The passphrase is kept, and is tried as an unlock tries it: a wrong one counts
    toward quarantine, and a quarantined vault needs its recovery secret.
  - `Vault::reset_passphrase_and_recovery_secret(recovery_secret, new_passphrase, deliver)`, from
    `SEALED` or `QUARANTINED`, as `reset_passphrase`. The vault does not keep the passphrase, and
    a new key must be wrapped under both credentials, so this one sets a new passphrase too.

  The new secret is lent to `deliver` once the credential is proved and the new keyring built,
  before anything is committed. If `deliver` fails, nothing changes and the attempt is not
  counted. Once it succeeds the old secret no longer opens the vault, and a
  `RecoverySecretChanged` event is recorded (after `PassphraseReset`, for the second call). Keep
  the old secret until the new keyring is persisted: the stored copy still takes it until then
  (`tests/credentials.rs`).
- When an unlock finds the stored cost below the policy's but cannot raise it (an error), it
  still succeeds and records `OperationRefused` with the context "passphrase cost upgrade
  skipped".
- **Persist `stored_keyring()` after every call that changes it:** `create`, `unlock` (a cost
  upgrade), `reset_passphrase`, `reset_passphrase_and_recovery_secret`,
  `change_recovery_secret`, `rotate_key` and `retire_key`. `asr_storage::StoredVault` does
  this, and writes the keyring before any object ([storage.md](storage.md)); the rules below are
  for a product that uses `Vault` directly. Until it is written, the stored
  copy still holds the old state; after a reset, the old passphrase still opens it.

## Handles

`Vault::open_object` decrypts into a locked buffer inside the vault and returns a `SecretHandle`:
three fields, the vault's random 64-bit instance number, a counter, and the `Epoch`. It is `Copy`
and holds no secret.

- A handle from another vault instance is `HandleInvalid` ("handle from another vault").
- A handle from before a seal, quarantine or shutdown is `HandleInvalid`, even after a new unlock
  (the epoch differs). Sealing drops every slot anyway.
- `Vault::release(handle)` drops and zeroises the secret now. `live_handles()` counts slots.
- `describe(handle)` returns the class and object id.
- `sign(handle, message, context)` rebuilds the ML-DSA-87 key from the seed for the call only.
  `generate_signing_key()` makes a seed in a locked buffer, stores it as a
  `NonExportableSigningKey` object, and returns the object bytes and the public key. The seed is
  never returned. It is the only way to make that class: `encrypt(NonExportableSigningKey, ..)`
  is a `PolicyViolation`, so no caller can choose a "non-exportable" seed it already knows
  (`only_the_vault_creates_non_exportable_signing_keys`).
- There is no limit on handles other than the `SensitiveMemory` limits and the counter.

## The plaintext-access contract

`Vault::with_plaintext(handle, f)` calls `f(&[u8])` with the decrypted secret. The contract:

1. `f` sees the bytes only for the duration of the call.
2. `f` must not keep, copy or store the bytes, return them, or pass them to anything that outlives
   the call (a log line, a `String`, a channel, a cache, a closure's captured state).
3. `f` must not call the vault (`state-machine.md` explains why it can deadlock).
4. `f` should be short.

**This contract is not enforced by the type system.** The slice is borrowed, but `f` can copy it
(`to_vec`, `to_owned`, `String::from_utf8_lossy`) and its return type `R` is unconstrained, so it
can return a copy. The reference test does exactly this (`<[u8]>::to_vec`). Once a copy exists in
the caller's memory it is outside ASR's control: it is not locked, not counted, and not zeroised
unless the caller does so. Copies made on the stack or in registers by the compiler cannot be
zeroised from safe Rust. A consumer that needs the bytes in a longer-lived place should copy them
once into its own `SecretBuf` and zeroise any temporary.

## Rotation, rewrap and retirement

| Call | Effect |
|---|---|
| `rotate_key()` | Adds a new random vault key as the next version and makes it current; re-encodes the keyring (new body nonce) and returns the version. Fails with `ResourceLimit` at 256 versions or on version overflow. Needs `OPERATIONAL`. All or nothing: the new stored form is encoded before anything is committed, so on any error the current version, the keys and `stored_keyring()` are unchanged (`a_failed_rotation_changes_nothing`). |
| `rewrap(bytes)` | As above: moves one object to the current version. |
| `retire_key(version)` | Removes an old vault key and re-encodes the keyring, all or nothing like `rotate_key` (`a_failed_retirement_changes_nothing`). The current version cannot be retired (`InvalidArgument`); an unknown one is `InvalidArgument`. Objects still wrapped under it can no longer be opened, and the vault cannot know whether any stored object still uses it: that is the caller's to check. The version's wrap count is kept until `prune_wrap_counts`. |
| `prune_wrap_counts()` | Drops the wrap counts of versions the keyring no longer holds, in memory and in the counter store. Call it only once the keyring without them is persisted: until then a restart loads a keyring that still holds them, and their counts must stay. |
| `stored_keyring()` | The latest stored form. It changes after `unlock` (a cost upgrade), `reset_passphrase`, `reset_passphrase_and_recovery_secret`, `change_recovery_secret`, `rotate_key` and `retire_key`. |

Procedure and rules:

1. `rotate_key`, then **persist `stored_keyring()` before writing any object under the new
   version.** An object written under version n+1 whose keyring was not saved cannot be opened
   after a restart, because the key exists only in the lost in-memory keyring. `encrypt` and
   `rewrap` start using the new version as soon as `rotate_key` returns; ASR does not wait for
   your write. The code does not enforce this order. It is the caller's.
2. Rewrap every object from the old version, and persist each new object.
3. Only then call `retire_key(old)`, persist the keyring again, and then call
   `prune_wrap_counts`. Retiring first makes the remaining old objects unreadable.
4. An interrupted rotation is safe: an object is either still under its old version (readable
   while that version is kept) or under the new one. Rewrap output replaces the old bytes only
   when the caller stores it.

The wrap limit: `VaultConfig::max_wraps_per_key` bounds how many wraps (`encrypt` and `rewrap`)
one vault-key version performs in this process. When it is reached, further wraps under that
version fail with `ResourceLimit` ("rotate the vault key"). The counter is counted before use, so
a failed seal still counts. The limit is checked when the vault is built (`create` and `open`): 0 is
`InvalidArgument` (no `encrypt` could succeed) and a value above `MAX_WRAPS_PER_KEY`, 2^32, is
`PolicyViolation` (beyond the random-nonce bound that `asr-crypto`'s AEAD relies on). A vault on
its own holds the count in memory, so a restart resets it. With a `CounterStore` attached
(`Vault::attach_counter_store`; `asr_storage::StoredVault` attaches one), each wrap is written to
the store before the key is used, and the stored counts are merged in at the next open, never
lowered ([storage.md](storage.md)). ASR never rotates by itself.

Every operation the vault grants restarts the idle timer (`last_used` is set in `Vault::begin`,
after the operation guard is granted). Unlocking starts it. Each time stamp holds both a monotonic
`Instant` and the wall-clock `SystemTime`, and the time elapsed is the larger of the two: the
monotonic clock does not count suspend on Linux or macOS, so after a sleep the wall clock is what
expires the session. A wall clock set backwards counts as zero, so it cannot make a session last
longer than the monotonic clock allows (`sessions_expire_when_only_the_wall_clock_saw_the_time_pass`).

## Not covered

No rollback protection against someone who can write the whole store, unless it has an anchor such as the host's TPM ([tpm.md](tpm.md)) (they can put back an older
keyring and older objects together; `StoredVault` refuses a keyring restored on its own,
[storage.md](storage.md)), no change of the vault keys on a credential change (a leaked keyring
and its credential keep the vault keys it carried until they are rotated, rewrapped and retired),
and no hardware-backed unlock: the TPM seals a root key that a product keeps, not this vault's keyring. A vault in a process of its own is another crate ([vault-process.md](vault-process.md)). See `known-limitations.md`
and `threat-model.md`.
