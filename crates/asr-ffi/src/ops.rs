// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The C ABI's operations, on plain Rust values: `abi.rs` has already turned every pointer into
//! a slice, a string or a number, and calls these. No unsafe code, and no logic beyond checking
//! arguments, calling the Rust API and mapping the result.

use std::path::Path;
use std::sync::Arc;

use asr_core::{
    Capability, CapabilityReport, CapabilityStatus, Error, ErrorKind, EventKind, EventSink,
    Identifier, Result, SecurityEvent, State, TrustDomain,
};
use asr_memory::process::{HardenOptions, PlatformStep};
use asr_policy::{RuntimeMode, TrustAnchors};
use asr_runtime::{ExpectedPolicy, StartOptions, start};
use asr_secrets::{OBJECT_ID_LEN, SecretClass, SignatureContext, Vault, peek_header};
use asr_storage::{PolicyFloor, StoredVault};

use crate::table::{self, Object, Runtime, Store, VaultObject};

/// `asr_open`'s harden flag: suppress core dumps.
pub(crate) const HARDEN_SUPPRESS_CORE_DUMPS: u32 = 1;
/// `asr_open`'s harden flag: lock all of the process's memory (Linux).
pub(crate) const HARDEN_LOCK_ALL_MEMORY: u32 = 2;
/// `asr_open`'s harden flag: keep debuggers out (Linux).
pub(crate) const HARDEN_PROTECT_FROM_DEBUGGERS: u32 = 4;
/// Every harden flag `asr_open` knows.
const HARDEN_FLAGS: u32 =
    HARDEN_SUPPRESS_CORE_DUMPS | HARDEN_LOCK_ALL_MEMORY | HARDEN_PROTECT_FROM_DEBUGGERS;

/// The most trust anchors, and the most signature contexts, one `asr_open` takes.
pub(crate) const MAX_LIST: usize = 16;

/// A capability's status, as `asr_capability` gives it.
pub(crate) const STATUS_AVAILABLE: i32 = 0;
pub(crate) const STATUS_UNAVAILABLE: i32 = 1;
pub(crate) const STATUS_NOT_IMPLEMENTED: i32 = 2;

/// What `asr_open` is given, every pointer already read.
pub(crate) struct OpenArgs<'a> {
    pub(crate) product: &'a str,
    pub(crate) trust_domain: u8,
    pub(crate) policy_id: &'a str,
    pub(crate) policy: &'a [u8],
    pub(crate) signature: Option<&'a [u8]>,
    pub(crate) anchors: Vec<&'a [u8]>,
    pub(crate) floor_dir: &'a str,
    pub(crate) harden: u32,
    pub(crate) contexts: Vec<&'a [u8]>,
    /// Windows: `abi.rs`'s core-dump suppression, never a value from the
    /// caller. `None` everywhere else.
    pub(crate) windows_core_dumps: Option<PlatformStep>,
}

const fn invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, context)
}

fn identifier(value: &str) -> Result<Identifier> {
    Identifier::new(value)
}

fn expected(product: &str, trust_domain: u8, policy: &str) -> Result<ExpectedPolicy> {
    Ok(ExpectedPolicy {
        product: identifier(product)?,
        trust_domain: TrustDomain::from_code(trust_domain)
            .ok_or(invalid("unknown trust domain"))?,
        policy: identifier(policy)?,
    })
}

/// Create a product's policy floor, once, at install (`asr_floor_create`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a bad identifier; as [`PolicyFloor::create`].
pub(crate) fn create_floor(dir: &str, product: &str, policy: &str) -> Result<()> {
    PolicyFloor::create(Path::new(dir), &identifier(product)?, &identifier(policy)?).map(drop)
}

/// Start a product's ASR (`asr_open`): always in production mode, which a C caller cannot change,
/// so no build of a C product accepts an unsigned policy.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an unknown harden flag, a bad identifier or trust domain, a
/// list of more than [`MAX_LIST`], a malformed anchor or a bad signature context;
/// [`ErrorKind::ResourceLimit`] if the process keeps too many signature contexts already; as
/// [`PolicyFloor::open`] and [`start`].
pub(crate) fn open(args: &OpenArgs<'_>, events: Arc<dyn EventSink>) -> Result<u64> {
    if args.harden & !HARDEN_FLAGS != 0 {
        return Err(invalid("unknown harden flag"));
    }
    let harden = HardenOptions {
        suppress_core_dumps: args.harden & HARDEN_SUPPRESS_CORE_DUMPS != 0,
        lock_all_memory: args.harden & HARDEN_LOCK_ALL_MEMORY != 0,
        protect_from_debuggers: args.harden & HARDEN_PROTECT_FROM_DEBUGGERS != 0,
        windows_core_dumps: args.windows_core_dumps,
        // Not offered through the C ABI: no C product needs either.
        limit_core_files_only: false,
        forbid_new_privileges: false,
    };
    // Before the floor, which waits for a lock that another process of the same user can hold: as
    // long as it did, it could open this one's memory. `start` applies the same again, and its
    // report is the one that counts.
    asr_memory::process::harden(&mut CapabilityReport::baseline(), harden);
    if args.anchors.len() > MAX_LIST || args.contexts.len() > MAX_LIST {
        return Err(invalid("too many trust anchors or signature contexts"));
    }
    let expected = expected(args.product, args.trust_domain, args.policy_id)?;
    let mut anchors = TrustAnchors::new();
    for anchor in &args.anchors {
        anchors.add_encoded(anchor)?;
    }
    let contexts = args
        .contexts
        .iter()
        .map(|c| table::context(c))
        .collect::<Result<Vec<SignatureContext>>>()?;
    let floor = PolicyFloor::open(
        Path::new(args.floor_dir),
        &expected.product,
        &expected.policy,
    )?;
    let options = StartOptions {
        mode: RuntimeMode::Production,
        harden,
        // `asr_start_args` has no field for it yet, so a policy that requires `release-integrity`
        // does not start through the C ABI. Its program is checked by its unit instead.
        release: None,
        // Nor for this: a C, C++ or Go product has no client for a vault process yet.
        vault: None,
        tpm: false,
    };
    let started = start(
        args.policy,
        args.signature,
        &anchors,
        &expected,
        &floor,
        options,
        &events,
    )?;
    table::add_runtime(Runtime::new(started, contexts.into(), events))
}

/// A capability's status and, when it is not available, why (`asr_capability`).
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] if `runtime` is not live; [`ErrorKind::InvalidArgument`] for an
/// unknown capability name.
pub(crate) fn capability(runtime: u64, name: &str) -> Result<(i32, &'static str)> {
    let runtime = live_runtime(runtime)?;
    let capability = Capability::from_name(name).ok_or(invalid("unknown capability"))?;
    let report = runtime.started.capabilities();
    let status = match report.status(capability) {
        CapabilityStatus::Available => STATUS_AVAILABLE,
        CapabilityStatus::Unavailable(_) => STATUS_UNAVAILABLE,
        CapabilityStatus::NotImplemented => STATUS_NOT_IMPLEMENTED,
    };
    Ok((status, report.reason(capability).unwrap_or("")))
}

fn live_runtime(id: u64) -> Result<Arc<Runtime>> {
    let runtime = table::runtime(id)?;
    runtime.usable()?;
    Ok(runtime)
}

fn live_vault(id: u64) -> Result<Arc<VaultObject>> {
    let vault = table::vault(id)?;
    vault.usable()?;
    Ok(vault)
}

/// Mark an object failed after a caught panic. An object that is no longer
/// live is left as it is.
pub(crate) fn fail(id: u64) {
    if let Ok(runtime) = table::runtime(id) {
        runtime.fail();
    }
    if let Ok(vault) = table::vault(id) {
        vault.fail();
    }
}

/// Close a runtime (`asr_close`).
///
/// # Errors
///
/// As [`table::close_runtime`].
pub(crate) fn close(runtime: u64) -> Result<()> {
    table::close_runtime(runtime)
}

/// Close a vault (`asr_vault_close`).
///
/// # Errors
///
/// As [`table::close_vault`].
pub(crate) fn close_vault(vault: u64) -> Result<()> {
    table::close_vault(vault)
}

fn vault_parts(runtime: &Runtime, name: &str) -> Result<asr_secrets::VaultConfig> {
    Ok(runtime.started.vault_config(identifier(name)?))
}

/// Hand a new vault's recovery secret to the caller's callback. A failure in the callback is an
/// error, and the vault is not given out: the caller never saw the secret.
fn deliver(
    recovery_secret: &asr_memory::SecretBuf,
    on_recovery: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<()> {
    if on_recovery(recovery_secret.expose()) == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidState,
            "the recovery callback failed; the vault was created but not opened",
        ))
    }
}

/// Lend a vault's new recovery secret to the caller's callback, before the change that makes it
/// is committed. A failure in the callback is an error, and nothing changes: the caller still
/// holds the old secret.
fn taken(secret: &[u8], on_recovery: &mut dyn FnMut(&[u8]) -> i32) -> Result<()> {
    if on_recovery(secret) == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidState,
            "the recovery callback failed; nothing was changed",
        ))
    }
}

/// Create a vault in a folder (`asr_vault_create`), hand its recovery secret to `on_recovery`, and
/// keep it open.
///
/// # Errors
///
/// As [`StoredVault::create`]; [`ErrorKind::InvalidState`] if `on_recovery` fails, when the vault
/// is stored but not opened.
pub(crate) fn create_stored(
    runtime: u64,
    dir: &str,
    name: &str,
    passphrase: &[u8],
    on_recovery: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<u64> {
    let runtime = live_runtime(runtime)?;
    let new = StoredVault::create(
        Path::new(dir),
        vault_parts(&runtime, name)?,
        runtime.started.memory(),
        Arc::clone(&runtime.events),
        passphrase,
    )?;
    deliver(&new.recovery_secret, on_recovery)?;
    table::add_vault(VaultObject::new(
        Store::Stored(new.vault),
        Arc::clone(&runtime.contexts),
    ))
}

/// Open the vault stored in a folder (`asr_vault_open`).
///
/// # Errors
///
/// As [`StoredVault::open`].
pub(crate) fn open_stored(runtime: u64, dir: &str, name: &str) -> Result<u64> {
    let runtime = live_runtime(runtime)?;
    let vault = StoredVault::open(
        Path::new(dir),
        vault_parts(&runtime, name)?,
        runtime.started.memory(),
        Arc::clone(&runtime.events),
    )?;
    table::add_vault(VaultObject::new(
        Store::Stored(vault),
        Arc::clone(&runtime.contexts),
    ))
}

/// Create a vault kept by the caller (`asr_vault_create_unstored`). Returns it and its first
/// keyring, which the caller stores.
///
/// # Errors
///
/// As [`Vault::create`]; [`ErrorKind::InvalidState`] if `on_recovery` fails.
pub(crate) fn create_unstored(
    runtime: u64,
    name: &str,
    passphrase: &[u8],
    on_recovery: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<(u64, Vec<u8>)> {
    let runtime = live_runtime(runtime)?;
    let new = Vault::create(
        vault_parts(&runtime, name)?,
        runtime.started.memory(),
        Arc::clone(&runtime.events),
        passphrase,
    )?;
    deliver(&new.recovery_secret, on_recovery)?;
    let keyring = new.vault.stored_keyring();
    let id = table::add_vault(VaultObject::new(
        Store::Unstored(new.vault),
        Arc::clone(&runtime.contexts),
    ))?;
    Ok((id, keyring))
}

/// Open a vault from a keyring the caller kept (`asr_vault_open_keyring`). The keyring is outside
/// input: this is a parser, fuzzed through the C ABI.
///
/// # Errors
///
/// As [`Vault::open`].
pub(crate) fn open_keyring(runtime: u64, name: &str, keyring: &[u8]) -> Result<u64> {
    let runtime = live_runtime(runtime)?;
    let vault = Vault::open(
        vault_parts(&runtime, name)?,
        runtime.started.memory(),
        Arc::clone(&runtime.events),
        keyring,
    )?;
    table::add_vault(VaultObject::new(
        Store::Unstored(vault),
        Arc::clone(&runtime.contexts),
    ))
}

const fn wrong_store(expected: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, expected)
}

fn unstored(vault: &VaultObject) -> Result<&Vault> {
    match &vault.store {
        Store::Unstored(v) => Ok(v),
        Store::Stored(_) => Err(wrong_store("an unstored vault's call on a stored vault")),
    }
}

fn stored(vault: &VaultObject) -> Result<&StoredVault> {
    match &vault.store {
        Store::Stored(v) => Ok(v),
        Store::Unstored(_) => Err(wrong_store("a stored vault's call on an unstored vault")),
    }
}

/// An unstored vault's current keyring (`asr_vault_keyring`), which the caller stores after every
/// call that changes it (an unlock that raises the cost, a passphrase reset, a rotation).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a stored vault, whose keyring stays in its folder.
pub(crate) fn keyring(vault: u64) -> Result<Vec<u8>> {
    let vault = live_vault(vault)?;
    Ok(unstored(&vault)?.stored_keyring())
}

/// The state machine's codes for `asr_vault_state`, stable across versions.
pub(crate) const fn state_code(state: State) -> i32 {
    match state {
        State::Uninitialised => 0,
        State::Initialising => 1,
        State::Sealed => 2,
        State::Authenticating => 3,
        State::Operational => 4,
        State::Quarantined => 5,
        State::Shutdown => 6,
    }
}

/// A vault's state (`asr_vault_state`).
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] if `vault` is not live.
pub(crate) fn state(vault: u64) -> Result<i32> {
    let vault = live_vault(vault)?;
    Ok(state_code(match &vault.store {
        Store::Stored(v) => v.state(),
        Store::Unstored(v) => v.state(),
    }))
}

macro_rules! either {
    ($vault:expr, $v:ident => $call:expr) => {
        match &$vault.store {
            Store::Stored($v) => $call,
            Store::Unstored($v) => $call,
        }
    };
}

/// `asr_vault_unlock`.
///
/// # Errors
///
/// As the vault's `unlock`.
pub(crate) fn unlock(vault: u64, passphrase: &[u8]) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.unlock(passphrase))
}

/// `asr_vault_lock`.
///
/// # Errors
///
/// As the vault's `lock`.
pub(crate) fn lock(vault: u64) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.lock())
}

/// `asr_vault_recover`.
///
/// # Errors
///
/// As the vault's `recover`.
pub(crate) fn recover(vault: u64, recovery_secret: &[u8]) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.recover(recovery_secret))
}

/// `asr_vault_reset_passphrase`.
///
/// # Errors
///
/// As the vault's `reset_passphrase`.
pub(crate) fn reset_passphrase(vault: u64, recovery_secret: &[u8], new: &[u8]) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.reset_passphrase(recovery_secret, new))
}

/// `asr_vault_reset_passphrase_and_recovery_secret`: lends the new recovery secret to
/// `on_recovery` before anything changes.
///
/// # Errors
///
/// As the vault's `reset_passphrase_and_recovery_secret`; [`ErrorKind::InvalidState`] if
/// `on_recovery` fails, when nothing was changed.
pub(crate) fn reset_passphrase_and_recovery_secret(
    vault: u64,
    recovery_secret: &[u8],
    new: &[u8],
    on_recovery: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.reset_passphrase_and_recovery_secret(
        recovery_secret,
        new,
        |secret| taken(secret, on_recovery),
    ))
}

/// `asr_vault_change_recovery_secret`: lends the new recovery secret to `on_recovery` before
/// anything changes.
///
/// # Errors
///
/// As the vault's `change_recovery_secret`; [`ErrorKind::InvalidState`] if `on_recovery` fails,
/// when nothing was changed.
pub(crate) fn change_recovery_secret(
    vault: u64,
    passphrase: &[u8],
    on_recovery: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<()> {
    let vault = live_vault(vault)?;
    either!(vault, v => v.change_recovery_secret(passphrase, |secret| taken(secret, on_recovery)))
}

fn class(code: u16) -> Result<SecretClass> {
    SecretClass::from_code(code).ok_or(invalid("unknown secret class"))
}

/// Encrypt and store a secret in a stored vault (`asr_vault_store`). Returns the object's id.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an unstored vault or an unknown class; as
/// [`StoredVault::encrypt`].
pub(crate) fn store(vault: u64, class_code: u16, plaintext: &[u8]) -> Result<[u8; OBJECT_ID_LEN]> {
    let vault = live_vault(vault)?;
    stored(&vault)?.encrypt(class(class_code)?, plaintext)
}

/// Encrypt a secret into an object for the caller to keep (`asr_vault_seal_object`). Returns the
/// object's id, for the caller to keep apart from it, and the object.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a stored vault or an unknown class; as [`Vault::encrypt`].
pub(crate) fn seal_object(
    vault: u64,
    class_code: u16,
    plaintext: &[u8],
) -> Result<([u8; OBJECT_ID_LEN], Vec<u8>)> {
    let vault = live_vault(vault)?;
    let object = unstored(&vault)?.encrypt(class(class_code)?, plaintext)?;
    Ok((peek_header(&object)?.object_id, object))
}

/// Decrypt a stored object into the vault (`asr_vault_open_stored`). Returns a handle.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an unstored vault or an unknown class; as
/// [`StoredVault::open_object`].
pub(crate) fn open_stored_object(
    vault: u64,
    id: &[u8; OBJECT_ID_LEN],
    class_code: u16,
) -> Result<u64> {
    let vault = live_vault(vault)?;
    let handle = stored(&vault)?.open_object(id, class(class_code)?)?;
    vault.add_handle(handle)
}

/// Decrypt an object the caller kept into the vault (`asr_vault_open_object`), if it is the one
/// whose id is `expected`. The object is outside input: this is a parser, fuzzed through the C ABI.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a stored vault or an unknown class; as
/// [`Vault::open_object`].
pub(crate) fn open_object(
    vault: u64,
    object: &[u8],
    class_code: u16,
    expected: &[u8; OBJECT_ID_LEN],
) -> Result<u64> {
    let vault = live_vault(vault)?;
    let handle = unstored(&vault)?.open_object(object, class(class_code)?, Some(*expected))?;
    vault.add_handle(handle)
}

/// Make a non-exportable signing key in a stored vault (`asr_vault_new_signing_key`). Returns its
/// id and public key.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for an unstored vault; as
/// [`StoredVault::generate_signing_key`].
pub(crate) fn new_signing_key(vault: u64) -> Result<([u8; OBJECT_ID_LEN], Vec<u8>)> {
    let vault = live_vault(vault)?;
    let (id, public) = stored(&vault)?.generate_signing_key()?;
    Ok((id, public.to_bytes()))
}

/// Make a non-exportable signing key as an object for the caller to keep
/// (`asr_vault_new_signing_key_object`). Returns the object's id, the object and the public key.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a stored vault; as [`Vault::generate_signing_key`].
pub(crate) fn new_signing_key_object(
    vault: u64,
) -> Result<([u8; OBJECT_ID_LEN], Vec<u8>, Vec<u8>)> {
    let vault = live_vault(vault)?;
    let (object, public) = unstored(&vault)?.generate_signing_key()?;
    Ok((peek_header(&object)?.object_id, object, public.to_bytes()))
}

/// Run `f` on a secret's plaintext, inside the vault (`asr_vault_with_plaintext`). A non-zero
/// return from `f` is a failure.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] for a handle this vault did not give, or released; as the vault's
/// `with_plaintext`; [`ErrorKind::InvalidState`] if `f` returns non-zero.
pub(crate) fn with_plaintext(
    vault: u64,
    handle: u64,
    f: &mut dyn FnMut(&[u8]) -> i32,
) -> Result<()> {
    let vault = live_vault(vault)?;
    let handle = vault.handle(handle)?;
    let status = either!(vault, v => v.with_plaintext(handle, |plaintext| f(plaintext)))?;
    if status == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::InvalidState,
            "the plaintext callback reported a failure",
        ))
    }
}

/// Release a decrypted secret now (`asr_vault_release`). The handle is refused afterwards.
///
/// # Errors
///
/// [`ErrorKind::HandleInvalid`] for a handle this vault did not give, or released; as the vault's
/// `release`.
pub(crate) fn release(vault: u64, handle: u64) -> Result<()> {
    let vault = live_vault(vault)?;
    let handle = vault.remove_handle(handle)?;
    either!(vault, v => v.release(handle))
}

/// Sign `message` with a non-exportable key, under the runtime's signature context number
/// `context` (`asr_vault_sign`).
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a context number the runtime was not given;
/// [`ErrorKind::HandleInvalid`] for a handle this vault did not give; as the vault's `sign`.
pub(crate) fn sign(vault: u64, handle: u64, message: &[u8], context: u32) -> Result<Vec<u8>> {
    let vault = live_vault(vault)?;
    let context = usize::try_from(context)
        .ok()
        .and_then(|i| vault.contexts.get(i).copied())
        .ok_or(invalid("no such signature context"))?;
    let handle = vault.handle(handle)?;
    either!(vault, v => v.sign(handle, message, context))
}

/// An event, as `asr_event` gives it: fixed names and codes, no secret (events carry none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EventParts {
    pub(crate) kind: &'static str,
    /// The capability's name, or empty.
    pub(crate) capability: &'static str,
    /// The error's code, or 0.
    pub(crate) error: i32,
    /// For a state change, the state before ([`state_code`]); otherwise -1.
    pub(crate) from: i32,
    /// For a state change, the state after; for a refused transition, the state it was refused
    /// in; otherwise -1.
    pub(crate) to: i32,
    pub(crate) context: &'static str,
}

/// The fixed parts of an event, for the caller's event callback.
pub(crate) fn event_parts(event: &SecurityEvent) -> EventParts {
    let (kind, from, to) = match event.kind {
        EventKind::StateChanged { from, to } => ("state-changed", state_code(from), state_code(to)),
        EventKind::TransitionRefused { state } => ("transition-refused", -1, state_code(state)),
        EventKind::OperationRefused => ("operation-refused", -1, -1),
        EventKind::CapabilityUnavailable => ("capability-unavailable", -1, -1),
        EventKind::PolicyAccepted => ("policy-accepted", -1, -1),
        EventKind::PolicyRefused => ("policy-refused", -1, -1),
        EventKind::IntegrityFailure => ("integrity-failure", -1, -1),
        EventKind::AuthenticationFailed => ("authentication-failed", -1, -1),
        EventKind::HandlesInvalidated => ("handles-invalidated", -1, -1),
        EventKind::PassphraseReset => ("passphrase-reset", -1, -1),
        EventKind::RecoverySecretChanged => ("recovery-secret-changed", -1, -1),
        EventKind::ReleaseCertificateOutOfDate => ("release-certificate-out-of-date", -1, -1),
        EventKind::AttachWaitUnavailable => ("attach-wait-unavailable", -1, -1),
        // A kind added to asr-core later: the event still reaches the caller, by this name, until
        // it gets its own here.
        _ => ("other", -1, -1),
    };
    EventParts {
        kind,
        capability: event.capability.map_or("", Capability::name),
        error: event.error.map_or(0, ErrorKind::code),
        from,
        to,
        context: event.context,
    }
}

/// An error code's fixed name (`asr_error_name`); 0 is success.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a code no error has.
pub(crate) fn error_name(code: i32) -> Result<&'static str> {
    if code == 0 {
        return Ok("success");
    }
    ERROR_KINDS
        .iter()
        .find(|k| k.code() == code)
        .map(|k| k.name())
        .ok_or(invalid("no error has this code"))
}

/// Every error kind, for [`error_name`]. `ErrorKind` is `#[non_exhaustive]` and lists none itself:
/// a kind added to asr-core needs adding here, or `asr_error_name` refuses its code.
const ERROR_KINDS: [ErrorKind; 14] = [
    ErrorKind::InvalidArgument,
    ErrorKind::CapabilityUnavailable,
    ErrorKind::PolicyViolation,
    ErrorKind::PolicyInvalid,
    ErrorKind::SignatureInvalid,
    ErrorKind::AuthenticationFailed,
    ErrorKind::IntegrityFailure,
    ErrorKind::InvalidState,
    ErrorKind::HandleInvalid,
    ErrorKind::ResourceLimit,
    ErrorKind::CryptoFailure,
    ErrorKind::Platform,
    ErrorKind::NotImplemented,
    ErrorKind::UnsupportedFormat,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_code_has_its_name_and_no_other_code_does() {
        for kind in ERROR_KINDS {
            assert_eq!(error_name(kind.code()).ok(), Some(kind.name()));
        }
        assert_eq!(error_name(0).ok(), Some("success"));
        for code in [-1, 15, i32::MAX, i32::MIN] {
            assert!(error_name(code).is_err());
        }
    }

    #[test]
    fn events_keep_their_kind_states_capability_and_error() {
        let mut event = SecurityEvent::new(
            EventKind::StateChanged {
                from: State::Sealed,
                to: State::Operational,
            },
            "unlocked",
        );
        event.capability = Some(Capability::SecretMemory);
        event.error = Some(ErrorKind::Platform);
        assert_eq!(
            event_parts(&event),
            EventParts {
                kind: "state-changed",
                capability: "secret-memory",
                error: 12,
                from: 2,
                to: 4,
                context: "unlocked",
            }
        );
        let plain = event_parts(&SecurityEvent::new(EventKind::PolicyAccepted, "ok"));
        assert_eq!(
            (plain.capability, plain.error, plain.from, plain.to),
            ("", 0, -1, -1)
        );
        let paused = event_parts(&SecurityEvent::new(EventKind::AttachWaitUnavailable, "ok"));
        assert_eq!(paused.kind, "attach-wait-unavailable");
    }

    #[test]
    fn state_codes_are_fixed() {
        let all = [
            State::Uninitialised,
            State::Initialising,
            State::Sealed,
            State::Authenticating,
            State::Operational,
            State::Quarantined,
            State::Shutdown,
        ];
        for (code, state) in (0..).zip(all) {
            assert_eq!(state_code(state), code);
        }
    }

    use crate::testing::{CONTEXT, PASSPHRASE, PASSWORD_CLASS, Product};
    use asr_crypto::sign::MlDsa87VerifyingKey;

    fn kind<T>(result: Result<T>) -> Option<ErrorKind> {
        result.err().map(|e| e.kind())
    }

    /// Lend the plaintext to a closure and copy it out, for the test to compare.
    fn read(vault: u64, handle: u64) -> Result<Vec<u8>> {
        let mut seen = Vec::new();
        with_plaintext(vault, handle, &mut |p| {
            seen = p.to_vec();
            0
        })?;
        Ok(seen)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files and Argon2id: Miri isolates the file system, and is far too slow"
    )]
    fn numbers_of_handles_from_an_ended_session_are_forgotten() -> Result<()> {
        let product = Product::install("handles")?;
        let (rt, _events) = product.open()?;
        let dir = product.folder.sub("vault");
        let vault = create_stored(rt, &dir, "personal", PASSPHRASE, &mut |_| 0)?;
        unlock(vault, PASSPHRASE)?;
        let id = store(vault, PASSWORD_CLASS, b"hunter2")?;
        // Each session opens a handle and never releases it; the lock ends the session.
        let mut stale = Vec::new();
        for _ in 0..5 {
            stale.push(open_stored_object(vault, &id, PASSWORD_CLASS)?);
            lock(vault)?;
            unlock(vault, PASSPHRASE)?;
        }
        let fresh = open_stored_object(vault, &id, PASSWORD_CLASS)?;
        assert_eq!(
            live_vault(vault)?.numbers(),
            1,
            "only the live handle's number is kept"
        );
        for old in stale {
            assert_eq!(kind(read(vault, old)), Some(ErrorKind::HandleInvalid));
        }
        assert_eq!(read(vault, fresh)?, b"hunter2");
        close_vault(vault)?;
        close(rt)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn a_stored_vault_does_everything_through_the_operations() -> Result<()> {
        let product = Product::install("stored")?;
        let (rt, _events) = product.open()?;
        let dir = product.folder.sub("vault");

        let mut recovery = Vec::new();
        let vault = create_stored(rt, &dir, "personal", PASSPHRASE, &mut |secret| {
            recovery = secret.to_vec();
            0
        })?;
        assert!(!recovery.is_empty());
        // A new vault starts sealed: its first use is an unlock.
        assert_eq!(state(vault)?, state_code(State::Sealed));
        unlock(vault, PASSPHRASE)?;
        assert_eq!(state(vault)?, state_code(State::Operational));

        let id = store(vault, PASSWORD_CLASS, b"hunter2")?;
        let handle = open_stored_object(vault, &id, PASSWORD_CLASS)?;
        assert_eq!(read(vault, handle)?, b"hunter2");
        // A failing callback is an error, and the handle still works afterwards.
        assert_eq!(
            kind(with_plaintext(vault, handle, &mut |_| 7)),
            Some(ErrorKind::InvalidState)
        );
        release(vault, handle)?;
        assert_eq!(kind(read(vault, handle)), Some(ErrorKind::HandleInvalid));
        assert_eq!(kind(release(vault, handle)), Some(ErrorKind::HandleInvalid));

        let (key_id, public) = new_signing_key(vault)?;
        let key = open_stored_object(vault, &key_id, 0x0001)?;
        let signature = sign(vault, key, b"message", 0)?;
        let context = SignatureContext::new(CONTEXT)?;
        MlDsa87VerifyingKey::from_bytes(&public)?.verify(b"message", context, &signature)?;
        assert_eq!(
            kind(sign(vault, key, b"message", 1)),
            Some(ErrorKind::InvalidArgument)
        );
        // A non-exportable key's plaintext is never lent.
        assert!(read(vault, key).is_err());

        // Calls for the other kind of vault are refused.
        assert_eq!(kind(keyring(vault)), Some(ErrorKind::InvalidArgument));
        assert_eq!(
            kind(seal_object(vault, PASSWORD_CLASS, b"x")),
            Some(ErrorKind::InvalidArgument)
        );
        assert_eq!(
            kind(open_object(vault, b"x", PASSWORD_CLASS, &id)),
            Some(ErrorKind::InvalidArgument)
        );
        assert_eq!(
            kind(new_signing_key_object(vault)),
            Some(ErrorKind::InvalidArgument)
        );
        assert_eq!(
            kind(store(vault, 0xFFFF, b"x")),
            Some(ErrorKind::InvalidArgument)
        );

        lock(vault)?;
        assert_eq!(state(vault)?, state_code(State::Sealed));
        assert_eq!(
            kind(unlock(vault, b"wrong")),
            Some(ErrorKind::AuthenticationFailed)
        );
        unlock(vault, PASSPHRASE)?;
        close_vault(vault)?;
        assert_eq!(kind(close_vault(vault)), Some(ErrorKind::HandleInvalid));
        assert_eq!(kind(state(vault)), Some(ErrorKind::HandleInvalid));

        // Opened again from its folder, it is sealed, and the object is still there.
        let again = open_stored(rt, &dir, "personal")?;
        assert_eq!(state(again)?, state_code(State::Sealed));
        lock(again).ok();
        reset_passphrase(again, &recovery, b"a new passphrase")?;
        // A new recovery secret, from the passphrase: a callback that fails changes nothing.
        assert_eq!(
            kind(change_recovery_secret(
                again,
                b"a new passphrase",
                &mut |_| 1
            )),
            Some(ErrorKind::InvalidState)
        );
        let mut fresh = Vec::new();
        change_recovery_secret(again, b"a new passphrase", &mut |secret| {
            fresh = secret.to_vec();
            0
        })?;
        assert_eq!(fresh.len(), recovery.len());
        assert_ne!(fresh, recovery);
        assert_eq!(
            kind(reset_passphrase(again, &recovery, b"x")),
            Some(ErrorKind::AuthenticationFailed)
        );
        // And from that secret, with a passphrase again.
        let mut third = Vec::new();
        reset_passphrase_and_recovery_secret(again, &fresh, b"a third passphrase", &mut |s| {
            third = s.to_vec();
            0
        })?;
        assert_ne!(third, fresh);
        reset_passphrase(again, &third, b"a new passphrase")?;
        unlock(again, b"a new passphrase")?;
        let handle = open_stored_object(again, &id, PASSWORD_CLASS)?;
        assert_eq!(read(again, handle)?, b"hunter2");

        // Closing the runtime leaves its vault usable until its own close.
        close(rt)?;
        assert_eq!(kind(close(rt)), Some(ErrorKind::HandleInvalid));
        assert_eq!(read(again, handle)?, b"hunter2");
        close_vault(again)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn an_unstored_vault_gives_its_keyring_and_objects_as_bytes() -> Result<()> {
        let product = Product::install("unstored")?;
        let (rt, _events) = product.open()?;
        let (vault, first) = create_unstored(rt, "personal", PASSPHRASE, &mut |_| 0)?;
        unlock(vault, PASSPHRASE)?;
        assert!(!first.is_empty());
        let (id, object) = seal_object(vault, PASSWORD_CLASS, b"hunter2")?;
        let (key_id, key_object, _public) = new_signing_key_object(vault)?;
        let ring = keyring(vault)?;
        assert_eq!(
            kind(store(vault, PASSWORD_CLASS, b"x")),
            Some(ErrorKind::InvalidArgument)
        );
        assert_eq!(
            kind(new_signing_key(vault)),
            Some(ErrorKind::InvalidArgument)
        );
        close_vault(vault)?;

        let vault = open_keyring(rt, "personal", &ring)?;
        assert_eq!(state(vault)?, state_code(State::Sealed));
        unlock(vault, PASSPHRASE)?;
        let handle = open_object(vault, &object, PASSWORD_CLASS, &id)?;
        assert_eq!(read(vault, handle)?, b"hunter2");
        let key = open_object(vault, &key_object, 0x0001, &key_id)?;
        assert!(!sign(vault, key, b"m", 0)?.is_empty());
        // Damaged input is refused, never a panic.
        let mut bad = object.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 1;
        }
        assert!(open_object(vault, &bad, PASSWORD_CLASS, &id).is_err());
        assert!(open_keyring(rt, "personal", b"not a keyring").is_err());
        close_vault(vault)?;
        close(rt)
    }

    /// The caller says which object it means, and any other is refused, one of the same
    /// class in the same vault included.
    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn an_unstored_object_opens_only_under_its_own_id() -> Result<()> {
        let product = Product::install("unstored-ids")?;
        let (rt, _events) = product.open()?;
        let (vault, _ring) = create_unstored(rt, "personal", PASSPHRASE, &mut |_| 0)?;
        unlock(vault, PASSPHRASE)?;
        let (one_id, one) = seal_object(vault, PASSWORD_CLASS, b"first")?;
        let (two_id, two) = seal_object(vault, PASSWORD_CLASS, b"second")?;
        let (key_one_id, key_one, _) = new_signing_key_object(vault)?;
        let (key_two_id, key_two, _) = new_signing_key_object(vault)?;
        for (object, expected, class) in [
            (&two, &one_id, PASSWORD_CLASS),
            (&one, &two_id, PASSWORD_CLASS),
            (&key_two, &key_one_id, 0x0001),
            (&key_one, &key_two_id, 0x0001),
        ] {
            assert_eq!(
                kind(open_object(vault, object, class, expected)),
                Some(ErrorKind::IntegrityFailure)
            );
            // The profile's answer to an integrity failure.
            assert_eq!(state(vault)?, state_code(State::Sealed));
            unlock(vault, PASSPHRASE)?;
        }
        let handle = open_object(vault, &two, PASSWORD_CLASS, &two_id)?;
        assert_eq!(read(vault, handle)?, b"second");
        open_object(vault, &key_one, 0x0001, &key_one_id)?;
        close_vault(vault)?;
        close(rt)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn an_unstored_vaults_new_recovery_secret_is_in_its_keyring() -> Result<()> {
        let product = Product::install("unstored-recovery")?;
        let (rt, _events) = product.open()?;
        let mut first = Vec::new();
        let (vault, before) = create_unstored(rt, "personal", PASSPHRASE, &mut |secret| {
            first = secret.to_vec();
            0
        })?;
        let mut fresh = Vec::new();
        change_recovery_secret(vault, PASSPHRASE, &mut |secret| {
            fresh = secret.to_vec();
            0
        })?;
        let after = keyring(vault)?;
        assert_ne!(after, before);
        close_vault(vault)?;
        // The keyring the caller kept before still takes the old secret; the new one only the
        // new secret.
        let old = open_keyring(rt, "personal", &before)?;
        reset_passphrase(old, &first, b"x")?;
        close_vault(old)?;
        let new = open_keyring(rt, "personal", &after)?;
        assert_eq!(
            kind(reset_passphrase(new, &first, b"x")),
            Some(ErrorKind::AuthenticationFailed)
        );
        reset_passphrase(new, &fresh, b"x")?;
        close_vault(new)?;
        close(rt)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn a_failing_recovery_callback_gives_no_vault() -> Result<()> {
        let product = Product::install("recovery")?;
        let (rt, _events) = product.open()?;
        let refused = create_unstored(rt, "personal", PASSPHRASE, &mut |_| 1);
        assert_eq!(kind(refused), Some(ErrorKind::InvalidState));
        let dir = product.folder.sub("vault");
        let refused = create_stored(rt, &dir, "personal", PASSPHRASE, &mut |_| -1);
        assert_eq!(kind(refused), Some(ErrorKind::InvalidState));
        close(rt)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn open_refuses_what_it_cannot_verify_or_does_not_know() -> Result<()> {
        let product = Product::install("refusals")?;
        let ok = product.args();
        let none = || -> Arc<dyn EventSink> { Arc::new(asr_core::NullSink) };
        let cases: Vec<(OpenArgs<'_>, ErrorKind)> = vec![
            (
                OpenArgs {
                    harden: 8,
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    trust_domain: 0,
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    anchors: vec![b"short"],
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    anchors: vec![&product.anchor; 17],
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    contexts: vec![b""],
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    contexts: vec![b"ucslabs-asr/x"],
                    ..product.args()
                },
                ErrorKind::InvalidArgument,
            ),
            (
                OpenArgs {
                    signature: None,
                    ..product.args()
                },
                ErrorKind::SignatureInvalid,
            ),
            (
                OpenArgs {
                    anchors: Vec::new(),
                    ..product.args()
                },
                ErrorKind::SignatureInvalid,
            ),
            (
                OpenArgs {
                    product: "someone-else",
                    ..product.args()
                },
                // The floor is bound to the product it was made for, and is read first.
                ErrorKind::IntegrityFailure,
            ),
        ];
        for (args, expected) in cases {
            assert_eq!(kind(open(&args, none())), Some(expected));
        }
        let rt = open(&ok, none())?;
        assert_eq!(capability(rt, "zeroize-on-drop")?.0, STATUS_AVAILABLE);
        assert_eq!(capability(rt, "tpm2")?.0, STATUS_NOT_IMPLEMENTED);
        assert_eq!(
            kind(capability(rt, "no-such-thing")),
            Some(ErrorKind::InvalidArgument)
        );
        close(rt)
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files, Argon2id and ML-DSA: Miri isolates the file system, and is far too slow"
    )]
    fn a_vault_used_on_one_thread_and_closed_on_another_ends_cleanly() -> Result<()> {
        let product = Product::install("threads")?;
        let (rt, _events) = product.open()?;
        let (vault, _ring) = create_unstored(rt, "personal", PASSPHRASE, &mut |_| 0)?;
        unlock(vault, PASSPHRASE)?;
        let (id, object) = seal_object(vault, PASSWORD_CLASS, b"hunter2")?;
        let handle = open_object(vault, &object, PASSWORD_CLASS, &id)?;
        let user = std::thread::spawn(move || {
            loop {
                match read(vault, handle) {
                    Ok(p) if p == b"hunter2" => {}
                    Ok(_) => return Err(ErrorKind::IntegrityFailure),
                    Err(e) if e.kind() == ErrorKind::HandleInvalid => return Ok(()),
                    Err(e) => return Err(e.kind()),
                }
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        close_vault(vault)?;
        let ended = user
            .join()
            .map_err(|_| Error::new(ErrorKind::InvalidState, "thread"))?;
        assert_eq!(ended, Ok(()));
        close(rt)
    }

    #[test]
    fn a_vault_call_on_a_dead_object_is_refused() {
        for id in [0, u64::MAX] {
            for result in [
                lock(id),
                unlock(id, b"x"),
                recover(id, b"x"),
                reset_passphrase(id, b"x", b"y"),
                release(id, 1),
                with_plaintext(id, 1, &mut |_| 0),
            ] {
                assert_eq!(
                    result.err().map(|e| e.kind()),
                    Some(ErrorKind::HandleInvalid)
                );
            }
            assert!(state(id).is_err());
            assert!(keyring(id).is_err());
            assert!(sign(id, 1, b"m", 0).is_err());
        }
    }
}
