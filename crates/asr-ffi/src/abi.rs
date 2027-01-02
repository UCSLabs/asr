// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

// UNSAFE WRAPPER: [UNSAFE-0002] The C ABI of asr.h: the exported functions, which need
// #[unsafe(no_mangle)] and take a C caller's raw pointers, and the one place each kind of caller
// memory is touched: an input buffer read, an argument struct read, an out-parameter written, a
// caller's callback called. No safe API reads a C caller's pointer. Every pointer is checked for
// null, alignment and length first, no object is ever dereferenced (they are numbers), and no
// pointer, unsafe item or raw-pointer type leaves this file.
// UNSAFE WRAPPER: [UNSAFE-0003] Core-dump suppression on Windows: GetErrorMode, SetErrorMode, GetCurrentProcess, WerGetFlags and WerSetFlags from
// windows-sys, whose every function is in an extern block, so no safe API will do. They take
// integers, the current process's pseudo-handle and one pointer to a local u32; they run once per
// process, and the capability is Available only when every call succeeded and a read-back shows
// both flags. Nothing here changes the machine's settings.

//! The C ABI. `include/asr.h` declares every function here, and the
//! caller's contract each one rests on. The objects (`asr_runtime*`, `asr_vault*`) are numbers
//! from `table.rs`, never dereferenced; the work is in `ops.rs`, on plain Rust values. This file
//! only turns the caller's pointers into those values and the results back into codes and
//! out-parameters.
//!
//! **Where caller memory is touched.** Only in four private functions, each with one unsafe site:
//! [`caller_slice`] reads an input buffer, [`caller_read`] an argument struct, [`caller_write`]
//! writes an out-parameter, and [`call_secret`] and [`EventCallback::record`] call the caller's
//! callbacks. They are safe functions, private to this file, and every pointer they are given comes
//! straight from an exported function's argument, under that function's contract in `asr.h`;
//! nothing else in the crate can reach them. Each checks what it can before its site: null,
//! alignment, the length against the function's own limit and `isize::MAX`.
//!
//! **Core-dump suppression on Windows** is the module
//! [`windows`]: the one place the Windows calls are made, given to `asr_memory::process::harden`
//! as a plain function ([`windows_core_dumps`]), so `asr-runtime` and `asr-memory` stay safe.
//!
//! **What every exported function does**, in this order: refuse a call from inside a callback on
//! the same thread ([`table::enter`]); set each out-parameter to its empty value, so a failure
//! never leaves one unset; read its arguments; call `ops.rs`; write its outputs. All of it runs
//! under `catch_unwind` ([`run`]): no panic crosses the boundary, and an object a panic was caught
//! on refuses every later call but its close.

use core::ffi::c_void;
use core::mem::size_of;
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use asr_core::{
    ABI_VERSION, AbiVersion, Error, ErrorKind, EventSink, NullSink, Result, SecurityEvent,
};
use asr_memory::process::PlatformStep;
use asr_policy::{MAX_POLICY_BYTES, MAX_SIGNATURE_FILE_BYTES};
use asr_secrets::OBJECT_ID_LEN;

use crate::ops;
use crate::table::{self, CallbackGuard};

/// The longest string (a name, a folder) a function takes.
const MAX_STR: usize = 4096;
/// The longest passphrase or recovery secret a function takes.
const MAX_SECRET: usize = 64 * 1024;
/// The longest plaintext, message, object or keyring a function takes.
const MAX_DATA: usize = 16 * 1024 * 1024;
/// The longest trust anchor (an encoded SLH-DSA-SHA2-256s key is 64 bytes).
const MAX_ANCHOR: usize = 4096;
/// The longest signature context (FIPS 204's limit).
const MAX_CONTEXT: usize = 255;

/// `asr_buf`: bytes the caller lends for one call.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrBuf {
    ptr: *const u8,
    len: usize,
}

/// `asr_str`: UTF-8 with an explicit length, never NUL-terminated. In: the caller's, for one call.
/// Out: a string of ASR's that lives as long as the process.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrStr {
    ptr: *const u8,
    len: usize,
}

impl AsrStr {
    const EMPTY: Self = Self {
        ptr: ptr::null(),
        len: 0,
    };

    fn of(s: &'static str) -> Self {
        Self {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }
}

/// `asr_bytes`: a buffer ASR gives and keeps until `asr_bytes_free`, with the number it is kept
/// by, which is never reused.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrBytes {
    ptr: *const u8,
    len: usize,
    id: u64,
}

impl AsrBytes {
    const EMPTY: Self = Self {
        ptr: ptr::null(),
        len: 0,
        id: 0,
    };
}

/// `asr_object_id`: an object's id.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrObjectId {
    bytes: [u8; OBJECT_ID_LEN],
}

/// `asr_runtime`: opaque. A pointer to it is a number, never dereferenced.
#[repr(C)]
struct AsrRuntime {
    _private: [u8; 0],
}

/// `asr_vault`: opaque, as [`AsrRuntime`].
#[repr(C)]
struct AsrVault {
    _private: [u8; 0],
}

/// `asr_secret_fn`: called with a secret ASR holds, valid only during the call. Returns 0, or
/// anything else for a failure.
type SecretFn = unsafe extern "C" fn(context: *mut c_void, secret: *const u8, len: usize) -> i32;

/// `asr_event`: one security event, valid only during the event callback.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrEvent {
    kind: AsrStr,
    capability: AsrStr,
    error: i32,
    from_state: i32,
    to_state: i32,
    context: AsrStr,
}

/// `asr_event_fn`.
type EventFn = unsafe extern "C" fn(context: *mut c_void, event: *const AsrEvent);

/// `asr_open_args`.
#[repr(C)]
#[derive(Clone, Copy)]
struct AsrOpenArgs {
    product: AsrStr,
    trust_domain: u32,
    policy_id: AsrStr,
    policy: AsrBuf,
    /// The detached signature file; `{NULL, 0}` for none, which a production runtime refuses.
    signature: AsrBuf,
    anchors: *const AsrBuf,
    anchor_count: usize,
    floor_dir: AsrStr,
    harden: u32,
    contexts: *const AsrBuf,
    context_count: usize,
    on_event: Option<EventFn>,
    event_context: *mut c_void,
}

const fn invalid(context: &'static str) -> Error {
    Error::new(ErrorKind::InvalidArgument, context)
}

/// Read `len` values of `T` the caller lends, after checking what can be checked: a length of 0
/// never reads `ptr`; otherwise `ptr` is not null and aligned, and `len` is within `limit` and
/// `isize::MAX` bytes. Private to this file; every pointer comes from an exported function's
/// argument.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a null or misaligned pointer with a length;
/// [`ErrorKind::ResourceLimit`] for a length over `limit` or `isize::MAX` bytes.
fn caller_slice<'a, T>(ptr: *const T, len: usize, limit: usize) -> Result<&'a [T]> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(invalid("a null pointer with a non-zero length"));
    }
    if !ptr.is_aligned() {
        return Err(invalid("a misaligned pointer"));
    }
    let too_long = len > limit
        || len
            .checked_mul(size_of::<T>())
            .is_none_or(|bytes| bytes > isize::MAX.unsigned_abs());
    if too_long {
        return Err(Error::new(ErrorKind::ResourceLimit, "input too long"));
    }
    // SAFETY: [UNSAFE-0002] An input buffer. `ptr` is not null and is
    // aligned, `len` is not 0 and at most `isize::MAX` bytes in all (checked above). That `ptr` is
    // valid for reads of `len` values for the call, and that nothing writes them during it, is the
    // caller's contract in asr.h; the slice does not outlive the exported function that read it,
    // since `'a` is chosen there and nothing here keeps it.
    #[allow(unsafe_code)]
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    Ok(slice)
}

/// The caller's bytes, as [`caller_slice`].
fn caller_bytes<'a>(buf: AsrBuf, limit: usize) -> Result<&'a [u8]> {
    caller_slice(buf.ptr, buf.len, limit)
}

/// The caller's UTF-8 string, as [`caller_slice`], checked as UTF-8.
///
/// # Errors
///
/// As [`caller_slice`]; [`ErrorKind::InvalidArgument`] for bytes that are not UTF-8.
fn caller_str<'a>(s: AsrStr, limit: usize) -> Result<&'a str> {
    core::str::from_utf8(caller_slice(s.ptr, s.len, limit)?).map_err(|_| invalid("not UTF-8"))
}

/// Read one argument struct the caller lends. Private to this file, as [`caller_slice`].
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a null or misaligned pointer.
fn caller_read<T: Copy>(ptr: *const T) -> Result<T> {
    if ptr.is_null() {
        return Err(invalid("a null argument"));
    }
    if !ptr.is_aligned() {
        return Err(invalid("a misaligned argument"));
    }
    // SAFETY: [UNSAFE-0002] An argument struct read. `ptr` is not null and
    // is aligned for one `T` (checked above). That it points to one initialised `T` for the call is
    // the caller's contract in asr.h. `T` is `Copy` and holds only integers and pointers, so the
    // read is a plain copy, and the copy is all that is kept.
    #[allow(unsafe_code)]
    let value = unsafe { ptr.read() };
    Ok(value)
}

/// Write one out-parameter. Private to this file, as [`caller_slice`].
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] for a null or misaligned pointer.
fn caller_write<T: Copy>(out: *mut T, value: T) -> Result<()> {
    if out.is_null() {
        return Err(invalid("a null out-parameter"));
    }
    if !out.is_aligned() {
        return Err(invalid("a misaligned out-parameter"));
    }
    // SAFETY: [UNSAFE-0002] An out-parameter written. `out` is not null and
    // is aligned for one `T` (checked above). That it is valid for a write of one `T` for the call
    // is the caller's contract in asr.h. `T` is `Copy`, so nothing is dropped in the caller's
    // memory, and nothing but this one `T` is written.
    #[allow(unsafe_code)]
    unsafe {
        out.write(value)
    };
    Ok(())
}

/// Call the caller's secret callback with bytes ASR holds, valid only for the call, with this
/// thread's door shut ([`CallbackGuard`]). Private to this file; `f` and `context` come straight
/// from an exported function's arguments.
fn call_secret(f: SecretFn, context: *mut c_void, secret: &[u8]) -> i32 {
    let _shut = CallbackGuard::new();
    // SAFETY: [UNSAFE-0002] A call of the caller's callback. `f` is a
    // function pointer the caller gave, not null (an `Option` the exported function checked), and
    // `context` is passed back to it unchanged. The pointer and length describe `secret`, which
    // lives until this call returns. That `f` does not unwind, keep the pointer or call ASR is the
    // caller's contract in asr.h; a call into ASR from it on this thread is refused, because
    // `_shut` is set until `f` returns.
    #[allow(unsafe_code)]
    let status = unsafe { f(context, secret.as_ptr(), secret.len()) };
    status
}

/// The caller's event callback, as an [`EventSink`]. The context is kept as an address, so the
/// sink is `Send` and `Sync` with no `unsafe impl`; it is the caller's to make it safe to use from
/// any thread (asr.h).
struct EventCallback {
    f: EventFn,
    context: usize,
}

impl EventSink for EventCallback {
    fn record(&self, event: &SecurityEvent) {
        let parts = ops::event_parts(event);
        let event = AsrEvent {
            kind: AsrStr::of(parts.kind),
            capability: AsrStr::of(parts.capability),
            error: parts.error,
            from_state: parts.from,
            to_state: parts.to,
            context: AsrStr::of(parts.context),
        };
        let context = ptr::with_exposed_provenance_mut::<c_void>(self.context);
        let _shut = CallbackGuard::new();
        // SAFETY: [UNSAFE-0002] A call of the caller's callback. `f` is the
        // event callback the caller gave `asr_open`, not null (an `Option` that was checked), and
        // `context` is the pointer given with it, unchanged. `event` lives on this stack until the
        // call returns, and its strings are `'static`. That `f` does not unwind, keep the pointer
        // or call ASR is the caller's contract in asr.h; a call into ASR from it on this thread is
        // refused while `_shut` is set.
        #[allow(unsafe_code)]
        unsafe {
            (self.f)(context, &raw const event)
        };
    }
}

/// Run an exported function's body: refuse a call from inside a callback, catch any panic, and
/// turn the result into a code. A panic marks `object` (when it is one) as failed.
fn run(object: u64, body: impl FnOnce() -> Result<()>) -> i32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        table::enter()?;
        body()
    }));
    match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => error.kind().code(),
        Err(payload) => {
            drop(payload);
            ops::fail(object);
            ErrorKind::InvalidState.code()
        }
    }
}

/// An object's number, from its pointer. Nothing reads through the pointer; a value that cannot
/// be a number is 0, which no object has.
fn number<T>(object: *const T) -> u64 {
    u64::try_from(object.addr()).unwrap_or(0)
}

/// An object's pointer, from its number. Never dereferenced, by ASR or (by contract) the caller.
fn pointer<T>(number: u64) -> Result<*mut T> {
    usize::try_from(number)
        .map(ptr::without_provenance_mut)
        .map_err(|_| Error::new(ErrorKind::ResourceLimit, "object number too large"))
}

/// Give the caller an output buffer: kept by ASR until `asr_bytes_free`.
fn give(out: *mut AsrBytes, bytes: Vec<u8>) -> Result<()> {
    let (id, len) = table::give_bytes(bytes)?;
    if len == 0 {
        return caller_write(out, AsrBytes::EMPTY);
    }
    // The pointer is the allocation's own, with its provenance, not rebuilt from an address.
    let at = table::with_bytes(id, len, <[u8]>::as_ptr)?;
    caller_write(out, AsrBytes { ptr: at, len, id })
}

/// A required callback.
fn required(f: Option<SecretFn>) -> Result<SecretFn> {
    f.ok_or(invalid("a null callback"))
}

/// The step that suppresses core dumps on this platform when ASR's safe crates cannot: the
/// Windows calls of [`windows`] on Windows, nothing elsewhere (each other platform applies its
/// own, in `asr-memory`). Never a value from the caller.
pub(crate) fn windows_core_dumps() -> Option<PlatformStep> {
    #[cfg(windows)]
    {
        Some(windows::suppress_core_dumps)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Core-dump suppression on Windows.
///
/// - `SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX)`: Windows Error Reporting is not
///   invoked for this process's crash. The mode is process-wide, children inherit it, and the old
///   flags are kept.
/// - `WerSetFlags(flags | WER_FAULT_REPORTING_FLAG_NOHEAP)`, `flags` from `WerGetFlags`: a report
///   made anyway holds no heap.
///
/// The setting calls run until they have succeeded once in the process: a failed attempt is tried
/// again at the next call. After that, each call only reads both flags back (`GetErrorMode`,
/// `WerGetFlags`). The result is `Ok` only if every call succeeded and the read-back shows both
/// flags set now; otherwise the reason. What it
/// does not do: stop another process that may open this one for reading (a debugger, a dump
/// tool) from reading or dumping its memory, or other code in the process from clearing the flags
/// later (`docs/known-limitations.md`). It changes nothing outside the process: no registry key,
/// no exclusion list, no exception filter.
#[cfg(windows)]
mod windows {
    use std::sync::atomic::{AtomicBool, Ordering};

    use windows_sys::Win32::System::Diagnostics::Debug::{
        GetErrorMode, SEM_NOGPFAULTERRORBOX, SetErrorMode,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags, WerSetFlags,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    type Outcome = core::result::Result<(), &'static str>;

    /// Apply it until it has succeeded once, then read both flags back on every later call, so a
    /// later `asr_open` reports what is in force now, not what was once (INV-024): other code in
    /// the process may have cleared a flag since, and ASR does not set it again behind that code.
    /// A failed apply returns its reason and is tried again at the next call. Two calls at once
    /// may both apply; each only adds the same flags.
    pub(super) fn suppress_core_dumps() -> Outcome {
        static APPLIED: AtomicBool = AtomicBool::new(false);
        if !APPLIED.load(Ordering::Acquire) {
            apply()?;
            APPLIED.store(true, Ordering::Release);
            return Ok(());
        }
        read_back()
    }

    /// Both flags, read now.
    pub(super) fn read_back() -> Outcome {
        if !fault_box_off() {
            return Err("SEM_NOGPFAULTERRORBOX is no longer set in the error mode");
        }
        match wer_flags() {
            Some(flags) if flags & WER_FAULT_REPORTING_FLAG_NOHEAP != 0 => Ok(()),
            Some(_) => Err("WER_FAULT_REPORTING_FLAG_NOHEAP is no longer set in the WER flags"),
            None => Err("WerGetFlags failed"),
        }
    }

    /// Whether `SEM_NOGPFAULTERRORBOX` is set in the process's error mode now.
    fn fault_box_off() -> bool {
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. GetErrorMode takes no argument and
        // returns the process's error mode as an integer; it reads no memory of ours.
        #[allow(unsafe_code)]
        let mode = unsafe { GetErrorMode() };
        mode & SEM_NOGPFAULTERRORBOX != 0
    }

    /// The process's WER flags, or `None` if `WerGetFlags` failed.
    fn wer_flags() -> Option<u32> {
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. GetCurrentProcess takes no argument
        // and returns the current process's pseudo-handle, a constant that needs no close.
        #[allow(unsafe_code)]
        let process = unsafe { GetCurrentProcess() };
        let mut flags: u32 = 0;
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. WerGetFlags takes the pseudo-handle
        // above and one pointer to `flags`, a local u32 that is valid, aligned and writable for
        // the whole call, and keeps neither.
        #[allow(unsafe_code)]
        let result = unsafe { WerGetFlags(process, &raw mut flags) };
        (result >= 0).then_some(flags)
    }

    fn apply() -> Outcome {
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. GetErrorMode takes no argument and
        // returns the process's error mode as an integer; it reads no memory of ours.
        #[allow(unsafe_code)]
        let mode = unsafe { GetErrorMode() };
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. SetErrorMode takes an integer, the
        // mode read above with one more flag, and returns the previous mode; it reads no memory
        // of ours.
        #[allow(unsafe_code)]
        let _previous = unsafe { SetErrorMode(mode | SEM_NOGPFAULTERRORBOX) };
        if !fault_box_off() {
            return Err("SEM_NOGPFAULTERRORBOX did not read back from GetErrorMode");
        }
        // If WerGetFlags fails (Microsoft does not say whether it does for a process that never set
        // a flag; on Windows 11 x64 it did not), set NOHEAP alone: that may clear another WER flag the process set (how reports
        // are queued or uploaded), never add one, and the read-back below still decides.
        let flags = wer_flags().unwrap_or(0);
        // SAFETY: [UNSAFE-0003] One of the five Windows calls. WerSetFlags takes an integer, the
        // process's flags read above (or none, if that read failed) with one more flag; it reads
        // no memory of ours.
        #[allow(unsafe_code)]
        let result = unsafe { WerSetFlags(flags | WER_FAULT_REPORTING_FLAG_NOHEAP) };
        if result < 0 {
            return Err("WerSetFlags failed");
        }
        match wer_flags() {
            Some(flags) if flags & WER_FAULT_REPORTING_FLAG_NOHEAP != 0 => Ok(()),
            Some(_) => Err("WER_FAULT_REPORTING_FLAG_NOHEAP did not read back from WerGetFlags"),
            None => Err("WerGetFlags failed after WerSetFlags"),
        }
    }
}

/// `asr_error_name`: an error code's fixed name.
///
/// # Safety
///
/// `out` must be valid for one `asr_str` write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It touches the caller's memory only through `caller_write`,
// which checks `out` first; the string it gives is static.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_error_name(code: i32, out: *mut AsrStr) -> i32 {
    run(0, || {
        caller_write(out, AsrStr::EMPTY)?;
        caller_write(out, AsrStr::of(ops::error_name(code)?))
    })
}

/// `asr_floor_create`: create a product's policy floor, once, at install.
///
/// # Safety
///
/// Each string must be valid for reads of its length during the call.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads the caller's strings only through `caller_str`, which
// checks each pointer and length first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_floor_create(dir: AsrStr, product: AsrStr, policy: AsrStr) -> i32 {
    run(0, || {
        ops::create_floor(
            caller_str(dir, MAX_STR)?,
            caller_str(product, MAX_STR)?,
            caller_str(policy, MAX_STR)?,
        )
    })
}

/// `asr_open`: start a product's ASR, in production mode.
///
/// # Safety
///
/// `args` must point to one `asr_open_args`, and every buffer, string and array in it must be
/// valid for reads of its length, during the call; `out` must be valid for one write. The event
/// callback, if any, follows `asr_event_fn`'s contract for the life of the runtime and its vaults.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads `args` through `caller_read`, its buffers, strings and
// arrays through `caller_slice`, and writes `out` through `caller_write`, each of which checks the
// pointer first; the version is checked before `args` is read, so a caller built for another
// layout is refused without it.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_open(
    abi_major: u16,
    abi_minor: u16,
    args: *const AsrOpenArgs,
    out: *mut *mut AsrRuntime,
) -> i32 {
    run(0, || {
        caller_write(out, ptr::null_mut())?;
        let wanted = AbiVersion {
            major: abi_major,
            minor: abi_minor,
        };
        if !ABI_VERSION.supports(wanted) {
            return Err(Error::new(
                ErrorKind::UnsupportedFormat,
                "the caller was built for another ABI version",
            ));
        }
        let args = caller_read(args)?;
        let anchors = caller_slice(args.anchors, args.anchor_count, ops::MAX_LIST)?
            .iter()
            .map(|a| caller_bytes(*a, MAX_ANCHOR))
            .collect::<Result<Vec<_>>>()?;
        let contexts = caller_slice(args.contexts, args.context_count, ops::MAX_LIST)?
            .iter()
            .map(|c| caller_bytes(*c, MAX_CONTEXT))
            .collect::<Result<Vec<_>>>()?;
        let signature = caller_bytes(args.signature, MAX_SIGNATURE_FILE_BYTES)?;
        let open = ops::OpenArgs {
            product: caller_str(args.product, MAX_STR)?,
            trust_domain: u8::try_from(args.trust_domain)
                .map_err(|_| invalid("unknown trust domain"))?,
            policy_id: caller_str(args.policy_id, MAX_STR)?,
            policy: caller_bytes(args.policy, MAX_POLICY_BYTES)?,
            signature: (!signature.is_empty()).then_some(signature),
            anchors,
            floor_dir: caller_str(args.floor_dir, MAX_STR)?,
            harden: args.harden,
            contexts,
            windows_core_dumps: windows_core_dumps(),
        };
        let events: Arc<dyn EventSink> = match args.on_event {
            Some(f) => Arc::new(EventCallback {
                f,
                context: args.event_context.expose_provenance(),
            }),
            None => Arc::new(NullSink),
        };
        let id = ops::open(&open, events)?;
        caller_write(out, pointer(id)?)
    })
}

/// `asr_capability`: a capability's status, and why when it is not available.
///
/// # Safety
///
/// `name` must be valid for reads of its length; `status` and `reason` for one write each.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `runtime` is a number, never read through; `name` is read
// through `caller_str` and the outputs written through `caller_write`, which check each pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_capability(
    runtime: *mut AsrRuntime,
    name: AsrStr,
    status: *mut i32,
    reason: *mut AsrStr,
) -> i32 {
    let id = number(runtime);
    run(id, || {
        // Every out-parameter that can be written is emptied before a null one is refused.
        let emptied = caller_write(status, ops::STATUS_NOT_IMPLEMENTED);
        caller_write(reason, AsrStr::EMPTY).and(emptied)?;
        let (code, why) = ops::capability(id, caller_str(name, MAX_STR)?)?;
        caller_write(status, code)?;
        caller_write(reason, AsrStr::of(why))
    })
}

/// `asr_close`: close a runtime. Its vaults stay usable until their own close.
///
/// # Safety
///
/// None beyond the call itself: `runtime` is a number, never read through.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads no caller memory: `runtime` is a number.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_close(runtime: *mut AsrRuntime) -> i32 {
    run(0, || ops::close(number(runtime)))
}

/// `asr_vault_create`: create a vault in a folder, hand its recovery secret to `on_recovery`, and
/// open it.
///
/// # Safety
///
/// The strings and `passphrase` must be valid for reads of their lengths; `out` for one write;
/// `on_recovery` follows `asr_secret_fn`'s contract.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `runtime` is a number; the inputs are read through
// `caller_str` and `caller_bytes`, `out` written through `caller_write`, and the callback called
// through `call_secret`, each of which checks first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_create(
    runtime: *mut AsrRuntime,
    dir: AsrStr,
    name: AsrStr,
    passphrase: AsrBuf,
    on_recovery: Option<SecretFn>,
    context: *mut c_void,
    out: *mut *mut AsrVault,
) -> i32 {
    let id = number(runtime);
    run(id, || {
        caller_write(out, ptr::null_mut())?;
        let f = required(on_recovery)?;
        let vault = ops::create_stored(
            id,
            caller_str(dir, MAX_STR)?,
            caller_str(name, MAX_STR)?,
            caller_bytes(passphrase, MAX_SECRET)?,
            &mut |secret| call_secret(f, context, secret),
        )?;
        caller_write(out, pointer(vault)?)
    })
}

/// `asr_vault_open`: open the vault stored in a folder.
///
/// # Safety
///
/// The strings must be valid for reads of their lengths; `out` for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `runtime` is a number; the strings are read through
// `caller_str` and `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_open(
    runtime: *mut AsrRuntime,
    dir: AsrStr,
    name: AsrStr,
    out: *mut *mut AsrVault,
) -> i32 {
    let id = number(runtime);
    run(id, || {
        caller_write(out, ptr::null_mut())?;
        let vault = ops::open_stored(id, caller_str(dir, MAX_STR)?, caller_str(name, MAX_STR)?)?;
        caller_write(out, pointer(vault)?)
    })
}

/// `asr_vault_create_unstored`: create a vault the caller keeps as bytes, hand its recovery
/// secret to `on_recovery`, and give its first keyring.
///
/// # Safety
///
/// `name` and `passphrase` must be valid for reads of their lengths; `keyring` and `out` for one
/// write each; `on_recovery` follows `asr_secret_fn`'s contract.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `runtime` is a number; the inputs are read through
// `caller_str` and `caller_bytes`, the outputs written through `caller_write`, and the callback
// called through `call_secret`, each of which checks first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_create_unstored(
    runtime: *mut AsrRuntime,
    name: AsrStr,
    passphrase: AsrBuf,
    on_recovery: Option<SecretFn>,
    context: *mut c_void,
    keyring: *mut AsrBytes,
    out: *mut *mut AsrVault,
) -> i32 {
    let id = number(runtime);
    run(id, || {
        let emptied = caller_write(keyring, AsrBytes::EMPTY);
        caller_write(out, ptr::null_mut()).and(emptied)?;
        let f = required(on_recovery)?;
        let (vault, bytes) = ops::create_unstored(
            id,
            caller_str(name, MAX_STR)?,
            caller_bytes(passphrase, MAX_SECRET)?,
            &mut |secret| call_secret(f, context, secret),
        )?;
        let given = give(keyring, bytes).and_then(|()| caller_write(out, pointer(vault)?));
        if given.is_err() {
            // The caller cannot reach a vault it was not given: close it rather than keep it.
            let _closed = ops::close_vault(vault);
        }
        given
    })
}

/// `asr_vault_open_keyring`: open a vault from a keyring the caller kept.
///
/// # Safety
///
/// `name` and `keyring` must be valid for reads of their lengths; `out` for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `runtime` is a number; the inputs are read through
// `caller_str` and `caller_bytes` and `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_open_keyring(
    runtime: *mut AsrRuntime,
    name: AsrStr,
    keyring: AsrBuf,
    out: *mut *mut AsrVault,
) -> i32 {
    let id = number(runtime);
    run(id, || {
        caller_write(out, ptr::null_mut())?;
        let vault = ops::open_keyring(
            id,
            caller_str(name, MAX_STR)?,
            caller_bytes(keyring, MAX_DATA)?,
        )?;
        caller_write(out, pointer(vault)?)
    })
}

/// `asr_vault_keyring`: an unstored vault's current keyring.
///
/// # Safety
///
/// `out` must be valid for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `out` is written through `caller_write`,
// which checks it first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_keyring(vault: *mut AsrVault, out: *mut AsrBytes) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(out, AsrBytes::EMPTY)?;
        give(out, ops::keyring(id)?)
    })
}

/// `asr_vault_state`: the vault's state, as an `ASR_STATE_*` code.
///
/// # Safety
///
/// `out` must be valid for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `out` is written through `caller_write`,
// which checks it first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_state(vault: *mut AsrVault, out: *mut i32) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(out, -1)?;
        caller_write(out, ops::state(id)?)
    })
}

/// `asr_vault_unlock`.
///
/// # Safety
///
/// `passphrase` must be valid for reads of its length.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `passphrase` is read through
// `caller_bytes`, which checks it first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_unlock(vault: *mut AsrVault, passphrase: AsrBuf) -> i32 {
    let id = number(vault);
    run(id, || {
        ops::unlock(id, caller_bytes(passphrase, MAX_SECRET)?)
    })
}

/// `asr_vault_lock`.
///
/// # Safety
///
/// None beyond the call itself: `vault` is a number, never read through.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads no caller memory: `vault` is a number.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_lock(vault: *mut AsrVault) -> i32 {
    let id = number(vault);
    run(id, || ops::lock(id))
}

/// `asr_vault_recover`: unseal a quarantined vault with its recovery secret.
///
/// # Safety
///
/// `recovery_secret` must be valid for reads of its length.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `recovery_secret` is read through
// `caller_bytes`, which checks it first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_recover(vault: *mut AsrVault, recovery_secret: AsrBuf) -> i32 {
    let id = number(vault);
    run(id, || {
        ops::recover(id, caller_bytes(recovery_secret, MAX_SECRET)?)
    })
}

/// `asr_vault_reset_passphrase`: set a new passphrase with the recovery secret.
///
/// # Safety
///
/// Both buffers must be valid for reads of their lengths.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; both buffers are read through
// `caller_bytes`, which checks each first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_reset_passphrase(
    vault: *mut AsrVault,
    recovery_secret: AsrBuf,
    new_passphrase: AsrBuf,
) -> i32 {
    let id = number(vault);
    run(id, || {
        ops::reset_passphrase(
            id,
            caller_bytes(recovery_secret, MAX_SECRET)?,
            caller_bytes(new_passphrase, MAX_SECRET)?,
        )
    })
}

/// `asr_vault_reset_passphrase_and_recovery_secret`: set a new passphrase and a new recovery
/// secret with the current recovery secret, lending the new secret to `on_recovery` before
/// anything changes.
///
/// # Safety
///
/// Both buffers must be valid for reads of their lengths; `on_recovery` follows
/// `asr_secret_fn`'s contract.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; both buffers are read through
// `caller_bytes`, and the callback called through `call_secret`, each of which checks first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_reset_passphrase_and_recovery_secret(
    vault: *mut AsrVault,
    recovery_secret: AsrBuf,
    new_passphrase: AsrBuf,
    on_recovery: Option<SecretFn>,
    context: *mut c_void,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let f = required(on_recovery)?;
        ops::reset_passphrase_and_recovery_secret(
            id,
            caller_bytes(recovery_secret, MAX_SECRET)?,
            caller_bytes(new_passphrase, MAX_SECRET)?,
            &mut |secret| call_secret(f, context, secret),
        )
    })
}

/// `asr_vault_change_recovery_secret`: replace the recovery secret with the passphrase, which is
/// kept, lending the new secret to `on_recovery` before anything changes.
///
/// # Safety
///
/// `passphrase` must be valid for reads of its length; `on_recovery` follows `asr_secret_fn`'s
/// contract.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `passphrase` is read through
// `caller_bytes`, and the callback called through `call_secret`, each of which checks first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_change_recovery_secret(
    vault: *mut AsrVault,
    passphrase: AsrBuf,
    on_recovery: Option<SecretFn>,
    context: *mut c_void,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let f = required(on_recovery)?;
        ops::change_recovery_secret(id, caller_bytes(passphrase, MAX_SECRET)?, &mut |secret| {
            call_secret(f, context, secret)
        })
    })
}

/// `asr_vault_store`: encrypt and store a secret in a stored vault.
///
/// # Safety
///
/// `plaintext` must be valid for reads of its length; `out` for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `plaintext` is read through
// `caller_bytes` and `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_store(
    vault: *mut AsrVault,
    class: u16,
    plaintext: AsrBuf,
    out: *mut AsrObjectId,
) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(
            out,
            AsrObjectId {
                bytes: [0; OBJECT_ID_LEN],
            },
        )?;
        let object = ops::store(id, class, caller_bytes(plaintext, MAX_DATA)?)?;
        caller_write(out, AsrObjectId { bytes: object })
    })
}

/// `asr_vault_seal_object`: encrypt a secret into an object the caller keeps, and give its id.
///
/// # Safety
///
/// `plaintext` must be valid for reads of its length; `object_id` and `out` for one write each.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `plaintext` is read through
// `caller_bytes`, and both outputs written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_seal_object(
    vault: *mut AsrVault,
    class: u16,
    plaintext: AsrBuf,
    object_id: *mut AsrObjectId,
    out: *mut AsrBytes,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let emptied = caller_write(
            object_id,
            AsrObjectId {
                bytes: [0; OBJECT_ID_LEN],
            },
        );
        caller_write(out, AsrBytes::EMPTY).and(emptied)?;
        let (new, object) = ops::seal_object(id, class, caller_bytes(plaintext, MAX_DATA)?)?;
        give(out, object)?;
        caller_write(object_id, AsrObjectId { bytes: new })
    })
}

/// `asr_vault_open_stored`: decrypt a stored object into the vault, for a handle.
///
/// # Safety
///
/// `object` must point to one `asr_object_id`; `out` must be valid for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `object` is read through `caller_read` and
// `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_open_stored(
    vault: *mut AsrVault,
    object: *const AsrObjectId,
    class: u16,
    out: *mut u64,
) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(out, 0)?;
        let object = caller_read(object)?;
        caller_write(out, ops::open_stored_object(id, &object.bytes, class)?)
    })
}

/// `asr_vault_open_object`: decrypt an object the caller kept into the vault, for a handle, if it
/// is the object `expected` names.
///
/// # Safety
///
/// `object` must be valid for reads of its length; `expected` must point to one `asr_object_id`;
/// `out` must be valid for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; `object` is read through `caller_bytes`,
// `expected` through `caller_read`, and `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_open_object(
    vault: *mut AsrVault,
    object: AsrBuf,
    class: u16,
    expected: *const AsrObjectId,
    out: *mut u64,
) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(out, 0)?;
        let expected = caller_read(expected)?;
        caller_write(
            out,
            ops::open_object(id, caller_bytes(object, MAX_DATA)?, class, &expected.bytes)?,
        )
    })
}

/// `asr_vault_new_signing_key`: make a non-exportable ML-DSA-87 key in a stored vault.
///
/// # Safety
///
/// `object` and `public_key` must be valid for one write each.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; both outputs are written through
// `caller_write`, which checks each first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_new_signing_key(
    vault: *mut AsrVault,
    object: *mut AsrObjectId,
    public_key: *mut AsrBytes,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let emptied = caller_write(
            object,
            AsrObjectId {
                bytes: [0; OBJECT_ID_LEN],
            },
        );
        caller_write(public_key, AsrBytes::EMPTY).and(emptied)?;
        let (stored, public) = ops::new_signing_key(id)?;
        give(public_key, public)?;
        caller_write(object, AsrObjectId { bytes: stored })
    })
}

/// `asr_vault_new_signing_key_object`: make a non-exportable ML-DSA-87 key as an object the
/// caller keeps, and give its id.
///
/// # Safety
///
/// `object_id`, `object` and `public_key` must be valid for one write each.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` is a number; the three outputs are written through
// `caller_write`, which checks each first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_new_signing_key_object(
    vault: *mut AsrVault,
    object_id: *mut AsrObjectId,
    object: *mut AsrBytes,
    public_key: *mut AsrBytes,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let emptied = caller_write(
            object_id,
            AsrObjectId {
                bytes: [0; OBJECT_ID_LEN],
            },
        )
        .and(caller_write(object, AsrBytes::EMPTY));
        caller_write(public_key, AsrBytes::EMPTY).and(emptied)?;
        let (new, sealed, public) = ops::new_signing_key_object(id)?;
        give(object, sealed)?;
        give(public_key, public)?;
        caller_write(object_id, AsrObjectId { bytes: new })
    })
}

/// `asr_vault_with_plaintext`: call `f` with a secret's plaintext, valid only during the call.
///
/// # Safety
///
/// `f` follows `asr_secret_fn`'s contract.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` and `handle` are numbers; the callback is called through
// `call_secret`, after a null `f` is refused.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_with_plaintext(
    vault: *mut AsrVault,
    handle: u64,
    f: Option<SecretFn>,
    context: *mut c_void,
) -> i32 {
    let id = number(vault);
    run(id, || {
        let f = required(f)?;
        ops::with_plaintext(id, handle, &mut |plaintext| {
            call_secret(f, context, plaintext)
        })
    })
}

/// `asr_vault_release`: drop a decrypted secret now; the handle is refused afterwards.
///
/// # Safety
///
/// None beyond the call itself: `vault` and `handle` are numbers.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads no caller memory: `vault` and `handle` are numbers.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_release(vault: *mut AsrVault, handle: u64) -> i32 {
    let id = number(vault);
    run(id, || ops::release(id, handle))
}

/// `asr_vault_sign`: sign with a non-exportable key, under the runtime's signature context number
/// `context`.
///
/// # Safety
///
/// `message` must be valid for reads of its length; `out` for one write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. `vault` and `handle` are numbers; `message` is read through
// `caller_bytes` and `out` written through `caller_write`, which check first.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_sign(
    vault: *mut AsrVault,
    handle: u64,
    message: AsrBuf,
    context: u32,
    out: *mut AsrBytes,
) -> i32 {
    let id = number(vault);
    run(id, || {
        caller_write(out, AsrBytes::EMPTY)?;
        give(
            out,
            ops::sign(id, handle, caller_bytes(message, MAX_DATA)?, context)?,
        )
    })
}

/// `asr_vault_close`: close a vault; its secrets are wiped when calls in progress return.
///
/// # Safety
///
/// None beyond the call itself: `vault` is a number, never read through.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads no caller memory: `vault` is a number.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_vault_close(vault: *mut AsrVault) -> i32 {
    run(0, || ops::close_vault(number(vault)))
}

/// `asr_bytes_free`: take back a buffer ASR gave, wipe it, and set it to `{NULL, 0, 0}`.
///
/// # Safety
///
/// `bytes` must point to one `asr_bytes`, valid for a read and a write.
// SAFETY: [UNSAFE-0002] An exported function: its name starts with asr_,
// and it is private to this file. It reads the pair through `caller_read` and writes it through
// `caller_write`, which check `bytes` first; the buffer is found by its number in ASR's table,
// its address and length checked, and never rebuilt from the caller's pointer.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
unsafe extern "C" fn asr_bytes_free(bytes: *mut AsrBytes) -> i32 {
    run(0, || {
        let pair = caller_read(bytes.cast_const())?;
        table::free_bytes(pair.ptr.addr(), pair.len, pair.id)?;
        caller_write(bytes, AsrBytes::EMPTY)
    })
}

#[cfg(test)]
mod tests {
    //! The sites, reached directly: every one but the export names (the C test program links and
    //! calls those) is reached by a test here that Miri runs.

    use super::*;
    use std::cell::Cell;

    #[test]
    fn an_input_buffer_is_checked_before_it_is_read() -> Result<()> {
        let data = [1u8, 2, 3, 4];
        assert_eq!(caller_slice(data.as_ptr(), 4, 4)?, &data);
        assert_eq!(caller_slice(data.as_ptr(), 2, 4)?, &data[..2]);
        // A length of 0 never reads the pointer, null or not.
        assert!(caller_slice::<u8>(ptr::null(), 0, 4)?.is_empty());
        assert!(caller_slice::<u8>(ptr::dangling(), 0, 0)?.is_empty());
        let null = caller_slice::<u8>(ptr::null(), 1, 4).err();
        assert_eq!(null.map(|e| e.kind()), Some(ErrorKind::InvalidArgument));
        let long = caller_slice(data.as_ptr(), 5, 4).err();
        assert_eq!(long.map(|e| e.kind()), Some(ErrorKind::ResourceLimit));
        // More than isize::MAX bytes in all is refused, whatever the limit.
        let huge = caller_slice(ptr::dangling::<u64>(), usize::MAX / 4, usize::MAX).err();
        assert_eq!(huge.map(|e| e.kind()), Some(ErrorKind::ResourceLimit));
        Ok(())
    }

    #[test]
    fn a_misaligned_array_is_refused() {
        let words = [AsrBuf {
            ptr: ptr::null(),
            len: 0,
        }; 2];
        let misaligned = words.as_ptr().cast::<u8>().wrapping_add(1).cast::<AsrBuf>();
        let e = caller_slice(misaligned, 1, 2).err();
        assert_eq!(e.map(|e| e.kind()), Some(ErrorKind::InvalidArgument));
    }

    #[test]
    fn a_string_must_be_utf8() -> Result<()> {
        let good = "vault-1";
        let s = AsrStr {
            ptr: good.as_ptr(),
            len: good.len(),
        };
        assert_eq!(caller_str(s, 64)?, good);
        let bad = [0xFFu8, 0xFE];
        let b = AsrStr {
            ptr: bad.as_ptr(),
            len: 2,
        };
        assert_eq!(
            caller_str(b, 64).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidArgument)
        );
        Ok(())
    }

    #[test]
    fn an_argument_struct_is_checked_before_it_is_read() -> Result<()> {
        let value = 42u64;
        assert_eq!(caller_read(&raw const value)?, 42);
        assert!(caller_read::<u64>(ptr::null()).is_err());
        let words = [0u64; 2];
        let misaligned = words.as_ptr().cast::<u8>().wrapping_add(4).cast::<u64>();
        assert_eq!(
            caller_read(misaligned).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidArgument)
        );
        Ok(())
    }

    #[test]
    fn an_out_parameter_is_checked_before_it_is_written() -> Result<()> {
        let mut value = 0u64;
        caller_write(&raw mut value, 7)?;
        assert_eq!(value, 7);
        assert!(caller_write::<u64>(ptr::null_mut(), 1).is_err());
        let mut words = [0u64; 2];
        let misaligned = words
            .as_mut_ptr()
            .cast::<u8>()
            .wrapping_add(4)
            .cast::<u64>();
        assert_eq!(
            caller_write(misaligned, 1).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidArgument)
        );
        assert_eq!(words, [0, 0]);
        Ok(())
    }

    #[test]
    fn a_given_buffer_has_its_own_pointer_and_is_freed_through_the_pair() -> Result<()> {
        let mut out = AsrBytes::EMPTY;
        give(&raw mut out, vec![9, 8, 7])?;
        assert_eq!(caller_slice(out.ptr, out.len, 16)?, &[9, 8, 7]);
        let copy = out;
        assert_ne!(out.id, 0);
        table::free_bytes(out.ptr.addr(), out.len, out.id)?;
        // A second free of the same pair is refused: nothing is rebuilt from the pointer.
        assert!(table::free_bytes(copy.ptr.addr(), copy.len, copy.id).is_err());
        let mut empty = AsrBytes::EMPTY;
        give(&raw mut empty, Vec::new())?;
        assert!(empty.ptr.is_null() && empty.len == 0 && empty.id == 0);
        Ok(())
    }

    extern "C" fn sum_secret(_context: *mut c_void, secret: *const u8, len: usize) -> i32 {
        let Ok(bytes) = caller_slice(secret, len, 64) else {
            return -1;
        };
        let total = bytes.iter().map(|b| u32::from(*b)).sum::<u32>();
        i32::try_from(total).unwrap_or(-1)
    }

    extern "C" fn calls_asr(_context: *mut c_void, _secret: *const u8, _len: usize) -> i32 {
        // From inside a callback, any entry into ASR is refused on this thread.
        match table::enter() {
            Err(e) if e.kind() == ErrorKind::InvalidState => 0,
            _ => 1,
        }
    }

    #[test]
    fn a_secret_callback_gets_the_bytes_and_cannot_call_asr() {
        assert_eq!(call_secret(sum_secret, ptr::null_mut(), &[1, 2, 3]), 6);
        assert_eq!(call_secret(calls_asr, ptr::null_mut(), &[]), 0);
        // And the door opens again after it.
        assert!(table::enter().is_ok());
        assert_eq!(
            required(None).err().map(|e| e.kind()),
            Some(ErrorKind::InvalidArgument)
        );
    }

    extern "C" fn count_event(context: *mut c_void, event: *const AsrEvent) {
        let Ok(event) = caller_read(event) else {
            return;
        };
        let Ok(kind) = caller_str(event.kind, 64) else {
            return;
        };
        let refused = table::enter().is_err();
        if kind == "policy-accepted" && refused && event.error == 0 && event.to_state == -1 {
            // The context is the test's `Cell<u32>`, passed back unchanged.
            if let Ok(counter) = caller_slice(context.cast_const().cast::<Cell<u32>>(), 1, 1)
                && let Some(c) = counter.first()
            {
                c.set(c.get() + 1);
            }
        }
    }

    #[test]
    fn an_event_reaches_the_callback_with_its_context() {
        let counter = Cell::new(0u32);
        let sink = EventCallback {
            f: count_event,
            context: (&raw const counter).expose_provenance(),
        };
        sink.record(&SecurityEvent::new(
            asr_core::EventKind::PolicyAccepted,
            "ok",
        ));
        sink.record(&SecurityEvent::new(
            asr_core::EventKind::PolicyAccepted,
            "ok",
        ));
        assert_eq!(counter.get(), 2);
        assert!(table::enter().is_ok());
    }

    #[test]
    fn a_panic_becomes_a_code_and_fails_its_object() {
        assert_eq!(run(0, || Ok(())), 0);
        assert_eq!(
            run(0, || Err(invalid("x"))),
            ErrorKind::InvalidArgument.code()
        );
        let code = run(0, || panic!("caught at the boundary"));
        assert_eq!(code, ErrorKind::InvalidState.code());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "files and Argon2id: Miri isolates the file system, and is far too slow"
    )]
    fn a_panicked_object_refuses_every_call_but_its_close() -> Result<()> {
        let product = crate::testing::Product::install("panicked")?;
        let (rt, _events) = product.open()?;
        let (vault, _keyring) =
            ops::create_unstored(rt, "personal", crate::testing::PASSPHRASE, &mut |_| 0)?;
        assert!(ops::state(vault).is_ok());

        // A panic in a call on the vault fails the vault, not the runtime.
        assert_eq!(
            run(vault, || panic!("in a vault call")),
            ErrorKind::InvalidState.code()
        );
        for refused in [
            ops::state(vault).err(),
            ops::unlock(vault, crate::testing::PASSPHRASE).err(),
            ops::lock(vault).err(),
        ] {
            assert_eq!(refused.map(|e| e.kind()), Some(ErrorKind::InvalidState));
        }
        assert!(ops::capability(rt, "secret-memory").is_ok());
        ops::close_vault(vault)?;
        assert_eq!(
            ops::close_vault(vault).err().map(|e| e.kind()),
            Some(ErrorKind::HandleInvalid),
            "closed once"
        );

        // The same for the runtime.
        assert_eq!(
            run(rt, || panic!("in a runtime call")),
            ErrorKind::InvalidState.code()
        );
        assert_eq!(
            ops::capability(rt, "secret-memory").err().map(|e| e.kind()),
            Some(ErrorKind::InvalidState)
        );
        ops::close(rt)
    }

    /// The sizes asr_test.c asserts too, so the two sides cannot drift apart unseen.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn the_structs_have_the_headers_layout() {
        assert_eq!(size_of::<AsrOpenArgs>(), 144);
        assert_eq!(size_of::<AsrEvent>(), 64);
        assert_eq!(size_of::<AsrObjectId>(), OBJECT_ID_LEN);
        assert_eq!(size_of::<AsrBuf>(), 16);
        assert_eq!(size_of::<AsrStr>(), 16);
        assert_eq!(size_of::<AsrBytes>(), 24);
        assert_eq!(core::mem::offset_of!(AsrBytes, id), 16);
        assert_eq!(core::mem::offset_of!(AsrOpenArgs, trust_domain), 16);
        assert_eq!(core::mem::offset_of!(AsrOpenArgs, anchors), 72);
        assert_eq!(core::mem::offset_of!(AsrOpenArgs, harden), 104);
        assert_eq!(core::mem::offset_of!(AsrOpenArgs, on_event), 144 - 16);
        assert_eq!(core::mem::offset_of!(AsrEvent, error), 32);
        assert_eq!(core::mem::offset_of!(AsrEvent, context), 48);
    }

    #[test]
    fn objects_are_numbers_both_ways() -> Result<()> {
        let p: *mut AsrVault = pointer(77)?;
        assert_eq!(number(p), 77);
        assert_eq!(number::<AsrVault>(ptr::null()), 0);
        Ok(())
    }

    const E_INVALID_ARGUMENT: i32 = 1;
    const E_INVALID_STATE: i32 = 8;
    const E_HANDLE_INVALID: i32 = 9;
    const E_UNSUPPORTED_FORMAT: i32 = 14;

    fn text(s: AsrStr) -> String {
        caller_str(s, 4096).map(str::to_owned).unwrap_or_default()
    }

    fn buf(bytes: &[u8]) -> AsrBuf {
        AsrBuf {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    fn st(s: &str) -> AsrStr {
        AsrStr {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    #[test]
    fn error_name_gives_a_static_name_or_refuses() {
        let mut out = AsrStr::of("unset");
        // SAFETY: [UNSAFE-0002] The test calls an exported function as a C caller would: `out` is
        // a live, aligned local the call may write once.
        #[allow(unsafe_code)]
        let code = unsafe { asr_error_name(9, &raw mut out) };
        assert_eq!((code, text(out).as_str()), (0, "handle invalid"));
        // SAFETY: [UNSAFE-0002] As above: `out` is a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_error_name(99, &raw mut out) };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert!(
            out.ptr.is_null() && out.len == 0,
            "a failure leaves the out-parameter empty"
        );
        // SAFETY: [UNSAFE-0002] A null out-parameter, which the function must refuse unread.
        #[allow(unsafe_code)]
        let code = unsafe { asr_error_name(9, ptr::null_mut()) };
        assert_eq!(code, E_INVALID_ARGUMENT);
    }

    #[test]
    fn open_refuses_another_abi_version_before_reading_its_arguments() {
        let mut out: *mut AsrRuntime = ptr::without_provenance_mut(1);
        let dangling = ptr::dangling::<AsrOpenArgs>();
        let AbiVersion { major, minor } = ABI_VERSION;
        let older = minor.checked_sub(1).map(|older| (major, older));
        for (major, minor) in [(major + 1, 0), (major, minor + 1), (u16::MAX, 0)]
            .into_iter()
            .chain(older)
        {
            // SAFETY: [UNSAFE-0002] `args` dangles on purpose: a wrong version is refused before
            // it is read. `out` is a live, aligned local.
            #[allow(unsafe_code)]
            let code = unsafe { asr_open(major, minor, dangling, &raw mut out) };
            assert_eq!(code, E_UNSUPPORTED_FORMAT);
            assert!(out.is_null());
        }
        // SAFETY: [UNSAFE-0002] A null `args` with the right version, which must be refused.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_open(
                ABI_VERSION.major,
                ABI_VERSION.minor,
                ptr::null(),
                &raw mut out,
            )
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
    }

    #[test]
    fn a_null_out_parameter_leaves_none_of_the_others_unset() {
        let forged_rt: *mut AsrRuntime = ptr::without_provenance_mut(0x4141_4141);
        let forged: *mut AsrVault = ptr::without_provenance_mut(0x4141_4141);
        let garbage = AsrBytes {
            ptr: ptr::without_provenance(1),
            len: 1,
            id: 1,
        };
        let mut reason = AsrStr {
            ptr: ptr::without_provenance(1),
            len: 1,
        };
        // SAFETY: [UNSAFE-0002] A forged runtime is a number, never read; `reason` is a live,
        // aligned local, and the null status must be refused after `reason` is emptied.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_capability(
                forged_rt,
                st("secret-memory"),
                ptr::null_mut(),
                &raw mut reason,
            )
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert!(reason.ptr.is_null() && reason.len == 0);
        let mut status = 7;
        // SAFETY: [UNSAFE-0002] As above, with the null one second.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_capability(
                forged_rt,
                st("secret-memory"),
                &raw mut status,
                ptr::null_mut(),
            )
        };
        assert_eq!((code, status), (E_INVALID_ARGUMENT, 2));
        let mut public_key = garbage;
        let mut object_id = AsrObjectId {
            bytes: [0xAA; OBJECT_ID_LEN],
        };
        // SAFETY: [UNSAFE-0002] A forged vault is a number, never read; the other outputs are
        // live, aligned locals.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_new_signing_key_object(
                forged,
                &raw mut object_id,
                ptr::null_mut(),
                &raw mut public_key,
            )
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert!(public_key.ptr.is_null() && public_key.len == 0 && public_key.id == 0);
        assert_eq!(object_id.bytes, [0; OBJECT_ID_LEN]);
        object_id.bytes = [0xAA; OBJECT_ID_LEN];
        let mut sealed = garbage;
        // SAFETY: [UNSAFE-0002] A forged vault is a number, never read; `sealed` is a live, aligned
        // local, emptied before the null id is refused.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_seal_object(forged, 16, buf(b"x"), ptr::null_mut(), &raw mut sealed)
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert!(sealed.ptr.is_null() && sealed.len == 0 && sealed.id == 0);
        // SAFETY: [UNSAFE-0002] A forged vault is a number, never read; `object_id` is a live,
        // aligned local, emptied before the null object is refused.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_seal_object(forged, 16, buf(b"x"), &raw mut object_id, ptr::null_mut())
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert_eq!(object_id.bytes, [0; OBJECT_ID_LEN]);
        object_id.bytes = [0xAA; OBJECT_ID_LEN];
        // SAFETY: [UNSAFE-0002] A forged vault is a number, never read; `object_id` is a live,
        // aligned local, emptied before the null public key is refused.
        #[allow(unsafe_code)]
        let code = unsafe {
            let id_out = &raw mut object_id;
            asr_vault_new_signing_key(forged, id_out, ptr::null_mut())
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert_eq!(object_id.bytes, [0; OBJECT_ID_LEN]);
        let mut keyring = garbage;
        // SAFETY: [UNSAFE-0002] As above; the forged runtime is refused only after the
        // out-parameters are emptied and the null one is found.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_create_unstored(
                forged_rt,
                st("personal"),
                buf(b"pass"),
                None,
                ptr::null_mut(),
                &raw mut keyring,
                ptr::null_mut(),
            )
        };
        assert_eq!(code, E_INVALID_ARGUMENT);
        assert!(keyring.ptr.is_null() && keyring.len == 0 && keyring.id == 0);
    }

    #[test]
    fn a_forged_or_closed_object_and_a_foreign_buffer_are_refused() {
        let forged: *mut AsrVault = ptr::without_provenance_mut(0x4141_4141);
        let mut state = 0;
        let mut bytes = AsrBytes::EMPTY;
        let mut handle = 5u64;
        let expected = AsrObjectId {
            bytes: [0; OBJECT_ID_LEN],
        };
        let mut codes: Vec<i32> = Vec::new();
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_close(forged.cast()) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_close(forged) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_state(forged, &raw mut state) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_lock(forged) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_unlock(forged, buf(b"x")) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_keyring(forged, &raw mut bytes) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_release(forged, 1) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; outputs are locals.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_open_object(forged, buf(b"x"), 16, &raw const expected, &raw mut handle)
        };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; the callback is never
        // called, because the object is refused first.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_change_recovery_secret(forged, buf(b"x"), Some(keep_len), ptr::null_mut())
        };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] A forged object is a number, never read; both buffers are live
        // locals, and the callback is never called, because the object is refused first.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_reset_passphrase_and_recovery_secret(
                forged,
                buf(b"x"),
                buf(b"y"),
                Some(keep_len),
                ptr::null_mut(),
            )
        };
        codes.push(code);
        assert_eq!(codes, [E_HANDLE_INVALID; 10]);
        assert_eq!((state, handle), (-1, 0), "out-parameters are emptied first");
        let foreign = [1u8, 2, 3];
        let mut pair = AsrBytes {
            ptr: foreign.as_ptr(),
            len: 3,
            id: 1,
        };
        // SAFETY: [UNSAFE-0002] `pair` is a live, aligned local pointing at bytes ASR did not
        // give, which it must refuse without reading or freeing them.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(&raw mut pair) };
        assert_eq!(code, E_HANDLE_INVALID);
        assert_eq!(foreign, [1, 2, 3]);
        let mut empty = AsrBytes::EMPTY;
        // SAFETY: [UNSAFE-0002] `{NULL, 0, 0}` in a live local: freeing it does nothing.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(&raw mut empty) };
        assert_eq!(code, 0);
        // SAFETY: [UNSAFE-0002] A null pair, which must be refused.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(ptr::null_mut()) };
        assert_eq!(code, E_INVALID_ARGUMENT);
    }

    #[test]
    fn a_call_from_inside_a_callback_is_refused() {
        let _shut = CallbackGuard::new();
        let mut out = AsrStr::EMPTY;
        // SAFETY: [UNSAFE-0002] `out` is a live, aligned local; the call is refused before it is
        // written, because this thread is inside a callback.
        #[allow(unsafe_code)]
        let code = unsafe { asr_error_name(1, &raw mut out) };
        assert_eq!(code, E_INVALID_STATE);
    }

    extern "C" fn keep_len(context: *mut c_void, _secret: *const u8, len: usize) -> i32 {
        let _ = caller_write(context.cast::<usize>(), len);
        0
    }

    extern "C" fn reenter(_context: *mut c_void, _secret: *const u8, _len: usize) -> i32 {
        let mut out = AsrStr::EMPTY;
        // SAFETY: [UNSAFE-0002] `out` is a live, aligned local. This runs inside ASR's callback, so
        // the call must be refused.
        #[allow(unsafe_code)]
        let code = unsafe { asr_error_name(1, &raw mut out) };
        if code == E_INVALID_STATE { 0 } else { 1 }
    }

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id and ML-DSA are far too slow under Miri")]
    fn a_product_runs_through_the_abi() -> Result<()> {
        let product = crate::testing::Product::install("abi")?;
        let anchors = [buf(&product.anchor)];
        let contexts = [buf(crate::testing::CONTEXT)];
        let args = AsrOpenArgs {
            product: st(crate::testing::PRODUCT),
            trust_domain: u32::from(crate::testing::DOMAIN),
            policy_id: st(crate::testing::PRODUCT),
            policy: buf(&product.policy),
            signature: buf(&product.signature),
            anchors: anchors.as_ptr(),
            anchor_count: 1,
            floor_dir: st(product.folder.path()),
            harden: 0,
            contexts: contexts.as_ptr(),
            context_count: 1,
            on_event: None,
            event_context: ptr::null_mut(),
        };
        let mut rt: *mut AsrRuntime = ptr::null_mut();
        // SAFETY: [UNSAFE-0002] `args` and everything it points to live until the end of the test;
        // `rt` is a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_open(
                ABI_VERSION.major,
                ABI_VERSION.minor,
                &raw const args,
                &raw mut rt,
            )
        };
        assert_eq!(code, 0);

        let mut recovery_len = 0usize;
        let mut ring = AsrBytes::EMPTY;
        let mut vault: *mut AsrVault = ptr::null_mut();
        let pass = buf(crate::testing::PASSPHRASE);
        // SAFETY: [UNSAFE-0002] Every pointer is a live local for the call; `keep_len` writes one
        // `usize` through its context, which is `recovery_len`.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_create_unstored(
                rt,
                st("personal"),
                pass,
                Some(keep_len),
                (&raw mut recovery_len).cast(),
                &raw mut ring,
                &raw mut vault,
            )
        };
        assert_eq!(code, 0);
        assert!(recovery_len > 0 && ring.len > 0 && !vault.is_null());

        // A new recovery secret, while the vault is sealed: lent to the callback, which cannot
        // call ASR from inside it. A null callback is refused before anything is tried.
        let pass = buf(crate::testing::PASSPHRASE);
        let mut new_len = 0usize;
        // SAFETY: [UNSAFE-0002] `vault` is a number; `keep_len` writes one `usize` through its
        // context, which is `new_len`, a live local.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_change_recovery_secret(vault, pass, Some(keep_len), (&raw mut new_len).cast())
        };
        assert_eq!((code, new_len), (0, recovery_len));
        // SAFETY: [UNSAFE-0002] `vault` is a number; the null callback is refused unread.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_change_recovery_secret(vault, pass, None, ptr::null_mut()) };
        assert_eq!(code, E_INVALID_ARGUMENT);
        // SAFETY: [UNSAFE-0002] `vault` is a number; `reenter` reads nothing through its context.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_change_recovery_secret(vault, pass, Some(reenter), ptr::null_mut())
        };
        assert_eq!(code, 0, "the callback's call into ASR was refused");

        let mut object = AsrBytes::EMPTY;
        let mut object_id = AsrObjectId {
            bytes: [0; OBJECT_ID_LEN],
        };
        let mut handle = 9u64;
        let mut copy = ring;
        let secret = buf(b"hunter2");
        let nowhere = ptr::null_mut();
        let mut codes: Vec<i32> = Vec::new();
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_unlock(vault, pass) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_seal_object(vault, 0x0010, secret, &raw mut object_id, &raw mut object)
        };
        codes.push(code);
        let sealed = AsrBuf {
            ptr: object.ptr,
            len: object.len,
        };
        let no_id = ptr::null();
        // SAFETY: [UNSAFE-0002] `vault` is a number; `sealed` is ASR's own buffer, still held; the
        // null id is refused unread.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_open_object(vault, sealed, 0x0010, no_id, &raw mut handle) };
        assert_eq!((code, handle), (E_INVALID_ARGUMENT, 0));
        // SAFETY: [UNSAFE-0002] `vault` is a number; `sealed` is ASR's own buffer, still held.
        #[allow(unsafe_code)]
        let code = unsafe {
            asr_vault_open_object(vault, sealed, 0x0010, &raw const object_id, &raw mut handle)
        };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_with_plaintext(vault, handle, Some(reenter), nowhere) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_with_plaintext(vault, handle, None, ptr::null_mut()) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(&raw mut object) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(&raw mut ring) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_bytes_free(&raw mut copy) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_close(vault) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_vault_close(vault) };
        codes.push(code);
        // SAFETY: [UNSAFE-0002] `vault` is a number, every other pointer a live, aligned local.
        #[allow(unsafe_code)]
        let code = unsafe { asr_close(rt) };
        codes.push(code);
        assert_eq!(
            codes,
            [
                0,
                0,
                0,
                0,
                E_INVALID_ARGUMENT,
                0,
                0,
                E_HANDLE_INVALID,
                0,
                E_HANDLE_INVALID,
                0
            ]
        );
        assert!(
            object.ptr.is_null() && ring.ptr.is_null(),
            "a freed pair is emptied"
        );
        Ok(())
    }

    const CHILD: &str = "ASR_FFI_HARDEN_CHILD";

    /// Run the named ignored test in a child process, so process-wide hardening (Windows' error
    /// mode and WER flags, Linux's dumpable flag) applies to that child only, never to the process
    /// the other tests share.
    fn run_in_child(name: &str) {
        let exe = std::env::current_exe().unwrap_or_default();
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output();
        let Ok(output) = output else {
            panic!("the child could not start");
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
        assert!(
            stdout.contains("CHILD-RAN"),
            "the child did not run the test:\n{stdout}"
        );
    }

    fn in_child() -> bool {
        let yes = std::env::var_os(CHILD).is_some();
        if yes {
            println!("CHILD-RAN");
        }
        yes
    }

    /// The step is the Windows calls on Windows and nothing elsewhere, never the caller's.
    #[test]
    fn the_core_dump_step_is_windows_only() {
        assert_eq!(windows_core_dumps().is_some(), cfg!(windows));
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn hardening_through_open_in_a_child_process() {
        run_in_child("abi::tests::child_hardening_through_open");
    }

    /// `asr_open` with both flags: core dumps suppressed on Linux and Windows (there through
    /// the module `windows`, read back fresh here too), debuggers kept out on Linux and reported
    /// unavailable elsewhere, each read through `asr_capability`'s operation.
    #[test]
    #[ignore = "runs only as a child of hardening_through_open_in_a_child_process"]
    fn child_hardening_through_open() -> Result<()> {
        if !in_child() {
            return Ok(());
        }
        let product = crate::testing::Product::install("harden")?;
        let args = ops::OpenArgs {
            harden: ops::HARDEN_SUPPRESS_CORE_DUMPS | ops::HARDEN_PROTECT_FROM_DEBUGGERS,
            ..product.args()
        };
        let runtime = ops::open(&args, Arc::new(NullSink))?;
        let (core, core_why) = ops::capability(runtime, "core-dump-suppression")?;
        let (debugger, debugger_why) = ops::capability(runtime, "debugger-protection")?;
        if cfg!(any(windows, unix)) {
            assert_eq!(core, ops::STATUS_AVAILABLE, "{core_why}");
        }
        #[cfg(windows)]
        {
            assert_eq!(windows::read_back(), Ok(()));
            // A later call reads both flags back again, and they still hold.
            assert_eq!(windows::suppress_core_dumps(), Ok(()));
        }
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(debugger, ops::STATUS_AVAILABLE, "{debugger_why}");
        } else {
            assert_eq!(debugger, ops::STATUS_UNAVAILABLE);
            assert!(!debugger_why.is_empty());
        }
        ops::close(runtime)
    }
}
