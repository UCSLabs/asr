// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! Process-wide hardening: no core dumps, no debugger, no new privileges, and optionally all
//! memory locked.
//!
//! These change the whole process, so call them from the consumer's start-up code, as the first
//! thing it does and before it starts a thread, never from library code or from tests of the main
//! test process. `asr_runtime::start` applies its own options again, so give both the same. Each reports what it really did: on a platform without the facility the
//! answer is a [`asr_core::ErrorKind::CapabilityUnavailable`] error and an `Unavailable` status,
//! never a pretence.
//!
//! **They act from the call on.** On Linux a process that another one of the same user may read
//! stays so from its `execve` until the call, and what was opened in that time (`/proc/<pid>/mem`,
//! say) goes on working afterwards. Nothing in this process can see it or end it. Install the
//! program so that its own user can run it but not read it (owner root, mode 0711 or 0111): the
//! kernel then refuses such an open from `execve` on, unless the host sets `fs.suid_dumpable` to 1.
//! That does not keep out the process that starts the program, nor one that can trace that process:
//! either can follow the program across `execve`. [`was_dumpable_before_hardening`] says whether
//! there was such a time.

use asr_core::{Capability, CapabilityReport, CapabilityStatus, Error, Result, UnavailableReason};

/// A protection that ASR's safe crates cannot apply on this platform, applied by the one crate
/// whose decision record allows the platform's unsafe calls: on Windows, core-dump suppression in
/// `asr-ffi`. It applies the protection, reads it back, and returns `Ok`
/// only if the read-back shows it in force; otherwise `Err` with the reason, a fixed string.
///
/// A product written in Rust has no such step: it takes no unsafe code,
/// so on Windows it leaves [`HardenOptions::windows_core_dumps`] at `None` and the capability is
/// reported as unavailable. A step that returns `Ok` without having done the work would make the
/// report lie (INV-024); only `asr-ffi` sets one.
pub type PlatformStep = fn() -> core::result::Result<(), &'static str>;

/// Which process-wide protections [`harden`] should apply. Not comparable: it holds a function,
/// and function addresses are not unique.
#[derive(Clone, Copy, Debug, Default)]
pub struct HardenOptions {
    /// Apply [`suppress_core_dumps`] and record [`Capability::CoreDumpSuppression`].
    pub suppress_core_dumps: bool,
    /// Apply [`limit_core_files`], the half of [`suppress_core_dumps`] that leaves the process
    /// dumpable, for a process that other software must be able to inspect. It never
    /// makes [`Capability::CoreDumpSuppression`] available: that is recorded as unavailable, with
    /// the reason saying whether the limit took. Ignored with `suppress_core_dumps`, which does
    /// this and more.
    pub limit_core_files_only: bool,
    /// Apply [`forbid_new_privileges`] and record [`Capability::NoNewPrivileges`]. Ask for it
    /// before the process starts a thread: the kernel keeps the setting for each thread.
    pub forbid_new_privileges: bool,
    /// Apply [`lock_all_memory`] and record [`Capability::ProcessMemoryLock`]. This can use a lot
    /// of RAM and needs `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK`, so it is a deliberate choice.
    pub lock_all_memory: bool,
    /// Apply [`protect_from_debuggers`] and record [`Capability::DebuggerProtection`].
    pub protect_from_debuggers: bool,
    /// Windows only: the step that suppresses core dumps there ([`PlatformStep`]), which only
    /// `asr-ffi` gives. With `None`, Windows reports core-dump suppression as unavailable. Every
    /// other platform ignores it and applies its own.
    pub windows_core_dumps: Option<PlatformStep>,
}

struct Failure {
    reason: UnavailableReason,
    error: Error,
}

impl Failure {
    #[cfg(not(all(unix, any(target_os = "linux", target_os = "android"))))]
    const fn unsupported(capability: Capability, context: &'static str) -> Self {
        Self {
            reason: UnavailableReason::UnsupportedPlatform,
            error: Error::capability_unavailable(capability, context),
        }
    }

    /// The facility was tried and did not take, or its read-back did not show it.
    #[cfg(any(unix, windows))]
    const fn platform(context: &'static str) -> Self {
        Self {
            reason: UnavailableReason::ProbeFailed,
            error: Error::new(asr_core::ErrorKind::Platform, context),
        }
    }
}

fn into_result(outcome: core::result::Result<(), Failure>) -> Result<()> {
    outcome.map_err(|f| f.error)
}

/// Record a probe's outcome, with its reason when it failed, so a refusal names the cause
/// (`CapabilityReport::set_with_reason`).
fn record(
    report: &mut CapabilityReport,
    capability: Capability,
    outcome: &core::result::Result<(), Failure>,
) {
    match outcome {
        Ok(()) => report.set(capability, CapabilityStatus::Available),
        Err(f) => report.set_with_reason(
            capability,
            CapabilityStatus::Unavailable(f.reason),
            f.error.context(),
        ),
    }
}

/// Make the process undumpable.
///
/// Unix: `RLIMIT_CORE` is set to 0 (soft and hard, so it cannot be raised again) and read back.
/// Linux and Android also clear `PR_SET_DUMPABLE` and read it back, which stops a core dump and
/// refuses other unprivileged processes a new `ptrace` attach or a new open of `/proc/<pid>/mem`;
/// what they opened before stays open (the module's own notes). Other unix
/// systems get the rlimit only. Windows needs unsafe calls that only `asr-ffi` may make, so here it is reported as unavailable; through [`harden`] with
/// [`HardenOptions::windows_core_dumps`], `asr-ffi`'s step does it.
///
/// # Errors
///
/// [`asr_core::ErrorKind::CapabilityUnavailable`] on a platform without the facility;
/// [`asr_core::ErrorKind::Platform`] if the operating system refused, or the read-back did not
/// show the setting.
pub fn suppress_core_dumps() -> Result<()> {
    into_result(core_dumps(None))
}

#[cfg(unix)]
fn core_dumps(_windows: Option<PlatformStep>) -> core::result::Result<(), Failure> {
    core_limit()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    not_dumpable()?;
    Ok(())
}

/// Write no core files, and leave the process dumpable.
///
/// Unix: `RLIMIT_CORE` is set to 0 (soft and hard, so an unprivileged process cannot raise it
/// again) and read back. `PR_SET_DUMPABLE` is not touched, so this is for a process that must stay
/// dumpable, and it is weaker than [`suppress_core_dumps`] in two ways on Linux:
///
/// - where `kernel.core_pattern` pipes dumps to a program (`systemd-coredump`, say), the kernel
///   does not apply this limit (core(5)), so a crash still hands the process's memory to that
///   program, which decides what it keeps;
/// - another process of the same user may still attach with `ptrace` or read `/proc/<pid>/mem`, as
///   far as the host's own rules allow.
///
/// # Errors
///
/// [`asr_core::ErrorKind::CapabilityUnavailable`] on a platform without the facility;
/// [`asr_core::ErrorKind::Platform`] if the operating system refused, or the read-back did not
/// show the setting.
pub fn limit_core_files() -> Result<()> {
    into_result(core_limit())
}

/// What the report says of core-dump suppression when only the limit was asked for: never
/// available, since a dump can still be made, with which half was applied.
fn limit_only(limit: core::result::Result<(), Failure>) -> Failure {
    match limit {
        Ok(()) => Failure {
            reason: UnavailableReason::NotConfigured,
            error: Error::capability_unavailable(Capability::CoreDumpSuppression, LIMIT_ONLY),
        },
        Err(failure) => failure,
    }
}

/// The reason recorded when only the core-file limit was applied, as asked.
const LIMIT_ONLY: &str = "only RLIMIT_CORE is 0, as asked; the process is left dumpable";

#[cfg(not(unix))]
fn core_limit() -> core::result::Result<(), Failure> {
    Err(Failure::unsupported(
        Capability::CoreDumpSuppression,
        "a core-file limit is not available on this platform",
    ))
}

/// Set `RLIMIT_CORE` to 0, soft and hard, and read it back.
#[cfg(unix)]
fn core_limit() -> core::result::Result<(), Failure> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| Failure::platform("setrlimit(RLIMIT_CORE) failed"))?;
    let limit = getrlimit(Resource::Core);
    if limit.current != Some(0) || limit.maximum != Some(0) {
        return Err(Failure::platform("RLIMIT_CORE did not read back as 0"));
    }
    Ok(())
}

#[cfg(windows)]
fn core_dumps(windows: Option<PlatformStep>) -> core::result::Result<(), Failure> {
    match windows {
        Some(step) => step().map_err(Failure::platform),
        None => Err(Failure::unsupported(
            Capability::CoreDumpSuppression,
            "core-dump suppression on Windows is applied only through asr-ffi",
        )),
    }
}

#[cfg(not(any(unix, windows)))]
fn core_dumps(_windows: Option<PlatformStep>) -> core::result::Result<(), Failure> {
    Err(Failure::unsupported(
        Capability::CoreDumpSuppression,
        "core-dump suppression is not available on this platform",
    ))
}

/// What `PR_GET_DUMPABLE` said before this crate first cleared it; `None` if it could not be read.
#[cfg(any(target_os = "linux", target_os = "android"))]
static BEFORE: std::sync::OnceLock<Option<bool>> = std::sync::OnceLock::new();

/// Whether the process was still dumpable when this crate was first asked to clear the flag, by
/// [`harden`], [`suppress_core_dumps`] or [`protect_from_debuggers`]. Later calls do not change the
/// answer. `None` before the first of them, if the kernel did not say, and on platforms other than
/// Linux and Android.
///
/// `Some(true)`: until then another process of the same user could open this one's memory, as far
/// as the host's own rules allow (`kernel.yama.ptrace_scope`), and if one did it can still read and
/// write it. No capability reports this: [`Capability::DebuggerProtection`] is about what happens
/// from the call on.
///
/// `Some(false)`: since `execve` only a process that was tracing this one across it could have done so,
/// provided nothing else in the program had cleared the flag. That is the process that started it, or
/// one that can trace that process, such as any of the same user where the host allows it: so it means
/// something only for a program started by a process they cannot trace (systemd, say). It is the
/// answer for a program its own user can run but not read, unless `fs.suid_dumpable` is 1.
#[must_use]
pub fn was_dumpable_before_hardening() -> Option<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return BEFORE.get().copied().flatten();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    None
}

/// Clear `PR_SET_DUMPABLE` and read it back, having kept what it was the first time.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn not_dumpable() -> core::result::Result<(), Failure> {
    use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};

    // For a program its user cannot read, the kernel sets the flag to `fs.suid_dumpable`: 0, 1 or 2.
    // Only 1 lets others in, and `DumpableBehavior::Dumpable` is that value.
    BEFORE.get_or_init(|| {
        dumpable_behavior()
            .ok()
            .map(|now| now == DumpableBehavior::Dumpable)
    });
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|_| Failure::platform("prctl(PR_SET_DUMPABLE) failed"))?;
    match dumpable_behavior() {
        Ok(DumpableBehavior::NotDumpable) => Ok(()),
        Ok(_) => Err(Failure::platform("PR_GET_DUMPABLE did not read back as 0")),
        Err(_) => Err(Failure::platform("prctl(PR_GET_DUMPABLE) failed")),
    }
}

/// Keep debuggers out: from now on refuse other unprivileged processes the right to attach to this
/// one or to open its memory, and check that no debugger is attached already.
///
/// Linux and Android: `PR_SET_DUMPABLE` 0, read back, which refuses a `ptrace` attach, a new open of
/// `/proc/<pid>/mem` and `process_vm_readv` to every process without `CAP_SYS_PTRACE` in this one's
/// user namespace; then it waits for any attach that the kernel had allowed before that and not finished
/// ([`waited_for_attaches_under_way`]); then `TracerPid` must be 0 in the status of every thread,
/// `/proc/self/task/<tid>/status`, since a tracer attaches to one thread and reads the whole address
/// space from it. Clearing the flag does not detach a tracer that attached before it, which is why
/// the second check is there. Nor does it stop that tracer from being attached to the threads its
/// thread starts later (`PTRACE_O_TRACECLONE`), so the check counts only when it has read every
/// thread there is: the same ones twice in a row, as many as the kernel says the process has.
///
/// What it does not cover:
///
/// - memory another process of the same user opened before the call, or was opening then: it stays open,
///   and nothing here can see it ([`was_dumpable_before_hardening`] says whether that was possible);
/// - root or a process with `CAP_SYS_PTRACE`: neither is stopped, and a tracer that attaches later
///   with that privilege is not seen;
/// - a tracer in a parent PID namespace: the kernel shows its `TracerPid` as 0 to a process that
///   cannot see it.
///
/// Secret memory (`memfd_secret`) keeps those three from reading its pages directly, and no more: each
/// can write the process's other memory or control its threads, and so have the program itself hand
/// the secret over. Other platforms report the capability as unavailable.
///
/// # Errors
///
/// [`asr_core::ErrorKind::CapabilityUnavailable`] on a platform without the facility;
/// [`asr_core::ErrorKind::Platform`] if a call failed, the read-back did not show the setting,
/// a thread's status could not be read or parsed, a debugger is attached to any thread, the
/// threads kept changing while they were read, or the wait for an attach under way failed on a host that
/// has a way to wait.
pub fn protect_from_debuggers() -> Result<()> {
    into_result(debuggers())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn debuggers() -> core::result::Result<(), Failure> {
    not_dumpable()?;
    let waited = attaches_ended(std::path::Path::new(ATTRIBUTE));
    WAITED.get_or_init(|| waited == Ok(true));
    if !waited.map_err(Failure::platform)? {
        std::thread::sleep(ATTACH_PAUSE);
    }
    no_tracer_in(std::path::Path::new(TASKS)).map_err(Failure::platform)
}

/// What [`attaches_ended`] gave the first time.
#[cfg(any(target_os = "linux", target_os = "android"))]
static WAITED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Whether [`protect_from_debuggers`], alone or in [`harden`], could wait for every attach that the
/// kernel had allowed before the call and not finished, when it first ran. `None` before that, and on
/// platforms other than Linux and Android.
///
/// `Some(false)`: ASR could not tell that it had waited (a kernel built without security modules, a
/// `/proc` that cannot be written, or `Smack` for a process without `CAP_MAC_ADMIN`). It paused instead, so
/// an attach that took longer than the pause may have been missed, although the capability is
/// available. It is `Some(false)` too if the wait failed for another reason, and then the capability is
/// refused. `asr_runtime::start` records an event in both cases; a program that calls [`harden`] itself
/// has to ask here.
#[must_use]
pub fn waited_for_attaches_under_way() -> Option<bool> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return WAITED.get().copied();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    None
}

/// How long to wait where the kernel gives no way to know: longer than any attach took on a host whose
/// lock was kept busy on purpose (8 ms).
#[cfg(any(target_os = "linux", target_os = "android"))]
const ATTACH_PAUSE: std::time::Duration = std::time::Duration::from_millis(20);

/// The attribute that [`attaches_ended`] writes to: the calling thread's own, as the kernel refuses
/// another's, before it takes the lock.
#[cfg(any(target_os = "linux", target_os = "android"))]
const ATTRIBUTE: &str = "/proc/thread-self/attr/current";

/// Wait until no attach is under way that the kernel allowed before the flag was cleared, and say
/// whether this host has a way to: `Ok(false)` if it has no such attribute, or does not let this process
/// write it.
///
/// Any other failure is an error, and the capability is refused. It says nothing of the host: this process
/// has no file descriptor left, or the host no memory, and that may be over before the threads are read. So
/// it is no reason to go on with a pause in place of the wait.
///
/// The kernel holds one lock of the process (`cred_guard_mutex`) from the check of an attach until the
/// tracer shows in `TracerPid`. A write to a security attribute of the calling thread takes the same
/// lock. So once such a write has returned, an earlier attach is finished, and a later one saw the flag.
///
/// The write is empty and to `current`, the one attribute that no security module (`SELinux`, `AppArmor`,
/// `Smack`) sets from it: each refuses it, with the lock held. An empty write to another one, such as
/// `fscreate`, would undo what the process had set there.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn attaches_ended(attribute: &std::path::Path) -> core::result::Result<bool, &'static str> {
    use rustix::io::Errno;

    let opened = std::fs::OpenOptions::new().write(true).open(attribute);
    let attribute = match opened.map_err(|e| Errno::from_io_error(&e)) {
        Ok(attribute) => attribute,
        // No security module, or no such file in this `/proc`; not writable, by its mode, by the policy of a
        // security module, or as `/proc` is mounted read-only.
        Err(Some(Errno::NOENT | Errno::ACCESS | Errno::PERM | Errno::ROFS)) => return Ok(false),
        Err(_) => return Err("the file to wait for an attach under way could not be opened"),
    };
    loop {
        match empty_write(&attribute) {
            Err(Errno::INTR) => {}
            // Refused as empty, or by SELinux's policy: both come after the lock.
            Err(Errno::INVAL | Errno::ACCESS) => return Ok(true),
            // No security module takes an empty write to this attribute, so none was asked, and nothing took
            // the lock. musl's `pwrite`, which rustix calls if it is built with its `libc` back end, answers so.
            Ok(_) => {
                return Err("the wait for an attach under way did not reach the kernel's lock");
            }
            // `Smack`, for a process without `CAP_MAC_ADMIN`. It may have come before the lock.
            Err(Errno::PERM) => return Ok(false),
            Err(_) => return Err("the wait for an attach under way failed"),
        }
    }
}

/// Write nothing, at the start of the file and not at its offset. The kernel refuses any other place with
/// `EINVAL` before it takes the lock, and the offset belongs to everyone who has the open file: another process
/// that copied the descriptor before the flag was cleared could move it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn empty_write(file: &std::fs::File) -> rustix::io::Result<usize> {
    rustix::io::pwrite(file, &[], 0)
}

/// The kernel's folder of this process's threads.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TASKS: &str = "/proc/self/task";

/// Every thread in `tasks` has `TracerPid` 0.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn no_tracer_in(tasks: &std::path::Path) -> core::result::Result<(), &'static str> {
    every_thread(tasks, |status| match status_number(status, "TracerPid:") {
        Some(0) => Ok(()),
        Some(_) => Err("a debugger is attached to a thread of this process (TracerPid is not 0)"),
        None => Err("TracerPid is missing from a thread's status, or malformed"),
    })
}

/// How often [`every_thread`] reads the threads before it gives up, and how long it waits in between
/// once they have changed.
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PASSES: u32 = 16;
#[cfg(any(target_os = "linux", target_os = "android", test))]
const PAUSE: std::time::Duration = std::time::Duration::from_millis(1);

/// `check` holds for the status of every thread in `tasks` (a `/proc/<pid>/task` folder).
///
/// A listing alone does not show every thread: one can start another and end while the folder is
/// read, and the new one then escapes it. So a pass counts only if the status of every thread listed
/// was read and says that the process has as many threads (`Threads:`) as were listed, and the
/// answer is yes only after two such passes in a row over the same threads. A thread that fails
/// `check` in any pass is a refusal at once, and so are a name that is not a thread id, a folder
/// that cannot be read, and threads that have not settled after [`PASSES`] passes: what ASR cannot
/// read never counts as a pass.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn every_thread(
    tasks: &std::path::Path,
    check: impl Fn(&str) -> core::result::Result<(), &'static str>,
) -> core::result::Result<(), &'static str> {
    let mut last = None;
    for _ in 0..PASSES {
        let threads = one_pass(tasks, &check)?;
        if threads.is_some() && threads == last {
            return Ok(());
        }
        if threads.is_none() || last.is_some() {
            std::thread::sleep(PAUSE);
        }
        last = threads;
    }
    Err("the threads in /proc/self/task kept changing, or a status there could not be read")
}

/// One pass of [`every_thread`]: the ids of the threads, in order, or `None` if the pass did not see
/// them all.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn one_pass(
    tasks: &std::path::Path,
    check: &impl Fn(&str) -> core::result::Result<(), &'static str>,
) -> core::result::Result<Option<Vec<u32>>, &'static str> {
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(tasks).map_err(|_| "/proc/self/task could not be read")? {
        let entry = entry.map_err(|_| "/proc/self/task could not be read")?;
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|name| name.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|name| name.parse::<u32>().ok())
            .ok_or("/proc/self/task holds an entry that is not a thread id")?;
        ids.push(id);
    }
    if ids.is_empty() {
        return Err("no thread is listed in /proc/self/task");
    }
    ids.sort_unstable();
    let count = u32::try_from(ids.len()).ok();
    let mut whole = true;
    for id in &ids {
        // A thread that ended since the listing has no status left (ENOENT or ESRCH). Any other
        // error means the same here: this pass did not see that thread.
        let Ok(status) = std::fs::read_to_string(tasks.join(id.to_string()).join("status")) else {
            whole = false;
            continue;
        };
        check(&status)?;
        whole &= count.is_some() && status_number(&status, "Threads:") == count;
    }
    Ok(whole.then_some(ids))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn debuggers() -> core::result::Result<(), Failure> {
    Err(Failure::unsupported(
        Capability::DebuggerProtection,
        "debugger protection is not available on this platform",
    ))
}

/// The number after `name` (`TracerPid:`, `NoNewPrivs:`) in a `/proc/<pid>/status` text: the one
/// line that starts with it, whose value is a decimal number. `None` if there is no such line,
/// more than one, or the value is not a number, so a text ASR does not understand never passes.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn status_number(status: &str, name: &str) -> Option<u32> {
    let mut lines = status.lines().filter_map(|l| l.strip_prefix(name));
    let value = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Give up new privileges: from now on `execve` grants none, whatever the file's setuid or setgid
/// bit or file capabilities say.
///
/// Linux and Android: `PR_SET_NO_NEW_PRIVS` 1 on the calling thread, read back, then `NoNewPrivs`
/// must be 1 in the status of every thread, `/proc/self/task/<tid>/status`. The kernel keeps the
/// setting for each thread, and passes it to every thread and process that one starts: a thread
/// that was already running does not get it, and could still run a setuid program. So call this
/// before the process starts a thread; called later, it sets the calling thread and then refuses,
/// unless every other thread has the setting already. It cannot be undone, and it takes no
/// privilege the process holds now. Other platforms report it as unavailable.
///
/// # Errors
///
/// [`asr_core::ErrorKind::CapabilityUnavailable`] on a platform without the facility;
/// [`asr_core::ErrorKind::Platform`] if a call failed, the read-back did not show the setting, a
/// thread's status could not be read or parsed, or another thread lacks the setting.
pub fn forbid_new_privileges() -> Result<()> {
    into_result(no_new_privileges())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn no_new_privileges() -> core::result::Result<(), Failure> {
    use rustix::thread::{no_new_privs, set_no_new_privs};

    set_no_new_privs(true).map_err(|_| Failure::platform("prctl(PR_SET_NO_NEW_PRIVS) failed"))?;
    match no_new_privs() {
        Ok(true) => {}
        Ok(false) => {
            return Err(Failure::platform(
                "PR_GET_NO_NEW_PRIVS did not read back as 1",
            ));
        }
        Err(_) => return Err(Failure::platform("prctl(PR_GET_NO_NEW_PRIVS) failed")),
    }
    no_new_privileges_in(std::path::Path::new(TASKS)).map_err(Failure::platform)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn no_new_privileges() -> core::result::Result<(), Failure> {
    Err(Failure::unsupported(
        Capability::NoNewPrivileges,
        "no-new-privileges is not available on this platform",
    ))
}

/// Every thread in `tasks` has `NoNewPrivs` 1.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn no_new_privileges_in(tasks: &std::path::Path) -> core::result::Result<(), &'static str> {
    every_thread(tasks, |status| match status_number(status, "NoNewPrivs:") {
        Some(1) => Ok(()),
        Some(_) => {
            Err("a thread started before the setting may still gain privileges (NoNewPrivs is 0)")
        }
        None => Err("NoNewPrivs is missing from a thread's status, or malformed"),
    })
}

/// Lock all current and future pages of the process in RAM (`mlockall(MCL_CURRENT | MCL_FUTURE)`,
/// Linux and Android only). It needs `CAP_IPC_LOCK` or a high enough `RLIMIT_MEMLOCK`, and
/// afterwards every allocation counts against that limit and can fail.
///
/// On success the whole process is recorded as locked: later [`crate::SecretBuf`]s take no page
/// lock of their own (their pages are already locked by `MCL_FUTURE`), and no buffer ever
/// unlocks a page again, because `munlock` clears the lock for the whole page, including heap
/// data that is not a secret. The lock is never undone by this crate.
///
/// # Errors
///
/// [`asr_core::ErrorKind::CapabilityUnavailable`] if the platform has no `mlockall` or the process is not
/// allowed to lock that much (`EPERM`, `ENOMEM`); [`asr_core::ErrorKind::Platform`] for any other failure.
pub fn lock_all_memory() -> Result<()> {
    into_result(lock_all())
}

/// Whether this process locks its memory as a whole: by [`lock_all_memory`], also through [`harden`], or by a
/// program or library that called `mlockall` itself. Of ASR's own lock, ASR knows. Of any other the kernel
/// is asked, on Linux and Android: a new mapping shows whether it locks what is mapped from now on
/// (`MCL_FUTURE`), and the program's own stack whether it locked what was there (`MCL_CURRENT`).
///
/// **One of the two is enough for a yes.** With either, far more than ASR's buffers counts against
/// `RLIMIT_MEMLOCK`, and that is what the answer is for. So a yes does not say that every page is locked:
/// with a lock that ASR did not make, what was mapped before it, or what was mapped after, may not be.
///
/// # Errors
///
/// [`asr_core::ErrorKind::Platform`] if that cannot be told. **Do not take it for a no:** a locked process that
/// is at its limit (`RLIMIT_MEMLOCK`) has no room for the new mapping.
pub fn is_all_memory_locked() -> Result<bool> {
    Ok(crate::locks::process_locked() || kernel_locks_all()?)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn kernel_locks_all() -> Result<bool> {
    // Not the stack of a new thread, nor what an allocator gives: either may be one that was mapped before.
    let maps = region::alloc(1, region::Protection::READ_WRITE)
        .ok()
        .and_then(|new| {
            let maps = std::fs::read_to_string("/proc/self/smaps").ok()?;
            shows_lock(&maps, new.as_ptr::<u8>().addr())
        });
    maps.ok_or(Error::new(
        asr_core::ErrorKind::Platform,
        "whether all memory of this process is locked cannot be told",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn kernel_locks_all() -> Result<bool> {
    Ok(false)
}

/// Whether `/proc/self/smaps` says that the mapping that holds `address`, or the program's own stack, is
/// locked: one is enough ([`is_all_memory_locked`]). Nothing if it does not say so of either of the two.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn shows_lock(maps: &str, address: usize) -> Option<bool> {
    let (mut new, mut stack) = (None, None);
    // Which of the two the lines are about.
    let (mut is_new, mut is_stack) = (false, false);
    for line in maps.lines() {
        let mut words = line.split_ascii_whitespace();
        let first = words.next()?;
        if first == "VmFlags:" {
            let locked = words.any(|flag| flag == "lo");
            if is_new {
                new = Some(locked);
            }
            if is_stack {
                stack = Some(locked);
            }
        } else if !first.ends_with(':') {
            let (from, to) = first.split_once('-')?;
            let [from, to] = [from, to].map(|end| usize::from_str_radix(end, 16).ok());
            is_new = (from?..to?).contains(&address);
            // After the access, the offset, the device and the inode. The name of a file begins with a slash.
            is_stack = words.nth(4) == Some("[stack]");
        }
    }
    Some(new? || stack?)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn lock_all() -> core::result::Result<(), Failure> {
    use rustix::io::Errno;
    use rustix::mm::{MlockAllFlags, mlockall};

    // The call and the flag are one step under the registry lock (see `locks::lock_process`), so
    // no buffer is dropped, and no page unlocked, between the two.
    crate::locks::lock_process(|| mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE)).map_err(
        |errno| {
            if errno == Errno::PERM || errno == Errno::NOMEM {
                Failure {
                    reason: UnavailableReason::PermissionDenied,
                    error: Error::capability_unavailable(
                        Capability::ProcessMemoryLock,
                        "mlockall refused: needs CAP_IPC_LOCK or a larger RLIMIT_MEMLOCK",
                    ),
                }
            } else {
                Failure {
                    reason: UnavailableReason::ProbeFailed,
                    error: Error::new(asr_core::ErrorKind::Platform, "mlockall failed"),
                }
            }
        },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn lock_all() -> core::result::Result<(), Failure> {
    Err(Failure::unsupported(
        Capability::ProcessMemoryLock,
        "mlockall is not available on this platform",
    ))
}

/// Apply the requested process-wide protections and record, in `report`, what really happened:
/// `Available` only if the call succeeded and its read-back showed it, otherwise `Unavailable`
/// with the reason and the probe's own words. A protection that was not requested is left as it
/// was in the report.
pub fn harden(report: &mut CapabilityReport, options: HardenOptions) {
    if options.suppress_core_dumps {
        record(
            report,
            Capability::CoreDumpSuppression,
            &core_dumps(options.windows_core_dumps),
        );
    } else if options.limit_core_files_only {
        record(
            report,
            Capability::CoreDumpSuppression,
            &Err(limit_only(core_limit())),
        );
    }
    if options.forbid_new_privileges {
        record(report, Capability::NoNewPrivileges, &no_new_privileges());
    }
    if options.protect_from_debuggers {
        record(report, Capability::DebuggerProtection, &debuggers());
    }
    if options.lock_all_memory {
        record(report, Capability::ProcessMemoryLock, &lock_all());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::process::Command;

    use asr_core::ErrorKind;

    use super::*;

    const GUARD: &str = "ASR_MEMORY_HARDEN_CHILD";

    /// Run the named ignored test in a child process, so the hardening (non-dumpable, no core
    /// files, `mlockall`) applies to that child only, never to the process the other tests share.
    /// Returns what the child printed.
    fn run_in_child(name: &str) -> String {
        let exe = std::env::current_exe().unwrap();
        let output = Command::new(exe)
            .args([
                "--exact",
                name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            // Less for the child that locks all it has, where the limit is small.
            .env("MALLOC_ARENA_MAX", "1")
            .env(GUARD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
        assert!(
            stdout.contains("CHILD-RAN"),
            "the child did not run the test:\n{stdout}"
        );
        // Not `eprintln!`: the test harness keeps to itself what a passing test prints that way.
        let mut log = std::io::stderr().lock();
        for skipped in stdout.lines().filter(|line| line.contains("skipped")) {
            writeln!(log, "SKIPPED in part: {name}: {skipped}").unwrap();
        }
        stdout.into_owned()
    }

    fn in_child() -> bool {
        let yes = std::env::var_os(GUARD).is_some();
        if yes {
            println!("CHILD-RAN");
        }
        yes
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn core_dump_suppression_in_a_child_process() {
        run_in_child("process::tests::child_core_dumps");
    }

    #[test]
    #[ignore = "runs only as a child of core_dump_suppression_in_a_child_process"]
    fn child_core_dumps() {
        if !in_child() {
            return;
        }
        let result = suppress_core_dumps();
        #[cfg(unix)]
        {
            result.unwrap();
            let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
            assert_eq!(limit.current, Some(0));
            assert_eq!(limit.maximum, Some(0));
            #[cfg(any(target_os = "linux", target_os = "android"))]
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
        }
        #[cfg(not(unix))]
        {
            // Without asr-ffi's step, Windows cannot suppress core dumps.
            let err = result.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(err.capability(), Some(Capability::CoreDumpSuppression));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn harden_records_the_real_outcome_in_a_child_process() {
        run_in_child("process::tests::child_harden");
    }

    #[test]
    #[ignore = "runs only as a child of harden_records_the_real_outcome_in_a_child_process"]
    fn child_harden() {
        if !in_child() {
            return;
        }
        let mut report = CapabilityReport::baseline();
        harden(
            &mut report,
            HardenOptions {
                suppress_core_dumps: true,
                lock_all_memory: true,
                protect_from_debuggers: true,
                ..HardenOptions::default()
            },
        );
        #[cfg(unix)]
        assert_eq!(
            report.status(Capability::CoreDumpSuppression),
            CapabilityStatus::Available
        );
        #[cfg(not(unix))]
        assert_eq!(
            report.status(Capability::CoreDumpSuppression),
            CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(
            report.status(Capability::DebuggerProtection),
            CapabilityStatus::Available
        );
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(
            report.status(Capability::DebuggerProtection),
            CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(matches!(
            report.status(Capability::ProcessMemoryLock),
            CapabilityStatus::Available
                | CapabilityStatus::Unavailable(
                    UnavailableReason::PermissionDenied | UnavailableReason::ProbeFailed
                )
        ));
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(
            report.status(Capability::ProcessMemoryLock),
            CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
        );
        // mlockall's error, when it fails, is a capability error naming the capability.
        if let Err(err) = lock_all_memory() {
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(err.capability(), Some(Capability::ProcessMemoryLock));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn the_core_limit_alone_in_a_child_process() {
        run_in_child("process::tests::child_core_limit");
    }

    #[test]
    #[ignore = "runs only as a child of the_core_limit_alone_in_a_child_process"]
    fn child_core_limit() {
        if !in_child() {
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let before = rustix::process::dumpable_behavior().unwrap();
        let mut report = CapabilityReport::baseline();
        let options = HardenOptions {
            limit_core_files_only: true,
            ..HardenOptions::default()
        };
        harden(&mut report, options);
        #[cfg(unix)]
        {
            let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
            assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
            // The half that was applied is named, and it never passes for the whole.
            assert_eq!(
                report.status(Capability::CoreDumpSuppression),
                CapabilityStatus::Unavailable(UnavailableReason::NotConfigured)
            );
            assert_eq!(
                report.reason(Capability::CoreDumpSuppression),
                Some(LIMIT_ONLY)
            );
            assert!(report.require(&[Capability::CoreDumpSuppression]).is_err());
            limit_core_files().unwrap();
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(rustix::process::dumpable_behavior().unwrap(), before);
        #[cfg(not(unix))]
        {
            assert_eq!(
                report.status(Capability::CoreDumpSuppression),
                CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
            );
            let err = limit_core_files().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
        }
        // Asked for with the whole, the whole is what is applied and reported.
        #[cfg(unix)]
        {
            harden(
                &mut report,
                HardenOptions {
                    suppress_core_dumps: true,
                    ..options
                },
            );
            assert!(
                report
                    .status(Capability::CoreDumpSuppression)
                    .is_available()
            );
        }
    }

    #[test]
    fn a_limit_that_did_not_take_keeps_its_own_reason() {
        let failed = || Failure {
            reason: UnavailableReason::ProbeFailed,
            error: Error::new(ErrorKind::Platform, "the limit failed"),
        };
        let recorded = limit_only(Err(failed()));
        assert_eq!(recorded.reason, UnavailableReason::ProbeFailed);
        assert_eq!(recorded.error.context(), "the limit failed");
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn no_new_privileges_in_a_child_process() {
        run_in_child("process::tests::child_no_new_privileges");
    }

    #[test]
    #[ignore = "runs only as a child of no_new_privileges_in_a_child_process"]
    fn child_no_new_privileges() {
        if !in_child() {
            return;
        }
        let mut report = CapabilityReport::baseline();
        let options = HardenOptions {
            forbid_new_privileges: true,
            ..HardenOptions::default()
        };
        // A thread that is already running when the setting is made does not get it.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (tx, worker) = {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            (tx, std::thread::spawn(move || rx.recv().ok()))
        };
        harden(&mut report, options);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            drop(tx);
            worker.join().unwrap();
            assert!(rustix::thread::no_new_privs().unwrap());
            assert_eq!(
                report.status(Capability::NoNewPrivileges),
                CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
            );
            assert!(
                report
                    .reason(Capability::NoNewPrivileges)
                    .unwrap()
                    .contains("a thread started before the setting")
            );
            // A process started from this thread has the setting in every thread, as one that
            // hardens before it starts a thread does: there it is available.
            run_in_child("process::tests::grandchild_no_new_privileges");
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            assert_eq!(
                report.status(Capability::NoNewPrivileges),
                CapabilityStatus::Unavailable(UnavailableReason::UnsupportedPlatform)
            );
            let err = forbid_new_privileges().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(err.capability(), Some(Capability::NoNewPrivileges));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "runs only as a child of child_no_new_privileges"]
    fn grandchild_no_new_privileges() {
        if !in_child() {
            return;
        }
        // Run on its own (`--ignored`) with the guard set, this process has no such parent.
        assert!(rustix::thread::no_new_privs().unwrap());
        let mut report = CapabilityReport::baseline();
        harden(
            &mut report,
            HardenOptions {
                forbid_new_privileges: true,
                ..HardenOptions::default()
            },
        );
        assert_eq!(
            report.status(Capability::NoNewPrivileges),
            CapabilityStatus::Available
        );
        forbid_new_privileges().unwrap();
    }

    #[test]
    fn a_status_number_is_one_line_with_a_decimal_value() {
        let read = |status: &str| status_number(status, "NoNewPrivs:");
        assert_eq!(read("Name:\tasr\nNoNewPrivs:\t1\nSeccomp:\t0\n"), Some(1));
        assert_eq!(read("NoNewPrivs:\t0\n"), Some(0));
        for bad in [
            "",
            "Name:\tasr\n",
            "NoNewPrivs:\n",
            "NoNewPrivs:\tyes\n",
            "NoNewPrivs:\t-1\n",
            "NoNewPrivs:\t1\nNoNewPrivs:\t1\n",
            " NoNewPrivs:\t1\n",
        ] {
            assert_eq!(read(bad), None, "{bad:?}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "writes files, which Miri's isolation refuses")]
    fn a_thread_that_may_gain_privileges_is_refused() {
        let dir = std::env::temp_dir().join(format!("asr-memory-nnp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let thread = |tid: &str, status: &str| {
            std::fs::create_dir_all(dir.join(tid)).unwrap();
            std::fs::write(dir.join(tid).join("status"), status).unwrap();
        };
        thread("100", "Threads:\t2\nNoNewPrivs:\t1\n");
        thread("101", "Threads:\t2\nNoNewPrivs:\t1\n");
        no_new_privileges_in(&dir).unwrap();
        thread("101", "Threads:\t2\nNoNewPrivs:\t0\n");
        let refused = no_new_privileges_in(&dir).unwrap_err();
        assert!(refused.contains("NoNewPrivs is 0"), "{refused}");
        thread("101", "Name:\tasr\n");
        let refused = no_new_privileges_in(&dir).unwrap_err();
        assert!(refused.contains("missing"), "{refused}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn debugger_protection_in_a_child_process() {
        run_in_child("process::tests::child_debuggers");
    }

    #[test]
    #[ignore = "runs only as a child of debugger_protection_in_a_child_process"]
    fn child_debuggers() {
        if !in_child() {
            return;
        }
        // A second thread, parked while the check runs, so the check reads more than one task.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || rx.recv().ok());
        let result = protect_from_debuggers();
        drop(tx);
        worker.join().unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            result.unwrap();
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            assert_eq!(status_number(&status, "TracerPid:"), Some(0));
            // Applying it again changes nothing and still holds.
            protect_from_debuggers().unwrap();
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let err = result.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CapabilityUnavailable);
            assert_eq!(err.capability(), Some(Capability::DebuggerProtection));
        }
    }

    /// The threads are read only once no attach allowed earlier is still under way. The kernel
    /// holds one lock of the process for the whole of an attach, and for the start of an `execve` too. So
    /// this test keeps an `execve` of its own waiting there, and `harden` must wait as long.
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn debugger_protection_waits_for_what_is_under_way_in_a_child_process() {
        let says = run_in_child("process::tests::child_waits_for_what_is_under_way");
        // An `execve` that worked would have replaced the child, and its checks with it.
        assert!(says.contains("CHILD-ENDED"), "{says}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "runs only as a child of debugger_protection_waits_for_what_is_under_way_in_a_child_process"]
    fn child_waits_for_what_is_under_way() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        use std::sync::mpsc::{RecvTimeoutError, channel};
        use std::time::Duration;

        if !in_child() {
            return;
        }
        // A write lease on a file holds up whoever opens it, until its holder lets go. Here that is the
        // kernel, opening a script's interpreter during `execve`. No crate here has the call, Python does.
        const HOLDER: &str = "
import fcntl, signal, sys
signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGIO])
file = open(sys.argv[1], 'rb')
fcntl.fcntl(file, fcntl.F_SETLEASE, fcntl.F_WRLCK)
print('held', flush=True)
signal.sigwait([signal.SIGIO])
print('wanted', flush=True)
sys.stdin.read()
";
        // Beside the test binary: a temporary folder may be mounted `noexec`.
        let dir = std::env::current_exe()
            .unwrap()
            .with_file_name(format!("asr-memory-execve-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (script, interpreter) = (dir.join("script"), dir.join("interpreter"));
        // The interpreter is a script whose own does not exist, so the `execve` fails in the end and this
        // process goes on.
        for (file, text) in [
            (&interpreter, "#!/nonexistent/interpreter\n".to_owned()),
            (&script, format!("#!{}\n", interpreter.display())),
        ] {
            std::fs::write(file, text).unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut holder = Command::new("python3")
            .args(["-I", "-c", HOLDER])
            .arg(&interpreter)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("this test needs python3");
        let mut says = BufReader::new(holder.stdout.take().unwrap()).lines();
        assert_eq!(says.next().unwrap().unwrap(), "held");

        // Started first: the kernel starts no thread while an `execve` is under way.
        let (go, start) = channel::<()>();
        let (tell, told) = channel();
        let hardens = std::thread::spawn(move || {
            start.recv().unwrap();
            tell.send(protect_from_debuggers()).unwrap();
        });
        let (end, ended) = channel::<()>();
        let execve = std::thread::spawn(move || {
            let error = Command::new(script).exec();
            // Stays, so that the threads do not change while they are read.
            let _ = ended.recv();
            error
        });
        assert_eq!(says.next().unwrap().unwrap(), "wanted");
        go.send(()).unwrap();
        let early = told.recv_timeout(Duration::from_millis(500));

        drop(holder.stdin.take());
        assert!(holder.wait().unwrap().success());
        let waited = matches!(early, Err(RecvTimeoutError::Timeout));
        early
            .or_else(|_| told.recv_timeout(Duration::from_secs(30)))
            .unwrap()
            .unwrap();
        drop(end);
        let error = execve.join().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
        hardens.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(waited, "the threads were read while the lock was held");
        assert_eq!(waited_for_attaches_under_way(), Some(true));
        println!("CHILD-ENDED");
    }

    /// Where the kernel gives no way to wait for an attach, that is not taken for having waited.
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "reads /proc")]
    fn an_attribute_that_cannot_be_written_is_no_wait() {
        let ended = |path: &str| attaches_ended(std::path::Path::new(path));
        assert_eq!(ended(ATTRIBUTE), Ok(true));
        assert_eq!(ended("/proc/thread-self/attr/no-such"), Ok(false));
        // One that may not be written. Root may open it all the same, whatever its mode says.
        let closed = "/proc/version";
        if std::fs::OpenOptions::new().write(true).open(closed).is_ok() {
            crate::to_log(&format!(
                "SKIPPED in part: this user may open {closed} for writing"
            ));
            return;
        }
        assert_eq!(ended(closed), Ok(false));
    }

    /// GHSA-h789-r5cv-56h3.
    /// The kernel refuses the empty write where it holds the lock. An answer that it went well came from
    /// somewhere else, such as a C library that has its own way to write, and is no wait.
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "opens a device")]
    fn a_write_that_went_well_is_not_taken_for_having_waited() {
        let taken = std::path::Path::new("/dev/null");
        let file = std::fs::OpenOptions::new().write(true).open(taken).unwrap();
        assert_eq!(empty_write(&file), Ok(0));
        let refused = attaches_ended(taken).unwrap_err();
        assert!(refused.contains("attach under way"), "{refused}");
    }

    /// GHSA-h789-r5cv-56h3.
    /// Whoever has the same open file can move its offset, and the kernel answers that one before it takes the
    /// lock. So the write names its own place.
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "reads /proc")]
    fn the_write_that_waits_does_not_go_by_the_offset_of_the_file() {
        use std::io::{Seek, SeekFrom, Write};

        // A pipe has no place to name.
        let (_end, pipe) = std::io::pipe().unwrap();
        let pipe = std::fs::File::from(std::os::fd::OwnedFd::from(pipe));
        assert_eq!(empty_write(&pipe), Err(rustix::io::Errno::SPIPE));

        // An attribute that takes an empty write, where a security module has one.
        let path = "/proc/thread-self/attr/fscreate";
        let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) else {
            crate::to_log(&format!("SKIPPED in part: no {path} here"));
            return;
        };
        if empty_write(&file).is_err() {
            crate::to_log(&format!(
                "SKIPPED in part: {path} takes no empty write here"
            ));
            return;
        }
        file.seek(SeekFrom::Start(1)).unwrap();
        let by_offset = file.write(&[]).unwrap_err();
        assert_eq!(by_offset.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(empty_write(&file), Ok(0));
    }

    /// GHSA-h789-r5cv-56h3.
    /// A shortage in this process is no property of the host: it is refused, and no pause takes the place of
    /// the wait.
    #[cfg(target_os = "linux")]
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn no_file_descriptor_for_the_wait_is_refused_in_a_child_process() {
        let says = run_in_child("process::tests::child_has_no_file_descriptor_left");
        assert!(says.contains("CHILD-ENDED"), "{says}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "runs only as a child of no_file_descriptor_for_the_wait_is_refused_in_a_child_process"]
    fn child_has_no_file_descriptor_left() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

        if !in_child() {
            return;
        }
        let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
        let limit = |current| setrlimit(Resource::Nofile, Rlimit { current, maximum }).unwrap();
        limit(Some(0));
        let ended = attaches_ended(std::path::Path::new(ATTRIBUTE));
        let whole = protect_from_debuggers();
        limit(current);
        assert!(ended.is_err(), "{ended:?}");
        let refused = whole.unwrap_err();
        assert!(refused.context().contains("attach under way"), "{refused}");
        // It did not wait, and says so.
        assert_eq!(waited_for_attaches_under_way(), Some(false));
        println!("CHILD-ENDED");
    }

    /// The answers that a kernel does not give on demand.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_that_cannot_be_told_is_not_taken_for_none() {
        let maps = |probe: &str, stack: &str| {
            format!(
                "00001000-00002000 r--p 00000000 00:22 7    /a file [stack]\nSize:  4 kB\n{probe}\
                 7ffc0000-7ffd0000 rw-p 00000000 00:00 0    [stack]\nLocked:  0 kB\n{stack}"
            )
        };
        let (yes, no) = ("VmFlags: rd wr mr lo ac\n", "VmFlags: rd wr mr ac\n");
        for (probe, stack, says) in [
            (no, no, Some(false)),
            (yes, no, Some(true)),
            (no, yes, Some(true)),
            // No flags for one of the two.
            ("", no, None),
            (no, "", None),
        ] {
            assert_eq!(
                shows_lock(&maps(probe, stack), 0x1fff),
                says,
                "{probe}{stack}"
            );
        }
        // The address is in no mapping, or nothing can be read as one.
        assert_eq!(shows_lock(&maps(no, no), 0x2000), None);
        assert_eq!(shows_lock("", 0x1fff), None);
        assert_eq!(shows_lock("no maps\n", 0x1fff), None);
    }

    /// The Windows step is the only way core dumps are suppressed on Windows, and its own result
    /// is what the report shows, reason included. Every other platform ignores it, even one that
    /// fails, and applies its own suppression.
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn the_windows_step_decides_only_on_windows_in_a_child_process() {
        run_in_child("process::tests::child_windows_step");
    }

    /// The per-thread loop of the debugger check, on a fake `/proc/<pid>/task` folder: a tracer on
    /// any thread, not only the first, is refused; so is a status ASR cannot read or parse, a
    /// name that is not a thread id, and a folder with no thread. So is a folder that never shows
    /// every thread: a status that stays gone, or fewer or more threads than the kernel
    /// counts.
    #[test]
    #[cfg_attr(miri, ignore = "writes files, which Miri's isolation refuses")]
    fn a_tracer_on_any_thread_is_refused() {
        use std::path::PathBuf;

        fn tasks(name: &str, threads: &[(&str, Option<&str>)]) -> PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("asr-memory-tasks-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            for (tid, status) in threads {
                let task = dir.join(tid);
                std::fs::create_dir(&task).unwrap();
                if let Some(status) = status {
                    std::fs::write(task.join("status"), status).unwrap();
                }
            }
            dir
        }
        const CLEAN: &str = "Name:\tasr\nTracerPid:\t0\nUid:\t1000\nThreads:\t2\n";
        const UNSETTLED: Option<&str> = Some("kept changing");
        const TRACED: &str = "Name:\tworker\nTracerPid:\t4242\n";

        /// A case: its name, its threads (id, status or none), and the refusal it expects.
        type Case<'a> = (&'a str, &'a [(&'a str, Option<&'a str>)], Option<&'a str>);
        let cases: [Case<'_>; 10] = [
            ("clean", &[("100", Some(CLEAN)), ("101", Some(CLEAN))], None),
            ("gone", &[("100", Some(CLEAN)), ("101", None)], UNSETTLED),
            ("hidden", &[("100", Some(CLEAN))], UNSETTLED),
            (
                "extra",
                &[
                    ("100", Some(CLEAN)),
                    ("101", Some(CLEAN)),
                    ("102", Some(CLEAN)),
                ],
                UNSETTLED,
            ),
            (
                "uncounted",
                &[("100", Some("Name:\tasr\nTracerPid:\t0\n"))],
                UNSETTLED,
            ),
            (
                "worker",
                &[
                    ("100", Some(CLEAN)),
                    ("101", Some(TRACED)),
                    ("102", Some(CLEAN)),
                ],
                Some("a debugger is attached to a thread"),
            ),
            (
                "leader",
                &[("100", Some(TRACED))],
                Some("a debugger is attached"),
            ),
            (
                "malformed",
                &[("100", Some(CLEAN)), ("101", Some("Name:\tworker\n"))],
                Some("TracerPid is missing"),
            ),
            (
                "name",
                &[("100", Some(CLEAN)), ("x1", Some(CLEAN))],
                Some("not a thread id"),
            ),
            ("empty", &[], Some("no thread is listed")),
        ];
        for (name, threads, refusal) in cases {
            let dir = tasks(name, threads);
            let result = no_tracer_in(&dir);
            std::fs::remove_dir_all(&dir).unwrap();
            match refusal {
                None => assert_eq!(result, Ok(()), "{name}"),
                Some(reason) => {
                    let err = result.unwrap_err();
                    assert!(err.contains(reason), "{name}: {err}");
                }
            }
        }
        assert!(no_tracer_in(&std::env::temp_dir().join("asr-memory-no-such-folder")).is_err());
    }

    /// Threads that replace each other while the folder is read never pass, however often
    /// each status alone looks clean, and the check passes again once they settle. The folder is
    /// changed from inside the check, between the listing and the next read, so nothing here depends
    /// on timing.
    #[test]
    #[cfg_attr(miri, ignore = "writes files, which Miri's isolation refuses")]
    fn threads_that_replace_each_other_are_refused_until_they_settle() {
        use std::cell::Cell;

        const CLEAN: &str = "Threads:\t2\nTracerPid:\t0\n";
        let dir = std::env::temp_dir().join(format!("asr-memory-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let start = |tid: u32| {
            std::fs::create_dir_all(dir.join(tid.to_string())).unwrap();
            std::fs::write(dir.join(tid.to_string()).join("status"), CLEAN).unwrap();
        };
        // Thread 100 stays. The other starts its successor and ends, up to `hops` times, each time
        // the check reads a status.
        let scan = |hops: u32| {
            let _ = std::fs::remove_dir_all(&dir);
            start(100);
            start(101);
            let (now, left) = (Cell::new(101_u32), Cell::new(hops));
            let result = every_thread(&dir, |_| {
                if left.get() > 0 {
                    left.set(left.get() - 1);
                    start(now.get() + 1);
                    std::fs::remove_dir_all(dir.join(now.get().to_string())).unwrap();
                    now.set(now.get() + 1);
                }
                Ok(())
            });
            (result, left.get())
        };
        let (result, _) = scan(u32::MAX);
        assert!(result.unwrap_err().contains("kept changing"));
        assert_eq!(scan(3), (Ok(()), 0));
        assert_eq!(scan(0), (Ok(()), 0));

        // One whole pass is not enough. Thread 101 is read clean, starts a traced thread and ends:
        // that pass read as many threads as there are, and only the next one meets the tracer.
        let _ = std::fs::remove_dir_all(&dir);
        start(100);
        start(101);
        let reads = Cell::new(0);
        let result = every_thread(&dir, |status| {
            reads.set(reads.get() + 1);
            if reads.get() == 2 {
                std::fs::remove_dir_all(dir.join("101")).unwrap();
                std::fs::create_dir_all(dir.join("102")).unwrap();
                std::fs::write(dir.join("102/status"), "Threads:\t2\nTracerPid:\t9\n").unwrap();
            }
            match status_number(status, "TracerPid:") {
                Some(0) => Ok(()),
                _ => Err("traced"),
            }
        });
        assert_eq!(result, Err("traced"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Whether others could open the process's memory before it was hardened is told, and
    /// a program its own user can run but not read never lets them.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn a_program_its_user_cannot_read_is_closed_before_it_hardens() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        // Beside the test binary: a temporary folder may be mounted `noexec`.
        let own = std::env::current_exe().unwrap();
        let copy = own.with_file_name(format!("asr-memory-unreadable-{}", std::process::id()));
        // Another test may start a child while the copy is still open for writing. That child holds
        // the open file until its `execve`, and until then this one is refused as busy.
        let spawn = |command: &mut Command| {
            for _ in 0..1000 {
                match command.spawn() {
                    Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    other => return other.unwrap(),
                }
            }
            panic!("the copy stayed busy");
        };
        let start = |mode: u32| {
            let _ = std::fs::remove_file(&copy);
            std::fs::copy(&own, &copy).unwrap();
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(mode)).unwrap();
            let readable = std::fs::File::open(&copy).is_ok();
            let mut child = spawn(
                Command::new(&copy)
                    .args([
                        "--exact",
                        "process::tests::child_waits_then_hardens",
                        "--ignored",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(GUARD, "1")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped()),
            );
            let mut lines = BufReader::new(child.stdout.take().unwrap())
                .lines()
                .map_while(core::result::Result::ok);
            let waiting = lines.any(|line| line.contains("CHILD-WAITS"));
            let early = std::fs::File::open(format!("/proc/{}/mem", child.id()));
            writeln!(child.stdin.take().unwrap(), "go").unwrap();
            let before = lines.find_map(|line| {
                line.split_once("BEFORE ")
                    .map(|(_, before)| before.to_owned())
            });
            let ended = child.wait().unwrap().success();
            let _ = std::fs::remove_file(&copy);
            assert!(waiting && ended, "mode {mode:o}");
            (readable, early.is_ok(), before.unwrap())
        };
        let (_, _, before) = start(0o700);
        assert_eq!(before, "Some(true)");
        let (readable, early, before) = start(0o111);
        if readable {
            crate::to_log("SKIPPED in part: this user may read any file (root?)");
            return;
        }
        let host = std::fs::read_to_string("/proc/sys/fs/suid_dumpable").unwrap();
        if host.trim() == "1" {
            crate::to_log(
                "SKIPPED in part: fs.suid_dumpable is 1, which lets others in all the same",
            );
            assert_eq!(before, "Some(true)");
            return;
        }
        assert_eq!(before, "Some(false)");
        assert!(!early, "its memory was opened before it hardened");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "runs only as a child of a_program_its_user_cannot_read_is_closed_before_it_hardens"]
    fn child_waits_then_hardens() {
        if !in_child() {
            return;
        }
        assert_eq!(was_dumpable_before_hardening(), None);
        println!("CHILD-WAITS");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        let mut report = CapabilityReport::baseline();
        // Core dumps first, as `harden` does: the flag is clear when the debugger check runs, and
        // the answer must still be what it was before either.
        harden(
            &mut report,
            HardenOptions {
                suppress_core_dumps: true,
                protect_from_debuggers: true,
                ..HardenOptions::default()
            },
        );
        assert!(report.status(Capability::DebuggerProtection).is_available());
        let first = was_dumpable_before_hardening();
        protect_from_debuggers().unwrap();
        assert_eq!(was_dumpable_before_hardening(), first);
        println!("BEFORE {first:?}");
    }

    #[test]
    #[ignore = "runs only as a child of the_windows_step_decides_only_on_windows_in_a_child_process"]
    fn child_windows_step() {
        fn works() -> core::result::Result<(), &'static str> {
            Ok(())
        }
        fn fails() -> core::result::Result<(), &'static str> {
            Err("the read-back did not show the flag")
        }
        if !in_child() {
            return;
        }
        let with = |step: PlatformStep| {
            let mut report = CapabilityReport::baseline();
            harden(
                &mut report,
                HardenOptions {
                    suppress_core_dumps: true,
                    windows_core_dumps: Some(step),
                    ..HardenOptions::default()
                },
            );
            report
        };
        let failed = with(fails);
        let worked = with(works);
        if cfg!(windows) {
            assert_eq!(
                failed.status(Capability::CoreDumpSuppression),
                CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
            );
            assert_eq!(
                failed.reason(Capability::CoreDumpSuppression),
                Some("the read-back did not show the flag")
            );
        } else if cfg!(unix) {
            assert_eq!(
                failed.status(Capability::CoreDumpSuppression),
                CapabilityStatus::Available
            );
        }
        if cfg!(any(windows, unix)) {
            assert_eq!(
                worked.status(Capability::CoreDumpSuppression),
                CapabilityStatus::Available
            );
        }
        // Not requested: the step is never called and the report is untouched.
        let mut untouched = CapabilityReport::baseline();
        harden(
            &mut untouched,
            HardenOptions {
                windows_core_dumps: Some(fails),
                ..HardenOptions::default()
            },
        );
        assert_eq!(untouched, CapabilityReport::baseline());
    }

    #[test]
    fn tracer_pid_reads_only_a_clean_single_number() {
        let status = "Name:\tasr\nState:\tR (running)\nTracerPid:\t0\nUid:\t1000\n";
        assert_eq!(status_number(status, "TracerPid:"), Some(0));
        assert_eq!(
            status_number("TracerPid:\t4242\n", "TracerPid:"),
            Some(4242)
        );
        assert_eq!(status_number("TracerPid:   17", "TracerPid:"), Some(17));
        // Anything ASR does not understand is never read as "no tracer".
        assert_eq!(status_number("Name:\tasr\n", "TracerPid:"), None);
        assert_eq!(status_number("TracerPid:\n", "TracerPid:"), None);
        assert_eq!(status_number("TracerPid:\t-1\n", "TracerPid:"), None);
        assert_eq!(status_number("TracerPid:\t+0\n", "TracerPid:"), None);
        assert_eq!(status_number("TracerPid:\t0x0\n", "TracerPid:"), None);
        assert_eq!(status_number("TracerPid:\t0 1\n", "TracerPid:"), None);
        assert_eq!(
            status_number("TracerPid:\t99999999999\n", "TracerPid:"),
            None
        );
        assert_eq!(
            status_number("TracerPid:\t0\nTracerPid:\t5\n", "TracerPid:"),
            None
        );
        assert_eq!(status_number("tracerpid:\t0\n", "TracerPid:"), None);
        assert_eq!(status_number(" TracerPid:\t0\n", "TracerPid:"), None);
    }

    /// The process-wide lock must never be eroded by buffers coming and going. The flag is set
    /// directly (it works on every platform; only `mlockall` itself is Linux-only), in a child
    /// process so the main test process never carries it.
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn process_lock_is_never_undone_by_buffers_in_a_child_process() {
        run_in_child("process::tests::child_process_lock_flag");
    }

    #[test]
    #[ignore = "runs only as a child of process_lock_is_never_undone_by_buffers_in_a_child_process"]
    fn child_process_lock_flag() {
        use crate::locks::{self, hook};
        use crate::{LockRequirement, MemoryConfig, SensitiveMemory};

        if !in_child() {
            return;
        }
        hook::set(hook::Mode::Fake);
        let memory = SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: 1 << 16,
            max_buffers: 16,
            lock: LockRequirement::Required,
            buffers: crate::BufferKind::Heap,
        });
        assert!(!locks::process_locked());

        // A buffer locked before the process lock...
        let before = memory.alloc(32).unwrap();
        let page = region::page::floor(before.expose().as_ptr());
        assert_eq!(locks::refs(page), 1);

        locks::set_process_locked();
        assert!(locks::process_locked());

        // ...a buffer after it takes no lock of its own, and still reports locked.
        let after = memory.alloc(32).unwrap();
        assert!(after.is_locked());
        assert!(before.is_locked());
        assert_eq!(memory.stats().locked_pages, 2);
        let after_page = region::page::floor(after.expose().as_ptr());
        let expected = if after_page == page { 1 } else { 0 };
        assert_eq!(
            locks::refs(after_page),
            expected,
            "no registry entry for it"
        );

        // Dropping the post-flag buffer must not release the earlier buffer's reference.
        drop(after);
        assert_eq!(locks::refs(page), 1);
        assert_eq!(locks::kept(), 0);

        // Dropping the pre-flag buffer gives up its entry without unlocking the page.
        drop(before);
        assert_eq!(locks::refs(page), 0);
        assert_eq!(locks::kept(), 1, "the guard was kept, not dropped");
        assert_eq!(memory.stats().locked_pages, 0);
        assert_eq!(memory.stats().live_buffers, 0);

        // Required locking now succeeds even if taking a page lock would fail.
        hook::set(hook::Mode::AlwaysFail);
        let buf = memory.alloc(64).unwrap();
        assert!(buf.is_locked());
        assert_eq!(memory.stats().lock_failures, 0);
    }

    /// Linux only: after a real `mlockall`, allocating and dropping secret buffers must not
    /// reduce the locked memory the kernel reports (`VmLck`). Skipped when the process may not
    /// call `mlockall`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn mlockall_survives_buffer_drops_in_a_child_process() {
        run_in_child("process::tests::child_mlockall_survives_drops");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "runs only as a child of mlockall_survives_buffer_drops_in_a_child_process"]
    fn child_mlockall_survives_drops() {
        use crate::{MemoryConfig, SensitiveMemory};

        fn vmlck() -> u64 {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            status
                .lines()
                .find_map(|l| l.strip_prefix("VmLck:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
                .unwrap()
        }

        if !in_child() {
            return;
        }
        if lock_all_memory().is_err() {
            println!("mlockall refused here; skipped");
            return;
        }
        assert!(super::is_all_memory_locked().unwrap());
        let memory = SensitiveMemory::new(MemoryConfig::strict(1 << 20, 256));
        let before = vmlck();
        // Only a native run checks what this test is for. Under ThreadSanitizer rustix goes
        // through libc (`rustix_libc` in `build.py`), so `mlockall` is the runtime's stub,
        // nothing is locked and `VmLck` reads 0: this check is left out there, and the last one
        // holds trivially. Under AddressSanitizer `mlockall` is real, but a drop that unlocked
        // pages would do it through `region::LockGuard`, libc's `munlock`, which is a stub there
        // too, so that run cannot catch it either. The drops still run under both.
        if !(crate::under_a_sanitizer() && before == 0) {
            assert!(before > 0, "mlockall locked nothing");
        }
        for i in 0..100usize {
            let buf = memory.alloc(1 + i * 53).unwrap();
            assert!(buf.is_locked());
            drop(buf);
        }
        assert!(vmlck() >= before, "dropping buffers unlocked pages");
    }

    /// A tripwire: the status of core-dump suppression on Windows
    /// never comes from a value a caller passes, so only `asr-ffi` gives
    /// [`HardenOptions::windows_core_dumps`] a step. It reads
    /// every Rust file of ASR's workspace, with comment lines left out and with
    /// this file's tests left out, and fails when:
    ///
    /// - a file other than this one and `asr-ffi`'s `abi.rs`, `ops.rs` and `testing.rs` gives the
    ///   field anything but `None`, or names [`PlatformStep`];
    /// - one of those four files names the field in any other line than the ones it has now;
    /// - `abi.rs` no longer gives exactly one step, its own `windows::suppress_core_dumps`.
    ///
    /// It is a check of the source text: it catches what such an edit would plainly write, not
    /// every way round it, so review stays the guard. A product outside this repository is not
    /// read; its adopting record says it leaves the field `None`.
    #[test]
    #[cfg_attr(miri, ignore = "reads the source tree, which Miri's isolation refuses")]
    fn only_asr_ffi_gives_the_windows_step() {
        use std::path::{Path, PathBuf};

        const FIELD: &str = "windows_core_dumps";
        const SOURCES: [(&str, &[&str]); 4] = [
            (
                "crates/asr-memory/src/process.rs",
                &[
                    "pub windows_core_dumps: Option<PlatformStep>,",
                    "&core_dumps(options.windows_core_dumps),",
                ],
            ),
            (
                "crates/asr-ffi/src/abi.rs",
                &[
                    "pub(crate) fn windows_core_dumps() -> Option<PlatformStep> {",
                    "windows_core_dumps: windows_core_dumps(),",
                    "assert_eq!(windows_core_dumps().is_some(), cfg!(windows));",
                ],
            ),
            (
                "crates/asr-ffi/src/ops.rs",
                &[
                    "pub(crate) windows_core_dumps: Option<PlatformStep>,",
                    "windows_core_dumps: args.windows_core_dumps,",
                ],
            ),
            (
                "crates/asr-ffi/src/testing.rs",
                &["windows_core_dumps: crate::abi::windows_core_dumps(),"],
            ),
        ];

        fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries {
                let entry = entry.unwrap();
                let path = entry.path();
                let kind = entry.file_type().unwrap();
                let name = entry.file_name();
                if kind.is_dir()
                    && !matches!(name.to_str(), Some("target" | "node_modules" | ".git"))
                {
                    rust_files(&path, out);
                } else if kind.is_file() && path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        fn code(src: &str) -> Vec<&str> {
            src.lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("//"))
                .collect()
        }

        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let mut files = Vec::new();
        rust_files(&workspace.join("crates"), &mut files);
        assert!(files.len() > 50, "found only {} Rust files", files.len());

        let ours = |path: &Path| {
            SOURCES
                .iter()
                .find(|(file, _)| *path == workspace.join(file))
        };
        let mut steps = 0;
        for path in &files {
            // A checkout with `core.autocrlf` has CRLF line ends: compare LF text.
            let src = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
            let src = match ours(path) {
                Some(("crates/asr-memory/src/process.rs", _)) => {
                    &src[..src.find("\n#[cfg(test)]\nmod tests {").unwrap()]
                }
                _ => src.as_str(),
            };
            for line in code(src) {
                if let Some((file, allowed)) = ours(path) {
                    if line.contains(FIELD) {
                        assert!(allowed.contains(&line), "{file}: {line}");
                    }
                    if *file == "crates/asr-ffi/src/abi.rs" {
                        steps += line.matches("Some(windows::suppress_core_dumps)").count();
                    }
                } else {
                    let rest = line.replace("windows_core_dumps: None", "");
                    assert!(!rest.contains(FIELD), "{}: {line}", path.display());
                    assert!(!line.contains("PlatformStep"), "{}: {line}", path.display());
                }
            }
        }
        assert_eq!(steps, 1, "abi.rs gives its one step");
    }

    #[test]
    fn an_unrequested_protection_stays_untouched_in_the_report() {
        let mut report = CapabilityReport::baseline();
        harden(&mut report, HardenOptions::default());
        assert_eq!(report, CapabilityReport::baseline());
    }
}
