// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The sockets, the connections and what a request goes through.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use asr_core::{Capability, Error, ErrorKind, Result};
use asr_crypto::sign::MlDsa87SigningKey;
use asr_memory::process::is_all_memory_locked;
use asr_memory::{BufferKind, SecretBuf, SensitiveMemory};
use asr_vault_protocol::frame::{Operation, REQUEST_LEN, Reply, Request, SEAL_OVERHEAD, Status};
use asr_vault_protocol::row::Row;
use asr_vault_protocol::user::{User, user_of};
use asr_vault_protocol::wire::{Begin, Wire};

use crate::keys::{self, Roots};
use crate::log::{Count, Reason, Refusal, RefusalLog};
use crate::policy::{KeyKind, Policy, Purpose, Rate, Rule};
use crate::{data, rate::Bucket};

/// How many lines of refusals one caller may cause. The rest are counted, and the next line says how
/// many there were: a product that was broken into must not be able to fill the host's log.
const LINES: Rate = Rate {
    burst: 20,
    every: Duration::from_secs(1),
};
/// How often accepting may fail, one time after the other, before the service gives up.
const MAX_ACCEPT_FAILURES: u32 = 100;
/// How long a caller that has all its connections waits for one of them to end. It sees one closed a
/// moment before its place is free, and may come again at once.
const PLACE: Duration = Duration::from_secs(1);

const fn platform(context: &'static str) -> Error {
    Error::new(ErrorKind::Platform, context)
}

/// Listen at `path` for the caller whose own group is `group`. Its folder must belong to the vault's
/// user or root, only that owner may write it, and only the caller's group may enter it: whoever can
/// connect can keep the thread waiting that accepts here. A socket of an earlier run is replaced.
fn listen(path: &Path, group: u32) -> Result<UnixListener> {
    let refused = |context| Error::new(ErrorKind::PolicyViolation, context);
    let own = rustix::process::geteuid().as_raw();
    let folder = path
        .parent()
        .ok_or_else(|| platform("a socket of the vault has no folder"))?
        .symlink_metadata()
        .map_err(|_| platform("the folder of a socket of the vault cannot be read"))?;
    if !folder.is_dir() || !is_private(folder.uid(), folder.mode(), own) {
        return Err(refused(
            "the folder of a socket of the vault is open to others",
        ));
    }
    if folder.gid() != group {
        return Err(refused(
            "the folder of a socket of the vault is not of its caller's own group",
        ));
    }
    match path.symlink_metadata() {
        Ok(old) if old.file_type().is_socket() && old.uid() == own => std::fs::remove_file(path)
            .map_err(|_| platform("an old socket of the vault cannot be removed"))?,
        Ok(_) => {
            return Err(refused(
                "something else is at the path of a socket of the vault",
            ));
        }
        Err(_) => {}
    }
    let listener =
        UnixListener::bind(path).map_err(|_| platform("a socket of the vault cannot be made"))?;
    // Before this, whoever may enter the folder could connect, if the umask let them. The kernel
    // names them all the same, and nothing accepts yet.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|_| platform("the rights of a socket of the vault cannot be set"))?;
    let made = path
        .symlink_metadata()
        .map_err(|_| platform("a socket of the vault cannot be read"))?;
    if made.gid() != group {
        return Err(refused(
            "a socket of the vault did not get its folder's group: the folder needs mode 2710",
        ));
    }
    Ok(listener)
}

/// Whether a folder with this owner and mode is the vault's: `own` is its user.
const fn is_private(owner: u32, mode: u32, own: u32) -> bool {
    (owner == own || owner == 0) && mode & 0o027 == 0
}

/// Check that no caller is the vault's own user, and that no two are one user or have one group: the
/// group of its folder is what keeps a caller from another's socket.
fn check_users(users: &[User], own: u32) -> Result<()> {
    let refused = |context| Err(Error::new(ErrorKind::InvalidArgument, context));
    let twice = |number: fn(&User) -> u32| {
        let mut seen = std::collections::HashSet::new();
        !users.iter().all(|u| seen.insert(number(u)))
    };
    if users.iter().any(|u| u.uid == own) {
        return refused("a caller of the vault is the vault's own user");
    }
    if twice(|u| u.uid) {
        return refused("two callers of the vault are one user");
    }
    if twice(|u| u.gid) {
        return refused("two callers of the vault have one group");
    }
    Ok(())
}

/// Check that the process may lock what the callers can ask for together. `limit` is the soft
/// `RLIMIT_MEMLOCK`, or nothing if there is none.
fn check_locked(need: usize, limit: Option<u64>) -> Result<()> {
    if limit.is_some_and(|limit| u64::try_from(need).map_or(true, |need| need > limit)) {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "the vault may lock less memory than its callers can ask for (LimitMEMLOCK=)",
        ));
    }
    Ok(())
}

/// What Linux allows a process to map if nobody has set `vm.max_map_count`.
const DEFAULT_MAPPINGS: usize = 65_530;

/// Check that the process may have the mappings that its callers can ask for together. `limit` is the text
/// of `vm.max_map_count`, or nothing if it cannot be read: a unit with `ProcSubset=pid` hides it. Then it
/// counts as the kernel's default, though a host may allow more, or less. With less, a request or a connection
/// that finds no room is refused when it comes, and not the vault at its start.
fn check_mappings(need: usize, limit: Option<&str>) -> Result<()> {
    let limit = limit.and_then(|text| text.trim().parse().ok());
    if need > limit.unwrap_or(DEFAULT_MAPPINGS) {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "the vault may map less memory than its callers can ask for (vm.max_map_count)",
        ));
    }
    Ok(())
}

/// Check that a process that locks its memory as a whole may lock as much as it likes. Each connection's stack
/// and whatever the program allocates count against the limit there, and no policy says how much that is:
/// one caller's connections could use up what another's need. A lock of only what was mapped already counts
/// too: what it holds is room that the callers' keys do not have.
///
/// The process is not looked at if there is no limit, as the answer changes nothing then.
fn check_whole_process(limit: Option<u64>) -> Result<()> {
    if limit.is_some() && is_all_memory_locked()? {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "a vault whose process locks its memory as a whole (mlockall) needs LimitMEMLOCK=infinity",
        ));
    }
    Ok(())
}

/// The soft `RLIMIT_MEMLOCK`, or nothing if there is none.
fn lock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

/// What one caller did.
struct CallerState {
    connections: usize,
    loads: Bucket,
    lines: Lines,
    done: [u64; Operation::ALL.len()],
    refused: [u64; Operation::ALL.len()],
    /// Refused before an operation was known.
    refused_before: u64,
}

/// The lines that may still be written, and how many were not.
struct Lines {
    bucket: Bucket,
    left_out: u64,
}

impl Lines {
    const fn new(now: Instant) -> Self {
        Self {
            bucket: Bucket::new(LINES, now),
            left_out: 0,
        }
    }

    /// Whether a line may be written now: then how many before it were not.
    fn take(&mut self, now: Instant) -> Option<u64> {
        if self.bucket.take(now) {
            return Some(core::mem::take(&mut self.left_out));
        }
        self.left_out = self.left_out.saturating_add(1);
        None
    }
}

struct State {
    /// In the order of the policy's callers.
    callers: Vec<CallerState>,
    /// In the order of the policy's rules.
    rates: Vec<Bucket>,
    strangers: Lines,
    strangers_refused: u64,
}

/// A product's vault.
pub struct Service {
    policy: Policy,
    /// The user of each caller, in the order of the policy.
    users: Vec<User>,
    roots: Roots,
    memory: SensitiveMemory,
    log: Arc<dyn RefusalLog>,
    state: Mutex<State>,
    /// Told whenever a connection gave its place back.
    freed: Condvar,
}

impl core::fmt::Debug for Service {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Service")
            .field("users", &self.users)
            .field("roots", &self.roots)
            .finish_non_exhaustive()
    }
}

/// A key that a connection holds.
struct Held {
    handle: u32,
    kind: &'static KeyKind,
    key: SecretBuf,
    used: Instant,
}

/// What one connection holds. All of it ends with the connection, **in this order**: the keys are wiped
/// first, as nothing may hold them back. Then the socket closes, which can wait for as long as the caller
/// likes ([`asr_vault_protocol::wire`]). The place is given back last, so that a caller never has more
/// threads and keys than its policy says.
struct Connection {
    keys: Vec<Held>,
    wire: Wire,
    slot: Slot,
    next: u32,
    last: Instant,
}

/// What a request gave.
enum Output {
    Nothing,
    Bytes(Vec<u8>),
    Data(SecretBuf),
    Made(Vec<u8>, Vec<u8>),
}

/// A refusal, and what is known of the kind of key.
struct Refused(Reason, Option<&'static str>);

impl From<Reason> for Refused {
    fn from(reason: Reason) -> Self {
        Self(reason, None)
    }
}

impl Service {
    /// A vault for this policy, with these roots. `memory` is what `asr_runtime::start` gave, for a
    /// policy that requires `secret-memory`. Every key takes a buffer of it, and so does each piece of
    /// data that is sealed or opened, for as long as that takes ([`Policy::memory`]).
    ///
    /// Each caller's user and its own group are looked up in `/etc/passwd` now.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyInvalid`] from [`Policy::check`]; [`ErrorKind::CapabilityUnavailable`] if
    /// `memory` is not secret memory; [`ErrorKind::ResourceLimit`] if it, or the
    /// process's soft `RLIMIT_MEMLOCK`, or the host's `vm.max_map_count`, is less than
    /// [`Policy::memory`], or if the process locks its memory as a whole, by whatever call, and has such a limit;
    /// [`ErrorKind::Platform`] if it has one and the kernel does not say whether it does;
    /// [`ErrorKind::InvalidArgument`]
    /// if the host has no such user, or two callers are one user or have one group, or a caller is root
    /// or the vault's own user: a process of the vault's user is not kept out of the vault by anything
    /// here.
    pub fn new(
        policy: Policy,
        roots: Roots,
        memory: SensitiveMemory,
        log: Arc<dyn RefusalLog>,
    ) -> Result<Self> {
        policy.check()?;
        let users = policy
            .callers
            .iter()
            .map(|c| user_of(c.user))
            .collect::<Result<Vec<_>>>()?;
        check_users(&users, rustix::process::geteuid().as_raw())?;
        Self::with_users(policy, users, roots, memory, log)
    }

    /// [`Self::new`] with the callers' users as numbers, which are not compared. Private: a test runs as
    /// one user, and has to be every caller itself.
    pub(crate) fn with_users(
        policy: Policy,
        users: Vec<User>,
        roots: Roots,
        memory: SensitiveMemory,
        log: Arc<dyn RefusalLog>,
    ) -> Result<Self> {
        policy.check()?;
        if memory.config().buffers != BufferKind::SecretMemory {
            return Err(Error::capability_unavailable(
                Capability::SecretMemory,
                "a vault holds its keys in secret memory only",
            ));
        }
        let need = policy.memory();
        if memory.config().max_sensitive_bytes < need.bytes
            || memory.config().max_buffers < need.buffers
        {
            return Err(Error::new(
                ErrorKind::ResourceLimit,
                "the vault's secret memory is less than its callers can ask for",
            ));
        }
        check_locked(need.locked, lock_limit())?;
        check_whole_process(lock_limit())?;
        let allowed = std::fs::read_to_string("/proc/sys/vm/max_map_count").ok();
        check_mappings(need.mappings, allowed.as_deref())?;
        if users.len() != policy.callers.len() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a caller of the vault without a user",
            ));
        }
        let now = Instant::now();
        let state = State {
            callers: policy
                .callers
                .iter()
                .map(|c| CallerState {
                    connections: 0,
                    loads: Bucket::new(c.loads, now),
                    lines: Lines::new(now),
                    done: [0; Operation::ALL.len()],
                    refused: [0; Operation::ALL.len()],
                    refused_before: 0,
                })
                .collect(),
            rates: policy
                .rules
                .iter()
                .map(|r| Bucket::new(r.rate, now))
                .collect(),
            strangers: Lines::new(now),
            strangers_refused: 0,
        };
        Ok(Self {
            policy,
            users,
            roots,
            memory,
            log,
            state: Mutex::new(state),
            freed: Condvar::new(),
        })
    }

    /// Listen at each caller's socket ([`crate::Caller::socket`]) and serve whoever connects, for as long
    /// as the process lives. Each socket has a thread that accepts, and each connection has one.
    ///
    /// **Each socket is in a folder of its own:** of the vault's user or root, writable by that owner
    /// alone, with the caller's own group, mode 2710. The host's package makes it, as the vault may not
    /// give a file to a group it is not in. Put no other user in that group: whoever can connect to a
    /// socket can keep its caller from being answered, though not the other callers.
    ///
    /// # Errors
    ///
    /// Before it serves anybody: [`ErrorKind::ResourceLimit`] if the process has locked all its memory since
    /// [`Self::new`], which checks the same, and has a limit for that (`RLIMIT_MEMLOCK`), or if that limit
    /// has gone down. Neither is looked at again, so do not lock the process or lower the limit after this;
    /// [`ErrorKind::PolicyViolation`] if a folder is open to others or is not
    /// of its caller's group, or something that is not our socket is at a path; [`ErrorKind::Platform`]
    /// if the system refuses. After that, [`ErrorKind::Platform`] if a socket accepts nothing for a
    /// while. It returns for no other reason: end the process then, and let its unit start it again.
    pub fn run(self: &Arc<Self>) -> Result<core::convert::Infallible> {
        // The program may have locked its memory since `new`.
        let limit = lock_limit();
        check_locked(self.policy.memory().locked, limit)?;
        check_whole_process(limit)?;
        let listeners = self
            .policy
            .callers
            .iter()
            .zip(&self.users)
            .map(|(caller, user)| listen(Path::new(caller.socket), user.gid))
            .collect::<Result<Vec<_>>>()?;
        let (ended, end) = mpsc::channel();
        for (caller, listener) in listeners.into_iter().enumerate() {
            let service = Arc::clone(self);
            let ended = Ended(ended.clone());
            std::thread::Builder::new()
                .name("vault-accept".into())
                .spawn(move || {
                    let _ended = ended;
                    service.accept(caller, &listener);
                })
                .map_err(|_| platform("a socket of the vault has no thread"))?;
        }
        // The first that ends is the end of all, however it ended.
        let _ended = end.recv();
        Err(platform("a socket of the vault accepts no connection"))
    }

    /// Accept one caller's connections until that fails for a while.
    fn accept(self: &Arc<Self>, caller: usize, listener: &UnixListener) {
        let mut failures = 0;
        while failures < MAX_ACCEPT_FAILURES {
            match listener.accept() {
                Ok((stream, _)) => {
                    failures = 0;
                    self.admit(caller, stream);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => {
                    failures += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    /// What each caller did and was refused since the start, and how many strangers were, for the program
    /// to log now and then. Every refusal is in one of the totals ([`Count`]).
    #[must_use]
    pub fn counts(&self) -> Vec<Count> {
        let state = self.state();
        let callers = self.policy.callers.iter().zip(&state.callers);
        let before = |caller, refused| Count {
            caller,
            operation: None,
            done: 0,
            refused,
        };
        callers
            .flat_map(|(caller, state)| {
                let caller = Some(caller.user);
                let counts = state.done.iter().zip(&state.refused);
                Operation::ALL
                    .into_iter()
                    .zip(counts)
                    .map(move |(operation, (done, refused))| Count {
                        caller,
                        operation: Some(operation),
                        done: *done,
                        refused: *refused,
                    })
                    .chain([before(caller, state.refused_before)])
            })
            .chain([before(None, state.strangers_refused)])
            .collect()
    }

    /// For the tests: the secret buffers in use, and the first caller's connections.
    #[cfg(test)]
    pub(crate) fn in_use(&self) -> (usize, usize) {
        let connections = self.state().callers.first().map_or(0, |c| c.connections);
        (self.memory.stats().live_buffers, connections)
    }

    /// For the tests: the state, held, so that no connection can give its place back.
    #[cfg(test)]
    pub(crate) fn hold_places(&self) -> impl Sized + '_ {
        self.state()
    }

    /// The counts, even if a thread panicked while it held them: they are plain numbers, and each is
    /// changed in one step.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ask who connected to this caller's socket, before a byte is read, and give them a thread or
    /// nothing. Whatever is refused is closed here, which can wait without an end: this thread is the
    /// caller's own.
    fn admit(self: &Arc<Self>, caller: usize, stream: UnixStream) {
        let own = self.users.get(caller).map(|u| u.uid);
        let Ok(wire) = Wire::new(stream) else {
            // Nobody was asked who it is, so the line names no user.
            return self.refuse(Some(caller), None, None, Reason::Failed.into());
        };
        let uid = wire.peer_uid().ok();
        if uid.is_none() || uid != own {
            let other = self.users.iter().position(|u| Some(u.uid) == uid);
            return self.refuse(other, uid, None, Reason::Stranger.into());
        }
        let refuse = |reason: Reason| self.refuse(Some(caller), uid, None, reason.into());
        let Some(slot) = Slot::take(self, caller) else {
            return refuse(Reason::Connections);
        };
        let now = Instant::now();
        let mut connection = Connection {
            keys: Vec::new(),
            wire,
            slot,
            next: 1,
            last: now,
        };
        let service = Arc::clone(self);
        let started = std::thread::Builder::new()
            .name("vault".into())
            .spawn(move || service.serve(&mut connection));
        if started.is_err() {
            refuse(Reason::Failed);
        }
    }

    /// Count a refusal, and write its line if one may be written.
    fn refuse(
        &self,
        caller: Option<usize>,
        uid: Option<u32>,
        operation: Option<Operation>,
        Refused(reason, kind): Refused,
    ) {
        let now = Instant::now();
        let mut guard = self.state();
        let state = &mut *guard;
        let (total, lines) = match caller.and_then(|c| state.callers.get_mut(c)) {
            Some(own) => (
                operation
                    .and_then(|o| of(&mut own.refused, o))
                    .unwrap_or(&mut own.refused_before),
                &mut own.lines,
            ),
            None => (&mut state.strangers_refused, &mut state.strangers),
        };
        *total = total.saturating_add(1);
        let left_out = lines.take(now);
        drop(guard);
        if let Some(left_out) = left_out {
            let caller = caller.and_then(|c| self.policy.callers.get(c));
            self.log.refused(&Refusal {
                caller: caller.map(|c| c.user),
                uid,
                operation,
                kind,
                reason,
                left_out,
            });
        }
    }

    /// Answer one connection until it ends.
    fn serve(&self, connection: &mut Connection) {
        while let Some((request, until)) = self.next_request(connection) {
            let done = self.answer(connection, request, until);
            connection.last = Instant::now();
            if done.is_err() {
                return;
            }
        }
    }

    /// The next request's header, and when all of it must be over. While it waits, keys that rest for
    /// too long are wiped, at their time. Nothing at the end of the connection.
    fn next_request(&self, connection: &mut Connection) -> Option<(Request, Instant)> {
        let idle = self.policy.limits.idle;
        let mut header = [0; REQUEST_LEN];
        let got = loop {
            let ends = connection
                .keys
                .iter()
                .map(|k| k.used)
                .chain([connection.last])
                .min()?
                + idle;
            let begun = connection.wire.begin(&mut header, ends);
            let now = Instant::now();
            connection.keys.retain(|k| now < k.used + idle);
            match begun {
                Ok(Begin::Got(n)) => break n,
                Ok(Begin::Quiet) if now < connection.last + idle => {}
                Ok(Begin::Quiet | Begin::Closed) | Err(_) => return None,
            }
        };
        let until = Instant::now() + self.policy.limits.request;
        let request = connection
            .wire
            .read(header.get_mut(got..).unwrap_or_default(), until)
            .and_then(|()| Request::parse(&header));
        if request.is_err() {
            // Late, closed or not a request. Where the next frame begins is not known any more.
            self.refuse(
                Some(connection.slot.caller),
                None,
                None,
                Refused(Reason::Malformed, None),
            );
        }
        Some((request.ok()?, until))
    }

    /// Answer one request. An error is the connection's end.
    fn answer(&self, connection: &mut Connection, request: Request, until: Instant) -> Result<()> {
        let mut left = request.label + request.body;
        let output = self.work(connection, &request, &mut left, until);
        // Whatever a refused request still holds is read and dropped, so that the next one begins where
        // the caller thinks.
        connection.wire.discard(left, until).inspect_err(|_| {
            let refused = Refused(Reason::Malformed, None);
            self.refuse(
                Some(connection.slot.caller),
                None,
                Some(request.operation),
                refused,
            );
        })?;
        let output = match output {
            Ok(output) => output,
            Err(refused) => {
                let status = refused.0.status();
                self.refuse(
                    Some(connection.slot.caller),
                    None,
                    Some(request.operation),
                    refused,
                );
                return reply(&mut connection.wire, status, &[], &[], until);
            }
        };
        if let Some(own) = self.state().callers.get_mut(connection.slot.caller)
            && let Some(done) = of(&mut own.done, request.operation)
        {
            *done = done.saturating_add(1);
        }
        let wire = &mut connection.wire;
        match output {
            Output::Nothing => reply(wire, Status::Done, &[], &[], until),
            Output::Bytes(bytes) => reply(wire, Status::Done, &bytes, &[], until),
            Output::Data(data) => reply(wire, Status::Done, data.expose(), &[], until),
            Output::Made(row, public) => reply(wire, Status::Done, &row, &public, until),
        }
    }

    /// Everything between a header and its answer. `left` is how much of the request was not read.
    fn work(
        &self,
        connection: &mut Connection,
        request: &Request,
        left: &mut usize,
        until: Instant,
    ) -> core::result::Result<Output, Refused> {
        let Connection {
            keys,
            wire,
            slot,
            next,
            ..
        } = connection;
        let caller = slot.caller;
        let mut read = Reading { wire, left, until };
        match request.operation {
            Operation::Hello => Ok(Output::Nothing),
            Operation::Unload => {
                let at = keys.iter().position(|k| k.handle == request.handle);
                keys.swap_remove(at.ok_or(Reason::Handle)?);
                Ok(Output::Nothing)
            }
            Operation::Load => {
                let context = read.bytes(request.label)?;
                let row = read.bytes(request.body)?;
                let (kind, row) = self.row(&row)?;
                let named = |reason| Refused(reason, Some(kind.name));
                let uses = |r: &&Rule| {
                    matches!(
                        r.operation,
                        Operation::Sign | Operation::Seal | Operation::Open
                    )
                };
                if !self
                    .rules(caller)
                    .any(|(_, r)| r.kind == kind.number && uses(&r))
                {
                    return Err(named(Reason::NoRule));
                }
                if keys.len() >= self.policy.limits.handles {
                    return Err(named(Reason::Handles));
                }
                let mut state = self.state();
                let own = state.callers.get_mut(caller).ok_or(Reason::Failed)?;
                let allowed = own.loads.take(Instant::now());
                drop(state);
                if !allowed {
                    return Err(named(Reason::Rate));
                }
                let key = keys::unwrap(
                    &self.policy,
                    &self.roots,
                    &self.memory,
                    kind,
                    &context,
                    &row,
                )
                .map_err(named)?;
                let handle = *next;
                *next = next.checked_add(1).ok_or(Reason::Handles)?;
                keys.push(Held {
                    handle,
                    kind,
                    key,
                    used: Instant::now(),
                });
                Ok(Output::Bytes(handle.to_be_bytes().to_vec()))
            }
            Operation::Make => {
                let kind = self.policy.kind(request.kind).ok_or(Reason::NoRule)?;
                let context = self.allow_context(caller, request, kind, &mut read)?;
                let (row, public) =
                    keys::make(&self.policy, &self.roots, &self.memory, kind, &context)
                        .map_err(|reason| Refused(reason, Some(kind.name)))?;
                Ok(Output::Made(row, public))
            }
            Operation::Rewrap => {
                // The row says its kind, so the rule is known only after both are read. Their bounds are
                // the protocol's.
                let context = read.bytes(request.label)?;
                let bytes = read.bytes(request.body)?;
                let (kind, row) = self.row(&bytes)?;
                let named = |reason| Refused(reason, Some(kind.name));
                let allowed = self.rule(caller, Operation::Rewrap, kind)?;
                allowed.length(context.len()).map_err(named)?;
                self.allow(&allowed, &context, &[]).map_err(named)?;
                let key = keys::unwrap(
                    &self.policy,
                    &self.roots,
                    &self.memory,
                    kind,
                    &context,
                    &row,
                )
                .map_err(named)?;
                let new = keys::wrap(&self.policy, &self.roots, kind, &context, &key);
                Ok(Output::Bytes(new.map_err(named)?))
            }
            Operation::Sign | Operation::Seal | Operation::Open => {
                let held = keys.iter_mut().find(|k| k.handle == request.handle);
                let held = held.ok_or(Reason::Handle)?;
                let named = |Refused(reason, _)| Refused(reason, Some(held.kind.name));
                let output = self.use_key(caller, request, held.kind, &held.key, &mut read);
                held.used = Instant::now();
                output.map_err(named)
            }
        }
    }

    /// Sign, seal or open with a key that the connection holds.
    fn use_key(
        &self,
        caller: usize,
        request: &Request,
        kind: &'static KeyKind,
        key: &SecretBuf,
        read: &mut Reading<'_>,
    ) -> core::result::Result<Output, Refused> {
        let allowed = self.rule(caller, request.operation, kind)?;
        let failed = |_| Refused::from(Reason::Failed);
        let key = keys::bytes(key)?;
        match (request.operation, kind.purpose) {
            (Operation::Sign, Purpose::Sign(context)) => {
                allowed.length(request.body)?;
                let message = read.bytes(request.body)?;
                self.allow(&allowed, &[], &message)?;
                let signature = MlDsa87SigningKey::from_seed(key).sign(&message, context);
                Ok(Output::Bytes(signature.map_err(failed)?))
            }
            (Operation::Seal, Purpose::Seal(purpose)) => {
                allowed.length(request.body)?;
                let label = read.bytes(request.label)?;
                let data = read.secret(request.body, &self.memory)?;
                self.allow(&allowed, &label, data.expose())?;
                let sealed = data::seal(key, purpose, &label, data.expose());
                Ok(Output::Bytes(sealed.map_err(failed)?))
            }
            (Operation::Open, Purpose::Seal(purpose)) => {
                let len = request.body.checked_sub(SEAL_OVERHEAD);
                let len = len.ok_or(Reason::Length)?;
                allowed.length(len)?;
                let label = read.bytes(request.label)?;
                let mut head = [0; SEAL_OVERHEAD];
                read.into(&mut head)?;
                let mut data = read.secret(len, &self.memory)?;
                self.allow(&allowed, &label, &[])?;
                data::open(key, purpose, &label, &head, data.expose_mut())
                    .map_err(|_| Reason::Data)?;
                Ok(Output::Data(data))
            }
            // The policy has no such rule (Policy::check).
            _ => Err(Reason::NoRule.into()),
        }
    }

    /// The row context of a `make`, once it is allowed.
    fn allow_context(
        &self,
        caller: usize,
        request: &Request,
        kind: &'static KeyKind,
        read: &mut Reading<'_>,
    ) -> core::result::Result<Vec<u8>, Refused> {
        let named = |reason| Refused(reason, Some(kind.name));
        let allowed = self.rule(caller, request.operation, kind)?;
        allowed.length(request.label).map_err(named)?;
        let context = read.bytes(request.label)?;
        self.allow(&allowed, &context, &[]).map_err(named)?;
        Ok(context)
    }

    /// A row's form, and its kind as it says. Whether that is true is known when it opens.
    fn row<'r>(
        &self,
        bytes: &'r [u8],
    ) -> core::result::Result<(&'static KeyKind, Row<'r>), Refused> {
        let row = Row::parse(bytes).map_err(|_| Reason::Row)?;
        let kind = self.policy.kind(row.kind).ok_or(Reason::NoRule)?;
        Ok((kind, row))
    }

    fn rules(&self, caller: usize) -> impl Iterator<Item = (usize, &'static Rule)> {
        let user = self.policy.callers.get(caller).map(|c| c.user);
        self.policy
            .rules
            .iter()
            .enumerate()
            .filter(move |(_, r)| Some(r.caller) == user)
    }

    fn rule(
        &self,
        caller: usize,
        operation: Operation,
        kind: &'static KeyKind,
    ) -> core::result::Result<Allowed, Refused> {
        self.rules(caller)
            .find(|(_, r)| r.operation == operation && r.kind == kind.number)
            .map(|(at, rule)| Allowed { at, rule })
            .ok_or(Refused(Reason::NoRule, Some(kind.name)))
    }

    /// The form, then the rate: what is refused for its form costs the caller nothing of its rate.
    fn allow(
        &self,
        allowed: &Allowed,
        label: &[u8],
        body: &[u8],
    ) -> core::result::Result<(), Reason> {
        if !(allowed.rule.form)(label, body) {
            return Err(Reason::Form);
        }
        let mut state = self.state();
        let bucket = state.rates.get_mut(allowed.at).ok_or(Reason::Failed)?;
        if bucket.take(Instant::now()) {
            Ok(())
        } else {
            Err(Reason::Rate)
        }
    }
}

/// A rule that applies, and its place in the policy.
struct Allowed {
    at: usize,
    rule: &'static Rule,
}

impl Allowed {
    fn length(&self, len: usize) -> core::result::Result<(), Reason> {
        if (1..=self.rule.max_len).contains(&len) {
            Ok(())
        } else {
            Err(Reason::Length)
        }
    }
}

/// The rest of a request, read only as it is allowed.
struct Reading<'a> {
    wire: &'a mut Wire,
    left: &'a mut usize,
    until: Instant,
}

impl Reading<'_> {
    fn into(&mut self, out: &mut [u8]) -> core::result::Result<(), Reason> {
        self.wire
            .read(out, self.until)
            .map_err(|_| Reason::Malformed)?;
        *self.left = self.left.saturating_sub(out.len());
        Ok(())
    }

    fn bytes(&mut self, len: usize) -> core::result::Result<Vec<u8>, Reason> {
        let mut out = vec![0; len];
        self.into(&mut out)?;
        Ok(out)
    }

    fn secret(
        &mut self,
        len: usize,
        memory: &SensitiveMemory,
    ) -> core::result::Result<SecretBuf, Reason> {
        let mut out = memory.alloc(len).map_err(|_| Reason::Failed)?;
        self.into(out.expose_mut())?;
        Ok(out)
    }
}

fn reply(
    wire: &mut Wire,
    status: Status,
    first: &[u8],
    second: &[u8],
    until: Instant,
) -> Result<()> {
    let header = Reply {
        status,
        first: first.len(),
        second: second.len(),
    };
    wire.write(&header.encode()?, until)?;
    wire.write(first, until)?;
    wire.write(second, until)
}

/// The count of one operation.
fn of(counts: &mut [u64; Operation::ALL.len()], operation: Operation) -> Option<&mut u64> {
    let at = Operation::ALL.iter().position(|o| *o == operation)?;
    counts.get_mut(at)
}

/// Says that a thread that accepts has ended, a panic included.
struct Ended(mpsc::Sender<()>);

impl Drop for Ended {
    fn drop(&mut self) {
        // Nobody listens any more if another ended first.
        let _sent = self.0.send(());
    }
}

/// One of a caller's connections. It is given back however the connection ends.
struct Slot {
    service: Arc<Service>,
    caller: usize,
}

impl Slot {
    /// A place for one more connection. If all are taken, it waits a moment for one ([`PLACE`]).
    fn take(service: &Arc<Service>, caller: usize) -> Option<Self> {
        let most = service.policy.callers.get(caller)?.connections;
        let full = |s: &mut State| s.callers.get(caller).is_some_and(|c| c.connections >= most);
        let (mut state, _) = service
            .freed
            .wait_timeout_while(service.state(), PLACE, full)
            .unwrap_or_else(PoisonError::into_inner);
        let own = state.callers.get_mut(caller)?;
        if own.connections >= most {
            return None;
        }
        own.connections += 1;
        drop(state);
        Some(Self {
            service: Arc::clone(service),
            caller,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(own) = self.service.state().callers.get_mut(self.caller) {
            own.connections = own.connections.saturating_sub(1);
        }
        self.service.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::{User, check_locked, check_mappings, check_users, check_whole_process, is_private};

    /// By numbers, as a test runs as one user and cannot make another's folder.
    #[test]
    fn a_folder_of_another_user_is_not_private() {
        assert!(is_private(981, 0o40710, 981) && is_private(0, 0o40710, 981));
        assert!(!is_private(982, 0o40710, 981) && !is_private(982, 0o40700, 981));
        assert!(!is_private(981, 0o40711, 981) && !is_private(0, 0o40730, 981));
    }

    /// By numbers too, for the same reason.
    #[test]
    fn two_callers_have_neither_one_user_nor_one_group() {
        let users = |numbers: &[(u32, u32)]| {
            let users: Vec<User> = numbers
                .iter()
                .map(|(uid, gid)| User {
                    uid: *uid,
                    gid: *gid,
                })
                .collect();
            check_users(&users, 981).is_ok()
        };
        assert!(users(&[(982, 982), (983, 983), (984, 984)]));
        assert!(!users(&[(982, 982), (982, 983)]), "one user");
        assert!(!users(&[(982, 990), (983, 990)]), "one group");
        assert!(!users(&[(982, 982), (981, 983)]), "the vault's own user");
    }

    /// GHSA-jhc5-pp3c-985g.
    #[test]
    fn a_limit_is_enough_from_the_need_on() {
        assert!(check_locked(4096, Some(4096)).is_ok() && check_locked(4096, None).is_ok());
        assert!(check_locked(4097, Some(4096)).is_err());
        assert!(check_mappings(70_000, Some("70000\n")).is_ok());
        assert!(check_mappings(70_001, Some("70000\n")).is_err());
        // The kernel's default where the host does not say.
        for unknown in [None, Some(""), Some("many")] {
            assert!(check_mappings(65_530, unknown).is_ok());
            assert!(check_mappings(65_531, unknown).is_err());
        }
        assert!(check_whole_process(None).is_ok());
    }
}
