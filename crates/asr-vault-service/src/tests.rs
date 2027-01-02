// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A product that was broken into, and has the socket for itself ("Before it is called
//! done"). Every test talks to a vault over a real socket.

use std::any::Any;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use asr_core::{Capability, ErrorKind};
use asr_crypto::key_wrap::WrapContext;
use asr_crypto::sign::{MlDsa87VerifyingKey, SignatureContext};
use asr_memory::{BufferKind, LockRequirement, MemoryConfig, SensitiveMemory};
use asr_vault_protocol::Vault;
use asr_vault_protocol::frame::{
    MAX_DATA, REPLY_LEN, REQUEST_LEN, Reply, Request, SEAL_OVERHEAD, Status,
};
use asr_vault_protocol::row::{HEADER_LEN, KEY_LEN, ROW_LEN, Row};
use asr_vault_protocol::user::User;

use crate::keys;
use crate::{
    Caller, KeyKind, Limits, MemoryNeed, Operation, Policy, Purpose, Rate, Reason, Refusal,
    RefusalLog, Root, Roots, Rule, Service,
};

const TOKEN: u16 = 1;
const NOTE: u16 = 2;
const BOX: u16 = 3;
const TOKEN_CONTEXT: &[u8] = b"example/token/v1";

/// The callers, by their place in the policy. Every test runs as one user, which is all of them unless
/// it says otherwise: a caller is told by its socket and its user.
const APP: usize = 0;
const HELPER: usize = 1;
const MOVER: usize = 2;

const OFTEN: Rate = Rate {
    burst: 10_000,
    every: Duration::from_millis(1),
};

const fn rule(caller: &'static str, operation: Operation, kind: u16, max_len: usize) -> Rule {
    Rule {
        caller,
        operation,
        kind,
        max_len,
        form: |_, _| true,
        rate: OFTEN,
    }
}

const RULES: [Rule; 10] = [
    Rule {
        form: |_, message| message.starts_with(b"token:"),
        ..rule("app", Operation::Sign, TOKEN, 1000)
    },
    Rule {
        form: |context, _| context.starts_with(b"tenant/"),
        ..rule("app", Operation::Make, TOKEN, 100)
    },
    rule("app", Operation::Make, BOX, 100),
    Rule {
        form: |label, data| !label.is_empty() && !data.contains(&0),
        ..rule("app", Operation::Seal, BOX, MAX_DATA)
    },
    Rule {
        form: |label, data| !label.is_empty() && data.is_empty(),
        ..rule("app", Operation::Open, BOX, MAX_DATA)
    },
    rule("helper", Operation::Sign, NOTE, 1000),
    rule("helper", Operation::Make, NOTE, 100),
    rule("helper", Operation::Make, TOKEN, 100),
    rule("mover", Operation::Rewrap, TOKEN, 100),
    rule("mover", Operation::Rewrap, BOX, 100),
];

/// A policy is a product's own, in its source, for as long as it runs. What a test makes for one is kept here:
/// LeakSanitizer reports what nothing refers to any more.
fn kept<T: Any + Sync>(value: T) -> &'static T {
    static KEPT: Mutex<Vec<&'static (dyn Any + Sync)>> = Mutex::new(Vec::new());
    let value: &'static T = Box::leak(Box::new(value));
    KEPT.lock().unwrap().push(value);
    value
}

fn policy() -> Policy {
    Policy {
        rows: WrapContext::new(b"example/vault-row/v1").unwrap(),
        kinds: kept(vec![
            KeyKind {
                number: TOKEN,
                name: "token",
                purpose: Purpose::Sign(SignatureContext::new(TOKEN_CONTEXT).unwrap()),
            },
            KeyKind {
                number: NOTE,
                name: "note",
                purpose: Purpose::Sign(SignatureContext::new(b"example/note/v1").unwrap()),
            },
            KeyKind {
                number: BOX,
                name: "box",
                purpose: Purpose::Seal(b"example/box/v1"),
            },
        ]),
        callers: kept(vec![
            Caller {
                user: "app",
                socket: "/run/vault-app/socket",
                connections: 4,
                loads: OFTEN,
            },
            Caller {
                user: "helper",
                socket: "/run/vault-helper/socket",
                connections: 4,
                loads: OFTEN,
            },
            Caller {
                user: "mover",
                socket: "/run/vault-mover/socket",
                connections: 1,
                loads: OFTEN,
            },
        ]),
        rules: &RULES,
        limits: Limits {
            handles: 4,
            request: Duration::from_secs(5),
            idle: Duration::from_secs(60),
        },
    }
}

/// The policy with one rule changed: the first for this operation and kind.
fn with_rule(operation: Operation, kind: u16, change: impl Fn(&mut Rule)) -> Policy {
    let mut rules = RULES.to_vec();
    let it = |r: &&mut Rule| r.operation == operation && r.kind == kind;
    change(rules.iter_mut().find(it).unwrap());
    Policy {
        rules: kept(rules),
        ..policy()
    }
}

#[derive(Default)]
struct Lines(Mutex<Vec<Refusal>>, Option<&'static Gate>);

impl RefusalLog for Lines {
    fn refused(&self, refusal: &Refusal) {
        self.0.lock().unwrap().push(*refusal);
        if let Some(gate) = self.1 {
            gate.pass();
        }
    }
}

impl Lines {
    fn reasons(&self) -> Vec<Reason> {
        self.0.lock().unwrap().iter().map(|r| r.reason).collect()
    }

    /// Wait for the vault to have written a line for `reason`: some come after the caller was told.
    fn wait_for(&self, reason: Reason) {
        let until = Instant::now() + Duration::from_secs(5);
        while !self.reasons().contains(&reason) {
            assert!(Instant::now() < until, "{:?}", self.reasons());
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn memory() -> SensitiveMemory {
    memory_for(&policy())
}

fn memory_for(policy: &Policy) -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: policy.memory().bytes,
        max_buffers: policy.memory().buffers,
        lock: LockRequirement::Required,
        buffers: BufferKind::SecretMemory,
    })
}

fn root(memory: &SensitiveMemory, number: u32) -> Root {
    Root::take(memory, number, &mut [number as u8; KEY_LEN]).unwrap()
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "asr-vault-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }

    /// A folder in it for the socket of each caller, and the policy that names them.
    fn sockets(&self, policy: Policy) -> Policy {
        let own = |c: &Caller| {
            let folder = self.0.join(c.user);
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700).create(&folder).unwrap();
            let socket = folder.join("socket").into_os_string();
            Caller {
                socket: kept(socket.into_string().unwrap()),
                ..*c
            }
        };
        Policy {
            callers: kept(policy.callers.iter().map(own).collect::<Vec<_>>()),
            ..policy
        }
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The name of this test's user, if `/etc/passwd` has one.
fn own_name() -> Option<String> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    let own = own_uid().to_string();
    let line = passwd
        .lines()
        .find(|l| l.split(':').nth(2) == Some(own.as_str()))?;
    line.split(':').next().map(String::from)
}

/// A running vault. This test's user is every caller.
struct Running {
    _folder: Folder,
    sockets: Vec<&'static str>,
    service: Arc<Service>,
    log: Arc<Lines>,
}

fn running(policy: Policy, present: u32, before: Option<u32>) -> Running {
    running_for(policy, present, before, [own_uid(); 3], Lines::default())
}

/// The users of a policy's callers, with the group that their folders here have.
fn users(folder: &Folder, uids: &[u32]) -> Vec<User> {
    let gid = folder.0.metadata().unwrap().gid();
    uids.iter().map(|uid| User { uid: *uid, gid }).collect()
}

fn running_for(
    policy: Policy,
    present: u32,
    before: Option<u32>,
    uids: [u32; 3],
    log: Lines,
) -> Running {
    let folder = Folder::new();
    let policy = folder.sockets(policy);
    let sockets: Vec<_> = policy.callers.iter().map(|c| c.socket).collect();
    let memory = memory_for(&policy);
    let roots = Roots::new(root(&memory, present), before.map(|n| root(&memory, n))).unwrap();
    let log = Arc::new(log);
    let users = users(&folder, &uids);
    let service = Service::with_users(policy, users, roots, memory, Arc::clone(&log) as _);
    let service = Arc::new(service.unwrap());
    let serving = Arc::clone(&service);
    let run = std::thread::spawn(move || serving.run().map(|never| match never {}));
    // The last thing it does to the last socket, before it serves, is to set its rights.
    let until = Instant::now() + Duration::from_secs(5);
    let ready = |m: std::fs::Metadata| m.mode() & 0o777 == 0o660;
    while !Path::new(sockets[MOVER]).metadata().is_ok_and(ready) {
        assert!(!run.is_finished() && Instant::now() < until);
        std::thread::sleep(Duration::from_millis(1));
    }
    Running {
        _folder: folder,
        sockets,
        service,
        log,
    }
}

impl Running {
    fn socket(&self) -> &'static Path {
        Path::new(self.sockets[APP])
    }

    fn connect(&self) -> Vault {
        self.connect_as(APP)
    }

    fn connect_as(&self, caller: usize) -> Vault {
        self.try_connect_as(caller, Duration::from_secs(10))
            .unwrap()
    }

    fn try_connect(&self) -> asr_core::Result<Vault> {
        self.try_connect_as(APP, Duration::from_secs(10))
    }

    fn try_connect_as(&self, caller: usize, timeout: Duration) -> asr_core::Result<Vault> {
        Vault::connect_to(Path::new(self.sockets[caller]), own_uid(), timeout)
    }

    /// One of the totals of what was refused.
    fn refused(&self, caller: Option<&str>, operation: Option<Operation>) -> u64 {
        let counts = self.service.counts();
        let mut of = counts
            .iter()
            .filter(|c| c.caller == caller && c.operation == operation);
        let (Some(one), None) = (of.next(), of.next()) else {
            panic!("not one total")
        };
        one.refused
    }

    /// The key in a row: what no caller may ever learn.
    fn key(&self, context: &[u8], row: &[u8]) -> Vec<u8> {
        let row = Row::parse(row).unwrap();
        let policy = policy();
        let kind = policy.kind(row.kind).unwrap();
        // The root of `root()`.
        let memory = memory();
        let roots = Roots::new(root(&memory, row.root), None).unwrap();
        let key = keys::unwrap(&policy, &roots, &memory, kind, context, &row).unwrap();
        key.expose().to_vec()
    }
}

/// A caller that writes its own frames, and keeps every byte that the vault gives it.
struct Hostile {
    stream: UnixStream,
    got: Vec<u8>,
}

impl Hostile {
    fn new(vault: &Running) -> Self {
        Self::at(vault.sockets[APP])
    }

    fn at(socket: &str) -> Self {
        let stream = UnixStream::connect(socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Self {
            stream,
            got: Vec::new(),
        }
    }

    fn read(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.stream.read_exact(&mut out).unwrap();
        self.got.extend(&out);
        out
    }

    fn ask(
        &mut self,
        operation: Operation,
        kind: u16,
        handle: u32,
        label: &[u8],
        body: &[u8],
    ) -> (Status, Vec<u8>, Vec<u8>) {
        let request = Request {
            operation,
            kind,
            handle,
            label: label.len(),
            body: body.len(),
        };
        self.stream.write_all(&request.encode().unwrap()).unwrap();
        self.stream.write_all(label).unwrap();
        self.stream.write_all(body).unwrap();
        let reply = Reply::parse(&self.read(REPLY_LEN).try_into().unwrap()).unwrap();
        (
            reply.status,
            self.read(reply.first),
            self.read(reply.second),
        )
    }
}

/// Whether any 8 bytes of `secret` are in `bytes`.
fn shows(bytes: &[u8], secret: &[u8]) -> bool {
    secret
        .windows(8)
        .any(|part| bytes.windows(8).any(|w| w == part))
}

fn kind<T: std::fmt::Debug>(result: asr_core::Result<T>) -> ErrorKind {
    result.unwrap_err().kind()
}

#[test]
fn a_caller_gets_results_and_the_keys_stay() {
    let vault = running(policy(), 7, None);
    let mut app = vault.connect();
    let made = app.make(TOKEN, b"tenant/1").unwrap();
    let key = app.load(b"tenant/1", &made.row).unwrap();
    let signature = app.sign(key, b"token: hello").unwrap();
    let public = MlDsa87VerifyingKey::from_bytes(&made.public_key).unwrap();
    let context = SignatureContext::new(TOKEN_CONTEXT).unwrap();
    public.verify(b"token: hello", context, &signature).unwrap();
    let other = SignatureContext::new(b"example/note/v1").unwrap();
    assert!(public.verify(b"token: hello", other, &signature).is_err());

    let made = app.make(BOX, b"tenant/1/box").unwrap();
    assert!(made.public_key.is_empty());
    let key = app.load(b"tenant/1/box", &made.row).unwrap();
    let data = vec![0x5a; MAX_DATA];
    let sealed = app.seal(key, b"row 1", &data).unwrap();
    assert_eq!(sealed.len(), MAX_DATA + SEAL_OVERHEAD);
    let mut out = vec![0; MAX_DATA];
    assert_eq!(
        app.open(key, b"row 1", &sealed, &mut out).unwrap(),
        MAX_DATA
    );
    assert_eq!(out, data);
    let wrong = app.open(key, b"row 2", &sealed, &mut out);
    assert_eq!(kind(wrong), ErrorKind::IntegrityFailure);
    assert!(out.iter().all(|b| *b == 0));

    app.unload(key).unwrap();
    assert_eq!(kind(app.unload(key)), ErrorKind::HandleInvalid);
    assert_eq!(kind(app.seal(key, b"l", b"d")), ErrorKind::HandleInvalid);
    let counts = vault.service.counts();
    let of = |operation| {
        let count = counts
            .iter()
            .find(|c| c.caller == Some("app") && c.operation == Some(operation));
        count.map(|c| (c.done, c.refused)).unwrap()
    };
    assert_eq!(of(Operation::Make), (2, 0));
    assert_eq!(of(Operation::Load), (2, 0));
    assert_eq!(of(Operation::Sign), (1, 0));
    assert_eq!(of(Operation::Seal), (1, 1));
    assert_eq!(of(Operation::Open), (1, 1));
    assert_eq!(of(Operation::Unload), (1, 1));
}

/// Everything that the socket gives to someone who has it for themself, looked through for the keys.
#[test]
fn no_byte_of_a_key_or_root_reaches_a_caller() {
    let vault = running(policy(), 7, Some(6));
    let mut app = Hostile::new(&vault);
    let (_, token, public) = app.ask(Operation::Make, TOKEN, 0, b"tenant/1", b"");
    let (_, sealing, _) = app.ask(Operation::Make, BOX, 0, b"box", b"");
    let mut mover = Hostile::at(vault.sockets[MOVER]);
    let (_, moved, _) = mover.ask(Operation::Rewrap, 0, 0, b"box", &sealing);
    assert_eq!(
        app.ask(Operation::Load, 0, 0, b"tenant/1", &token).0,
        Status::Done
    );
    assert_eq!(
        app.ask(Operation::Load, 0, 0, b"box", &moved).0,
        Status::Done
    );
    let (_, signature, _) = app.ask(Operation::Sign, 0, 1, b"", b"token:");
    let (_, sealed, _) = app.ask(Operation::Seal, 0, 2, b"l", b"data");
    assert_eq!(app.ask(Operation::Open, 0, 2, b"l", &sealed).1, b"data");
    // And whatever it says when it refuses.
    for operation in Operation::ALL {
        for handle in 0..4 {
            let request = [
                &b"ASRV\x01"[..],
                &[Operation::ALL.iter().position(|o| *o == operation).unwrap() as u8 + 1],
                &[0, 0],
                &u32::to_be_bytes(handle),
                &[0; 8],
            ]
            .concat();
            let mut one = Hostile::new(&vault);
            if one.stream.write_all(&request).is_ok() {
                one.stream.shutdown(std::net::Shutdown::Write).unwrap();
                let _closed = one.stream.read_to_end(&mut app.got);
            }
        }
    }
    app.got.extend(&mover.got);
    let got = &app.got;
    assert!(shows(got, &public) && shows(got, &signature), "it looks");
    for (context, row) in [
        (&b"tenant/1"[..], &token),
        (b"box", &sealing),
        (b"box", &moved),
    ] {
        assert!(!shows(got, &vault.key(context, row)));
    }
    assert!(!shows(got, &[7; KEY_LEN]) && !shows(got, &[6; KEY_LEN]));
    assert_eq!(vault.key(b"box", &sealing), vault.key(b"box", &moved));
}

#[test]
fn what_no_rule_allows_is_refused() {
    let vault = running(policy(), 7, None);
    let mut helper = vault.connect_as(HELPER);
    let note = helper.make(NOTE, b"n").unwrap().row;
    let token = helper.make(TOKEN, b"tenant/1").unwrap().row;
    let mut app = vault.connect();
    // Another caller's operations, though the vault holds the right root for the row.
    assert_eq!(kind(app.make(NOTE, b"n")), ErrorKind::PolicyViolation);
    assert_eq!(kind(app.load(b"n", &note)), ErrorKind::PolicyViolation);
    assert_eq!(kind(app.rewrap(b"n", &note)), ErrorKind::PolicyViolation);
    // A kind that is not there.
    assert_eq!(kind(app.make(9, b"n")), ErrorKind::PolicyViolation);
    // `helper` may make a token key, and not use one: that is not a reason to load it.
    let refused = helper.load(b"tenant/1", &token);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    // Whoever moves rows uses none, and whoever uses keys moves none.
    let mut mover = vault.connect_as(MOVER);
    let refused = mover.load(b"tenant/1", &token);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    let refused = app.rewrap(b"tenant/1", &token);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    assert_eq!(vault.log.reasons(), [Reason::NoRule; 7]);
    // The wrong thing to do with a key.
    let key = app.load(b"tenant/1", &token).unwrap();
    assert_eq!(kind(app.seal(key, b"l", b"d")), ErrorKind::PolicyViolation);
    let refused = app.open(key, b"l", &[1; 100], &mut [0; 100]);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    // It still works, for what is allowed.
    app.sign(key, b"token: 1").unwrap();
}

#[test]
fn a_wrong_form_and_a_length_above_the_rule_are_refused() {
    let vault = running(policy(), 7, None);
    let mut app = vault.connect();
    assert_eq!(
        kind(app.make(TOKEN, b"elsewhere")),
        ErrorKind::PolicyViolation
    );
    let long = [&b"tenant/"[..], &[b'x'; 94]].concat();
    assert_eq!(kind(app.make(TOKEN, &long)), ErrorKind::PolicyViolation);
    let row = app.make(TOKEN, &long[..100]).unwrap().row;
    let key = app.load(&long[..100], &row).unwrap();
    let mut message = [&b"token:"[..], &[b'x'; 995]].concat();
    assert_eq!(message.len(), 1001);
    assert_eq!(kind(app.sign(key, &message)), ErrorKind::PolicyViolation);
    message.pop();
    app.sign(key, &message).unwrap();
    assert_eq!(kind(app.sign(key, b"note: 1")), ErrorKind::PolicyViolation);
    assert_eq!(kind(app.sign(key, b"")), ErrorKind::PolicyViolation);
    // The protocol's own bound is refused here, before anything is sent.
    let refused = app.sign(key, &vec![0; MAX_DATA + 1]);
    assert_eq!(kind(refused), ErrorKind::ResourceLimit);
    let row = app.make(BOX, b"b").unwrap().row;
    let key = app.load(b"b", &row).unwrap();
    assert_eq!(kind(app.seal(key, b"l", b"\0")), ErrorKind::PolicyViolation);
    assert_eq!(kind(app.seal(key, b"", b"d")), ErrorKind::PolicyViolation);
    let sealed = app.seal(key, b"l", b"d").unwrap();
    let refused = app.open(key, b"", &sealed, &mut [0; 1]);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    let short = app.open(key, b"l", &sealed[..SEAL_OVERHEAD], &mut [0; 1]);
    assert_eq!(kind(short), ErrorKind::PolicyViolation);
    assert_eq!(
        vault.log.reasons(),
        [
            Reason::Form,
            Reason::Length,
            Reason::Length,
            Reason::Form,
            Reason::Length,
            Reason::Form,
            Reason::Form,
            Reason::Form,
            Reason::Length
        ]
    );
}

/// The rows here would all open: only the rule stands in the way.
#[test]
fn a_rewrap_has_a_length_a_form_and_a_rate() {
    let vault = running(
        with_rule(Operation::Rewrap, BOX, |r| {
            r.max_len = 20;
            r.form = |context, rest| context.starts_with(b"tenant/") && rest.is_empty();
            r.rate = Rate {
                burst: 2,
                every: Duration::from_secs(3600),
            };
        }),
        7,
        None,
    );
    let mut app = vault.connect();
    let long = [&b"tenant/"[..], &[b'x'; 14]].concat();
    let mut make = |context: &[u8]| app.make(BOX, context).unwrap().row;
    let (fits, too_long, elsewhere) = (make(&long[..20]), make(&long), make(b"elsewhere"));
    let mut mover = vault.connect_as(MOVER);
    for _ in 0..2 {
        // What is refused for its length or form costs nothing of the rate.
        let refused = mover.rewrap(&long, &too_long);
        assert_eq!(kind(refused), ErrorKind::PolicyViolation);
        let refused = mover.rewrap(b"elsewhere", &elsewhere);
        assert_eq!(kind(refused), ErrorKind::PolicyViolation);
        mover.rewrap(&long[..20], &fits).unwrap();
    }
    let refused = mover.rewrap(&long[..20], &fits);
    assert_eq!(kind(refused), ErrorKind::ResourceLimit);
    let (length, form) = (Reason::Length, Reason::Form);
    assert_eq!(
        vault.log.reasons(),
        [length, form, length, form, Reason::Rate]
    );
}

#[test]
fn a_rate_holds_over_every_connection_and_key() {
    let slow = Rate {
        burst: 3,
        every: Duration::from_secs(3600),
    };
    let vault = running(
        with_rule(Operation::Sign, TOKEN, |r| r.rate = slow),
        7,
        None,
    );
    let mut signed = 0;
    for tenant in [&b"tenant/1"[..], b"tenant/2", b"tenant/3"] {
        let mut app = vault.connect();
        let row = app.make(TOKEN, tenant).unwrap().row;
        let key = app.load(tenant, &row).unwrap();
        // A message that is refused for its form costs nothing.
        assert_eq!(kind(app.sign(key, b"no")), ErrorKind::PolicyViolation);
        for _ in 0..2 {
            match app.sign(key, b"token:") {
                Ok(_) => signed += 1,
                Err(error) => assert_eq!(error.kind(), ErrorKind::ResourceLimit),
            }
        }
    }
    assert_eq!(signed, 3);
    let rate = |r: &&Reason| **r == Reason::Rate;
    assert_eq!(vault.log.reasons().iter().filter(rate).count(), 3);

    let mut loads = policy();
    loads.callers = kept(vec![
        Caller {
            loads: slow,
            ..loads.callers[0]
        },
        loads.callers[1],
        loads.callers[2],
    ]);
    let vault = running(loads, 7, None);
    let mut app = vault.connect();
    let row = app.make(BOX, b"b").unwrap().row;
    for _ in 0..3 {
        let key = app.load(b"b", &row).unwrap();
        app.unload(key).unwrap();
    }
    assert_eq!(kind(app.load(b"b", &row)), ErrorKind::ResourceLimit);
}

fn rows(file: &str) -> Vec<Vec<u8>> {
    file.lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let byte = |i| u8::from_str_radix(&l[i..i + 2], 16).unwrap();
            (0..l.len()).step_by(2).map(byte).collect()
        })
        .collect()
}

/// Version 1 had the same layout under the earlier name in ASR's labels.
#[test]
fn a_row_of_version_1_is_refused_on_purpose() {
    let mut old = rows(include_str!("vectors/row_v1.txt")).swap_remove(0);
    assert_eq!((old.len(), old[4]), (ROW_LEN, 1));
    assert_eq!(kind(Row::parse(&old)), ErrorKind::UnsupportedFormat);
    // Called version 2, the row and the wrapped key in it, it still does not open.
    old[4] = 2;
    old[ROW_LEN - KEY_LEN - 57 + 4] = 2;
    let (policy, memory) = (policy(), memory());
    let roots = Roots::new(root(&memory, 7), None).unwrap();
    let boxes = policy.kind(BOX).unwrap();
    let row = Row::parse(&old).unwrap();
    let opened = keys::unwrap(&policy, &roots, &memory, boxes, b"tenant/1", &row);
    assert!(matches!(opened, Err(Reason::Row)));
}

/// The bytes of a row of version 2, made once without ASR (`vectors/row_v2.py`: Python's own hashes
/// for HKDF, OpenSSL for the cipher) from the text of `row`, `keys::bound` and `asr_crypto::key_wrap`.
/// A change of the format is a new version, never an edit here: products have such rows stored.
#[test]
fn a_row_of_version_2_still_opens() {
    let lines = rows(include_str!("vectors/row_v2.txt"));
    let [row, other_label] = &lines[..] else {
        panic!("two rows")
    };
    assert_eq!(row.len(), ROW_LEN);
    let policy = policy();
    let memory = memory();
    let roots = Roots::new(root(&memory, 7), None).unwrap();
    let open = |policy: &Policy, kind: &KeyKind, context: &[u8], row: &[u8]| {
        let row = Row::parse(row).unwrap();
        keys::unwrap(policy, &roots, &memory, kind, context, &row).map(|k| k.expose().to_vec())
    };
    let kind = policy.kind(BOX).unwrap();
    let key: Vec<u8> = (0..KEY_LEN as u8).collect();
    assert_eq!(open(&policy, kind, b"tenant/1", row), Ok(key));
    // The same row, but bound under the label `vault-row/v2`.
    assert_eq!(
        open(&policy, kind, b"tenant/1", other_label),
        Err(Reason::Row)
    );
    let renamed = KeyKind {
        name: "boy",
        ..*kind
    };
    assert_eq!(open(&policy, &renamed, b"tenant/1", row), Err(Reason::Row));
    assert_eq!(open(&policy, kind, b"tenant/2", row), Err(Reason::Row));
    let other = Policy {
        rows: WrapContext::new(b"example/vault-row/v2").unwrap(),
        ..policy
    };
    assert_eq!(open(&other, kind, b"tenant/1", row), Err(Reason::Row));
}

#[test]
fn a_row_opens_only_as_it_was_made() {
    let vault = running(policy(), 7, None);
    let mut app = vault.connect();
    let row = app.make(BOX, b"tenant/1").unwrap().row;
    assert_eq!(row.len(), ROW_LEN);
    let other = app.load(b"tenant/2", &row);
    assert_eq!(kind(other), ErrorKind::IntegrityFailure);
    for at in 0..ROW_LEN {
        let mut changed = row.clone();
        changed[at] ^= 1;
        let error = kind(app.load(b"tenant/1", &changed));
        // Byte 6 is the kind: 3 becomes 2, for which this caller has no rule.
        let expected = if at == 5 || at == 6 {
            ErrorKind::PolicyViolation
        } else {
            ErrorKind::IntegrityFailure
        };
        assert_eq!(error, expected, "{at}");
    }
    // A sealing key does not become a signing key.
    let mut token = row.clone();
    token[6] = TOKEN as u8;
    assert_eq!(
        kind(app.load(b"tenant/1", &token)),
        ErrorKind::IntegrityFailure
    );
    app.load(b"tenant/1", &row).unwrap();
}

#[test]
fn a_handle_is_for_one_connection_and_ends_when_it_rests() {
    let mut policy = policy();
    policy.limits.idle = Duration::from_millis(400);
    let vault = running(policy, 7, None);
    let mut app = vault.connect();
    let row = app.make(BOX, b"b").unwrap().row;
    let key = app.load(b"b", &row).unwrap();
    let mut other = vault.connect();
    assert_eq!(kind(other.seal(key, b"l", b"d")), ErrorKind::HandleInvalid);
    drop(other);
    let resting = app.load(b"b", &row).unwrap();
    let held = || vault.service.in_use().0;
    assert_eq!(held(), 3, "the root and two keys");
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(100));
        app.seal(key, b"l", b"d").unwrap();
    }
    // The one that was not used is wiped, though the connection is busy.
    assert_eq!(held(), 2);
    assert_eq!(
        kind(app.seal(resting, b"l", b"d")),
        ErrorKind::HandleInvalid
    );
    // Nobody asks: the vault wipes the rest by itself, and closes.
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(held(), 1);
    assert_eq!(kind(app.seal(key, b"l", b"d")), ErrorKind::Platform);
    assert_eq!(kind(app.seal(key, b"l", b"d")), ErrorKind::InvalidState);
}

#[test]
fn a_connection_holds_only_so_many_keys_and_gives_them_all_back() {
    let vault = running(policy(), 7, None);
    let mut app = vault.connect();
    let row = app.make(BOX, b"b").unwrap().row;
    let mut keys: Vec<_> = (0..4).map(|_| app.load(b"b", &row).unwrap()).collect();
    assert_eq!(kind(app.load(b"b", &row)), ErrorKind::ResourceLimit);
    app.unload(keys.remove(1)).unwrap();
    let again = app.load(b"b", &row).unwrap();
    assert!(!keys.contains(&again), "a number is not used twice");
    drop(app);
    let until = Instant::now() + Duration::from_secs(5);
    while vault.service.in_use().0 > 1 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn one_each(callers: &[Caller]) -> &'static [Caller] {
    let one = |c: &Caller| Caller {
        connections: 1,
        ..*c
    };
    kept(callers.iter().map(one).collect::<Vec<_>>())
}

/// Otherwise a caller that connects again quickly holds more than its share of `Policy::memory`.
#[test]
fn a_connection_gives_its_place_back_only_after_its_keys() {
    let mut policy = policy();
    policy.limits.handles = 100;
    // One connection each, or all of them would ask for more than the usual memory-lock limit.
    policy.callers = one_each(policy.callers);
    let vault = running(policy, 7, None);
    let row = vault.connect().make(BOX, b"b").unwrap().row;
    for _ in 0..20 {
        let mut app = vault.connect();
        for _ in 0..100 {
            app.load(b"b", &row).unwrap();
        }
        drop(app);
        // The connections are read before the buffers, so no place is taken at the moment that counts.
        let until = Instant::now() + Duration::from_secs(5);
        let held = loop {
            assert!(Instant::now() < until);
            if let (held, 0) = vault.service.in_use() {
                break held;
            }
        };
        assert_eq!(held, 1, "the root alone");
    }
}

/// Otherwise a caller that sees its connection closed, and comes again at once, is one too many: the
/// socket closes a moment before the place is free.
#[test]
fn a_caller_that_sees_its_connection_close_may_come_again() {
    let mut policy = policy();
    policy.callers = one_each(policy.callers);
    let vault = running(policy, 7, None);
    for _ in 0..500 {
        let mut one = Hostile::new(&vault);
        one.stream.write_all(&[0; REQUEST_LEN]).unwrap();
        assert_eq!(one.stream.read(&mut [0; 1]).unwrap_or(0), 0);
        // The caller's own end is still open, so only the vault's can have ended it.
        vault.connect();
        let until = Instant::now() + Duration::from_secs(5);
        while vault.service.in_use().1 != 0 {
            assert!(Instant::now() < until);
        }
    }
    assert!(!vault.log.reasons().contains(&Reason::Connections));
}

/// First and later roots: rows move one by one, and a run that stops anywhere loses no key.
#[test]
fn rows_move_to_a_new_root_and_a_stop_half_way_loses_nothing() {
    let contexts: Vec<String> = (0..6).map(|n| format!("tenant/{n}")).collect();
    let first = running(policy(), 1, None);
    let mut rows: Vec<Vec<u8>> = {
        let mut app = first.connect();
        let make = |c: &String| app.make(BOX, c.as_bytes()).unwrap().row;
        contexts.iter().map(make).collect()
    };
    let keys: Vec<Vec<u8>> = contexts
        .iter()
        .zip(&rows)
        .map(|(c, r)| first.key(c.as_bytes(), r))
        .collect();
    let opens = |vault: &Running, rows: &[Vec<u8>]| {
        let mut app = vault.connect();
        for (n, (context, row)) in contexts.iter().zip(rows).enumerate() {
            let key = app.load(context.as_bytes(), row).unwrap();
            app.unload(key).unwrap();
            assert_eq!(vault.key(context.as_bytes(), row), keys[n]);
        }
    };
    let names_old = |rows: &[Vec<u8>]| {
        let old = |r: &&Vec<u8>| Row::parse(r).unwrap().root == 1;
        rows.iter().filter(old).count()
    };
    // The vault starts again with a new root and the old one, and stops after each row in turn.
    for moved in 0..rows.len() {
        let vault = running(policy(), 2, Some(1));
        opens(&vault, &rows);
        assert_eq!(names_old(&rows), rows.len() - moved);
        let context = contexts[moved].as_bytes();
        // The new row is made and the product stops before it stores it: the old one still opens.
        let mut mover = vault.connect_as(MOVER);
        mover.rewrap(context, &rows[moved]).unwrap();
        opens(&vault, &rows);
        rows[moved] = mover.rewrap(context, &rows[moved]).unwrap();
    }
    assert_eq!(names_old(&rows), 0);
    // Without the old root: every row opens, and one that was left behind would not.
    let last = running(policy(), 2, None);
    opens(&last, &rows);
    let old = first.connect().make(BOX, b"late").unwrap().row;
    let refused = last.connect().load(b"late", &old);
    assert_eq!(kind(refused), ErrorKind::IntegrityFailure);
    assert_eq!(last.log.reasons(), [Reason::Root]);
}

/// A key that was retired ends with the old root, also if the product kept its row and asks for
/// it while the vault has both roots: moving rows is not the product's to ask for.
#[test]
fn a_retired_key_does_not_move_to_a_new_root_at_the_products_request() {
    let first = running(policy(), 1, None);
    let mut app = first.connect();
    let retired = app.make(BOX, b"tenant/1/v1").unwrap().row;
    let stays = app.make(BOX, b"tenant/1/v2").unwrap().row;
    let both = running(policy(), 2, Some(1));
    let refused = both.connect().rewrap(b"tenant/1/v1", &retired);
    assert_eq!(kind(refused), ErrorKind::PolicyViolation);
    assert_eq!(both.log.reasons(), [Reason::NoRule]);
    // The tool moves what is on its list.
    let moved = both
        .connect_as(MOVER)
        .rewrap(b"tenant/1/v2", &stays)
        .unwrap();
    let last = running(policy(), 2, None);
    let mut app = last.connect();
    app.load(b"tenant/1/v2", &moved).unwrap();
    let refused = app.load(b"tenant/1/v1", &retired);
    assert_eq!(kind(refused), ErrorKind::IntegrityFailure);
}

#[test]
fn a_slow_caller_does_not_hold_up_another() {
    let mut policy = policy();
    policy.limits.request = Duration::from_millis(500);
    let vault = running(policy, 7, None);
    let mut app = vault.connect();
    let row = app.make(TOKEN, b"tenant/1").unwrap().row;
    let key = app.load(b"tenant/1", &row).unwrap();
    // One stops half way through a header, one half way through a message, and one sends a byte at a
    // time for longer than a request may take.
    let request = Request {
        operation: Operation::Load,
        kind: 0,
        handle: 0,
        label: 1000,
        body: ROW_LEN,
    };
    let bytes = request.encode().unwrap();
    let mut half = Hostile::new(&vault);
    half.stream.write_all(&bytes[..7]).unwrap();
    let mut most = Hostile::new(&vault);
    most.stream.write_all(&bytes).unwrap();
    most.stream.write_all(&[0; 300]).unwrap();
    let mut slow = Hostile::new(&vault);
    let dripping = std::thread::spawn(move || {
        let started = Instant::now();
        let message = [&bytes[..], &[0; 1000]].concat();
        for byte in message {
            if slow.stream.write_all(&[byte]).is_err() {
                return started.elapsed();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        started.elapsed()
    });
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(300) {
        let one = Instant::now();
        app.sign(key, b"token:").unwrap();
        assert!(one.elapsed() < Duration::from_millis(250));
    }
    // Each is cut off, though it kept the connection busy.
    let cut = dripping.join().unwrap();
    assert!(cut < Duration::from_secs(2), "{cut:?}");
    assert_eq!(half.stream.read(&mut [0; 1]).unwrap_or(0), 0);
    assert_eq!(most.stream.read(&mut [0; 1]).unwrap_or(0), 0);
    app.sign(key, b"token:").unwrap();
    assert_eq!(vault.log.reasons(), [Reason::Malformed; 3]);
}

/// What a log waits for: it stands for whatever keeps a thread of the vault from going on.
#[derive(Default)]
struct Gate {
    shut: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    fn pass(&self) {
        let shut = self.shut.lock().unwrap();
        drop(self.opened.wait_while(shut, |shut| *shut).unwrap());
    }

    fn set(&self, shut: bool) {
        *self.shut.lock().unwrap() = shut;
        self.opened.notify_all();
    }
}

/// Whatever keeps the vault busy with refusing one caller, another is served: each has a thread
/// that accepts for it alone.
#[test]
fn a_refusal_that_takes_long_holds_up_no_other_caller() {
    let gate = kept(Gate::default());
    let log = Lines(Mutex::default(), Some(gate));
    let vault = running_for(policy(), 7, None, [own_uid(); 3], log);
    let _held: Vec<_> = (0..4).map(|_| vault.connect()).collect();
    gate.set(true);
    let mut one_more = Hostile::new(&vault);
    vault.log.wait_for(Reason::Connections);
    // The thread that refused it stands still now, and the caller waits by itself.
    let mut helper = vault
        .try_connect_as(HELPER, Duration::from_secs(5))
        .expect("another caller is served");
    helper.make(NOTE, b"n").unwrap();
    one_more.stream.set_nonblocking(true).unwrap();
    let still = one_more.stream.read(&mut [0; 1]).map_err(|e| e.kind());
    assert_eq!(still, Err(std::io::ErrorKind::WouldBlock));
    gate.set(false);
    one_more.stream.set_nonblocking(false).unwrap();
    assert_eq!(one_more.stream.read(&mut [0; 1]).unwrap_or(0), 0);
}

/// A place is taken until the socket is closed: here none can be given back, and the socket
/// closes all the same. In the other order a connection whose close takes long is counted no more, and
/// its caller gets more threads than the policy says.
#[test]
fn a_place_is_given_back_only_after_the_socket_is_closed() {
    let vault = running(policy(), 7, None);
    let mut one = Hostile::new(&vault);
    let hello = Request {
        operation: Operation::Hello,
        kind: 0,
        handle: 0,
        label: 0,
        body: 0,
    };
    one.stream.write_all(&hello.encode().unwrap()).unwrap();
    one.read(REPLY_LEN);
    let held = vault.service.hold_places();
    one.stream.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(one.stream.read(&mut [0; 1]).expect("it was closed"), 0);
    drop(held);
}

/// A caller that comes to another's socket is refused there, though it is a caller, and the line
/// names it.
#[test]
fn a_caller_is_a_stranger_at_the_socket_of_another() {
    let uids = [own_uid(), own_uid() + 1, own_uid() + 2];
    let vault = running_for(policy(), 7, None, uids, Lines::default());
    let refused = vault.try_connect_as(HELPER, Duration::from_secs(5));
    assert_eq!(kind(refused), ErrorKind::Platform);
    vault.connect();
    let line = *vault.log.0.lock().unwrap().last().unwrap();
    assert_eq!(line.reason, Reason::Stranger);
    assert_eq!((line.caller, line.uid), (Some("app"), Some(own_uid())));
}

/// An open file that comes with a request ends the connection, and its keys at once.
#[test]
fn an_open_file_with_a_request_ends_the_connection_and_its_keys() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    use std::os::fd::AsFd;
    let vault = running(policy(), 7, None);
    let mut app = Hostile::new(&vault);
    let (_, row, _) = app.ask(Operation::Make, BOX, 0, b"b", b"");
    app.ask(Operation::Load, 0, 0, b"b", &row);
    assert_eq!(vault.service.in_use().0, 2, "the root and a key");
    let file = std::fs::File::open("/dev/null").unwrap();
    let files = [file.as_fd()];
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(&files)));
    // A good request, so that nothing else is wrong with it.
    let hello = Request {
        operation: Operation::Hello,
        kind: 0,
        handle: 0,
        label: 0,
        body: 0,
    };
    let hello = hello.encode().unwrap();
    let bytes = [std::io::IoSlice::new(&hello)];
    sendmsg(&app.stream, &bytes, &mut control, SendFlags::empty()).unwrap();
    assert_eq!(app.stream.read(&mut [0; 1]).unwrap_or(0), 0);
    assert_eq!(vault.service.in_use().0, 1, "the root alone");
}

/// Someone who does not read its replies fills its own socket, and is cut off.
#[test]
fn a_caller_that_does_not_read_is_cut_off() {
    let mut policy = policy();
    policy.limits.request = Duration::from_millis(300);
    let vault = running(policy, 7, None);
    let mut app = Hostile::new(&vault);
    let (_, row, _) = app.ask(Operation::Make, BOX, 0, b"b", b"");
    app.ask(Operation::Load, 0, 0, b"b", &row);
    let request = Request {
        operation: Operation::Seal,
        kind: 0,
        handle: 1,
        label: 1,
        body: MAX_DATA,
    };
    app.stream.write_all(&request.encode().unwrap()).unwrap();
    app.stream.write_all(&vec![1; 1 + MAX_DATA]).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while vault.service.in_use().1 > 0 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_caller_has_only_so_many_connections() {
    let vault = running(policy(), 7, None);
    let held: Vec<_> = (0..4).map(|_| vault.connect()).collect();
    assert_eq!(kind(vault.try_connect()), ErrorKind::Platform);
    assert_eq!(vault.log.reasons(), [Reason::Connections]);
    assert_eq!(vault.refused(Some("app"), None), 1);
    drop(held);
    let until = Instant::now() + Duration::from_secs(5);
    while vault.try_connect().is_err() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_stranger_is_closed_out_before_a_byte_is_read() {
    let others = [own_uid() + 1, own_uid() + 2, own_uid() + 3];
    let vault = running_for(policy(), 7, None, others, Lines::default());
    assert_eq!(kind(vault.try_connect()), ErrorKind::Platform);
    let line = vault.log.0.lock().unwrap()[0];
    assert_eq!((line.caller, line.uid), (None, Some(own_uid())));
    assert_eq!(line.reason, Reason::Stranger);
    // Many have few lines, and all are in the total for strangers, which no caller's count has.
    for _ in 0..99 {
        assert!(vault.try_connect().is_err());
    }
    let until = Instant::now() + Duration::from_secs(5);
    while vault.refused(None, None) < 100 {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(vault.log.reasons().len() < 100);
    let counts = vault.service.counts();
    assert_eq!(counts.iter().map(|c| c.refused).sum::<u64>(), 100);
    assert_eq!(
        counts.last().unwrap().to_string(),
        "vault count: caller=- operation=- done=0 refused=100"
    );
}

/// The caller's side of the same check: nothing goes to a process of another user.
#[test]
fn a_vault_of_another_user_gets_nothing() {
    let vault = running(policy(), 7, None);
    let wrong = Vault::connect_to(vault.socket(), own_uid() + 1, Duration::from_secs(5));
    assert_eq!(kind(wrong), ErrorKind::PolicyViolation);
    let counts = vault.service.counts();
    assert!(counts.iter().all(|c| c.done == 0 && c.refused == 0));
}

#[test]
fn what_is_not_a_request_ends_the_connection() {
    let vault = running(policy(), 7, None);
    let good = Request {
        operation: Operation::Hello,
        kind: 0,
        handle: 0,
        label: 0,
        body: 0,
    }
    .encode()
    .unwrap();
    for (at, value) in [
        (0, 0),
        (4, 2),
        (5, 99),
        (7, 1),
        (11, 1),
        (15, 1),
        (16, 0xff),
    ] {
        let mut bytes = good;
        bytes[at] = value;
        let mut one = Hostile::new(&vault);
        one.stream.write_all(&bytes).unwrap();
        one.stream.write_all(&good).unwrap_or_default();
        assert_eq!(one.stream.read(&mut [0; 1]).unwrap_or(0), 0, "{at}");
    }
    vault.log.wait_for(Reason::Malformed);
    assert_eq!(vault.log.reasons(), [Reason::Malformed; 7]);
    assert_eq!(vault.refused(Some("app"), None), 7);
}

/// A caller cannot fill the log, and what it did not get a line for is counted.
#[test]
fn a_flood_of_refusals_has_few_lines_and_a_true_count() {
    let vault = running(policy(), 7, None);
    let mut app = vault.connect();
    let started = Instant::now();
    for _ in 0..500 {
        assert_eq!(
            kind(app.make(NOTE, b"secret words")),
            ErrorKind::PolicyViolation
        );
    }
    let seconds = started.elapsed().as_secs() as usize;
    let lines = vault.log.reasons().len();
    assert!((20..=21 + seconds).contains(&lines), "{lines}");
    std::thread::sleep(Duration::from_millis(1100));
    assert!(app.make(NOTE, b"secret words").is_err());
    let log = vault.log.0.lock().unwrap();
    let left_out: u64 = log.iter().map(|l| l.left_out).sum();
    assert_eq!(log.len() as u64 + left_out, 501);
    let line = log.last().unwrap().to_string();
    let expected =
        "vault refused: caller=app operation=make kind=note reason=\"no rule allows it\"";
    assert!(line.starts_with(expected), "{line}");
    assert!(log.iter().all(|l| !l.to_string().contains("secret words")));
    let counts = vault.service.counts();
    let make = counts
        .iter()
        .find(|c| c.operation == Some(Operation::Make))
        .unwrap();
    assert_eq!(
        make.to_string(),
        "vault count: caller=app operation=make done=0 refused=501"
    );
}

#[test]
fn only_secret_memory_and_real_users_will_do() {
    let heap = SensitiveMemory::new(MemoryConfig::strict(1 << 16, 8));
    let log: Arc<dyn RefusalLog> = Arc::new(Lines::default());
    let roots = |memory: &SensitiveMemory| Roots::new(root(memory, 1), None).unwrap();
    let folder = Folder::new();
    let users = |uids: &[u32]| users(&folder, uids);
    let refused = Service::with_users(
        policy(),
        users(&[1, 2, 3]),
        roots(&heap),
        heap.clone(),
        Arc::clone(&log),
    );
    let error = refused.unwrap_err();
    assert_eq!(error.capability(), Some(Capability::SecretMemory));
    // Less memory than its callers could take from each other.
    let MemoryNeed {
        bytes,
        buffers,
        locked,
        mappings,
    } = policy().memory();
    assert_eq!(bytes, 64 + 4 * (4 * 32 + MAX_DATA) + 5 * (4 * 32 + 32));
    assert_eq!(buffers, 2 + 9 * 5);
    let page = asr_memory::secret_buffer_locks(1) / 3;
    assert_eq!(
        locked,
        (2 + 4 * 4 + 5 * 5) * 3 * page + 4 * (MAX_DATA + 2 * page)
    );
    // Nine connections, three sockets, the program.
    assert_eq!(mappings, 3 * buffers + (9 + 3) * 8 + 1024);
    for (bytes, buffers) in [(bytes - 1, buffers), (bytes, buffers - 1)] {
        let small = SensitiveMemory::new(MemoryConfig {
            max_sensitive_bytes: bytes,
            max_buffers: buffers,
            ..memory().config()
        });
        let refused = Service::with_users(
            policy(),
            users(&[1, 2, 3]),
            roots(&small),
            small.clone(),
            Arc::clone(&log),
        );
        assert_eq!(kind(refused), ErrorKind::ResourceLimit);
    }
    // By name: nobody, root, and the vault's own user.
    let memory = memory();
    let own = own_name().unwrap_or_else(|| "no-such-user".into());
    for user in ["no-such-user", "root", &own] {
        let callers = vec![Caller {
            user: kept(String::from(user)),
            socket: "/run/vault/socket",
            connections: 1,
            loads: OFTEN,
        }];
        let policy = Policy {
            callers: kept(callers),
            rules: &[],
            ..policy()
        };
        let made = Service::new(policy, roots(&memory), memory.clone(), Arc::clone(&log));
        assert_eq!(kind(made), ErrorKind::InvalidArgument, "{user}");
    }
}

/// Set in the child process of the next two tests.
const LIMIT_CHILD: &str = "ASR_VAULT_LIMIT_CHILD";

/// A vault that may lock less than its callers can ask for together does not start. In a process
/// of its own, as the limit is the process's.
#[test]
fn a_vault_that_may_lock_too_little_does_not_start() {
    in_a_child("tests::child_starts_a_vault_at_its_memory_lock_limit");
}

/// GHSA-vw6w-fhr4-264c.
/// The same for a process that locks all its memory, whose limit counts more than the policy knows.
#[test]
fn a_vault_in_a_locked_process_with_a_limit_does_not_start() {
    in_a_child("tests::child_starts_a_vault_in_a_locked_process");
}

/// GHSA-vw6w-fhr4-264c.
/// And for one that was locked without ASR, which only the kernel knows of.
#[test]
fn a_vault_in_a_process_that_was_locked_without_asr_does_not_start() {
    in_a_child("tests::child_starts_a_vault_in_a_process_locked_without_asr");
}

fn in_a_child(name: &str) {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--ignored", "--nocapture"])
        // One thread: less for the child that locks all it has, where the limit is small.
        .arg("--test-threads=1")
        .env("MALLOC_ARENA_MAX", "1")
        .env(LIMIT_CHILD, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && said.contains("CHILD-DONE"),
        "{said}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    // Not `eprintln!`: the test harness keeps to itself what a passing test prints that way.
    let mut log = std::io::stderr().lock();
    for skipped in said.lines().filter(|line| line.contains("skipped")) {
        writeln!(log, "SKIPPED in part: {name}: {skipped}").unwrap();
    }
}

/// The size of everything that this process has mapped, in bytes.
fn mapped() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let size = status.lines().find_map(|line| line.strip_prefix("VmSize:"));
    let size = size.and_then(|size| size.trim().strip_suffix(" kB"));
    size.unwrap().trim().parse::<u64>().unwrap() * 1024
}

#[test]
#[ignore = "runs only as a child of a_vault_in_a_locked_process_with_a_limit_does_not_start"]
fn child_starts_a_vault_in_a_locked_process() {
    use rustix::process::{Resource, getrlimit};
    if std::env::var_os(LIMIT_CHILD).is_none() {
        return;
    }
    let folder = Folder::new();
    let start = || {
        let memory = memory();
        let roots = Roots::new(root(&memory, 1), None).unwrap();
        let log = Arc::new(Lines::default());
        Service::with_users(policy(), users(&folder, &[1, 2, 3]), roots, memory, log)
    };
    let before = Arc::new(start().unwrap());
    if asr_memory::process::lock_all_memory().is_err() {
        println!("mlockall refused here; skipped, CHILD-DONE");
        return;
    }
    if getrlimit(Resource::Memlock).current.is_some() {
        assert_eq!(kind(start()), ErrorKind::ResourceLimit);
        // One that was made before the lock does not serve.
        let refused = before.run().unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ResourceLimit, "{refused}");
    } else {
        start().unwrap();
    }
    println!("CHILD-DONE");
}

#[test]
#[ignore = "runs only as a child of a_vault_in_a_process_that_was_locked_without_asr_does_not_start"]
fn child_starts_a_vault_in_a_process_locked_without_asr() {
    use rustix::mm::{MlockAllFlags, mlockall, munlockall};
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    if std::env::var_os(LIMIT_CHILD).is_none() {
        return;
    }
    // The most that this process may have, but a limit: one with none may lock all it likes, and starts.
    let maximum = getrlimit(Resource::Memlock).maximum;
    let limit = maximum.unwrap_or(1 << 30);
    let current = Some(limit);
    setrlimit(Resource::Memlock, Rlimit { current, maximum }).unwrap();
    let folder = Folder::new();
    let start = || {
        let memory = memory();
        let roots = Roots::new(root(&memory, 1), None).unwrap();
        let log = Arc::new(Lines::default());
        Service::with_users(policy(), users(&folder, &[1, 2, 3]), roots, memory, log)
    };
    // As a service does, whose files in `/proc` are then root's.
    asr_memory::process::protect_from_debuggers().unwrap();
    let before = Arc::new(start().unwrap());
    // What is mapped from now on, as the stacks of its connections are; and what is mapped already, for which
    // the limit must have room.
    for flags in [MlockAllFlags::FUTURE, MlockAllFlags::CURRENT] {
        if let Err(error) = mlockall(flags) {
            let mapped = mapped();
            assert!(
                flags == MlockAllFlags::CURRENT && mapped > limit,
                "{error}: {mapped} bytes are mapped, and {limit} may be locked"
            );
            println!("skipped: {mapped} bytes are mapped, and only {limit} may be locked");
            continue;
        }
        if !asr_memory::process::is_all_memory_locked().unwrap() {
            // Under ThreadSanitizer `mlockall` is the runtime's stub, which returns 0 and locks nothing, as
            // rustix is built to go through libc there. Nowhere else may this be so.
            let sanitizer = std::env::var("SANITIZER");
            assert_eq!(sanitizer.as_deref(), Ok("thread"), "nothing is locked");
            println!("skipped: ThreadSanitizer's runtime locks nothing");
            continue;
        }
        assert_eq!(kind(start()), ErrorKind::ResourceLimit);
        let refused = before.run().unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::ResourceLimit, "{refused}");
        munlockall().unwrap();
        start().unwrap();
    }
    println!("CHILD-DONE");
}

#[test]
#[ignore = "runs only as a child of a_vault_that_may_lock_too_little_does_not_start"]
fn child_starts_a_vault_at_its_memory_lock_limit() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    if std::env::var_os(LIMIT_CHILD).is_none() {
        return;
    }
    let folder = Folder::new();
    let need = policy().memory();
    let page = asr_memory::secret_buffer_locks(1) / 3;
    // One page for each buffer is not enough, nor is one byte too few.
    for (locked, enough) in [
        (need.buffers * page, false),
        (need.locked - 1, false),
        (need.locked, true),
    ] {
        // The limit counts from here on. The roots are made before it, as other processes of this user
        // may have used up the smaller ones (docs/known-limitations.md).
        let memory = memory();
        let roots = Roots::new(root(&memory, 1), None).unwrap();
        let old = getrlimit(Resource::Memlock);
        let mut less = old;
        less.current = Some(locked as u64);
        setrlimit(Resource::Memlock, less).unwrap();
        let users = users(&folder, &[1, 2, 3]);
        let log = Arc::new(Lines::default());
        let made = Service::with_users(policy(), users, roots, memory, log);
        setrlimit(Resource::Memlock, old).unwrap();
        match made {
            Ok(made) => {
                assert!(enough, "{locked}");
                // The limit may have gone down since.
                less.current = Some(locked as u64 - 1);
                setrlimit(Resource::Memlock, less).unwrap();
                let refused = Arc::new(made).run().unwrap_err();
                setrlimit(Resource::Memlock, old).unwrap();
                assert_eq!(refused.kind(), ErrorKind::ResourceLimit, "{refused}");
            }
            Err(error) => {
                assert!(!enough, "{locked}: {error}");
                assert_eq!(error.kind(), ErrorKind::ResourceLimit);
            }
        }
    }
    println!("CHILD-DONE");
}

#[test]
fn the_folder_of_each_socket_must_be_private_and_of_its_callers_group() {
    let folder = Folder::new();
    let policy = folder.sockets(policy());
    let app = Path::new(policy.callers[APP].socket);
    let within = app.parent().unwrap();
    let refused = |socket: &str, gid: u32| {
        let mut callers = policy.callers.to_vec();
        callers[APP].socket = kept(String::from(socket));
        let policy = Policy {
            callers: kept(callers),
            ..policy
        };
        let mut users = users(&folder, &[own_uid(); 3]);
        users[APP].gid = gid;
        let memory = memory();
        let roots = Roots::new(root(&memory, 1), None).unwrap();
        let log = Arc::new(Lines::default());
        let service = Arc::new(Service::with_users(policy, users, roots, memory, log).unwrap());
        // Another caller's folder is refused in every case here, after this one: nothing is served.
        kind(service.run().map(|never| match never {}))
    };
    let own = folder.0.metadata().unwrap().gid();
    let last = Path::new(policy.callers[MOVER].socket).parent().unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(last, 0o755);
    let made = || app.symlink_metadata().is_ok();
    for open in [0o777, 0o770, 0o755, 0o701, 0o720] {
        mode(within, open);
        assert_eq!(
            refused(policy.callers[APP].socket, own),
            ErrorKind::PolicyViolation
        );
        assert!(!made(), "{open:o}");
    }
    // Private, but of another group than the caller's.
    mode(within, 0o710);
    assert_eq!(
        refused(policy.callers[APP].socket, own + 1),
        ErrorKind::PolicyViolation
    );
    assert!(!made());
    // Twice: the socket of the run before is replaced.
    for private in [0o700, 0o750, 0o710] {
        mode(within, private);
        assert_eq!(
            refused(policy.callers[APP].socket, own),
            ErrorKind::PolicyViolation
        );
        assert!(made(), "{private:o}");
        let socket = app.symlink_metadata().unwrap().permissions().mode();
        assert_eq!(socket & 0o777, 0o660);
    }
    std::fs::remove_file(app).unwrap();
    std::fs::write(app, b"a file of someone's").unwrap();
    assert_eq!(
        refused(policy.callers[APP].socket, own),
        ErrorKind::PolicyViolation
    );
    assert_eq!(std::fs::read(app).unwrap(), b"a file of someone's");
    let linked = folder.0.join("link");
    std::os::unix::fs::symlink(within, &linked).unwrap();
    std::fs::remove_file(app).unwrap();
    let through = linked.join("socket");
    assert_eq!(
        refused(through.to_str().unwrap(), own),
        ErrorKind::PolicyViolation
    );
    assert!(!made());
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
fn to_log(line: &str) {
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

/// Give the folder a group that is not the one this process gives its files, and return it. Nothing if
/// there is none that it may give: root may give any, and others only one that they are in.
fn give_another_group(folder: &Path) -> Option<u32> {
    let own = rustix::process::getegid().as_raw();
    let mut groups: Vec<_> = rustix::process::getgroups().unwrap();
    if own_uid() == 0 {
        groups.push(rustix::process::Gid::from_raw(own + 1));
    }
    groups
        .into_iter()
        .map(rustix::process::Gid::as_raw)
        .find(|g| *g != own && std::os::unix::fs::chown(folder, None, Some(*g)).is_ok())
}

/// Without the folder's setgid bit the socket keeps the vault's group, and its caller could
/// not connect. The vault says so when it starts.
#[test]
fn a_socket_that_did_not_get_its_folders_group_is_refused() {
    let folder = Folder::new();
    let policy = folder.sockets(policy());
    let within = Path::new(policy.callers[APP].socket).parent().unwrap();
    let last = Path::new(policy.callers[MOVER].socket).parent().unwrap();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // It is refused in both cases below, after the first caller's: nothing is served.
    mode(last, 0o755);
    let Some(group) = give_another_group(within) else {
        to_log("SKIPPED: this user has no second group to give a folder");
        return;
    };
    let mut users = users(&folder, &[own_uid(); 3]);
    users[APP].gid = group;
    let refused = || {
        let memory = memory();
        let roots = Roots::new(root(&memory, 1), None).unwrap();
        let log = Arc::new(Lines::default());
        let service = Service::with_users(policy, users.clone(), roots, memory, log).unwrap();
        let Err(error) = Arc::new(service).run();
        assert_eq!(error.kind(), ErrorKind::PolicyViolation);
        error.to_string()
    };
    mode(within, 0o710);
    let said = refused();
    assert!(said.contains("did not get its folder's group"), "{said}");
    // With the bit it gets the group, and only the last folder is wrong.
    mode(within, 0o2710);
    let said = refused();
    assert!(said.contains("open to others"), "{said}");
}

/// A log that breaks the rule of [`RefusalLog`].
struct Panics;

impl RefusalLog for Panics {
    fn refused(&self, _: &Refusal) {
        panic!("a log that panics, on purpose");
    }
}

/// Each caller has a thread that accepts. The end of one is the end of `run`, so that the
/// unit starts the vault again and no caller is left without an answer.
#[test]
fn the_vault_ends_when_the_thread_of_one_caller_does() {
    let folder = Folder::new();
    let policy = folder.sockets(policy());
    let socket = Path::new(policy.callers[APP].socket);
    let memory = memory_for(&policy);
    let roots = Roots::new(root(&memory, 1), None).unwrap();
    // Whoever connects to the first caller's socket is a stranger there, and refused in its thread.
    let users = users(&folder, &[own_uid() + 1, own_uid(), own_uid()]);
    let service = Service::with_users(policy, users, roots, memory, Arc::new(Panics)).unwrap();
    let service = Arc::new(service);
    let (ended, end) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Err(error) = service.run();
        ended.send(error.kind()).unwrap();
    });
    let until = Instant::now() + Duration::from_secs(5);
    let _stranger = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(error) => assert!(Instant::now() < until, "{error}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(
        end.recv_timeout(Duration::from_secs(10)),
        Ok(ErrorKind::Platform)
    );
}

#[test]
fn two_roots_are_two() {
    let memory = memory();
    assert!(Roots::new(root(&memory, 1), Some(root(&memory, 1))).is_err());
    let same = Root::take(&memory, 2, &mut [1; KEY_LEN]).unwrap();
    assert!(Roots::new(root(&memory, 1), Some(same)).is_err());
    assert!(Root::take(&memory, 0, &mut [1; KEY_LEN]).is_err());
    assert!(Root::take(&memory, 1, &mut [0; KEY_LEN]).is_err());
    let mut bytes = [9; KEY_LEN];
    let root = Root::take(&memory, 3, &mut bytes).unwrap();
    assert_eq!(bytes, [0; KEY_LEN], "the caller's copy is wiped");
    assert_eq!(format!("{root:?}"), "Root { number: 3, .. }");
}

/// The probe says that the vault is there only when it is.
#[test]
fn the_probe_needs_a_vault_that_answers() {
    use asr_core::{CapabilityReport, CapabilityStatus, UnavailableReason};
    use asr_vault_protocol::{InstalledVault, probe};
    let status = |vault: Option<&InstalledVault<'_>>| {
        let mut report = CapabilityReport::baseline();
        probe(&mut report, vault);
        report.status(Capability::IsolatedService)
    };
    assert_eq!(
        status(None),
        CapabilityStatus::Unavailable(UnavailableReason::NotConfigured)
    );
    let vault = InstalledVault {
        socket: "/nowhere/vault",
        user: "root",
    };
    assert_eq!(
        status(Some(&vault)),
        CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
    );
    // A real one, under this test's own user. Root is never a vault's user.
    let running = running(policy(), 7, None);
    let own = own_name().unwrap_or_default();
    let vault = InstalledVault {
        socket: running.sockets[APP],
        user: &own,
    };
    let expected = if own.is_empty() || own == "root" {
        CapabilityStatus::Unavailable(UnavailableReason::ProbeFailed)
    } else {
        CapabilityStatus::Available
    };
    assert_eq!(status(Some(&vault)), expected);
}

#[test]
fn a_policy_that_says_two_things_or_has_no_bound_is_refused() {
    policy().check().unwrap();
    let kinds = |change: fn(&mut Vec<KeyKind>)| {
        let mut kinds = policy().kinds.to_vec();
        change(&mut kinds);
        Policy {
            kinds: kept(kinds),
            ..policy()
        }
    };
    let rules = |change: fn(&mut Vec<Rule>)| {
        let mut rules = RULES.to_vec();
        change(&mut rules);
        Policy {
            rules: kept(rules),
            ..policy()
        }
    };
    let callers = |change: fn(&mut Vec<Caller>)| {
        let mut callers = policy().callers.to_vec();
        change(&mut callers);
        Policy {
            callers: kept(callers),
            ..policy()
        }
    };
    let limits = |change: fn(&mut Limits)| {
        let mut policy = policy();
        change(&mut policy.limits);
        policy
    };
    for (what, policy) in [
        ("a number twice", kinds(|k| k[1].number = 1)),
        ("a name twice", kinds(|k| k[1].name = "token")),
        ("a context twice", kinds(|k| k[1].purpose = k[0].purpose)),
        (
            "an empty purpose",
            kinds(|k| k[2].purpose = Purpose::Seal(b"")),
        ),
        ("a kind gone", kinds(|k| k.truncate(2))),
        ("a caller twice", callers(|c| c[1].user = "app")),
        ("no caller", callers(Vec::clear)),
        ("a caller gone", callers(|c| c.truncate(1))),
        ("a socket twice", callers(|c| c[1].socket = c[0].socket)),
        (
            "two sockets in one folder",
            callers(|c| c[1].socket = "/run/vault-app/other"),
        ),
        (
            "a socket without a folder",
            callers(|c| c[0].socket = "socket"),
        ),
        ("a folder alone", callers(|c| c[0].socket = "/run/vault/")),
        (
            "moving rows and using keys",
            rules(|r| r.push(rule("app", Operation::Rewrap, BOX, 100))),
        ),
        (
            "moving rows and making keys",
            rules(|r| r.push(rule("mover", Operation::Make, NOTE, 100))),
        ),
        ("no connection", callers(|c| c[0].connections = 0)),
        ("too many", callers(|c| c[0].connections = usize::MAX)),
        (
            "loads without end",
            callers(|c| c[0].loads.every = Duration::ZERO),
        ),
        ("a rule twice", rules(|r| r.push(r[0]))),
        ("a rate of none", rules(|r| r[0].rate.burst = 0)),
        (
            "a rate without end",
            rules(|r| r[0].rate.every = Duration::ZERO),
        ),
        ("a length of none", rules(|r| r[0].max_len = 0)),
        ("a length too long", rules(|r| r[0].max_len = MAX_DATA + 1)),
        ("a context too long", rules(|r| r[1].max_len = 1025)),
        ("signing with a sealing key", rules(|r| r[0].kind = BOX)),
        (
            "a rule for load",
            rules(|r| r[0].operation = Operation::Load),
        ),
        ("no key", limits(|l| l.handles = 0)),
        ("keys without end", limits(|l| l.handles = usize::MAX)),
        (
            "a request without end",
            limits(|l| l.request = Duration::MAX),
        ),
        (
            "no time for a request",
            limits(|l| l.request = Duration::ZERO),
        ),
        ("a rest without end", limits(|l| l.idle = Duration::MAX)),
    ] {
        assert_eq!(kind(policy.check()), ErrorKind::PolicyInvalid, "{what}");
    }
}

/// The length of a row's header is part of the format of both crates.
#[test]
fn the_formats_of_the_two_crates_agree() {
    assert_eq!(asr_crypto::key_wrap::OVERHEAD, SEAL_OVERHEAD);
    assert_eq!(
        ROW_LEN,
        HEADER_LEN + asr_crypto::key_wrap::OVERHEAD + KEY_LEN
    );
}
