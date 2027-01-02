// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What a sealed root key may and may not be opened by, on a software TPM.
//!
//! They need `swtpm`. Without it they pass and say SKIPPED, unless `ASR_REQUIRE_SWTPM` is set, as in
//! CI. **They say nothing about any real chip.**

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Process, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asr_core::{
    ErrorKind, EventSink, Identifier, MemorySink, SecurityScope, StoreAnchor, TrustDomain,
};
use asr_crypto::hash::sha384;
use asr_crypto::kdf::Argon2idParams;
use asr_crypto::key_wrap::WrapContext;
use asr_memory::{BufferKind, LockRequirement, MemoryConfig, SensitiveMemory};
use asr_secrets::{IntegrityResponse, SecretClass, VaultConfig};
use asr_storage::{RestoreAnchor, StoredVault};

use crate::file::HostFile;
use crate::object::{AUTH_LEN, Counter, Demand, Of, Sealed};
use crate::tpm::{Authority, COUNTER_GONE, Command, Entity, SessionKind, handle_name};
use crate::wire::{ALG_SHA384, Out};
use crate::{Expected, Export, HostSeal, Retired, Tpm};

mod another_seal;
mod hidden_update;
mod put_back;

const ROOT: [u8; 32] = [0x5a; 32];
const PASSPHRASE: &[u8] = b"correct horse battery staple";

/// A software TPM with its state in a folder of its own, and room for a host's files beside it.
struct Machine {
    dir: PathBuf,
    process: Option<Child>,
    _alone: MutexGuard<'static, ()>,
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
fn to_log(line: &str) {
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

/// One machine at a time: a process that another test starts holds a copy of this one's file locks
/// for a moment, between its `fork` and its `exec`.
static ALONE: Mutex<()> = Mutex::new(());

impl Machine {
    /// `None` if there is no `swtpm`, which a run that needs one takes for a failure.
    fn new() -> Option<Self> {
        if !cfg!(debug_assertions) {
            to_log("SKIPPED: a build without debug assertions refuses a software TPM");
            return None;
        }
        if Process::new("swtpm").arg("--version").output().is_err() {
            assert!(
                std::env::var_os("ASR_REQUIRE_SWTPM").is_none(),
                "ASR_REQUIRE_SWTPM is set and swtpm is not installed"
            );
            to_log("SKIPPED: swtpm is not installed");
            return None;
        }
        let tag = u64::from_be_bytes(asr_crypto::random::array().unwrap());
        let dir = std::env::temp_dir().join(format!("asr-tpm-{tag:016x}"));
        let mut machine = Self {
            dir,
            process: None,
            _alone: ALONE.lock().unwrap_or_else(PoisonError::into_inner),
        };
        machine.new_board();
        Some(machine)
    }

    /// Another TPM, with nothing in it. The disk stays.
    fn new_board(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(self.dir.join("tpm"));
        std::fs::create_dir_all(self.dir.join("tpm")).unwrap();
        self.start(b"secure boot, first keys");
    }

    fn stop(&mut self) {
        if let Some(mut process) = self.process.take() {
            process.kill().unwrap();
            process.wait().unwrap();
        }
        let _ = std::fs::remove_file(self.socket());
    }

    fn socket(&self) -> PathBuf {
        self.dir.join("sock")
    }

    /// Start the machine; its firmware measures `measured` into PCR 7.
    fn start(&mut self, measured: &[u8]) {
        self.stop();
        let process = Process::new("swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", self.dir.join("tpm").display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", self.socket().display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.process = Some(process);
        for _ in 0..200 {
            if self.socket().exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        extend(&mut self.tpm(), measured);
    }

    fn tpm(&self) -> Tpm {
        self.tpm_with(true)
    }

    fn tpm_with(&self, secure_boot: bool) -> Tpm {
        // The last connection may still be closing.
        for _ in 0..100 {
            if let Ok(tpm) = Tpm::software(&self.socket(), secure_boot) {
                return tpm;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Tpm::software(&self.socket(), secure_boot).unwrap()
    }

    fn halves(&self) -> PathBuf {
        self.dir.join("halves")
    }

    fn store(&self) -> PathBuf {
        self.dir.join("store")
    }

    fn open(&self) -> asr_core::Result<HostSeal> {
        HostSeal::open(&self.halves(), self.tpm(), &memory(), self.named())
    }

    /// The seal of the file that is there, as if the operator's notes had its index.
    fn named(&self) -> Expected {
        let file = std::fs::read(self.halves().join("host-half")).unwrap_or_default();
        HostFile::parse(&file).map_or(Expected::Any, |read| {
            Expected::Index(read.file.seal.0.index)
        })
    }

    fn open_store(&self) -> asr_core::Result<StoredVault> {
        let host = Arc::new(self.open()?);
        StoredVault::open_anchored(&self.store(), config(), memory(), sink(), host)
    }

    fn finish(&self) -> asr_core::Result<HostSeal> {
        self.finish_with(self.tpm())
    }

    fn finish_with(&self, tpm: Tpm) -> asr_core::Result<HostSeal> {
        let index = match self.named() {
            Expected::Index(index) => index,
            Expected::Any => 0,
        };
        HostSeal::finish_update(&self.halves(), tpm, &memory(), index)
    }

    /// The TPM's own memory and the host's files, to go back to with [`Self::go_back`].
    fn remember(&mut self) -> [Vec<(PathBuf, Vec<u8>)>; 2] {
        self.stop();
        [copy(&self.dir.join("tpm")), copy(&self.halves())]
    }

    /// Go back to that moment, which no attacker can, and start with these keys.
    fn go_back(&mut self, to: &[Vec<(PathBuf, Vec<u8>)>; 2], measured: &[u8]) {
        self.stop();
        for (dir, files) in [self.dir.join("tpm"), self.halves()].iter().zip(to) {
            let _ = std::fs::remove_dir_all(dir);
            std::fs::create_dir_all(dir).unwrap();
            put(files);
        }
        self.start(measured);
    }

    /// Whether the TPM opens what is sealed in this host file, asked past every check of the file.
    fn tpm_opens(&self, file: &[u8]) -> asr_core::Result<()> {
        let read = HostFile::parse(file).unwrap();
        let (file, secret) = (read.file, crate::host::host_secret_of(read.half));
        self.tpm()
            .unseal(&file.sealed, file.demand(), &secret, &memory(), 32)
            .map(drop)
    }

    /// Halves, a counter, and a store with one secret in it. Gives its recovery secret.
    fn set_up(&self) -> Vec<u8> {
        let host = HostSeal::create(&self.halves(), self.tpm(), &memory()).unwrap();
        host.make_counter().unwrap();
        let new = StoredVault::create_anchored(
            &self.store(),
            config(),
            memory(),
            sink(),
            PASSPHRASE,
            Arc::new(host),
        )
        .unwrap();
        new.vault.unlock(PASSPHRASE).unwrap();
        new.vault
            .encrypt(SecretClass::RecoverablePassword, b"kept")
            .unwrap();
        new.recovery_secret.expose().to_vec()
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn extend(tpm: &mut Tpm, what: &[u8]) {
    tpm.extend(7, &sha384(what)).unwrap();
}

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: BufferKind::Heap,
    })
}

fn sink() -> Arc<dyn EventSink> {
    Arc::new(MemorySink::new(64))
}

fn config() -> VaultConfig {
    VaultConfig {
        scope: SecurityScope::new(
            TrustDomain::PersonalSecrets,
            Identifier::new("password-manager").unwrap(),
        ),
        vault: Identifier::new("personal").unwrap(),
        policy: Identifier::new("test-policy").unwrap(),
        kdf: Argon2idParams::FLOOR,
        max_wraps_per_key: 1_000,
        auth_failure_limit: 3,
        idle_timeout: Duration::from_secs(3_600),
        max_session: Duration::from_secs(3_600),
        on_integrity_failure: IntegrityResponse::Reject,
    }
}

fn context() -> WrapContext {
    WrapContext::new(b"asr-tpm/test/v1").unwrap()
}

fn kind<T>(r: asr_core::Result<T>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

/// Copies of a folder's files, to put back later.
fn copy(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
}

fn put(files: &[(PathBuf, Vec<u8>)]) {
    for (path, bytes) in files {
        std::fs::write(path, bytes).unwrap();
    }
}

/// A wire that keeps what crosses it, and can spoil it.
struct Wire {
    stream: UnixStream,
    current: u32,
    answer: Option<Vec<u8>>,
    does: Arc<Mutex<Does>>,
}

#[derive(Default)]
struct Does {
    seen: Vec<u8>,
    /// Change a byte of every answer to this command.
    change: Option<Command>,
    /// Extend PCR 10 this many times, each just before the key is opened, as the kernel does when a
    /// program starts.
    programs: u32,
    /// Answer so many increments of the counter with TPM_RC_NV_RATE, in place of the TPM.
    slow: u32,
    stop: Option<Stop>,
    /// Answer every such command with this code, in place of the TPM.
    says: Option<(Command, u32)>,
    /// But let so many of them through first.
    says_after: u32,
    /// Keep what is in this file at each such command, the last time over the one before.
    look: Option<(Command, PathBuf, Vec<u8>)>,
    /// After so many more commands, put a folder in the place of the host's file in this folder, and keep the
    /// file beside it: nothing is stored from then on.
    block: Option<(u32, PathBuf)>,
    /// Count the commands.
    count: Option<u32>,
}

/// The power goes at a command.
#[derive(Clone, Copy)]
struct Stop {
    /// How many commands still go through.
    after: u32,
    /// Which ones count: this one, or each.
    of: Option<Command>,
    /// The TPM still does the one at which it stops, and nobody hears of it.
    done: bool,
}

/// An update stops here with the new seal in the file, and the old one not ended yet: the attempts were
/// counted, and the seal's counter is next.
const BEFORE_THE_SEAL_ENDS: Stop = Stop {
    after: 1,
    of: Some(Command::NvIncrement),
    done: false,
};

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(answer) = self.answer.take() {
            buf[..answer.len()].copy_from_slice(&answer);
            return Ok(answer.len());
        }
        let n = self.stream.read(buf)?;
        let mut does = self.does.lock().unwrap();
        if does.change.is_some_and(|c| c.code() == self.current) {
            // Behind the header and the length of the parameters.
            buf[17] ^= 1;
        }
        does.seen.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.current = u32::from_be_bytes(buf[6..10].try_into().unwrap());
        let mut does = self.does.lock().unwrap();
        does.seen.extend_from_slice(buf);
        if let Some((command, path, kept)) = &mut does.look
            && command.code() == self.current
        {
            *kept = std::fs::read(path)?;
        }
        if let Some(count) = &mut does.count {
            *count += 1;
        }
        if let Some((after, _)) = &mut does.block
            && *after > 0
        {
            *after -= 1;
        } else if let Some((_, folder)) = does.block.take() {
            let file = folder.join("host-half");
            std::fs::rename(&file, folder.join("aside"))?;
            std::fs::create_dir(&file)?;
        }
        if let Some(stop) = &mut does.stop
            && stop.of.is_none_or(|c| c.code() == self.current)
        {
            if stop.after == 0 {
                // Everything after it fails too.
                if std::mem::take(&mut stop.done) {
                    self.stream.write_all(buf)?;
                    let _ = self.stream.read(&mut [0; 4096])?;
                }
                stop.of = None;
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            stop.after -= 1;
        }
        if does.programs > 0 && self.current == Command::Unseal.code() {
            does.programs -= 1;
            let extend = Out::new()
                .u16(0x8002)
                .u32(81)
                .u32(Command::PcrExtend.code())
                .u32(10)
                .u32(9)
                .raw(&[0x40, 0, 0, 9, 0, 0, 0, 0, 0])
                .u32(1)
                .u16(ALG_SHA384)
                .raw(&[7; 48]);
            self.stream.write_all(extend.bytes())?;
            let mut answer = [0; 64];
            let n = self.stream.read(&mut answer)?;
            assert!(n > 10 && answer[6..10] == [0; 4], "{answer:?}");
        }
        if let Some((command, _)) = does.says
            && command.code() == self.current
            && does.says_after > 0
        {
            does.says_after -= 1;
        } else if let Some((command, code)) = does.says
            && command.code() == self.current
        {
            self.answer = Some([&[0x80, 1, 0, 0, 0, 10][..], &code.to_be_bytes()].concat());
            return Ok(buf.len());
        }
        if does.slow > 0 && self.current == Command::NvIncrement.code() {
            does.slow -= 1;
            self.answer = Some([&[0x80, 1, 0, 0, 0, 10][..], &0x920u32.to_be_bytes()].concat());
            return Ok(buf.len());
        }
        self.stream.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn wired(machine: &Machine, does: Does) -> (Tpm, Arc<Mutex<Does>>) {
    // The last connection may still be closing.
    drop(machine.tpm());
    let does = Arc::new(Mutex::new(does));
    let wire = Wire {
        stream: UnixStream::connect(machine.socket()).unwrap(),
        current: 0,
        answer: None,
        does: does.clone(),
    };
    (Tpm::over(wire, Some(true)), does)
}

fn changes(command: Command) -> Does {
    Does {
        change: Some(command),
        ..Does::default()
    }
}

/// Stop `step` at each command that it sends, once before the TPM does that command and once after.
/// `step` runs on a machine that is as it was before, says whether it was completed, and checks what a
/// stop left. Gives how many commands there are.
fn stop_at_each(mut step: impl FnMut(Stop) -> bool) -> u32 {
    for done in [false, true] {
        for after in 0.. {
            assert!(after < 500, "it never completes");
            let of = None;
            if step(Stop { after, of, done }) {
                if done {
                    return after;
                }
                break;
            }
        }
    }
    0
}

fn contains(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|w| w == part)
}

/// The switch that tests need is refused by a release build. Run it with `--release`.
#[test]
fn a_release_build_refuses_a_software_tpm() {
    let refused = kind(Tpm::software(Path::new("/nonexistent"), true));
    let expected = if cfg!(debug_assertions) {
        ErrorKind::Platform
    } else {
        ErrorKind::PolicyViolation
    };
    assert_eq!(refused, Some(expected));
}

#[test]
fn a_root_key_opens_only_on_a_host_that_started_the_same() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    assert_eq!(
        kind(host.wrap(Export::NotChecked, None, context(), b"", &ROOT)),
        Some(ErrorKind::PolicyViolation)
    );
    let two = host
        .wrap(Export::Checked, None, context(), b"", &ROOT)
        .unwrap();
    let part = [7; 32];
    let three = host
        .wrap(Export::Checked, Some(&part), context(), b"", &ROOT)
        .unwrap();
    // One process at a time.
    assert_eq!(kind(machine.open()), Some(ErrorKind::InvalidState));
    drop(host);

    machine.start(b"secure boot, first keys");
    let host = machine.open().unwrap();
    let root = host.unwrap(None, context(), b"", &two).unwrap();
    assert!(root.ct_eq(&ROOT));
    let root = host.unwrap(Some(&part), context(), b"", &three).unwrap();
    assert!(root.ct_eq(&ROOT));
    // Neither key stands in for the other, and a part that is wrong opens nothing.
    for (part, wrapped) in [
        (None, &three),
        (Some(&part), &two),
        (Some(&[8; 32]), &three),
    ] {
        assert_eq!(
            kind(host.unwrap(part, context(), b"", wrapped)),
            Some(ErrorKind::IntegrityFailure)
        );
    }
    drop(host);

    machine.start(b"secure boot off");
    assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));
    // The same disk in another machine.
    machine.new_board();
    assert_eq!(kind(machine.open()), Some(ErrorKind::IntegrityFailure));
}

#[test]
fn the_tpm_itself_refuses_another_pcr_and_who_lacks_the_hosts_secret() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let mut tpm = machine.tpm();
    let secret = [9; AUTH_LEN];
    let pcr = tpm.start_up_pcr().unwrap();
    let (sealed, counters) = seal(&mut tpm, &pcr, &secret);
    let mut open = |auth: &[u8; AUTH_LEN], numbers: usize, show_secret: bool| {
        // By hand, past the checks that this crate makes itself before it asks the TPM.
        tpm.with_object(&sealed, |tpm, object| {
            let session = tpm.session(SessionKind::Policy, object.handle, auth)?;
            let name = handle_name(session.handle);
            let policy = Entity {
                handle: session.handle,
                name: &name,
            };
            for (counter, number) in &counters[..numbers] {
                // The counter lets nobody read it but who has the right secret.
                let own = counter.auth(&secret)?;
                let reader = tpm.session(SessionKind::Hmac, object.handle, &secret)?;
                let reader = reader.used_on(own.as_slice());
                let name = counter.name();
                let index = Entity {
                    handle: counter.index,
                    name: &name,
                };
                let is = Out::new().sized(&number.to_be_bytes()).u16(0).u16(0);
                let reader = Authority::Session(reader, 0);
                tpm.run(Command::PolicyNv, &[index, index, policy], is, reader)?;
            }
            let which = Out::new()
                .sized(&[])
                .u32(1)
                .u16(ALG_SHA384)
                .u8(3)
                .raw(&[0x80, 0, 0]);
            tpm.run(Command::PolicyPcr, &[policy], which, Authority::None)?;
            if show_secret {
                tpm.run(
                    Command::PolicyAuthValue,
                    &[policy],
                    Out::new(),
                    Authority::None,
                )?;
            }
            tpm.run(
                Command::Unseal,
                &[object],
                Out::new(),
                Authority::Session(session, 0),
            )
            .map(|done| done.parameters)
        })
    };
    assert_eq!(
        open(&secret, 2, true).unwrap(),
        [&[0, 32][..], &ROOT].concat()
    );
    // Not without each counter's number, nor without the host's secret.
    for (numbers, show_secret) in [(0, true), (1, true), (2, false), (0, false)] {
        assert_eq!(
            kind(open(&secret, numbers, show_secret)),
            Some(ErrorKind::PolicyViolation)
        );
    }
    assert!(open(&[8; AUTH_LEN], 0, true).is_err());
    extend(&mut machine.tpm_after(tpm), b"something else");
    let mut tpm = machine.tpm();
    assert_eq!(
        kind(tpm.unseal(&sealed, start_up(counters), &secret, &memory(), 32)),
        Some(ErrorKind::PolicyViolation)
    );
}

/// Two counters with their numbers, the seal's first, and [`ROOT`] sealed to them and to this PCR.
fn seal(tpm: &mut Tpm, pcr: &[u8; 48], secret: &[u8; AUTH_LEN]) -> (Sealed, [(Counter, u64); 2]) {
    tpm.with_secret(secret, &memory(), |tpm, object| {
        let seal = tpm.make_counter(Of::Seal, object, secret)?;
        let attempts = tpm.make_counter(Of::Attempts, object, secret)?;
        let demand = Demand::StartUp { seal, attempts };
        let sealed = tpm.seal(object, demand, pcr, secret, &memory(), &ROOT)?;
        Ok((sealed, [seal, attempts]))
    })
    .unwrap()
}

/// What `seal` demanded.
fn start_up([seal, attempts]: [(Counter, u64); 2]) -> Demand {
    Demand::StartUp { seal, attempts }
}

impl Machine {
    /// A software TPM takes one connection at a time.
    fn tpm_after(&self, old: Tpm) -> Tpm {
        drop(old);
        self.tpm()
    }
}

/// An object whose policy names only PCRs is a bug. So is one, among those that a host
/// opens with, that any number of the counter opens.
#[test]
fn every_demand_ends_with_the_hosts_secret_and_a_hosts_names_the_number() {
    let pcr = [3; 48];
    let counter = Counter {
        index: 0x0180_0001,
        of: Of::Seal,
    };
    let which = [&[0, 0, 0, 1, 0, 0x0c, 3, 0x80, 0, 0][..], &sha384(&pcr)].concat();
    let by_pcr = |from: &[u8; 48]| sha384(&[&from[..], &0x17fu32.to_be_bytes(), &which].concat());
    let by_secret = |from: [u8; 48]| sha384(&[&from[..], &0x16bu32.to_be_bytes()].concat());
    assert_eq!(
        Demand::Probe.policy(&pcr).unwrap(),
        by_secret(by_pcr(&[0; 48]))
    );
    let attempts = Counter {
        index: 0x0180_0002,
        of: Of::Attempts,
    };
    let by_number = |from: &[u8; 48], counter: Counter, number: u64| {
        let is = sha384(&[&number.to_be_bytes()[..], &[0; 4]].concat());
        let code = 0x149u32.to_be_bytes();
        sha384(&[&from[..], &code, &is, &counter.name()].concat())
    };
    let by_seal = by_number(&[0; 48], counter, 4);
    let start_up = Demand::StartUp {
        seal: (counter, 4),
        attempts: (attempts, 9),
    };
    let update = Demand::Update(counter, 4);
    assert_eq!(
        start_up.policy(&pcr).unwrap(),
        by_secret(by_pcr(&by_number(&by_seal, attempts, 9)))
    );
    assert_eq!(update.policy(&pcr).unwrap(), by_secret(by_seal));
}

#[test]
fn the_wire_shows_no_secret_and_a_changed_answer_is_refused() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let secret = [9; AUTH_LEN];
    let mut tpm = machine.tpm();
    let pcr = tpm.start_up_pcr().unwrap();
    let (sealed, counters) = seal(&mut tpm, &pcr, &secret);
    let demand = start_up(counters);
    let [(counter, _), _] = counters;
    drop(tpm);
    let (mut tpm, does) = wired(&machine, Does::default());
    let opened = tpm.unseal(&sealed, demand, &secret, &memory(), 32).unwrap();
    assert!(opened.ct_eq(&ROOT));
    // Making a counter sends the host's secret, encrypted, and sealing again sends both.
    tpm.with_object(&sealed, |tpm, object| {
        tpm.make_counter(Of::Store, object, &secret)?;
        tpm.seal(object, demand, &pcr, &secret, &memory(), &ROOT)
    })
    .unwrap();
    drop(tpm);
    let does = does.lock().unwrap();
    assert!(does.seen.len() > 1000);
    assert!(!contains(&does.seen, &ROOT[..8]));
    assert!(!contains(&does.seen, &secret[..8]));
    drop(does);

    // The recording works: on the day a host is set up, its secret crosses in the clear, as the record
    // says.
    let (mut tpm, does) = wired(&machine, Does::default());
    seal(&mut tpm, &pcr, &secret);
    drop(tpm);
    assert!(contains(&does.lock().unwrap().seen, &secret));
    assert!(!contains(&does.lock().unwrap().seen, &ROOT[..8]));

    let (mut tpm, _) = wired(&machine, changes(Command::Unseal));
    assert_eq!(
        kind(tpm.unseal(&sealed, demand, &secret, &memory(), 32)),
        Some(ErrorKind::IntegrityFailure)
    );
    drop(tpm);
    let (mut tpm, _) = wired(&machine, changes(Command::NvRead));
    assert_eq!(
        kind(tpm.with_object(&sealed, |tpm, object| tpm.number(counter, object, &secret))),
        Some(ErrorKind::IntegrityFailure)
    );
    drop(tpm);
    let (mut tpm, _) = wired(&machine, changes(Command::Create));
    assert_eq!(
        kind(tpm.with_object(&sealed, |tpm, object| {
            tpm.seal(object, demand, &pcr, &secret, &memory(), &ROOT)
        })),
        Some(ErrorKind::IntegrityFailure)
    );
}

#[test]
fn the_wire_shows_no_key_for_quotes() {
    let Some(machine) = Machine::new() else {
        return;
    };
    HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    let (tpm, does) = wired(&machine, Does::default());
    let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
    let key: [u8; 48] = std::array::from_fn(|n| 0x31 ^ n as u8);
    let stored = host.enrol(&key).unwrap();
    host.quote(&stored, &[7], &[4; 48]).unwrap();
    drop(host);
    let file = std::fs::read(machine.halves().join("host-half")).unwrap();
    let half = HostFile::parse(&file).unwrap().half;
    let secret = crate::host::host_secret_of(half);
    let seen = &does.lock().unwrap().seen;
    // The recording has the command that makes the key.
    assert!(contains(seen, &Command::Create.code().to_be_bytes()));
    for hidden in [&key[..], &secret, half] {
        assert!(!hidden.chunks(8).any(|part| contains(seen, part)));
    }
}

#[test]
fn a_key_for_quotes_signs_only_what_the_tpm_says_and_stays_in_it() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    let key = [0x33; 48];
    let stored = host.enrol(&key).unwrap();
    let data = [4; 48];
    let quote = host.quote(&stored, &[10, 7, 0, 7], &data).unwrap();
    let expected = asr_crypto::hash::hmac_sha384(&key, &[&sha384(&quote.statement)]).unwrap();
    assert_eq!(quote.tag, expected);
    assert!(contains(&quote.statement, &data));
    assert_eq!(quote.pcrs.len(), 3);
    assert_ne!(quote.pcrs[1], [0; 48]);
    // More than the TPM reads in one go.
    let many: Vec<u8> = (0..16).collect();
    assert_eq!(host.quote(&stored, &many, &data).unwrap().pcrs.len(), 16);
    assert!(host.quote(&stored, &[24], &data).is_err());
    assert!(host.quote(&stored[1..], &[7], &data).is_err());
    drop(host);
    // Another object of this TPM under the same secret, the host's seal, is no key for quotes.
    let seal = std::fs::read(machine.halves().join("host-half")).unwrap();
    let seal = HostFile::parse(&seal).unwrap().file.sealed;
    let seal = Out::new().sized(&seal.private).sized(&seal.public);
    let (tpm, does) = wired(&machine, Does::default());
    let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
    does.lock().unwrap().seen.clear();
    let refused = host.quote(seal.bytes(), &[7], &data);
    assert_eq!(kind(refused), Some(ErrorKind::InvalidArgument));
    // The TPM was not asked.
    assert_eq!(does.lock().unwrap().seen, []);
    drop(host);

    let mut input = crate::wire::In(&stored);
    let sealed = crate::object::Sealed {
        private: input.sized().unwrap().to_vec(),
        public: input.sized().unwrap().to_vec(),
    };
    let half = std::fs::read(machine.halves().join("host-half")).unwrap();
    let half = crate::file::HostFile::parse(&half).unwrap().half;
    let mut tpm = machine.tpm();
    let mut refused = |command: Command, parameters: Out, more: &[Entity<'_>]| {
        let secret = crate::host::host_secret_of(half);
        tpm.with_object(&sealed, |tpm, object| {
            let session = tpm.session(SessionKind::Hmac, object.handle, &secret)?;
            let entities = [&[object][..], more].concat();
            let authority = Authority::Session(session.with_key_alone(), 0);
            tpm.run(command, &entities, parameters, authority)
        })
        .is_err()
    };
    // The same call works with a quote, so what is refused below is refused for what it asks.
    let quote = Out::new()
        .sized(&data)
        .u16(0x10)
        .u32(1)
        .u16(ALG_SHA384)
        .u8(3)
        .raw(&[0x80, 0, 0]);
    assert!(!refused(Command::Quote, quote, &[]));
    // A made-up quote, taking the key out, and taking it to another parent.
    let made_up = Out::new().sized(b"\xffTCG\x80\x18 and so on").u16(0x10);
    assert!(refused(Command::Hmac, made_up, &[]));
    assert!(refused(Command::Unseal, Out::new(), &[]));
    let no_parent = [Entity {
        handle: 0x4000_0007,
        name: &[0x40, 0, 0, 7],
    }];
    let duplicate = || Out::new().sized(&[]).u16(0x10);
    assert!(refused(Command::Duplicate, duplicate(), &no_parent));
    // The way that the specification has for it: a policy for that command, and the key's secret.
    let secret = crate::host::host_secret_of(half);
    let copied = tpm.with_object(&sealed, |tpm, object| {
        let session = tpm.session(SessionKind::Policy, object.handle, &secret)?;
        let name = handle_name(session.handle);
        let policy = [Entity {
            handle: session.handle,
            name: &name,
        }];
        let code = Out::new().u32(Command::Duplicate.code());
        tpm.run(Command::PolicyCommandCode, &policy, code, Authority::None)?;
        let none = Out::new();
        tpm.run(Command::PolicyAuthValue, &policy, none, Authority::None)?;
        let entities = [object, no_parent[0]];
        let authority = Authority::Session(session, 0);
        assert!(
            tpm.run(Command::Duplicate, &entities, duplicate(), authority)
                .is_err()
        );
        Ok(())
    });
    copied.unwrap();
    drop(tpm);

    // Another TPM does not take what was stored.
    machine.new_board();
    std::fs::remove_dir_all(machine.halves()).unwrap();
    let other = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    assert!(other.quote(&stored, &[7], &data).is_err());
}

#[test]
fn a_counter_that_is_removed_and_made_again_goes_on() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let mut tpm = machine.tpm();
    let secret = [9; AUTH_LEN];
    let pcr = tpm.start_up_pcr().unwrap();
    let (sealed, counters) = seal(&mut tpm, &pcr, &secret);
    let demand = start_up(counters);
    let [(counter, first), _] = counters;
    tpm.with_object(&sealed, |tpm, object| {
        assert_eq!(tpm.number(counter, object, &secret)?, first);
        for _ in 0..3 {
            tpm.raise(counter, true, object, &secret)?;
        }
        assert_eq!(tpm.number(counter, object, &secret)?, first + 3);
        // Another secret neither reads nor raises it.
        let other = [8; AUTH_LEN];
        assert!(tpm.number(counter, object, &other).is_err());
        assert!(tpm.raise(counter, true, object, &other).is_err());
        // Nor does it go by the name of a counter that was never raised.
        assert!(tpm.remove_counter(counter, false, object, &secret).is_err());
        tpm.remove_counter(counter, true, object, &secret)?;
        let gone = tpm.number(counter, object, &secret);
        assert_eq!(gone.unwrap_err().context(), COUNTER_GONE);
        let (_, again) = tpm.make_counter(Of::Seal, object, &secret)?;
        assert!(again > first + 3);
        Ok(())
    })
    .unwrap();
    // What demanded a number of the one that is gone does not open.
    assert!(tpm.unseal(&sealed, demand, &secret, &memory(), 32).is_err());
}

#[test]
fn an_old_store_is_refused_in_each_form() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    machine.set_up();
    let old = copy(&machine.store());
    let store = machine.open_store().unwrap();
    store.unlock(PASSPHRASE).unwrap();
    assert_eq!(store.rotate_key().unwrap(), 2);
    drop(store);
    let new = copy(&machine.store());
    machine.start(b"secure boot, first keys");

    // The whole folder, put back.
    put(&old);
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
    // The present record, with the old keyring's digest written into it, and the old keyring.
    put(&new);
    let bytes = |files: &[(PathBuf, Vec<u8>)], name: &str| {
        let found = files.iter().find(|(path, _)| path.ends_with(name));
        found.unwrap().1.clone()
    };
    let (keyring, mut state) = (bytes(&old, "keyring"), bytes(&new, "state"));
    let digest = sha384(&bytes(&new, "keyring"));
    let at = state.windows(48).position(|w| w == digest).unwrap();
    state[at..at + 48].copy_from_slice(&sha384(&keyring));
    std::fs::write(machine.store().join("keyring"), &keyring).unwrap();
    std::fs::write(machine.store().join("state"), &state).unwrap();
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
    let end = state.len() - 48;
    let checksum = sha384(&state[..end]);
    state[end..].copy_from_slice(&checksum);
    std::fs::write(machine.store().join("state"), &state).unwrap();
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
    put(&new);
    machine.open_store().unwrap().unlock(PASSPHRASE).unwrap();
}

#[test]
fn a_dead_tpm_is_a_restore_from_the_export_and_the_backup() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let recovery = machine.set_up();
    let backup = copy(&machine.store());
    let host = machine.open().unwrap();
    let wrapped = host
        .wrap(Export::Checked, None, context(), b"", &ROOT)
        .unwrap();
    drop(host);

    machine.new_board();
    assert!(machine.open().is_err());
    std::fs::remove_dir_all(machine.halves()).unwrap();
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    assert!(host.unwrap(None, context(), b"", &wrapped).is_err());
    // The root key comes from the export, and is wrapped for the new board.
    let wrapped = host
        .wrap(Export::Checked, None, context(), b"", &ROOT)
        .unwrap();
    assert!(
        host.unwrap(None, context(), b"", &wrapped)
            .unwrap()
            .ct_eq(&ROOT)
    );
    host.make_counter().unwrap();
    put(&backup);
    let store = StoredVault::restore(
        &machine.store(),
        config(),
        memory(),
        sink(),
        &recovery,
        b"a new passphrase",
        RestoreAnchor::New(Arc::new(host)),
    )
    .unwrap();
    store.unlock(b"a new passphrase").unwrap();
    let id = *store.object_ids().unwrap().first().unwrap();
    let handle = store
        .open_object(&id, SecretClass::RecoverablePassword)
        .unwrap();
    assert_eq!(
        store.with_plaintext(handle, <[u8]>::to_vec).unwrap(),
        b"kept"
    );
    drop(store);
    put(&backup);
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
}

const OLD: &[u8] = b"secure boot, first keys";
const NEW: &[u8] = b"secure boot, new keys";

/// The reason for the seal's counter: an update that revokes a boot loader must end what was sealed
/// under it, for someone who has a copy of the host's file and can put the firmware's old keys back.
#[test]
fn an_older_host_file_does_not_open_after_an_update_with_the_old_keys_back() {
    // With a store and without one, as on a server with its keys in a database.
    for store in [true, false] {
        let Some(mut machine) = Machine::new() else {
            return;
        };
        if store {
            machine.set_up();
        } else {
            HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
        }
        let old = copy(&machine.halves());
        // Both the copy and the keys are good: it opens before the update.
        machine.start(OLD);
        let host = machine.open().unwrap();
        let wrapped = host
            .wrap(Export::Checked, None, context(), b"", &ROOT)
            .unwrap();
        host.prepare_update().unwrap();
        drop(host);
        let prepared = copy(&machine.halves());
        machine.start(NEW);
        drop(machine.finish().unwrap());
        let finished = copy(&machine.halves());

        machine.start(OLD);
        put(&old);
        assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));
        put(&prepared);
        assert_eq!(kind(machine.open()), Some(ErrorKind::InvalidState));
        assert_eq!(kind(machine.finish()), Some(ErrorKind::InvalidState));
        // Nor does the TPM open it for someone who asks it directly.
        let file = |files: &[(PathBuf, Vec<u8>)]| {
            let found = files.iter().find(|(path, _)| path.ends_with("host-half"));
            found.unwrap().1.clone()
        };
        for files in [&old, &prepared] {
            assert_eq!(
                kind(machine.tpm_opens(&file(files))),
                Some(ErrorKind::PolicyViolation)
            );
        }
        // The new one does not open under the old keys either, and does under the new ones.
        put(&finished);
        assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));
        machine.start(NEW);
        let root = machine
            .open()
            .unwrap()
            .unwrap(None, context(), b"", &wrapped);
        assert!(root.unwrap().ct_eq(&ROOT));
    }
}

#[test]
fn a_planned_update_leaves_the_store_alone() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    machine.set_up();
    // The last one ends an update that did not take place.
    for keys in [NEW, b"third keys", b"third keys"] {
        let host = Arc::new(machine.open().unwrap());
        let store =
            StoredVault::open_anchored(&machine.store(), config(), memory(), sink(), host.clone())
                .unwrap();
        store.unlock(PASSPHRASE).unwrap();
        host.prepare_update().unwrap();
        assert!(host.update_prepared());
        assert_eq!(kind(host.prepare_update()), Some(ErrorKind::InvalidState));
        // Commits go on.
        let number = host.number().unwrap();
        store.rotate_key().unwrap();
        assert_eq!(host.number().unwrap(), number + 1);
        drop((store, host));

        machine.start(keys);
        // The product does not start on it.
        assert_eq!(kind(machine.open()), Some(ErrorKind::InvalidState));
        // Secure Boot must be on.
        let off = machine.finish_with(machine.tpm_with(false));
        assert_eq!(kind(off), Some(ErrorKind::PolicyViolation));
        let host = machine.finish().unwrap();
        assert!(!host.update_prepared());
        assert_eq!(host.number().unwrap(), number + 1);
        drop(host);
        assert_eq!(kind(machine.finish()), Some(ErrorKind::InvalidState));
        machine.open_store().unwrap().unlock(PASSPHRASE).unwrap();
    }
}

/// At each command that is sent to the TPM, before it and after it.
#[test]
fn a_stop_at_any_point_of_an_update_is_finished_afterwards() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    let wrapped = host
        .wrap(Export::Checked, None, context(), b"", &ROOT)
        .unwrap();
    drop(host);
    let old = copy(&machine.halves());
    let opens = |host: HostSeal| {
        let root = host.unwrap(None, context(), b"", &wrapped).unwrap();
        assert!(root.ct_eq(&ROOT));
    };

    let set_up = machine.remember();
    let mut stored_only = 0;
    let commands = stop_at_each(|stop| {
        machine.go_back(&set_up, OLD);
        let (tpm, does) = wired(&machine, Does::default());
        let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
        does.lock().unwrap().stop = Some(stop);
        let prepared = host.prepare_update().is_ok();
        drop(host);
        machine.start(OLD);
        // Stored, and stopped before the earlier files ended: the host does not open then either.
        let stored = kind(machine.open()) == Some(ErrorKind::InvalidState);
        assert!(stored || !prepared);
        stored_only += u32::from(stored && !prepared);
        if stored {
            opens(machine.finish().unwrap());
        }
        opens(machine.open().unwrap());
        prepared
    });
    assert!(commands > 10, "{commands}");
    assert!(stored_only > 0);

    machine.go_back(&set_up, OLD);
    machine.open().unwrap().prepare_update().unwrap();
    let prepared_files = copy(&machine.halves());
    let prepared = machine.remember();
    let mut stopped_with_new = 0;
    let commands = stop_at_each(|stop| {
        machine.go_back(&prepared, NEW);
        let (tpm, does) = wired(&machine, Does::default());
        does.lock().unwrap().stop = Some(stop);
        let finished = machine.finish_with(tpm).is_ok();
        machine.start(NEW);
        if !finished {
            stopped_with_new += u32::from(copy(&machine.halves()) != prepared_files);
            // Nothing opens by itself, and a second stop in the same place changes nothing.
            assert_eq!(kind(machine.open()), Some(ErrorKind::InvalidState));
            let (tpm, does) = wired(&machine, Does::default());
            does.lock().unwrap().stop = Some(stop);
            let _ = machine.finish_with(tpm);
            machine.start(NEW);
            if kind(machine.open()) == Some(ErrorKind::InvalidState) {
                opens(machine.finish().unwrap());
            }
        }
        opens(machine.open().unwrap());
        // And however it went, what was sealed before does not open.
        machine.start(OLD);
        for files in [&old, &prepared_files] {
            put(files);
            assert!(machine.open().is_err());
            assert!(machine.finish().is_err());
        }
        finished
    });
    assert!(commands > 40, "{commands}");
    // Some stops were between the new file and the last write.
    assert!(stopped_with_new > 10, "{stopped_with_new}");
}

/// A stop after the new seal was stored leaves a copy of it. If the firmware's keys change again before
/// the update is finished, that copy is of an older state too.
#[test]
fn a_seal_of_a_stopped_update_does_not_open_later() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    host.prepare_update().unwrap();
    drop(host);
    let mut left = Vec::new();
    for keys in [NEW, b"third keys", b"fourth keys"] {
        machine.start(keys);
        let (tpm, does) = wired(&machine, Does::default());
        does.lock().unwrap().stop = Some(BEFORE_THE_SEAL_ENDS);
        assert!(machine.finish_with(tpm).is_err());
        left.push((
            keys,
            std::fs::read(machine.halves().join("host-half")).unwrap(),
        ));
    }
    machine.start(b"fifth keys");
    drop(machine.finish().unwrap());
    for (keys, file) in left {
        machine.start(keys);
        assert_eq!(
            kind(machine.tpm_opens(&file)),
            Some(ErrorKind::PolicyViolation)
        );
    }
    machine.start(b"fifth keys");
    machine.open().unwrap();
}

/// However often it is, the file stays one that is read again.
#[test]
fn an_update_that_stops_again_and_again_can_still_be_finished() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    host.prepare_update().unwrap();
    drop(host);
    for _ in 0..7 {
        machine.start(NEW);
        let (tpm, does) = wired(&machine, Does::default());
        does.lock().unwrap().stop = Some(BEFORE_THE_SEAL_ENDS);
        let stopped = machine.finish_with(tpm);
        assert_eq!(kind(stopped), Some(ErrorKind::Platform));
    }
    machine.start(NEW);
    drop(machine.finish().unwrap());
    machine.open().unwrap();
}

#[test]
fn a_stop_at_any_point_of_a_set_up_is_done_again() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    std::fs::create_dir_all(machine.halves()).unwrap();
    let empty = machine.remember();
    let commands = stop_at_each(|stop| {
        machine.go_back(&empty, OLD);
        let (tpm, does) = wired(&machine, Does::default());
        does.lock().unwrap().stop = Some(stop);
        let made = HostSeal::create(&machine.halves(), tpm, &memory()).is_ok();
        machine.start(OLD);
        if !made {
            assert_eq!(kind(machine.open()), Some(ErrorKind::InvalidState));
            HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
        }
        machine.open().unwrap();
        made
    });
    assert!(commands > 20, "{commands}");
}

/// After an update that nobody planned, the export makes the host anew. The old seal must go too.
#[test]
fn a_host_that_is_made_anew_ends_its_old_seal_first() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let old = copy(&machine.halves());
    let set_up = machine.remember();
    let index = seal_index(&machine);
    let retire = |machine: &Machine, tpm, export| {
        HostSeal::retire(&machine.halves(), tpm, &memory(), export, index)
    };
    stop_at_each(|stop| {
        machine.go_back(&set_up, NEW);
        assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));
        let unchecked = retire(&machine, machine.tpm(), Export::NotChecked);
        assert_eq!(kind(unchecked), Some(ErrorKind::PolicyViolation));
        let (tpm, does) = wired(&machine, Does::default());
        does.lock().unwrap().stop = Some(stop);
        let done = retire(&machine, tpm, Export::Checked).is_ok();
        machine.start(NEW);
        if !done {
            let _retired = retire(&machine, machine.tpm(), Export::Checked).unwrap();
        }
        assert_eq!(
            kind(retire(&machine, machine.tpm(), Export::Checked)),
            Some(ErrorKind::InvalidState)
        );
        drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
        machine.open().unwrap();
        machine.start(OLD);
        put(&old);
        let refused = machine.open().unwrap_err();
        assert!(
            refused.context() == COUNTER_GONE || refused.kind() == ErrorKind::PolicyViolation,
            "{refused}"
        );
        done
    });

    // An update that stopped has a seal for a number that is still to come. That one goes too.
    machine.go_back(&set_up, OLD);
    machine.open().unwrap().prepare_update().unwrap();
    machine.start(NEW);
    let (tpm, does) = wired(&machine, Does::default());
    does.lock().unwrap().stop = Some(BEFORE_THE_SEAL_ENDS);
    assert!(machine.finish_with(tpm).is_err());
    let stopped = std::fs::read(machine.halves().join("host-half")).unwrap();
    machine.start(NEW);
    let _retired = retire(&machine, machine.tpm(), Export::Checked).unwrap();
    assert!(machine.tpm_opens(&stopped).is_err());

    // On another board there is nothing to end, and the file stays for a person to remove.
    machine.go_back(&set_up, OLD);
    machine.new_board();
    assert_eq!(
        kind(retire(&machine, machine.tpm(), Export::Checked)),
        Some(ErrorKind::IntegrityFailure)
    );
    assert!(machine.halves().join("host-half").exists());
}

/// Neither the file of before the seal had a counter, nor a file whose seal does not demand one.
#[test]
fn a_seal_that_demands_no_number_is_refused() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let path = machine.halves().join("host-half");
    let good = std::fs::read(&path).unwrap();
    let read = HostFile::parse(&good).unwrap();
    let (mut file, host_half) = (read.file, read.half);
    let secret = crate::host::host_secret_of(host_half);
    let mut tpm = machine.tpm();
    let pcr = tpm.start_up_pcr().unwrap();
    let half = tpm
        .unseal(&file.sealed, file.demand(), &secret, &memory(), 32)
        .unwrap();
    // PCR 7 and the host's secret alone, as version 1 had it, with a tag that is right.
    file.sealed = tpm
        .with_object(&file.sealed, |tpm, object| {
            tpm.seal(
                object,
                Demand::Probe,
                &pcr,
                &secret,
                &memory(),
                half.expose(),
            )
        })
        .unwrap();
    drop(tpm);
    let tagged = |body: &[u8]| crate::host::tagged(&half, host_half, body);
    let body = file.body(host_half, &memory()).unwrap();
    std::fs::write(&path, tagged(body.bytes())).unwrap();
    assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));

    // Version 3 had the same layout.
    let mut body = body.bytes().to_vec();
    assert_eq!(body[4], 4);
    body[4] = 3;
    std::fs::write(&path, tagged(&body)).unwrap();
    let refused = machine.open().unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::UnsupportedFormat);
    assert!(refused.context().contains("version 3"), "{refused}");

    // Version 2 had no counter of attempts, and version 1 none of the seal's either.
    for version in [2, 1] {
        body[4] = version;
        let end = body.len();
        body.drain(end - 14..end - 2);
        std::fs::write(&path, tagged(&body)).unwrap();
        let refused = machine.open().unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::UnsupportedFormat);
        let named = format!("version {version}");
        assert!(refused.context().contains(&named), "{refused}");
        assert_eq!(kind(machine.finish()), Some(ErrorKind::UnsupportedFormat));
    }

    std::fs::write(&path, good).unwrap();
    machine.open().unwrap();
}

/// A real TPM refuses a policy once any PCR has moved since, and may put off a write to its memory.
/// Neither says anything about the host.
#[test]
fn a_program_that_starts_meanwhile_or_a_slow_memory_is_no_refusal() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let _ = machine.set_up();
    let open = |programs, slow| {
        let does = Does {
            programs,
            slow,
            ..Does::default()
        };
        let (tpm, _) = wired(&machine, does);
        HostSeal::open(&machine.halves(), tpm, &memory(), machine.named())
    };
    let host = open(3, 2).unwrap();
    let number = host.number().unwrap();
    host.raise(number).unwrap();
    assert_eq!(host.number().unwrap(), number + 1);
    drop(host);
    // Without an end it is an error, but not the one that says the host was changed.
    assert_eq!(kind(open(1_000, 0)), Some(ErrorKind::Platform));
}

#[test]
fn a_changed_host_file_is_refused() {
    let Some(machine) = Machine::new() else {
        return;
    };
    HostSeal::create(&machine.halves(), machine.tpm(), &memory())
        .unwrap()
        .make_counter()
        .unwrap();
    let path = machine.halves().join("host-half");
    let good = std::fs::read(&path).unwrap();
    // The host's half, the sealed object, the seal's counter and its number, the attempts counter and
    // its number, the store's and its first number, the update's flag and the tag.
    let end = good.len();
    for at in [
        0,
        4,
        5,
        60,
        end - 84,
        end - 76,
        end - 72,
        end - 64,
        end - 60,
        end - 52,
        end - 49,
        end - 1,
    ] {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(machine.open().is_err(), "byte {at}");
    }
    std::fs::write(&path, &good[..end - 1]).unwrap();
    assert!(machine.open().is_err());
    std::fs::write(&path, good).unwrap();
    machine.open().unwrap();
}

#[test]
fn a_tpm_that_measured_nothing_or_has_no_sha384_does_not_qualify() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    crate::host::try_it(&mut machine.tpm(), &memory()).unwrap();
    assert_eq!(
        kind(HostSeal::create(
            &machine.halves(),
            machine.tpm_with(false),
            &memory()
        )),
        Some(ErrorKind::PolicyViolation)
    );
    machine.stop();
    let state = machine.dir.join("tpm");
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::create_dir_all(&state).unwrap();
    let made = Process::new("swtpm_setup")
        .args(["--tpm2", "--pcr-banks", "sha256", "--tpmstate"])
        .arg(&state)
        .output();
    if !made.is_ok_and(|out| out.status.success()) {
        to_log("SKIPPED in part: swtpm_setup is not installed or failed");
        return;
    }
    machine.start(b"goes into no bank of SHA-384");
    let refused = crate::host::try_it(&mut machine.tpm(), &memory());
    assert_eq!(kind(refused), Some(ErrorKind::CapabilityUnavailable));
}

/// The index of the seal that the file in the folder is of. In a product a person has it in their notes.
fn seal_index(machine: &Machine) -> u32 {
    let file = std::fs::read(machine.halves().join("host-half")).unwrap();
    HostFile::parse(&file).unwrap().file.seal.0.index
}

fn retire(machine: &Machine, tpm: Tpm, index: u32) -> asr_core::Result<Retired> {
    HostSeal::retire(&machine.halves(), tpm, &memory(), Export::Checked, index)
}

/// What the Unix socket's TPM is asked to say in place of an answer.
fn says(command: Command, code: u32) -> Does {
    Does {
        says: Some((command, code)),
        ..Does::default()
    }
}

/// A TPM that is busy, short of memory or locked out says nothing about the seal, and a person may not
/// be told to remove the file for it.
#[test]
fn a_tpm_that_cannot_do_it_now_is_not_another_tpm() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let open = |tpm| HostSeal::open(&machine.halves(), tpm, &memory(), machine.named());
    let index = seal_index(&machine);
    let retire = |tpm| retire(&machine, tpm, index);
    // Memory for objects, memory for sessions, retry, locked out.
    for code in [0x902, 0x903, 0x922, 0x921] {
        for command in [Command::Load, Command::CreatePrimary] {
            // TPM_RC_RETRY is asked for about a second each time, so once is enough.
            let (tpm, _) = wired(&machine, says(command, code));
            assert_eq!(kind(open(tpm)), Some(ErrorKind::Platform), "{code:x}");
            if code != 0x922 {
                let (tpm, _) = wired(&machine, says(command, code));
                assert_eq!(kind(retire(tpm)), Some(ErrorKind::Platform), "{code:x}");
            }
        }
    }
    // The object's integrity value and its sensitive part, and a key size that the TPM lacks.
    for (command, code, expected) in [
        (Command::Load, 0x1df, ErrorKind::IntegrityFailure),
        (Command::Load, 0x155, ErrorKind::IntegrityFailure),
        (
            Command::CreatePrimary,
            0x2c4,
            ErrorKind::CapabilityUnavailable,
        ),
    ] {
        let (tpm, _) = wired(&machine, says(command, code));
        assert_eq!(kind(open(tpm)), Some(expected), "{code:x}");
    }
    machine.open().unwrap();
}

/// The file is not authenticated when `retire` reads it. With the two counters in each other's place, it
/// must not raise the store's and say that the seal has ended.
#[test]
fn a_counter_does_not_stand_in_for_the_other() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    host.make_counter().unwrap();
    let number = host.number().unwrap();
    drop(host);
    let path = machine.halves().join("host-half");
    let good = std::fs::read(&path).unwrap();
    let read = HostFile::parse(&good).unwrap();
    let (mut file, half) = (read.file, read.half);
    let store = file.counter.as_mut().unwrap();
    std::mem::swap(&mut file.seal.0.index, &mut store.0.index);
    std::mem::swap(&mut file.seal.1, &mut store.1);
    let body = file.body(half, &memory()).unwrap();
    std::fs::write(&path, [body.bytes(), &[0; 48]].concat()).unwrap();
    let retired = retire(&machine, machine.tpm(), seal_index(&machine));
    assert_eq!(kind(retired), Some(ErrorKind::AuthenticationFailed));
    assert!(path.exists());
    std::fs::write(&path, &good).unwrap();
    assert_eq!(machine.open().unwrap().number().unwrap(), number);
}

/// How many counters the TPM has: the handles from the first that an owner's may have.
fn counters(machine: &Machine) -> usize {
    let mut tpm = machine.tpm();
    // TPM_CAP_HANDLES, from 0x01800000, at most 64.
    let asked = Out::new().u32(1).u32(0x0180_0000).u32(64);
    let done = tpm
        .run(Command::GetCapability, &[], asked, Authority::None)
        .unwrap();
    usize::from_be_bytes(
        [&[0; 4], &done.parameters[5..9]]
            .concat()
            .try_into()
            .unwrap(),
    )
}

/// A TPM has room for few counters.
#[test]
fn a_host_that_is_set_up_again_and_again_leaves_no_counter() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    assert_eq!(counters(&machine), 0);
    for _ in 0..3 {
        let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
        host.make_counter().unwrap();
        drop(host);
        assert_eq!(counters(&machine), 3);
        let tpm = machine.tpm();
        let retired = retire(&machine, tpm, seal_index(&machine));
        assert_eq!(retired.unwrap().counters_left, []);
        assert_eq!(counters(&machine), 0);
    }
    // Nor does one that the TPM refused half way.
    for (command, code) in [
        (Command::NvIncrement, 0x149),
        (Command::NvRead, 0x149),
        (Command::Unseal, 0x149),
    ] {
        let (tpm, _) = wired(&machine, says(command, code));
        assert!(HostSeal::create(&machine.halves(), tpm, &memory()).is_err());
        assert_eq!(counters(&machine), 0, "{command:?}");
    }
    // The first object that a set-up makes is there before the counters. The second is the seal.
    let does = Does {
        says_after: 1,
        ..says(Command::Create, 0x149)
    };
    let (tpm, does) = wired(&machine, does);
    assert!(HostSeal::create(&machine.halves(), tpm, &memory()).is_err());
    assert_eq!(does.lock().unwrap().says_after, 0);
    let made = Command::NvIncrement.code().to_be_bytes();
    assert!(contains(&does.lock().unwrap().seen, &made));
    assert_eq!(counters(&machine), 0);
    // Nor one whose file could not be written.
    let unfinished = machine.halves().join("host-half.new");
    std::fs::create_dir(&unfinished).unwrap();
    assert!(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).is_err());
    assert_eq!(counters(&machine), 0);
    std::fs::remove_dir(&unfinished).unwrap();
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    std::fs::create_dir(&unfinished).unwrap();
    assert_eq!(kind(host.make_counter()), Some(ErrorKind::Platform));
    std::fs::remove_dir(&unfinished).unwrap();
    // The host itself does not take that one for its counter either.
    host.make_counter().unwrap();
    let number = host.number().unwrap();
    drop(host);
    assert_eq!(counters(&machine), 3);
    machine.start(OLD);
    assert_eq!(machine.open().unwrap().number().unwrap(), number);
}

/// The file goes first, so nothing but the answer names what the TPM did not remove.
#[test]
fn retire_names_the_counters_that_it_leaves() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    host.make_counter().unwrap();
    drop(host);
    let path = machine.halves().join("host-half");
    let old = std::fs::read(&path).unwrap();
    let file = HostFile::parse(&old).unwrap().file;
    let all = [file.seal.0, file.attempts.0, file.counter.unwrap().0].map(|counter| counter.index);
    let (tpm, _) = wired(&machine, says(Command::NvUndefineSpace, 0x149));
    let retired = retire(&machine, tpm, seal_index(&machine)).unwrap();
    assert_eq!(retired.counters_left, all);
    assert!(!path.exists());
    assert_eq!(counters(&machine), 3);
    assert!(machine.tpm_opens(&old).is_err());
}

/// A counter that could not be read may still be there, so it is named. One that is gone is not.
#[test]
fn retire_names_a_counter_that_it_could_not_read_and_none_that_is_gone() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let path = machine.halves().join("host-half");
    let make = || {
        let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
        host.make_counter().unwrap();
        drop(host);
        std::fs::read(&path).unwrap()
    };
    let old = make();
    let file = HostFile::parse(&old).unwrap().file;
    // Five reads end the seal. Then the TPM is locked out.
    let does = Does {
        says_after: 5,
        ..says(Command::NvRead, 0x921)
    };
    let (tpm, _) = wired(&machine, does);
    let retired = retire(&machine, tpm, seal_index(&machine)).unwrap();
    let all = [file.seal.0, file.attempts.0, file.counter.unwrap().0].map(|counter| counter.index);
    assert_eq!(retired.counters_left, all);
    assert_eq!(counters(&machine), 3);

    let read = make();
    let read = HostFile::parse(&read).unwrap();
    let (mut file, half) = (read.file, read.half);
    let free = &mut file.counter.as_mut().unwrap().0.index;
    *free ^= 1;
    let body = file.body(half, &memory()).unwrap();
    std::fs::write(&path, [body.bytes(), &[0; 48]].concat()).unwrap();
    let tpm = machine.tpm();
    let retired = retire(&machine, tpm, seal_index(&machine)).unwrap();
    assert_eq!(retired.counters_left, []);
}

/// `retire` names what it leaves for a person to remove, so an index where ASR makes no counter is
/// never taken from the file.
#[test]
fn a_file_that_names_an_index_where_asr_makes_no_counter_is_refused() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    host.make_counter().unwrap();
    drop(host);
    let path = machine.halves().join("host-half");
    let good = std::fs::read(&path).unwrap();
    for index in [0x017f_ffff, 0x01c0_0000, 0x8100_0001, 0, u32::MAX] {
        for which in 0..3 {
            let read = HostFile::parse(&good).unwrap();
            let (mut file, half) = (read.file, read.half);
            let counter = match which {
                0 => &mut file.seal.0,
                1 => &mut file.attempts.0,
                _ => &mut file.counter.as_mut().unwrap().0,
            };
            counter.index = index;
            let body = file.body(half, &memory()).unwrap();
            std::fs::write(&path, [body.bytes(), &[0; 48]].concat()).unwrap();
            let retired = retire(&machine, machine.tpm(), index);
            assert_eq!(
                kind(retired),
                Some(ErrorKind::UnsupportedFormat),
                "{index:x}"
            );
        }
    }
    std::fs::write(&path, &good).unwrap();
    machine.open().unwrap();
}

/// The file is not authenticated when `retire` reads it. One that names the counter of another host's
/// store must not cost that store its counter.
#[test]
fn retire_leaves_the_counter_of_another_host_alone() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let other = machine.dir.join("other");
    let make = |folder: &Path| {
        let host = HostSeal::create(folder, machine.tpm(), &memory()).unwrap();
        host.make_counter().unwrap();
        host.number().unwrap()
    };
    make(&machine.halves());
    let number = make(&other);
    let path = machine.halves().join("host-half");
    let bytes = std::fs::read(&path).unwrap();
    let theirs = std::fs::read(other.join("host-half")).unwrap();
    let read = HostFile::parse(&bytes).unwrap();
    let (mut file, half) = (read.file, read.half);
    file.counter = HostFile::parse(&theirs).unwrap().file.counter;
    let body = file.body(half, &memory()).unwrap();
    std::fs::write(&path, [body.bytes(), &[0; 48]].concat()).unwrap();
    let retired = retire(&machine, machine.tpm(), seal_index(&machine));
    // Nor does it send a person to remove it.
    assert_eq!(retired.unwrap().counters_left, []);
    let other = HostSeal::open(&other, machine.tpm(), &memory(), Expected::Any).unwrap();
    assert_eq!(other.number().unwrap(), number);
}

/// An owner may remove the seal's counter. That is for good, and must not read like a TPM that is busy.
#[test]
fn a_counter_that_somebody_removed_has_an_error_of_its_own() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let path = machine.halves().join("host-half");
    let bytes = std::fs::read(&path).unwrap();
    let read = HostFile::parse(&bytes).unwrap();
    let secret = crate::host::host_secret_of(read.half);
    let mut tpm = machine.tpm();
    tpm.with_object(&read.file.sealed, |tpm, object| {
        tpm.remove_counter(read.file.seal.0, true, object, &secret)
    })
    .unwrap();
    drop(tpm);
    let retired = retire(&machine, machine.tpm(), seal_index(&machine));
    for refused in [machine.open().err(), retired.err()] {
        let refused = refused.unwrap();
        assert_eq!(refused.kind(), ErrorKind::InvalidState);
        assert_eq!(refused.context(), COUNTER_GONE);
    }
    assert!(path.exists());
}

/// A full disk at the wrong moment: the operator tries again, and only then updates the firmware.
#[test]
fn an_update_that_was_not_stored_is_prepared_again() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    let unfinished = machine.halves().join("host-half.new");
    std::fs::create_dir(&unfinished).unwrap();
    for _ in 0..2 {
        assert_eq!(kind(host.prepare_update()), Some(ErrorKind::Platform));
        assert!(!host.update_prepared());
    }
    std::fs::remove_dir(&unfinished).unwrap();
    host.prepare_update().unwrap();
    assert!(host.update_prepared());
    assert_eq!(kind(host.prepare_update()), Some(ErrorKind::InvalidState));
    drop(host);
    machine.start(NEW);
    drop(machine.finish().unwrap());
    machine.open().unwrap();
}

/// No `Debug` shows a secret.
#[test]
fn no_type_shows_a_half_or_the_hosts_secret() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let host = HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap();
    let bytes = std::fs::read(machine.halves().join("host-half")).unwrap();
    let half = HostFile::parse(&bytes).unwrap().half;
    let shown = [
        format!("{host:?}{host:#?}"),
        host.with_tpm(|tpm| Ok(format!("{tpm:?}{tpm:#?}"))).unwrap(),
    ]
    .concat();
    for secret in [&half[..], &crate::host::host_secret_of(half)] {
        let list = format!("{:?}", &secret[..4]);
        let hex: String = secret[..4].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(list.trim_matches(['[', ']'])), "{shown}");
        assert!(!shown.to_lowercase().contains(&hex), "{shown}");
    }
    assert!(shown.len() < 200, "{shown}");
}
