// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The whole exchange, with both sides and a software TPM.
//!
//! They need `swtpm`. Without it they pass and say SKIPPED, unless `ASR_REQUIRE_SWTPM` is set, as in
//! CI. **They say nothing about any real chip, firmware or kernel.**

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use asr_core::{Error, ErrorKind, Identifier, Result};
use asr_crypto::hash::{hmac_sha384, sha384};
use asr_crypto::kem::{self, MlKem1024DecapsulationKey, MlKem1024EncapsulationKey};
use asr_crypto::key_wrap::WrapContext;
use asr_memory::{BufferKind, LockRequirement, MemoryConfig, SecretBuf, SensitiveMemory};
use asr_tpm::{Expected, Export, HostSeal, Tpm};

use crate::host::{self, Connection, Enrolment, Surroundings, Waiting};
use crate::message::{Evidence, Purpose, Question};
use crate::programs::tests::unknown;
use crate::programs::{Fault, Programs};
use crate::statement::tests::Fields;
use crate::verifier::{Asked, Refusal, Verifier, fresh};
use crate::{KEY_LEN, PART_LEN, START_UP_PCRS, StartUp};

const ROOT: [u8; 32] = [0x5a; 32];
const GOOD: &[u8] = b"ro quiet";

fn name(text: &str) -> Identifier {
    Identifier::new(text).unwrap()
}

fn context() -> WrapContext {
    WrapContext::new(b"asr-attest-test/root/v1").unwrap()
}

fn memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 1 << 20,
        max_buffers: 512,
        lock: LockRequirement::BestEffort,
        buffers: BufferKind::Heap,
    })
}

/// One at a time: a process that another test starts holds a copy of this one's file locks for a
/// moment.
static ALONE: Mutex<()> = Mutex::new(());

/// A host: a software TPM, and its disk.
struct Machine {
    dir: PathBuf,
    name: Identifier,
    process: Option<Child>,
}

impl Machine {
    fn new(called: &str) -> Self {
        let tag = u64::from_be_bytes(asr_crypto::random::array().unwrap());
        let dir = std::env::temp_dir().join(format!("asr-attest-{tag:016x}"));
        std::fs::create_dir_all(dir.join("tpm")).unwrap();
        let mut machine = Self {
            dir,
            name: name(called),
            process: None,
        };
        machine.start(GOOD);
        machine
    }

    fn stop(&mut self) {
        if let Some(mut process) = self.process.take() {
            process.kill().unwrap();
            process.wait().unwrap();
        }
        let _ = std::fs::remove_file(self.dir.join("sock"));
    }

    /// Start with this kernel command line, as firmware, boot loader and GRUB measure it.
    fn start(&mut self, command_line: &[u8]) {
        self.stop();
        let socket = self.dir.join("sock");
        let process = Command::new("swtpm")
            .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
            .arg("--tpmstate")
            .arg(format!("dir={}", self.dir.join("tpm").display()))
            .arg("--server")
            .arg(format!("type=unixio,path={}", socket.display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.process = Some(process);
        let mut tpm = self.tpm();
        for pcr in [0, 2, 4, 7, 9] {
            tpm.extend(pcr, &sha384(&[pcr])).unwrap();
        }
        tpm.extend(8, &sha384(command_line)).unwrap();
    }

    fn tpm(&self) -> Tpm {
        let socket = self.dir.join("sock");
        for _ in 0..300 {
            if let Ok(tpm) = Tpm::software(&socket, true) {
                return tpm;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Tpm::software(&socket, true).unwrap()
    }

    fn seal(&self) -> HostSeal {
        HostSeal::open(
            &self.dir.join("halves"),
            self.tpm(),
            &memory(),
            Expected::Any,
        )
        .unwrap()
    }

    /// Run a program: the kernel adds a line to its list, and extends PCR 10 with it.
    fn run(&self, list: &mut Vec<u8>, path: &str, digest: [u8; 48]) {
        let (line, extended) = crate::programs::tests::entry("ima-ng", Some(digest), path);
        list.extend(line);
        self.tpm().extend(10, &extended).unwrap();
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A host that was set up with two verifiers, and what it has on its disk.
struct SetUp {
    machine: Machine,
    verifiers: [Verifier; 2],
    enrolments: [Enrolment; 2],
    wrapped: Vec<u8>,
    good: StartUp,
    /// The kernel's list of what ran since the start, as the product is given it.
    list: Vec<u8>,
}

fn copy(secret: &SecretBuf) -> SecretBuf {
    secret.try_clone_into(&memory()).unwrap()
}

impl SetUp {
    /// What a person does on the day that a host is set up.
    fn new(called: &str) -> Self {
        let machine = Machine::new(called);
        let seal = HostSeal::create(&machine.dir.join("halves"), machine.tpm(), &memory()).unwrap();
        let part = fresh(&memory(), PART_LEN).unwrap();
        let good = seal.quote(&enrol_key(&seal).1, &START_UP_PCRS, &[0; 48]);
        let good: StartUp = good.unwrap().pcrs.try_into().unwrap();
        let mut enrolments = Vec::new();
        let verifiers = ["first", "second"].map(|verifier| {
            let (key, stored) = enrol_key(&seal);
            enrolments.push(Enrolment {
                host: machine.name.clone(),
                verifier: name(verifier),
                key: stored,
            });
            let mut verifier = Verifier::new(name(verifier));
            verifier.enrol(&machine.name, key, copy(&part)).unwrap();
            verifier.allow_start_up(&machine.name, good).unwrap();
            verifier
        });
        let part = part.expose().try_into().unwrap();
        let wrapped = seal
            .wrap(Export::Checked, Some(part), context(), b"root", &ROOT)
            .unwrap();
        Self {
            machine,
            verifiers,
            enrolments: enrolments.try_into().unwrap(),
            wrapped,
            good,
            list: Vec::new(),
        }
    }

    /// The host's answer to a question of its first verifier.
    fn answer(&self, asked: &Asked, list: &[u8]) -> (Vec<u8>, Waiting) {
        let list = || Ok(list.to_vec());
        let question = asked.to_bytes();
        self.enrolments[0]
            .answer(&self.machine.seal(), &memory(), &question, list)
            .unwrap()
    }

    fn ask(&self, purpose: Purpose) -> Asked {
        self.verifiers[0].ask(&self.machine.name, purpose).unwrap()
    }

    /// One start of the product, with these verifiers up. What it opened, and what a person was told.
    fn start(&self, up: [bool; 2]) -> (Result<SecretBuf>, Vec<(Identifier, Error)>) {
        self.start_through(up, |answer| answer)
    }

    fn start_through(
        &self,
        up: [bool; 2],
        on_the_way: fn(Vec<u8>) -> Vec<u8>,
    ) -> (Result<SecretBuf>, Vec<(Identifier, Error)>) {
        let seal = self.machine.seal();
        let mut wires = [0, 1].map(|n| Wire {
            verifier: up[n].then_some(&self.verifiers[n]),
            host: &self.machine.name,
            asked: None,
            on_the_way,
        });
        let mut verifiers: Vec<_> = wires
            .iter_mut()
            .zip(&self.enrolments)
            .map(|(connection, enrolment)| host::Verifier {
                enrolment,
                connection,
            })
            .collect();
        let mut product = Product {
            seal: &seal,
            wrapped: &self.wrapped,
            list: &self.list,
            told: Vec::new(),
            pauses: Vec::new(),
        };
        let opened = host::open_with_a_verifier(&seal, &memory(), &mut verifiers, &mut product);
        if opened.is_err() {
            // One second, then twice as long each time, and never more than a minute.
            let seconds: Vec<_> = product.pauses.iter().map(Duration::as_secs).collect();
            assert_eq!(seconds, [1, 2, 4, 8, 16, 32, 60, 60]);
        }
        (opened, product.told)
    }
}

/// A new key of a verifier's, and what the host stores of it.
fn enrol_key(seal: &HostSeal) -> (SecretBuf, Vec<u8>) {
    let key = fresh(&memory(), KEY_LEN).unwrap();
    let stored = seal.enrol(key.expose().try_into().unwrap()).unwrap();
    (key, stored)
}

struct Wire<'a> {
    verifier: Option<&'a Verifier>,
    host: &'a Identifier,
    asked: Option<Asked>,
    on_the_way: fn(Vec<u8>) -> Vec<u8>,
}

const DOWN: Error = Error::new(ErrorKind::Platform, "no answer");
const REFUSED: Error = Error::new(ErrorKind::AuthenticationFailed, "refused");

impl Connection for Wire<'_> {
    fn question(&mut self) -> Result<Vec<u8>> {
        let asked = self.verifier.ok_or(DOWN)?.ask(self.host, Purpose::Start)?;
        let bytes = asked.to_bytes();
        self.asked = Some(asked);
        Ok(bytes)
    }

    fn part(&mut self, evidence: &[u8]) -> Result<Vec<u8>> {
        let asked = self.asked.take().ok_or(DOWN)?;
        let part = self.verifier.ok_or(DOWN)?.check(asked, evidence);
        part.ok().flatten().map(self.on_the_way).ok_or(REFUSED)
    }
}

struct Product<'a> {
    seal: &'a HostSeal,
    wrapped: &'a [u8],
    list: &'a [u8],
    told: Vec<(Identifier, Error)>,
    pauses: Vec<Duration>,
}

impl Surroundings for Product<'_> {
    type Opened = SecretBuf;

    fn open(&mut self, part: &[u8; PART_LEN]) -> Result<SecretBuf> {
        self.seal
            .unwrap(Some(part), context(), b"root", self.wrapped)
    }

    fn failed(&mut self, verifier: &Identifier, error: Error) {
        self.told.push((verifier.clone(), error));
    }

    fn programs(&mut self) -> Result<Vec<u8>> {
        Ok(self.list.to_vec())
    }

    fn wait(&mut self, pause: Duration) -> bool {
        self.pauses.push(pause);
        self.pauses.len() < 8
    }
}

/// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
/// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
fn to_log(line: &str) {
    use std::io::Write as _;
    let test = std::thread::current();
    let test = test.name().unwrap_or("a test");
    let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
}

/// The tests' lock, or `None` if there is no `swtpm`, which a run that needs one takes for a failure.
fn alone() -> Option<MutexGuard<'static, ()>> {
    if !cfg!(debug_assertions) {
        to_log("SKIPPED: a build without debug assertions refuses a software TPM");
        return None;
    }
    if Command::new("swtpm").arg("--version").output().is_err() {
        assert!(
            std::env::var_os("ASR_REQUIRE_SWTPM").is_none(),
            "ASR_REQUIRE_SWTPM is set and swtpm is not installed"
        );
        to_log("SKIPPED: swtpm is not installed");
        return None;
    }
    Some(ALONE.lock().unwrap_or_else(PoisonError::into_inner))
}

#[test]
fn a_host_starts_by_either_verifier_and_not_without_one() {
    let Some(_alone) = alone() else { return };
    let host = SetUp::new("server");
    let (opened, told) = host.start([true, true]);
    assert!(opened.unwrap().ct_eq(&ROOT));
    assert!(told.is_empty());

    // One is down: the other's part opens the key, and a person hears of the first.
    let (opened, told) = host.start([false, true]);
    assert!(opened.unwrap().ct_eq(&ROOT));
    assert_eq!(told, [(name("first"), DOWN)]);

    // Both are down: no start.
    let (opened, told) = host.start([false, false]);
    assert_eq!(opened.unwrap_err(), DOWN);
    assert_eq!(told.len(), 16);

    // The disk and the TPM alone open nothing, with no part or a made-up one.
    let seal = host.machine.seal();
    for part in [None, Some(&[0; PART_LEN])] {
        assert!(
            seal.unwrap(part, context(), b"root", &host.wrapped)
                .is_err()
        );
    }

    // Both are lost for good: a person wraps the key from its export, with two new verifiers.
    let part = [9; PART_LEN];
    let again = seal
        .wrap(Export::Checked, Some(&part), context(), b"root", &ROOT)
        .unwrap();
    let root = seal
        .unwrap(Some(&part), context(), b"root", &again)
        .unwrap();
    assert!(root.ct_eq(&ROOT));
}

#[test]
fn a_changed_kernel_command_line_gets_nothing_until_a_person_allows_it() {
    let Some(_alone) = alone() else { return };
    let mut host = SetUp::new("server");
    host.machine.start(b"ro quiet init=/bin/sh");
    let (opened, told) = host.start([true, true]);
    assert_eq!(opened.unwrap_err(), REFUSED);
    assert_eq!(told.len(), 16);

    let asked = host.ask(Purpose::Start);
    let (evidence, _) = host.answer(&asked, &[]);
    let refusal = host.verifiers[0].check(asked, &evidence).unwrap_err();
    assert!(refusal.is_about_the_host());
    let Refusal::StartUp { found, differs } = refusal else {
        panic!("{refusal}");
    };
    assert_eq!(differs, [8]);

    let [first, _] = &mut host.verifiers;
    first.allow_start_up(&host.machine.name, *found).unwrap();
    assert!(host.start([true, true]).0.unwrap().ct_eq(&ROOT));

    // And after the update, what was good before it is not.
    let [first, _] = &mut host.verifiers;
    assert!(
        first
            .refuse_start_up(&host.machine.name, &host.good)
            .unwrap()
    );
    host.machine.start(GOOD);
    assert!(host.start([true, false]).0.is_err());
}

#[test]
fn an_answer_counts_once_for_one_host_one_verifier_and_one_key() {
    let Some(_alone) = alone() else { return };
    let host = SetUp::new("server");
    let [first, second] = &host.verifiers;
    let asked = host.ask(Purpose::Start);
    let (evidence, waiting) = host.answer(&asked, &[]);
    let part = first.check(asked, &evidence).unwrap().unwrap();

    // The same answer to the next question.
    let again = first.check(host.ask(Purpose::Start), &evidence);
    assert_eq!(again.unwrap_err(), Refusal::OtherQuestion);
    // To another verifier, which has another key for this host.
    let asked = second.ask(&host.machine.name, Purpose::Start).unwrap();
    assert_eq!(
        second.check(asked, &evidence).unwrap_err(),
        Refusal::NotThisHost
    );
    // From another host.
    let other = SetUp::new("other");
    let asked = first.ask(&host.machine.name, Purpose::Start).unwrap();
    let (foreign, others_wait) = other.answer(&asked, &[]);
    assert_eq!(
        first.check(asked, &foreign).unwrap_err(),
        Refusal::NotThisHost
    );
    // With another public key, or a changed value, tag or statement.
    // `'static`, as `changed` takes a closure for an `Evidence` of any lifetime.
    static MINE: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let mine = MlKem1024DecapsulationKey::from_seed(&[1; 64]).encapsulation_key();
        mine.to_bytes()
    });
    let changed = |change: &dyn Fn(&mut Evidence<'_>)| {
        let asked = host.ask(Purpose::Start);
        let (evidence, _) = host.answer(&asked, &[]);
        let mut evidence = Evidence::parse(&evidence).unwrap();
        change(&mut evidence);
        first.check(asked, &evidence.encode().unwrap())
    };
    assert!(changed(&|_| ()).is_ok());
    let exchanged = changed(&|e| e.public_key = &MINE);
    assert_eq!(exchanged.unwrap_err(), Refusal::OtherQuestion);
    let value = changed(&|e| e.pcrs = &e.pcrs[1..]);
    assert_eq!(value.unwrap_err(), Refusal::OtherQuestion);
    let value = changed(&|e| e.pcrs = &[[7; 48]; 9]);
    assert_eq!(value.unwrap_err(), Refusal::Malformed);
    let tag = changed(&|e| e.tag = &[7; 48]);
    assert_eq!(tag.unwrap_err(), Refusal::NotThisHost);
    let statement = changed(&|e| e.statement = &e.statement[1..]);
    assert_eq!(statement.unwrap_err(), Refusal::NotThisHost);
    assert_eq!(
        first.check(host.ask(Purpose::Start), b"").unwrap_err(),
        Refusal::Malformed
    );

    // The answer opens for who asked, and for no other.
    assert!(others_wait.open(&memory(), &part).is_err());
    let (_, later) = host.answer(&host.ask(Purpose::Start), &[]);
    assert!(later.open(&memory(), &part).is_err());
    let part = waiting.open(&memory(), &part).unwrap();
    let part = part.expose().try_into().unwrap();
    let root = host
        .machine
        .seal()
        .unwrap(Some(part), context(), b"root", &host.wrapped);
    assert!(root.unwrap().ct_eq(&ROOT));
}

/// An answer does not say who made it, and need not.
#[test]
fn a_forged_answer_opens_nothing() {
    let Some(_alone) = alone() else { return };
    let host = SetUp::new("server");
    let before = std::fs::read(host.machine.dir.join("halves/host-half")).unwrap();
    let (opened, _) = host.start_through([true, true], |mut part| {
        let last = part.len() - 1;
        part[last] ^= 1;
        part
    });
    assert_eq!(opened.unwrap_err().kind(), ErrorKind::IntegrityFailure);

    // One that is wrapped as it should be, with a part of the forger's own.
    let asked = host.ask(Purpose::Start);
    let (evidence, waiting) = host.answer(&asked, &[]);
    let evidence = Evidence::parse(&evidence).unwrap();
    let recipient = MlKem1024EncapsulationKey::from_bytes(evidence.public_key).unwrap();
    let question = Question::parse(&asked.to_bytes()).unwrap();
    let aad = question
        .answer_aad(&host.machine.name, &name("first"))
        .unwrap();
    let forged = kem::wrap(&recipient, WrapContext::HOST_PART, &aad, &[6; PART_LEN]).unwrap();
    let part = waiting.open(&memory(), &forged).unwrap();
    let part = part.expose().try_into().unwrap();
    let seal = host.machine.seal();
    assert!(
        seal.unwrap(Some(part), context(), b"root", &host.wrapped)
            .is_err()
    );
    // Nothing on the host changed, so the true part still opens it.
    drop(seal);
    let after = std::fs::read(host.machine.dir.join("halves/host-half")).unwrap();
    assert_eq!(before, after);
    assert!(host.start([true, true]).0.unwrap().ct_eq(&ROOT));
}

/// Part 2.
#[test]
fn a_changed_program_gets_nothing() {
    let Some(_alone) = alone() else { return };
    let mut host = SetUp::new("server");
    let mut programs = Programs::default();
    programs.allow("/usr/bin/server", [1; 48]);
    programs.allow("/usr/bin/sh", [2; 48]);
    let who = host.machine.name.clone();
    // A list that would pass a kernel that measures nothing is no list.
    let [first, _] = &mut host.verifiers;
    assert!(first.check_programs(&who, programs.clone()).is_err());
    programs.require("/usr/bin/server");
    first.check_programs(&who, programs).unwrap();

    let mut list = Vec::new();
    let check = |host: &SetUp, list: &[u8]| {
        let asked = host.ask(Purpose::Start);
        let (evidence, _) = host.answer(&asked, list);
        host.verifiers[0].check(asked, &evidence)
    };
    host.machine.run(&mut list, "boot_aggregate", [9; 48]);
    let missing = Refusal::Programs(Fault::Missing("/usr/bin/server".into()));
    assert_eq!(check(&host, &list).unwrap_err(), missing);
    host.machine.run(&mut list, "/usr/bin/server", [1; 48]);
    assert!(check(&host, &list).unwrap().is_some());
    let good = list.clone();
    host.machine.run(&mut list, "/usr/bin/sh", [3; 48]);
    let unknown = Refusal::Programs(unknown(&["/usr/bin/sh"]));
    assert_eq!(check(&host, &list).unwrap_err(), unknown);
    assert!(unknown.is_about_the_host());
    // The host cannot leave the line out.
    let hidden = Refusal::Programs(Fault::NotTheKernels);
    assert_eq!(check(&host, &good).unwrap_err(), hidden);
    // But someone on the way can, or can spoil it, so neither proves anything about the host.
    assert!(!hidden.is_about_the_host());
    let spoilt = check(&host, &list[1..]).unwrap_err();
    assert_eq!(spoilt, Refusal::Programs(Fault::Malformed));
    assert!(!spoilt.is_about_the_host());
}

/// Part 2, for a whole start of a product that gets the kernel's list from its service manager.
#[test]
fn a_product_starts_with_a_list_that_it_was_given() {
    let Some(_alone) = alone() else { return };
    let mut host = SetUp::new("server");
    let who = host.machine.name.clone();
    for verifier in &mut host.verifiers {
        let mut programs = Programs::default();
        programs.allow("/usr/bin/server", [1; 48]);
        programs.require("/usr/bin/server");
        verifier.check_programs(&who, programs).unwrap();
    }
    for (path, digest) in [("boot_aggregate", [9; 48]), ("/usr/bin/server", [1; 48])] {
        host.machine.run(&mut host.list, path, digest);
    }
    let (opened, told) = host.start([true, true]);
    assert!(opened.unwrap().ct_eq(&ROOT));
    assert!(told.is_empty());

    // One unlisted program, and no later start until a reboot.
    host.machine.run(&mut host.list, "/usr/bin/tool", [3; 48]);
    assert_eq!(host.start([true, true]).0.unwrap_err(), REFUSED);
    host.machine.run(&mut host.list, "/usr/bin/server", [1; 48]);
    assert_eq!(host.start([true, true]).0.unwrap_err(), REFUSED);
    host.machine.start(GOOD);
    host.list.clear();
    host.machine.run(&mut host.list, "/usr/bin/server", [1; 48]);
    assert!(host.start([true, true]).0.unwrap().ct_eq(&ROOT));
}

/// A verifier that asks a regular question of a host that starts.
struct WrongQuestion<'a> {
    verifier: &'a Verifier,
    host: &'a Identifier,
    answered: bool,
}

impl Connection for WrongQuestion<'_> {
    fn question(&mut self) -> Result<Vec<u8>> {
        let asked = self.verifier.ask(self.host, Purpose::Regular)?;
        Ok(asked.to_bytes())
    }

    fn part(&mut self, _: &[u8]) -> Result<Vec<u8>> {
        self.answered = true;
        Err(REFUSED)
    }
}

#[test]
fn a_host_that_starts_answers_no_other_question() {
    let Some(_alone) = alone() else { return };
    let host = SetUp::new("server");
    let seal = host.machine.seal();
    let mut wire = WrongQuestion {
        verifier: &host.verifiers[0],
        host: &host.machine.name,
        answered: false,
    };
    let mut product = Product {
        seal: &seal,
        wrapped: &host.wrapped,
        list: &[],
        told: Vec::new(),
        pauses: Vec::new(),
    };
    let mut verifiers = [host::Verifier {
        enrolment: &host.enrolments[0],
        connection: &mut wire,
    }];
    let opened = host::open_with_a_verifier(&seal, &memory(), &mut verifiers, &mut product);
    assert_eq!(opened.unwrap_err().kind(), ErrorKind::InvalidArgument);
    assert!(!wire.answered);
}

#[test]
fn a_regular_check_gives_nothing_out_and_stops_nothing() {
    let Some(_alone) = alone() else { return };
    let mut host = SetUp::new("server");
    let asked = host.ask(Purpose::Regular);
    let (evidence, _) = host.answer(&asked, &[]);
    assert_eq!(host.verifiers[0].check(asked, &evidence), Ok(None));
    // An answer to that is no answer to a start.
    let start = host.verifiers[0].check(host.ask(Purpose::Start), &evidence);
    assert_eq!(start.unwrap_err(), Refusal::OtherQuestion);

    let who = host.machine.name.clone();
    let [first, _] = &mut host.verifiers;
    assert!(first.forget(&who));
    assert!(first.ask(&who, Purpose::Regular).is_err());
}

#[test]
fn a_verifier_keeps_its_hosts_apart_and_refuses_what_measured_nothing() {
    let memory = memory();
    let key = || fresh(&memory, KEY_LEN).unwrap();
    let part = || fresh(&memory, PART_LEN).unwrap();
    let mut verifier = Verifier::new(name("first"));
    let host = name("server");
    assert!(verifier.enrol(&host, part(), part()).is_err());
    verifier.enrol(&host, key(), part()).unwrap();
    let twice = verifier.enrol(&host, key(), part()).unwrap_err();
    assert_eq!(twice.kind(), ErrorKind::InvalidState);

    let mut start_up = [[1; 48]; START_UP_PCRS.len()];
    verifier.allow_start_up(&host, start_up).unwrap();
    assert!(verifier.allow_start_up(&name("other"), start_up).is_err());
    for pcr in [0, 2, 3] {
        for nothing in [[0; 48], [0xff; 48]] {
            start_up[pcr] = nothing;
            assert!(verifier.allow_start_up(&host, start_up).is_err());
        }
        start_up[pcr] = [1; 48];
    }
    assert!(verifier.ask(&name("other"), Purpose::Start).is_err());

    // Nothing that shows the kernel's command line: PCRs 8, 9, 11 and 12. Any one of them will do.
    for nothing in [[0; 48], [0xff; 48]] {
        let mut start_up = [[1; 48]; START_UP_PCRS.len()];
        start_up[4..8].fill(nothing);
        let error = verifier.allow_start_up(&host, start_up).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidArgument);
        assert!(error.to_string().contains("command line"), "{error}");
        for pcr in 4..8 {
            let mut start_up = start_up;
            start_up[pcr] = [1; 48];
            verifier.allow_start_up(&host, start_up).unwrap();
        }
    }
}

/// A PCR that is not empty and still holds nothing of this host's own.
#[test]
fn a_start_up_of_values_that_every_host_has_cannot_be_allowed() {
    let extend = |pcr: [u8; 48], word: &[u8]| sha384(&[pcr, sha384(word)].concat());
    let firmware: [&[u8]; 4] = [&[0; 4], &[0xff; 4], &[1, 0, 0, 0], &[0, 0, 0, 1]];
    let marks = firmware.map(|word| extend([0; 48], word));
    let memory = memory();
    let mut verifier = Verifier::new(name("first"));
    let host = name("server");
    let (key, part) = (fresh(&memory, KEY_LEN), fresh(&memory, PART_LEN));
    verifier.enrol(&host, key.unwrap(), part.unwrap()).unwrap();
    let measured = [[1; 48]; START_UP_PCRS.len()];
    let system = marks.map(|mark| extend(mark, b"os-separator"));
    let alone = extend([0; 48], b"os-separator");
    for mark in marks.into_iter().chain(system).chain([alone]) {
        for pcr in [0, 2, 3] {
            let mut start_up = measured;
            start_up[pcr] = mark;
            let refused = verifier.allow_start_up(&host, start_up).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::InvalidArgument);
            assert!(refused.to_string().contains("measured nothing"));
        }
        let mut start_up = measured;
        start_up[4..8].fill(mark);
        let refused = verifier.allow_start_up(&host, start_up).unwrap_err();
        assert!(refused.to_string().contains("command line"), "{refused}");
        // PCRs 2 and 14 may say nothing.
        let mut start_up = measured;
        (start_up[1], start_up[8]) = (mark, mark);
        verifier.allow_start_up(&host, start_up).unwrap();
    }
}

/// A host with a real key that says what no good TPM would: each statement here has a good tag, so what
/// refuses it comes after the tag. No TPM is needed.
#[test]
fn a_statement_with_a_good_tag_is_still_held_to_the_question() {
    let memory = memory();
    let (me, host) = (name("first"), name("server"));
    let mut verifier = Verifier::new(me.clone());
    let key = fresh(&memory, KEY_LEN).unwrap();
    let part = fresh(&memory, PART_LEN).unwrap();
    let tags = copy(&key);
    verifier.enrol(&host, key, part).unwrap();
    let values = [[1; 48]; START_UP_PCRS.len()];
    verifier.allow_start_up(&host, values).unwrap();
    let public_key = MlKem1024DecapsulationKey::from_seed(&[1; 64])
        .encapsulation_key()
        .to_bytes();

    // The host's answer to `asked`: a statement of these PCRs, with `change` made to its bytes.
    let answer = |asked: &Asked, pcrs: &[u8], values: &[_], change: &dyn Fn(&mut Vec<u8>)| {
        let question = Question::parse(&asked.to_bytes()).unwrap();
        let binding = question.binding(&host, &me, &public_key).unwrap();
        let digest = sha384(values.as_flattened());
        let mut statement = Fields::quote(&binding, pcrs, digest).bytes();
        change(&mut statement);
        let tag = hmac_sha384(tags.expose(), &[&sha384(&statement)]).unwrap();
        let evidence = Evidence {
            public_key: &public_key,
            statement: &statement,
            tag: &tag,
            pcrs: values,
            list: &[],
        };
        evidence.encode().unwrap()
    };
    let check = |pcrs: &[u8], values: &[_], change: &dyn Fn(&mut Vec<u8>)| {
        let asked = verifier.ask(&host, Purpose::Start).unwrap();
        let evidence = answer(&asked, pcrs, values, change);
        verifier.check(asked, &evidence)
    };
    let same = |_: &mut Vec<u8>| ();
    assert!(check(&START_UP_PCRS, &values, &same).unwrap().is_some());

    // Not a quote, and one of SHA-256.
    let kind = check(&START_UP_PCRS, &values, &|s| s[5] = 0x17);
    assert_eq!(kind, Err(Refusal::Malformed));
    let bank = check(&START_UP_PCRS, &values, &|s| {
        let at = s.len() - 48 - 2 - 3 - 1 - 1;
        assert_eq!(s[at], 0x0c);
        s[at] = 0x0b;
    });
    assert_eq!(bank, Err(Refusal::Malformed));
    // As many PCRs as were asked for, with good values, but PCR 16, which any program can reset, for 14.
    let pcrs = [0, 2, 4, 7, 8, 9, 11, 12, 16];
    assert_eq!(check(&pcrs, &values, &same), Err(Refusal::OtherQuestion));
    // The PCRs of the question, and one value more or fewer than those.
    let more = check(&START_UP_PCRS, &[[1; 48]; 10], &same);
    assert_eq!(more, Err(Refusal::OtherQuestion));
    let fewer = check(&START_UP_PCRS, &values[1..], &same);
    assert_eq!(fewer, Err(Refusal::OtherQuestion));

    // Asked before the programs were to be checked, and answered after: ask again.
    let asked = verifier.ask(&host, Purpose::Start).unwrap();
    let evidence = answer(&asked, &START_UP_PCRS, &values, &same);
    let mut programs = Programs::default();
    programs.require("/usr/bin/server");
    verifier.check_programs(&host, programs).unwrap();
    let refusal = verifier.check(asked, &evidence);
    assert_eq!(refusal, Err(Refusal::OtherQuestion));
}

#[test]
fn an_answer_that_is_late_counts_for_nothing() {
    let memory = memory();
    let mut verifier = Verifier::new(name("first"));
    let host = name("server");
    let key = fresh(&memory, KEY_LEN).unwrap();
    let part = fresh(&memory, PART_LEN).unwrap();
    verifier.enrol(&host, key, part).unwrap();
    let after = |wait: Duration| {
        let asked = verifier.ask(&host, Purpose::Start).unwrap();
        let now = std::time::Instant::now() + wait;
        verifier.check_at(asked, b"", now).unwrap_err()
    };
    assert_eq!(after(Duration::from_secs(50)), Refusal::Malformed);
    assert_eq!(after(Duration::from_secs(62)), Refusal::Late);
}
