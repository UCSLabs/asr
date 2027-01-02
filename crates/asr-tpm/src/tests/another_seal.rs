// SPDX-FileCopyrightText: 2027 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! More than one seal can be good in one TPM, and a folder can have any one's file in it, or none. No call
//! takes what is there for the seal that its caller means.

use super::*;
use crate::NO_HALVES;
use crate::tpm::RH_OWNER;

/// Two hosts on one TPM: that of the machine's folder, and another.
struct Two {
    machine: Machine,
    other: PathBuf,
    /// Their indices.
    own: u32,
    others: u32,
}

impl Two {
    fn new() -> Option<Self> {
        let machine = Machine::new()?;
        let other = machine.dir.join("other");
        let make = |folder: &Path| {
            let host = HostSeal::create(folder, machine.tpm(), &memory()).unwrap();
            host.seal_index()
        };
        let (own, others) = (make(&machine.halves()), make(&other));
        Some(Self {
            machine,
            other,
            own,
            others,
        })
    }

    fn own_file(&self) -> Vec<u8> {
        std::fs::read(self.machine.halves().join("host-half")).unwrap()
    }

    fn others_file(&self) -> Vec<u8> {
        std::fs::read(self.other.join("host-half")).unwrap()
    }

    /// Put a file in the machine's folder.
    fn put(&self, file: &[u8]) {
        std::fs::write(self.machine.halves().join("host-half"), file).unwrap();
    }

    fn open(&self, folder: &Path, expected: Expected) -> asr_core::Result<HostSeal> {
        HostSeal::open(folder, self.machine.tpm(), &memory(), expected)
    }

    fn open_other(&self) -> asr_core::Result<HostSeal> {
        self.open(&self.other, Expected::Index(self.others))
    }

    /// The numbers that the TPM has now for the seal of this file.
    fn numbers(&self, file: &[u8]) -> [u64; 2] {
        let read = HostFile::parse(file).unwrap();
        let secret = crate::host::host_secret_of(read.half);
        let file = read.file;
        [file.seal.0, file.attempts.0].map(|counter| {
            self.machine
                .tpm()
                .with_object(&file.sealed, |tpm, object| {
                    tpm.number(counter, object, &secret)
                })
                .unwrap()
        })
    }

    /// Whether the TPM still opens the second object of this file, which needs no PCR 7.
    fn second_object_opens(&self, file: &[u8]) -> bool {
        let read = HostFile::parse(file).unwrap();
        let secret = crate::host::host_secret_of(read.half);
        let update = read.file.update.unwrap();
        let demand = Demand::Update(read.file.seal.0, update.number);
        let mut tpm = self.machine.tpm();
        tpm.unseal(&update.sealed, demand, &secret, &memory(), 32)
            .is_ok()
    }
}

/// GHSA-m564-44cq-f2fq.
#[test]
fn a_host_opens_only_as_the_seal_that_is_named() {
    let Some(two) = Two::new() else {
        return;
    };
    let (own, others) = (two.own_file(), two.others_file());
    let before = (two.numbers(&own), two.numbers(&others));
    let folder = two.machine.halves();
    two.put(&others);

    let refused = two.open(&folder, Expected::Index(two.own));
    assert_eq!(kind(refused), Some(ErrorKind::InvalidArgument));
    // A caller that names none gets a host on which no update is prepared.
    let host = two.open(&folder, Expected::Any).unwrap();
    assert_eq!(host.seal_index(), two.others);
    assert_eq!(kind(host.prepare_update()), Some(ErrorKind::InvalidState));
    assert!(!host.update_prepared());
    drop(host);

    assert!(two.own_file() == others, "the folder was written to");
    assert_eq!((two.numbers(&own), two.numbers(&others)), before);
    two.open_other().unwrap();
    // With its own file, the update is prepared and finished.
    two.put(&own);
    let host = two.open(&folder, Expected::Index(two.own)).unwrap();
    host.prepare_update().unwrap();
    assert!(host.update_prepared());
    drop(host);
    drop(two.machine.finish().unwrap());
    two.open(&folder, Expected::Index(two.own)).unwrap();
}

/// GHSA-2rvj-g597-x2vw.
#[test]
fn an_update_is_finished_only_for_the_seal_that_is_named() {
    let Some(two) = Two::new() else {
        return;
    };
    let folder = two.machine.halves();
    let host = two.open(&folder, Expected::Index(two.own)).unwrap();
    host.prepare_update().unwrap();
    drop(host);
    two.open_other().unwrap().prepare_update().unwrap();
    let (own, others) = (two.own_file(), two.others_file());
    let before = (two.numbers(&own), two.numbers(&others));
    two.put(&others);

    let finish = || HostSeal::finish_update(&folder, two.machine.tpm(), &memory(), two.own);
    assert_eq!(kind(finish()), Some(ErrorKind::InvalidArgument));
    assert_eq!((two.numbers(&own), two.numbers(&others)), before);
    assert!(two.second_object_opens(&own));
    two.put(&own);
    drop(finish().unwrap());
    assert!(!two.second_object_opens(&own));
    assert!(two.second_object_opens(&others));
}

/// GHSA-pqf6-gc87-xq23.
/// Whether PCR 7 changes afterwards or not.
#[test]
fn no_earlier_file_opens_once_an_update_is_prepared() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let set_up = machine.remember();
    for keys in [OLD, NEW] {
        machine.go_back(&set_up, OLD);
        let earlier = copy(&machine.halves());
        machine.open().unwrap().prepare_update().unwrap();
        let prepared = copy(&machine.halves());

        machine.start(OLD);
        put(&earlier);
        assert_eq!(kind(machine.open()), Some(ErrorKind::PolicyViolation));
        assert_eq!(kind(machine.finish()), Some(ErrorKind::InvalidState));
        put(&prepared);
        machine.start(keys);
        drop(machine.finish().unwrap());
        machine.open().unwrap();
    }
}

/// What the document says to do after "no update was prepared": a host that opens has finished its update,
/// and where the prepared file is lost, the earlier one is enough to end the seal.
#[test]
fn a_finished_update_is_told_from_a_lost_file() {
    let Some(two) = Two::new() else {
        return;
    };
    let folder = two.machine.halves();
    let open = || two.open(&folder, Expected::Index(two.own));
    let finish = || {
        HostSeal::finish_update(&folder, two.machine.tpm(), &memory(), two.own)
            .map(drop)
            .map_err(|e| e.context())
    };
    open().unwrap().prepare_update().unwrap();
    finish().unwrap();
    assert_eq!(finish(), Err("no update was prepared"));
    open().unwrap();

    let earlier = two.own_file();
    open().unwrap().prepare_update().unwrap();
    let prepared = two.own_file();
    two.put(&earlier);
    assert_eq!(finish(), Err("no update was prepared"));
    assert_eq!(kind(open()), Some(ErrorKind::PolicyViolation));
    assert!(two.second_object_opens(&prepared));
    let _retired = retire(&two.machine, two.machine.tpm(), two.own).unwrap();
    assert!(!two.second_object_opens(&prepared));
}

/// The file is stored, and the TPM does not count just then.
#[test]
fn an_update_is_not_prepared_while_an_earlier_file_opens() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let earlier = std::fs::read(machine.halves().join("host-half")).unwrap();
    let (tpm, does) = wired(&machine, Does::default());
    let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
    // The software TPM talks to one at a time, so it is asked through the host that is open.
    let opens = |host: &HostSeal| {
        let read = HostFile::parse(&earlier).unwrap();
        let secret = crate::host::host_secret_of(read.half);
        host.with_tpm(|tpm| {
            tpm.unseal(
                &read.file.sealed,
                read.file.demand(),
                &secret,
                &memory(),
                32,
            )
        })
        .is_ok()
    };
    does.lock().unwrap().says = Some((Command::NvIncrement, 0x921));
    for _ in 0..2 {
        assert_eq!(kind(host.prepare_update()), Some(ErrorKind::Platform));
        assert!(!host.update_prepared());
    }
    // Another write of the file does not make it a prepared one.
    does.lock().unwrap().says = None;
    host.make_counter().unwrap();
    assert!(!host.update_prepared());
    assert!(opens(&host));

    host.prepare_update().unwrap();
    assert!(host.update_prepared());
    assert_eq!(kind(host.prepare_update()), Some(ErrorKind::InvalidState));
    assert!(!opens(&host));
    drop(host);
    drop(machine.finish().unwrap());
    machine.open().unwrap();
}

/// GHSA-hcgf-6fh6-w3qp.
#[test]
fn a_folder_without_a_half_is_not_a_seal_that_has_ended() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let index = seal_index(&machine);
    let path = machine.halves().join("host-half");
    let kept = std::fs::read(&path).unwrap();
    // As after a call that stopped before it changed anything.
    let (tpm, _) = wired(&machine, says(Command::NvIncrement, 0x921));
    assert_eq!(
        kind(retire(&machine, tpm, index)),
        Some(ErrorKind::Platform)
    );

    std::fs::remove_file(&path).unwrap();
    let say = |index| {
        let error = retire(&machine, machine.tpm(), index).unwrap_err();
        (error.kind(), error.context())
    };
    for folder_too in [false, true] {
        if folder_too {
            std::fs::remove_dir_all(machine.halves()).unwrap();
        }
        let (kind, context) = say(index);
        assert_eq!(kind, ErrorKind::InvalidState);
        assert!(context.contains("may be good"), "{context}");
        machine.tpm_opens(&kept).unwrap();
    }
    // A TPM that cannot say gives neither answer.
    let (tpm, _) = wired(&machine, says(Command::NvReadPublic, 0x921));
    assert_eq!(
        kind(retire(&machine, tpm, index)),
        Some(ErrorKind::Platform)
    );
    assert_eq!(say(7).0, ErrorKind::InvalidArgument);

    // What the document says to do.
    std::fs::create_dir(machine.halves()).unwrap();
    std::fs::write(&path, &kept).unwrap();
    let _retired = retire(&machine, machine.tpm(), index).unwrap();
    assert!(machine.tpm_opens(&kept).is_err());
    assert_eq!(say(index), (ErrorKind::InvalidState, NO_HALVES));
}

/// Something that is not like a counter of ours says nothing about a seal.
#[test]
fn another_programs_index_is_no_counter_of_a_seal() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let index = 0x0180_0001;
    let owner = handle_name(RH_OWNER);
    let owner = Entity {
        handle: RH_OWNER,
        name: &owner,
    };
    // Written and read with the owner's authority alone, 8 bytes, no policy.
    let public = Out::new()
        .u32(index)
        .u16(ALG_SHA384)
        .u32(1 << 1 | 1 << 17)
        .sized(&[])
        .u16(8);
    let parameters = Out::new().sized(&[]).sized(public.bytes());
    let mut tpm = machine.tpm();
    tpm.run(
        Command::NvDefineSpace,
        &[owner],
        parameters,
        Authority::EmptyPassword,
    )
    .unwrap();
    assert!(!tpm.has_counter_at(index).unwrap());
    assert!(!tpm.has_counter_at(index + 1).unwrap());
}

/// The operator's tool does not wait for whoever put a pipe there, and makes no file through a link.
#[test]
fn what_is_no_plain_file_in_the_folder_is_refused_at_once() {
    let Some(machine) = Machine::new() else {
        return;
    };
    drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
    let index = seal_index(&machine);
    let elsewhere = machine.dir.join("elsewhere");
    for name in ["lock", "host-half"] {
        let (path, aside) = (machine.halves().join(name), machine.dir.join("aside"));
        std::fs::rename(&path, &aside).unwrap();
        assert!(
            Process::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            kind(retire(&machine, machine.tpm(), index)),
            Some(ErrorKind::Platform),
            "a pipe as {name}"
        );
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_eq!(
            kind(retire(&machine, machine.tpm(), index)),
            Some(ErrorKind::Platform),
            "a link as {name}"
        );
        assert!(!elsewhere.exists());
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
    }
    machine.open().unwrap();
}

/// GHSA-49m7-f3mc-79hf.
/// The other set-up's file is in the folder while a store is restored.
#[test]
fn a_restore_moves_no_anchor_of_another_store() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let recovery = machine.set_up();
    let (own, backup) = (copy(&machine.halves()), copy(&machine.store()));
    std::fs::rename(machine.halves(), machine.dir.join("aside")).unwrap();
    std::fs::rename(machine.store(), machine.dir.join("store-aside")).unwrap();
    machine.set_up();
    let (others, others_store) = (copy(&machine.halves()), copy(&machine.store()));
    let others_number = machine.open().unwrap().number().unwrap();

    put(&backup);
    let restore = |host: HostSeal, say: fn(Arc<dyn StoreAnchor>) -> RestoreAnchor| {
        StoredVault::restore(
            &machine.store(),
            config(),
            memory(),
            sink(),
            &recovery,
            b"a new passphrase",
            say(Arc::new(host)),
        )
    };
    let refused = restore(machine.open().unwrap(), RestoreAnchor::Same);
    assert_eq!(kind(refused), Some(ErrorKind::IntegrityFailure));
    let refused = restore(machine.open().unwrap(), RestoreAnchor::New);
    assert_eq!(kind(refused), Some(ErrorKind::InvalidState));
    assert_eq!(machine.open().unwrap().number().unwrap(), others_number);
    put(&others_store);
    machine.open_store().unwrap().unlock(PASSPHRASE).unwrap();

    // Nor one that nobody named, be it the right one.
    let any =
        || HostSeal::open(&machine.halves(), machine.tpm(), &memory(), Expected::Any).unwrap();
    for halves in [&others, &own] {
        put(halves);
        put(&backup);
        let number = any().number().unwrap();
        for say in [RestoreAnchor::Same, RestoreAnchor::New] {
            let refused = restore(any(), say)
                .map_err(|e| (e.kind(), e.context()))
                .err();
            let (kind, context) = refused.unwrap();
            assert_eq!(kind, ErrorKind::InvalidState);
            assert!(context.contains("nobody said which anchor"), "{context}");
        }
        assert_eq!(any().number().unwrap(), number);
    }

    put(&own);
    let number = machine.open().unwrap().number().unwrap();
    put(&backup);
    drop(restore(machine.open().unwrap(), RestoreAnchor::Same).unwrap());
    assert_eq!(machine.open().unwrap().number().unwrap(), number + 2);
    put(&backup);
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
    put(&others);
    put(&others_store);
    machine.open_store().unwrap();
    machine.stop();
}

/// The counters that a host's file names.
fn named(file: &[u8]) -> Vec<u32> {
    let file = HostFile::parse(file).unwrap().file;
    let mut named = vec![file.seal.0.index, file.attempts.0.index];
    named.extend(file.counter.map(|(counter, _)| counter.index));
    named.sort_unstable();
    named
}

/// GHSA-m5xp-9mfc-hw2g. The file and the record of its index were changed together, so the call cannot know.
/// What it gives back names the seal that was meant.
#[test]
fn retire_lists_the_counters_of_every_other_seal() {
    let Some(two) = Two::new() else {
        return;
    };
    let (own, others) = (two.own_file(), two.others_file());
    two.put(&others);
    let retired = retire(&two.machine, two.machine.tpm(), two.others).unwrap();
    assert!(two.machine.tpm_opens(&others).is_err());
    two.machine.tpm_opens(&own).unwrap();
    assert_eq!(retired.counters_left, []);
    assert_eq!(retired.other_counters, Some(named(&own)));
    // Again, as after a stop: the error has no list, and the caller can still get it.
    let again = retire(&two.machine, two.machine.tpm(), two.others).unwrap_err();
    assert_eq!(again.context(), NO_HALVES);
    let listed = two.machine.tpm().counters_like_ours().unwrap();
    assert_eq!(listed, named(&own));
    // With its own file and index that one ends too, and nothing is left.
    two.put(&own);
    let retired = retire(&two.machine, two.machine.tpm(), two.own).unwrap();
    assert!(two.machine.tpm_opens(&own).is_err());
    assert_eq!(retired.other_counters, Some(vec![]));
    assert_eq!(two.machine.tpm().counters_like_ours().unwrap(), []);
}

/// A store's counter is listed, and so is one that the file names and that is another host's. One that this call
/// could not remove is in the one list alone.
#[test]
fn a_counter_is_in_one_of_the_two_lists() {
    let Some(two) = Two::new() else {
        return;
    };
    two.open_other().unwrap().make_counter().unwrap();
    let (own, others) = (two.own_file(), two.others_file());
    let read = HostFile::parse(&own).unwrap();
    let (mut file, half) = (read.file, read.half);
    file.counter = HostFile::parse(&others).unwrap().file.counter;
    let body = file.body(half, &memory()).unwrap();
    two.put(&[body.bytes(), &[0; 48]].concat());
    let (tpm, _) = wired(&two.machine, says(Command::NvUndefineSpace, 0x149));
    let retired = retire(&two.machine, tpm, two.own).unwrap();
    let mut left = retired.counters_left;
    left.sort_unstable();
    assert_eq!(left, named(&own));
    assert_eq!(named(&others).len(), 3);
    assert_eq!(retired.other_counters, Some(named(&others)));
}

/// The seal ends all the same, and a TPM that does not give the list does not pass for one that has nothing.
#[test]
fn a_list_that_the_tpm_does_not_give_is_not_an_empty_one() {
    for (command, after) in [(Command::GetCapability, 0), (Command::NvReadPublic, 1)] {
        let Some(two) = Two::new() else {
            return;
        };
        let own = two.own_file();
        let does = Does {
            says_after: after,
            ..says(command, 0x921)
        };
        let (tpm, _) = wired(&two.machine, does);
        let retired = retire(&two.machine, tpm, two.own).unwrap();
        assert_eq!(retired.counters_left, []);
        assert_eq!(retired.other_counters, None, "{command:?}");
        assert!(two.machine.tpm_opens(&own).is_err());
    }
}

/// A TPM gives its list in parts: here are more counters than one part holds.
#[test]
fn the_list_goes_on_past_one_answer() {
    let Some(two) = Two::new() else {
        return;
    };
    let mut expected = named(&two.others_file());
    for turn in 0..40 {
        let folder = two.machine.dir.join(format!("more-{turn}"));
        drop(HostSeal::create(&folder, two.machine.tpm(), &memory()).unwrap());
        expected.extend(named(&std::fs::read(folder.join("host-half")).unwrap()));
    }
    expected.sort_unstable();
    assert_eq!(expected.len(), 82);
    let retired = retire(&two.machine, two.machine.tpm(), two.own).unwrap();
    assert_eq!(retired.other_counters, Some(expected));
}
