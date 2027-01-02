// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A host file that was put back, stopped half way or belongs to another host changes nothing
//! about what `finish_update`, `retire` and `make_counter` promise.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::tpm::RH_OWNER;

/// The host's file as it is on the disk now.
fn host_file(machine: &Machine) -> Vec<u8> {
    std::fs::read(machine.halves().join("host-half")).unwrap()
}

fn put_file(machine: &Machine, bytes: &[u8]) {
    std::fs::write(machine.halves().join("host-half"), bytes).unwrap();
}

/// Whether the TPM still opens the second object of this file, asked past every check of the file.
fn second_object_opens(machine: &Machine, file: &[u8]) -> bool {
    let read = HostFile::parse(file).unwrap();
    let secret = crate::host::host_secret_of(read.half);
    let update = read.file.update.unwrap();
    let demand = Demand::Update(read.file.seal.0, update.number);
    let opened = machine
        .tpm()
        .unseal(&update.sealed, demand, &secret, &memory(), 32);
    opened.is_ok()
}

fn new_host(machine: &Machine) -> HostSeal {
    HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap()
}

/// Prepare an update on the host as it is, and give the file.
fn prepare(machine: &Machine) -> Vec<u8> {
    machine.open().unwrap().prepare_update().unwrap();
    host_file(machine)
}

/// Finish an update up to `stop`, and give the file.
fn stop_a_finish(machine: &Machine, stop: Stop) -> Vec<u8> {
    let (tpm, does) = wired(machine, Does::default());
    does.lock().unwrap().stop = Some(stop);
    assert!(machine.finish_with(tpm).is_err());
    host_file(machine)
}

#[test]
fn an_update_ends_the_old_seal_whatever_is_written_to_the_folder_meanwhile() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(new_host(&machine));
    let set_up = machine.remember();
    let mut finished = 0;
    for _ in 0..12 {
        machine.go_back(&set_up, OLD);
        let prepared = prepare(&machine);
        // An update that did not take place: PCR 7 is as it was, so the first object opens too.
        machine.start(OLD);
        let (stop, folder) = (AtomicBool::new(false), machine.halves());
        let done = std::thread::scope(|scope| {
            scope.spawn(|| {
                let other = folder.join("another-writer");
                while !stop.load(Ordering::Relaxed) {
                    std::fs::write(&other, &prepared).unwrap();
                    std::fs::rename(&other, folder.join("host-half")).unwrap();
                }
            });
            let done = machine.finish().is_ok();
            stop.store(true, Ordering::Relaxed);
            done
        });
        if done {
            finished += 1;
            assert!(!second_object_opens(&machine, &prepared));
        }
    }
    assert!(finished > 0);
}

#[test]
fn an_update_that_starts_from_a_half_way_file_ends_the_seals_before_it_too() {
    // Whether the second update was prepared, or stopped once its file was stored.
    for stopped in [false, true] {
        let Some(machine) = Machine::new() else {
            return;
        };
        start_from_a_half_way_file(machine, stopped);
    }
}

fn start_from_a_half_way_file(mut machine: Machine, stopped: bool) {
    let host = new_host(&machine);
    let wrapped = host
        .wrap(Export::Checked, None, context(), b"", &ROOT)
        .unwrap();
    drop(host);
    prepare(&machine);
    machine.start(NEW);
    // The file as it is when the seal's counter goes up for the first update, which is then completed.
    let (tpm, does) = wired(&machine, Does::default());
    let path = machine.halves().join("host-half");
    does.lock().unwrap().look = Some((Command::NvIncrement, path, Vec::new()));
    drop(machine.finish_with(tpm).unwrap());
    let half_way = does.lock().unwrap().look.take().unwrap().2;
    assert!(HostFile::parse(&half_way).unwrap().file.update.is_some());

    // It is in the place of the file that the second update prepared, and nothing else is wrong.
    let prepared = if stopped {
        let (tpm, does) = wired(&machine, says(Command::NvIncrement, 0x921));
        let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
        assert_eq!(kind(host.prepare_update()), Some(ErrorKind::Platform));
        drop((host, does));
        host_file(&machine)
    } else {
        prepare(&machine)
    };
    let present = tpm_number(&machine, &prepared);
    machine.start(NEW);
    put_file(&machine, &half_way);
    if !stopped {
        // It is an earlier file, and ends nothing. The one that was prepared does.
        assert_eq!(kind(machine.finish()), Some(ErrorKind::PolicyViolation));
        assert_eq!(tpm_number(&machine, &prepared), present);
        put_file(&machine, &prepared);
    }
    let host = machine.finish().unwrap();
    let root = host.unwrap(None, context(), b"", &wrapped).unwrap();
    assert!(root.ct_eq(&ROOT));
    drop(host);
    assert_eq!(tpm_number(&machine, &prepared), present + 1);
    assert!(!second_object_opens(&machine, &prepared));
    assert!(machine.tpm_opens(&half_way).is_err());
    machine.open().unwrap();
}

/// The number of the seal's counter in the TPM.
fn tpm_number(machine: &Machine, file: &[u8]) -> u64 {
    let read = HostFile::parse(file).unwrap();
    let secret = crate::host::host_secret_of(read.half);
    let (seal, sealed) = (read.file.seal.0, read.file.sealed);
    machine
        .tpm()
        .with_object(&sealed, |tpm, object| tpm.number(seal, object, &secret))
        .unwrap()
}

/// The prepared file is put back between two attempts, as a write that the disk refused leaves it too.
#[test]
fn no_two_attempts_of_an_update_leave_seals_that_open_at_the_same_time() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(new_host(&machine));
    let prepared = prepare(&machine);
    let mut left = Vec::new();
    for keys in [NEW, b"third keys"] {
        machine.start(keys);
        put_file(&machine, &prepared);
        left.push((keys, stop_a_finish(&machine, BEFORE_THE_SEAL_ENDS)));
    }
    machine.start(b"fourth keys");
    put_file(&machine, &prepared);
    drop(machine.finish().unwrap());
    let finished = host_file(&machine);
    for (keys, file) in &left {
        machine.start(keys);
        assert!(machine.tpm_opens(file).is_err());
        put_file(&machine, file);
        assert!(machine.finish().is_err());
    }
    put_file(&machine, &finished);
    machine.start(b"fourth keys");
    machine.open().unwrap();
}

#[test]
fn retire_ends_the_seal_of_a_stopped_update_too() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(new_host(&machine));
    let prepared = prepare(&machine);
    machine.start(NEW);
    let stopped = stop_a_finish(&machine, BEFORE_THE_SEAL_ENDS);
    machine.start(NEW);
    put_file(&machine, &prepared);
    // What a write leaves that stopped before its last step has the host's half too.
    let unfinished = machine.halves().join("host-half.new");
    std::fs::write(&unfinished, &stopped).unwrap();
    // The counters stay, so it is their numbers that end it.
    let (tpm, _) = wired(&machine, says(Command::NvUndefineSpace, 0x149));
    let retired = retire(&machine, tpm, seal_index(&machine)).unwrap();
    assert!(!retired.counters_left.is_empty());
    assert!(machine.tpm_opens(&stopped).is_err());
    assert!(!second_object_opens(&machine, &prepared));
    assert!(!unfinished.exists());
}

#[test]
fn retire_ends_only_the_seal_that_the_caller_names() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let host = new_host(&machine);
    let index = seal_index(&machine);
    drop(host);
    let own = host_file(&machine);
    let folder = machine.dir.join("other");
    drop(HostSeal::create(&folder, machine.tpm(), &memory()).unwrap());
    let other = std::fs::read(folder.join("host-half")).unwrap();
    put_file(&machine, &other);
    let before = (tpm_number(&machine, &own), tpm_number(&machine, &other));
    let refused = retire(&machine, machine.tpm(), index);
    assert_eq!(kind(refused), Some(ErrorKind::InvalidArgument));
    let after = (tpm_number(&machine, &own), tpm_number(&machine, &other));
    assert_eq!(after, before);
    assert_eq!(host_file(&machine), other);
    // With the right file it ends that seal, and the other goes on.
    put_file(&machine, &own);
    let _retired = retire(&machine, machine.tpm(), index).unwrap();
    assert!(machine.tpm_opens(&own).is_err());
    HostSeal::open(&folder, machine.tpm(), &memory(), Expected::Any).unwrap();
}

/// A host with a store, and its file from before the store's counter was made.
fn with_an_earlier_file(machine: &Machine) -> Vec<u8> {
    let host = new_host(machine);
    let earlier = host_file(machine);
    host.make_counter().unwrap();
    let new = StoredVault::create_anchored(
        &machine.store(),
        config(),
        memory(),
        sink(),
        PASSPHRASE,
        Arc::new(host),
    )
    .unwrap();
    new.vault.unlock(PASSPHRASE).unwrap();
    earlier
}

#[test]
fn a_host_has_one_store_counter_whatever_its_file_says() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let earlier = with_an_earlier_file(&machine);
    let old = copy(&machine.store());
    let store = machine.open_store().unwrap();
    store.unlock(PASSPHRASE).unwrap();
    store.rotate_key().unwrap();
    drop(store);
    let present = copy(&machine.store());
    let number = machine.open().unwrap().number().unwrap();
    let all = counters(&machine);

    put_file(&machine, &earlier);
    let refused = machine.open_store().unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::InvalidState);
    assert!(refused.context().contains("older copy"), "{refused}");
    // A write that fails takes the counter from no store.
    let host = machine.open().unwrap();
    let unfinished = machine.halves().join("host-half.new");
    std::fs::create_dir(&unfinished).unwrap();
    assert_eq!(kind(host.make_counter()), Some(ErrorKind::Platform));
    std::fs::remove_dir(&unfinished).unwrap();
    drop(host);
    assert_eq!(counters(&machine), all);

    let host = machine.open().unwrap();
    host.make_counter().unwrap();
    assert_eq!(host.number().unwrap(), number);
    assert!(!host.unused().unwrap());
    // So no second store takes it, which would lock the first one out.
    let second = StoredVault::create_anchored(
        &machine.dir.join("second"),
        config(),
        memory(),
        sink(),
        PASSPHRASE,
        Arc::new(host),
    );
    assert_eq!(kind(second), Some(ErrorKind::InvalidState));
    assert_eq!(counters(&machine), all);
    // The store goes on, and its old copy stays out.
    put(&old);
    assert_eq!(
        kind(machine.open_store()),
        Some(ErrorKind::IntegrityFailure)
    );
    put(&present);
    machine.open_store().unwrap().unlock(PASSPHRASE).unwrap();
}

#[test]
fn a_tpm_that_cannot_say_whether_there_is_a_counter_gets_no_second_one() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let earlier = with_an_earlier_file(&machine);
    let all = counters(&machine);
    put_file(&machine, &earlier);
    let (tpm, does) = wired(&machine, Does::default());
    let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
    does.lock().unwrap().says = Some((Command::NvRead, 0x921));
    assert_eq!(kind(host.make_counter()), Some(ErrorKind::Platform));
    drop(host);
    assert_eq!(counters(&machine), all);
    assert_eq!(host_file(&machine), earlier);

    // `retire` cannot look for it then either, and names where it is.
    let does = Does {
        says_after: 5,
        ..says(Command::NvRead, 0x921)
    };
    let half = HostFile::parse(&earlier).unwrap().half;
    let place = Counter::of_the_store(&crate::host::host_secret_of(half), 0).unwrap();
    let (tpm, _) = wired(&machine, does);
    let retired = retire(&machine, tpm, seal_index(&machine)).unwrap();
    assert_eq!(retired.counters_left.len(), 3);
    assert!(retired.counters_left.contains(&place.index));
}

#[test]
fn retire_with_an_earlier_file_leaves_no_counter() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let earlier = with_an_earlier_file(&machine);
    put_file(&machine, &earlier);
    let retired = retire(&machine, machine.tpm(), seal_index(&machine)).unwrap();
    assert_eq!(retired.counters_left, []);
    assert_eq!(counters(&machine), 0);
}

/// Something else is at the first place when the counter is made, and gone later: a counter like ours, or
/// an index that only the TPM's owner may read.
#[test]
fn a_counter_at_its_second_place_is_found_again() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    for owners in [false, true] {
        second_place(&machine, owners);
        std::fs::remove_dir_all(machine.halves()).unwrap();
        machine.new_board();
    }
}

fn second_place(machine: &Machine, owners: bool) {
    let host = new_host(machine);
    let earlier = host_file(machine);
    let read = HostFile::parse(&earlier).unwrap();
    let place = Counter::of_the_store(&crate::host::host_secret_of(read.half), 0).unwrap();
    let theirs = [7; AUTH_LEN];
    let owner = handle_name(RH_OWNER);
    let owner = Entity {
        handle: RH_OWNER,
        name: &owner,
    };
    host.with_tpm(|tpm| {
        if owners {
            // Written and read with the owner's authority alone, 8 bytes, no policy.
            let public = Out::new()
                .u32(place.index)
                .u16(ALG_SHA384)
                .u32(1 << 1 | 1 << 17)
                .sized(&[])
                .u16(8);
            let parameters = Out::new().sized(&[]).sized(public.bytes());
            let password = Authority::EmptyPassword;
            return tpm
                .run(Command::NvDefineSpace, &[owner], parameters, password)
                .map(|_| 0);
        }
        tpm.with_secret(&theirs, &memory(), |tpm, object| {
            tpm.make_counter_there(place, object, &theirs)
        })
    })
    .unwrap();
    host.make_counter().unwrap();
    let number = host.number().unwrap();
    host.raise(number).unwrap();
    host.with_tpm(|tpm| {
        if owners {
            let index = Entity {
                handle: place.index,
                name: &[],
            };
            let password = Authority::EmptyPassword;
            return tpm
                .run(
                    Command::NvUndefineSpace,
                    &[owner, index],
                    Out::new(),
                    password,
                )
                .map(drop);
        }
        tpm.with_secret(&theirs, &memory(), |tpm, object| {
            tpm.remove_counter(place, true, object, &theirs)
        })
    })
    .unwrap();
    drop(host);
    let all = counters(machine);
    put_file(machine, &earlier);
    let host = machine.open().unwrap();
    host.make_counter().unwrap();
    assert_eq!(host.number().unwrap(), number + 1);
    drop(host);
    assert_eq!(counters(machine), all);
}

/// The folder of a host that is open was renamed, and another host's is in its place: nothing is written
/// or removed there, and no counter is left behind.
#[test]
fn a_host_whose_folder_was_replaced_leaves_the_new_one_alone() {
    let Some(machine) = Machine::new() else {
        return;
    };
    let (halves, aside) = (machine.halves(), machine.dir.join("aside"));
    drop(new_host(&machine));
    let second = host_file(&machine);
    std::fs::rename(&halves, &aside).unwrap();
    drop(new_host(&machine));
    let first = host_file(&machine);
    let there = counters(&machine);
    let host = machine.open().unwrap();
    std::fs::rename(&halves, machine.dir.join("first")).unwrap();
    std::fs::rename(&aside, &halves).unwrap();

    for refused in [host.prepare_update(), host.make_counter()] {
        let error = refused.unwrap_err();
        assert_eq!(
            (error.kind(), error.context()),
            (ErrorKind::InvalidState, "the TPM folder was replaced")
        );
    }
    drop(host);
    assert!(host_file(&machine) == second);
    assert_eq!(counters(&machine), there);
    drop(machine.open().unwrap());
    std::fs::rename(&halves, &aside).unwrap();
    std::fs::rename(machine.dir.join("first"), &halves).unwrap();
    assert!(host_file(&machine) == first);
    drop(machine.open().unwrap());
}

/// At each command: afterwards the host has one counter that works, or is retired and set up again, and
/// no counter is left that nothing names but one that was never raised.
#[test]
fn a_stop_at_any_point_of_making_the_counter_leaves_one_at_most() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(new_host(&machine));
    let set_up = machine.remember();
    let mut found_again = 0;
    let commands = stop_at_each(|stop| {
        machine.go_back(&set_up, OLD);
        let (tpm, does) = wired(&machine, Does::default());
        let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
        does.lock().unwrap().stop = Some(stop);
        let made = host.make_counter().is_ok();
        drop(host);
        machine.start(OLD);
        let host = machine.open().unwrap();
        if !made {
            host.make_counter().unwrap();
            found_again += u32::from(!host.unused().unwrap());
        }
        let number = host.number().unwrap();
        host.raise(number).unwrap();
        drop(host);
        let never_raised = counters(&machine) - 3;
        assert!(never_raised <= 1);
        let retired = retire(&machine, machine.tpm(), seal_index(&machine)).unwrap();
        assert_eq!(retired.counters_left, []);
        assert_eq!(counters(&machine), never_raised);
        made
    });
    assert!(commands > 20, "{commands}");
    assert!(found_again > 0);
}

/// Every stop after the seal's counter went up, one after the other: the update begins again each time.
#[test]
fn an_update_that_stops_after_the_old_seal_ended_can_still_be_finished() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    drop(new_host(&machine));
    let first = prepare(&machine);
    for _ in 0..7 {
        machine.start(NEW);
        let after = Stop {
            done: true,
            ..BEFORE_THE_SEAL_ENDS
        };
        stop_a_finish(&machine, after);
        assert!(!second_object_opens(&machine, &first));
    }
    machine.start(NEW);
    drop(machine.finish().unwrap());
    machine.open().unwrap();
}

/// With the real anchor, at each read and each raise of its counter, before it and after it. The other
/// commands only prepare one of these, so a stop at them leaves the same. Called again, the restore is completed, and the
/// store that it replaces does not open.
#[test]
fn a_stop_at_any_point_of_a_restore_is_done_again() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let recovery = machine.set_up();
    let backup = copy(&machine.store());
    let store = machine.open_store().unwrap();
    store.unlock(PASSPHRASE).unwrap();
    store.rotate_key().unwrap();
    drop(store);
    let present = copy(&machine.store());
    let set_up = machine.remember();
    let place = machine.store();
    let restore = |host| {
        StoredVault::restore(
            &place,
            config(),
            memory(),
            sink(),
            &recovery,
            b"a new passphrase",
            RestoreAnchor::Same(Arc::new(host)),
        )
    };
    let mut stopped_at = |command| {
        stop_at_each(|stop| {
            machine.go_back(&set_up, OLD);
            put(&backup);
            let (tpm, does) = wired(&machine, Does::default());
            let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named()).unwrap();
            does.lock().unwrap().stop = Some(Stop {
                of: Some(command),
                ..stop
            });
            let restored = restore(host).is_ok();
            machine.start(OLD);
            if !restored {
                drop(restore(machine.open().unwrap()).unwrap());
            }
            let store = machine.open_store().unwrap();
            store.unlock(b"a new passphrase").unwrap();
            drop(store);
            for old in [&backup, &present] {
                put(old);
                assert_eq!(
                    kind(machine.open_store()),
                    Some(ErrorKind::IntegrityFailure)
                );
            }
            restored
        })
    };
    assert!(stopped_at(Command::NvRead) >= 4);
    assert_eq!(stopped_at(Command::NvIncrement), 2);
}

/// Firmware that measures nothing leaves PCR 7 as every other host has it, also after its mark or
/// systemd's.
#[test]
fn nothing_is_sealed_to_a_pcr_that_every_host_has() {
    let Some(mut machine) = Machine::new() else {
        return;
    };
    let words: [&[u8]; 5] = [
        &[0; 4],
        &[0xff; 4],
        &[1, 0, 0, 0],
        &[0, 0, 0, 1],
        b"os-separator",
    ];
    for word in words {
        for system in [false, true] {
            machine.start(word);
            if system {
                extend(&mut machine.tpm(), b"os-separator");
            }
            if word == b"os-separator" && system {
                continue;
            }
            let made = HostSeal::create(&machine.halves(), machine.tpm(), &memory());
            assert_eq!(kind(made), Some(ErrorKind::CapabilityUnavailable));
            let probed = crate::host::try_it(&mut machine.tpm(), &memory());
            assert_eq!(kind(probed), Some(ErrorKind::CapabilityUnavailable));
        }
    }
    // An update does not end there either, and is finished once the firmware measures again.
    machine.start(OLD);
    drop(new_host(&machine));
    prepare(&machine);
    machine.start(b"os-separator");
    assert_eq!(
        kind(machine.finish()),
        Some(ErrorKind::CapabilityUnavailable)
    );
    machine.start(NEW);
    drop(machine.finish().unwrap());
    machine.open().unwrap();
}
