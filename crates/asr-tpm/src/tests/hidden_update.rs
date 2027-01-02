// SPDX-FileCopyrightText: 2027 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! GHSA-pqf6-gc87-xq23: someone writes the folder, and reads it, while an update is prepared or finished. The
//! object that opens without PCR 7 is never there while a file opens the host and says nothing of it.

use super::*;

const OTHER: &[u8] = b"somebody else's keys";

/// A host's folder, and every file that was ever seen in it.
struct Watched {
    machine: Machine,
    seen: Vec<Vec<u8>>,
}

impl Watched {
    fn new() -> Option<Self> {
        let machine = Machine::new()?;
        drop(HostSeal::create(&machine.halves(), machine.tpm(), &memory()).unwrap());
        let mut watched = Self {
            machine,
            seen: Vec::new(),
        };
        watched.look();
        Some(watched)
    }

    fn file(&self) -> PathBuf {
        self.machine.halves().join("host-half")
    }

    fn put(&self, file: &[u8]) {
        std::fs::write(self.file(), file).unwrap();
    }

    /// Note what is in the folder, whole or not, and give the host's file.
    fn look(&mut self) -> Vec<u8> {
        for name in ["host-half", "host-half.new", "aside"] {
            if let Ok(file) = std::fs::read(self.machine.halves().join(name))
                && !self.seen.contains(&file)
            {
                self.seen.push(file);
            }
        }
        std::fs::read(self.file()).unwrap()
    }

    /// Run `step` with a TPM whose folder is blocked after so many commands. Gives whether it was blocked, and
    /// what was done. The file is in its place again afterwards, as it was when the block began.
    fn blocked<T>(&mut self, after: u32, step: impl FnOnce(&Machine, Tpm) -> T) -> (bool, T) {
        let (tpm, does) = wired(&self.machine, Does::default());
        does.lock().unwrap().block = Some((after, self.machine.halves()));
        let result = step(&self.machine, tpm);
        let blocked = does.lock().unwrap().block.is_none();
        if blocked {
            std::fs::remove_dir(self.file()).unwrap();
            std::fs::rename(self.machine.halves().join("aside"), self.file()).unwrap();
        }
        self.look();
        let _ = std::fs::remove_file(self.machine.halves().join("host-half.new"));
        (blocked, result)
    }

    /// Whether one of the files has an object that opens without PCR 7 now.
    fn object_is_out(&self) -> bool {
        self.seen.iter().any(|file| {
            let read = HostFile::parse(file).unwrap();
            let secret = crate::host::host_secret_of(read.half);
            read.file.update.is_some_and(|update| {
                let demand = Demand::Update(read.file.seal.0, update.number);
                let mut tpm = self.machine.tpm();
                tpm.unseal(&update.sealed, demand, &secret, &memory(), 32)
                    .is_ok()
            })
        })
    }

    /// Whether the host opens with one of the files, so that nobody would know of an update.
    fn opens_with_one(&self) -> bool {
        let there = std::fs::read(self.file()).unwrap();
        let opens = self.seen.iter().any(|file| {
            self.put(file);
            self.machine.open().is_ok()
        });
        self.put(&there);
        opens
    }

    /// What the guide says to do: `finish_update` until the host opens. Then nothing that was ever in the folder
    /// gives the TPM's half to a host that started otherwise.
    fn finish_and_check(&mut self, place: &str) {
        let hidden = self.object_is_out() && self.opens_with_one();
        assert!(!hidden, "{place}: the object is out, and the host opens");
        if self.machine.open().is_err() {
            drop(self.machine.finish().unwrap());
        }
        self.machine.open().unwrap();
        self.look();
        assert!(
            !self.object_is_out(),
            "{place}: finished, and the object is out"
        );
        self.machine.start(OTHER);
        for file in &self.seen {
            assert!(self.machine.tpm_opens(file).is_err(), "{place}");
        }
    }
}

/// From each command of `prepare_update` on.
#[test]
fn a_prepare_that_cannot_store_its_file_leaves_no_hidden_object() {
    let Some(mut watched) = Watched::new() else {
        return;
    };
    let set_up = watched.machine.remember();
    let first = watched.seen.clone();
    let (mut out, mut as_before) = (0, 0);
    for after in 0.. {
        assert!(after < 500, "it never completes");
        watched.machine.go_back(&set_up, OLD);
        watched.seen.clone_from(&first);
        let (blocked, prepared) = watched.blocked(after, |machine, tpm| {
            let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named());
            let Ok(host) = host else { return false };
            let prepared = host.prepare_update().is_ok();
            assert_eq!(host.update_prepared(), prepared);
            prepared
        });
        watched.machine.start(OLD);
        // Blocked after the last store, it is as if nobody had been there.
        assert!(blocked || prepared);
        out += u32::from(!prepared && watched.object_is_out());
        as_before += u32::from(!prepared && watched.machine.open().is_ok());
        watched.finish_and_check(&format!("command {after}"));
        if !blocked {
            break;
        }
    }
    // Both ways to fail were seen: the host goes on as before, and it waits for a person.
    assert!(out > 0 && as_before > 0, "{out} {as_before}");
}

/// The first `finish_update` cannot store its last file, and from each command of the second one on the folder is
/// blocked again. The finished file is the one that could hide what the second one makes.
#[test]
fn a_finish_that_cannot_store_its_file_leaves_no_hidden_object() {
    let Some(mut watched) = Watched::new() else {
        return;
    };
    watched.machine.open().unwrap().prepare_update().unwrap();
    watched.look();
    watched.machine.start(NEW);
    let prepared = watched.machine.remember();
    let first = watched.seen.clone();
    // The last command is before the last store.
    watched.machine.start(NEW);
    let (tpm, does) = wired(&watched.machine, Does::default());
    does.lock().unwrap().count = Some(0);
    drop(watched.machine.finish_with(tpm).unwrap());
    let commands = does.lock().unwrap().count.unwrap();

    watched.machine.go_back(&prepared, NEW);
    watched.seen.clone_from(&first);
    let (blocked, done) = watched.blocked(commands - 1, |machine, tpm| {
        machine.finish_with(tpm).is_ok()
    });
    assert!(blocked && !done);
    let finished = watched.seen.last().unwrap().clone();
    assert!(HostFile::parse(&finished).unwrap().file.update.is_none());
    let half_way = watched.machine.remember();
    let first = watched.seen.clone();

    let mut failed = 0;
    for after in 0.. {
        assert!(after < 500, "it never completes");
        watched.machine.go_back(&half_way, NEW);
        watched.seen.clone_from(&first);
        let (blocked, done) =
            watched.blocked(after, |machine, tpm| machine.finish_with(tpm).is_ok());
        watched.machine.start(NEW);
        failed += u32::from(!done);
        watched.finish_and_check(&format!("command {after}"));
        if !blocked {
            break;
        }
    }
    assert!(failed > 20, "{failed}");
}

/// A file that was changed to say that its seal waits for the next number: the good one still opens afterwards.
#[test]
fn a_number_that_somebody_wrote_in_the_file_raises_no_counter() {
    let Some(watched) = Watched::new() else {
        return;
    };
    let machine = &watched.machine;
    let good = std::fs::read(watched.file()).unwrap();
    machine.open().unwrap().prepare_update().unwrap();
    drop(machine.finish().unwrap());
    let good_now = std::fs::read(watched.file()).unwrap();
    assert!(good != good_now);
    let mut read = HostFile::parse(&good_now).unwrap();
    read.file.attempts.1 += 1;
    read.file.update = Some(crate::file::Update {
        number: read.file.seal.1 - 1,
        sealed: read.file.sealed.clone(),
    });
    let changed = read.file.body(read.half, &memory()).unwrap();
    watched.put(&[changed.bytes(), &[0; 48]].concat());
    assert_eq!(kind(machine.finish()), Some(ErrorKind::PolicyViolation));
    watched.put(&good_now);
    machine.open().unwrap();
}

/// `retire` in place of `finish_update`, whatever a `prepare_update` left. The counters stay in the TPM, so it is
/// their numbers that end every file.
#[test]
fn retire_ends_what_a_prepare_that_was_not_stored_left() {
    let Some(mut watched) = Watched::new() else {
        return;
    };
    let set_up = watched.machine.remember();
    let first = watched.seen.clone();
    let index = seal_index(&watched.machine);
    for after in 0.. {
        assert!(after < 500, "it never completes");
        watched.machine.go_back(&set_up, OLD);
        watched.seen.clone_from(&first);
        let (blocked, _) = watched.blocked(after, |machine, tpm| {
            let host = HostSeal::open(&machine.halves(), tpm, &memory(), machine.named());
            host.and_then(|host| host.prepare_update())
        });
        let (tpm, _) = wired(&watched.machine, says(Command::NvUndefineSpace, 0x149));
        let retired = retire(&watched.machine, tpm, index).unwrap();
        assert!(!retired.counters_left.is_empty());
        assert!(!watched.object_is_out(), "command {after}");
        for file in &watched.seen {
            assert!(watched.machine.tpm_opens(file).is_err(), "command {after}");
        }
        if !blocked {
            break;
        }
    }
}
