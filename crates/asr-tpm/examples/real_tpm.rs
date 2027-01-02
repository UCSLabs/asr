// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The test by hand of `asr-tpm` on a host's real TPM ("Before it is called done").
//! `docs/tpm.md`, "Trying it on a real TPM", says how a person runs it.
//!
//! It makes throwaway halves, a root key and a store in a new folder, takes them through what a product
//! does, and removes them. **It never clears the TPM, extends a PCR or removes an index that it did not
//! make.** It makes three counters, removes them, makes three more, and removes those too, also after an error.
//!
//! Nothing starts it but a person: `cargo test` builds it and runs only its tests, which take a software
//! TPM through the same steps. The program itself has no setting for one. **But it takes whatever TPM the
//! kernel has, and in a virtual machine that is a software one.** So it belongs on the hardware. It warns
//! if it seems to be elsewhere, and does not call that a pass.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("asr-tpm runs on Linux only");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::fs::{DirBuilder, File};
    use std::io::{ErrorKind as Io, Read, Write};
    use std::os::unix::fs::DirBuilderExt as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use asr_core::{
        Capability, CapabilityReport, CapabilityStatus, ErrorKind, Identifier, MemorySink,
        SecurityScope, StoreAnchor as _, TrustDomain,
    };
    use asr_crypto::hash::{hmac_sha384, sha384};
    use asr_crypto::kdf::Argon2idParams;
    use asr_crypto::key_wrap::WrapContext;
    use asr_crypto::random;
    use asr_memory::{BufferKind, LockRequirement, MemoryConfig, SensitiveMemory};
    use asr_secrets::{IntegrityResponse, SecretClass, VaultConfig};
    use asr_storage::StoredVault;
    use asr_tpm::answer::{Answer, HANDLES, HEADER_LEN, PROPERTIES, capabilities};
    use asr_tpm::{Expected, Export, HostSeal, Tpm};

    /// What went wrong, for the person who runs this.
    type Res<T> = Result<T, String>;

    /// It protects a store that lives for a few seconds and holds nothing.
    const PASSPHRASE: &[u8] = b"a throwaway passphrase";
    /// Those of a start-up: firmware, Secure Boot, boot loader, kernel, and systemd's.
    const PCRS: [u8; 9] = [0, 2, 4, 7, 8, 9, 11, 12, 14];
    /// The first line of a run's note. `clean` works on a folder with such a note and on no other.
    const NOTE: &str = "asr real_tpm, version 1: the TPM's indices before the run";

    /// The last line of a run that passed. `docs/tpm.md` takes this one, and no other, for a pass.
    const PASSED: &str = "every step passed";
    const NOT_REAL: &str = "no pass: the steps worked, but this seems to be no real TPM";
    const CLEANED: &str = "cleaned up. This tested nothing";

    pub(super) fn main() -> ExitCode {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let result = match args.as_slice() {
            [what, dir] if what == "run" => run(Path::new(dir)),
            [what, dir] if what == "clean" => clean(Device::Host, Path::new(dir)),
            _ => {
                eprintln!("usage: real_tpm run|clean FOLDER   (as root; `run` makes FOLDER)");
                return ExitCode::from(2);
            }
        };
        match result {
            Ok(line) => {
                println!("RESULT: {line}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                println!("RESULT: FAILED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    /// Try the TPM first, and store nothing in one that does not qualify.
    fn run(dir: &Path) -> Res<&'static str> {
        println!("{}", host());
        let device = Device::Host;
        let (maker, tpm) = maker(&mut *device.raw()?)?;
        println!("{tpm}");
        let not_real = no_real_tpm(&read("/proc/cpuinfo"), &maker);
        if not_real {
            println!(
                "WARNING: a virtual machine or a software TPM. This says nothing of a real one"
            );
        }
        let mut report = CapabilityReport::baseline();
        step("probe", || {
            asr_tpm::probe(&device.memory(), &mut report);
            match report.status(Capability::Tpm2) {
                CapabilityStatus::Available => Ok(()),
                _ => Err(report.reason(Capability::Tpm2).unwrap_or("").to_owned()),
            }
        })
        .map_err(|e| format!("the TPM does not qualify, and nothing was stored in it: {e}"))?;
        Run::new(device, dir)?.whole()?;
        Ok(if not_real { NOT_REAL } else { PASSED })
    }

    /// End a run that was cut off.
    fn clean(device: Device, dir: &Path) -> Res<&'static str> {
        Run::again(device, dir)?.clean()?;
        Ok(CLEANED)
    }

    /// Whether the processor says that this is a guest, or the TPM that it is `swtpm`. Neither is a proof:
    /// a guest can hide that it is one.
    fn no_real_tpm(cpuinfo: &str, maker: &str) -> bool {
        maker == "IBM" || cpuinfo.split_whitespace().any(|word| word == "hypervisor")
    }

    /// Which TPM is asked.
    enum Device {
        /// The host's own, at `/dev/tpmrm0`.
        Host,
        /// A software one at this socket. It is in no program: only a test has it.
        #[cfg(all(test, feature = "test-hooks"))]
        Software(PathBuf),
    }

    trait Stream: Read + Write {}
    impl<T: Read + Write> Stream for T {}

    impl Device {
        fn tpm(&self) -> Res<Tpm> {
            match self {
                Self::Host => Tpm::open().map_err(said),
                #[cfg(all(test, feature = "test-hooks"))]
                Self::Software(socket) => tests::patiently(|| Tpm::software(socket, true)),
            }
        }

        /// The same TPM, for the questions that `asr-tpm` never asks: they only read.
        fn raw(&self) -> Res<Box<dyn Stream>> {
            match self {
                Self::Host => File::options()
                    .read(true)
                    .write(true)
                    .open("/dev/tpmrm0")
                    .map(|file| Box::new(file) as Box<dyn Stream>)
                    .map_err(|e| format!("open /dev/tpmrm0: {e}")),
                #[cfg(all(test, feature = "test-hooks"))]
                Self::Software(socket) => {
                    tests::patiently(|| std::os::unix::net::UnixStream::connect(socket))
                        .map(|stream| Box::new(stream) as Box<dyn Stream>)
                }
            }
        }

        fn memory(&self) -> SensitiveMemory {
            SensitiveMemory::new(MemoryConfig {
                max_sensitive_bytes: 1 << 20,
                max_buffers: 512,
                lock: match self {
                    Self::Host => LockRequirement::Required,
                    #[cfg(all(test, feature = "test-hooks"))]
                    Self::Software(_) => LockRequirement::BestEffort,
                },
                buffers: BufferKind::Heap,
            })
        }

        /// What the kernel reads from this PCR, if it is the kernel's TPM.
        fn kernels_pcr(&self, pcr: u8) -> Res<Option<String>> {
            match self {
                Self::Host => {
                    std::fs::read_to_string(format!("/sys/class/tpm/tpm0/pcr-sha384/{pcr}"))
                        .map(|hex| Some(hex.trim().to_owned()))
                        .map_err(|e| format!("the kernel's PCR {pcr}: {e}"))
                }
                #[cfg(all(test, feature = "test-hooks"))]
                Self::Software(_) => Ok(None),
            }
        }
    }

    /// One run and its folder, which no other process uses while this value lives.
    struct Run {
        device: Device,
        dir: PathBuf,
        /// The indices in the TPM before the run, from the lowest up.
        before: Vec<u32>,
        _lock: File,
    }

    impl Run {
        /// Begin in a folder that is not there yet. What the TPM holds is written down first, so that
        /// `clean` can tell what a run that was cut off has left.
        fn new(device: Device, dir: &Path) -> Res<Self> {
            let before = indices(&mut *device.raw()?)?;
            DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("a run needs a new folder, {}: {e}", dir.display()))?;
            let mut note = String::from(NOTE);
            for index in &before {
                note.push_str(&format!("\n{index:#x}"));
            }
            let path = dir.join("note");
            File::create_new(&path)
                .and_then(|mut file| {
                    file.write_all(note.as_bytes())?;
                    file.sync_all()?;
                    File::open(dir)?.sync_all()
                })
                .map_err(|e| format!("write {}: {e}", path.display()))?;
            Self::again(device, dir)
        }

        /// Take the folder of a run that has begun.
        fn again(device: Device, dir: &Path) -> Res<Self> {
            let not_ours = |e| format!("{} is no folder of this test: {e}", dir.display());
            let mut lock = File::open(dir.join("note")).map_err(|e| not_ours(e.to_string()))?;
            lock.try_lock()
                .map_err(|_| "another process has the folder".to_owned())?;
            let mut note = String::new();
            lock.read_to_string(&mut note)
                .map_err(|e| not_ours(e.to_string()))?;
            let mut lines = note.lines();
            if lines.next() != Some(NOTE) {
                return Err(not_ours("its note says something else".into()));
            }
            let before = lines
                .map(|line| u32::from_str_radix(line.trim_start_matches("0x"), 16))
                .collect::<Result<_, _>>()
                .map_err(|e| not_ours(e.to_string()))?;
            Ok(Self {
                device,
                dir: dir.to_path_buf(),
                before,
                _lock: lock,
            })
        }

        /// Every step, and then the end of the seal and its counters.
        fn whole(&self) -> Res<()> {
            self.and_clean(|| self.steps())
        }

        /// Clean up after `steps`, whatever became of them.
        fn and_clean(&self, steps: impl FnOnce() -> Res<()>) -> Res<()> {
            let steps = catch_unwind(AssertUnwindSafe(steps))
                .unwrap_or_else(|_| Err("a step panicked".into()));
            match (steps, self.clean()) {
                (Ok(()), cleaned) => cleaned,
                (Err(step), Ok(())) => Err(format!("{step}. What it made is removed again")),
                (Err(step), Err(clean)) => Err(format!("{step}. And then: {clean}")),
            }
        }

        fn halves(&self) -> PathBuf {
            self.dir.join("halves")
        }

        fn open(&self) -> Res<HostSeal> {
            let memory = self.device.memory();
            HostSeal::open(&self.halves(), self.device.tpm()?, &memory, Expected::Any).map_err(said)
        }

        fn steps(&self) -> Res<()> {
            let memory = self.device.memory();
            let context = WrapContext::new(b"asr-tpm/real-tpm-test/v1").map_err(said)?;
            let mut root = memory.alloc(32).map_err(said)?;
            random::fill(root.expose_mut()).map_err(said)?;

            let host = step("set up: storage key, seal, counter", || {
                HostSeal::create(&self.halves(), self.device.tpm()?, &memory).map_err(said)
            })?;
            // There is no export. The root key opens nothing, and goes with the folder.
            let wrapped = host
                .wrap(Export::Checked, None, context, b"", root.expose())
                .map_err(said)?;
            let opens = |host: &HostSeal| {
                let got = host.unwrap(None, context, b"", &wrapped).map_err(said)?;
                check(got.ct_eq(root.expose()), "another key came back")
            };
            let seal = host.seal_index();
            drop(host);
            let host = step("open the host again", || {
                let named = Expected::Index(seal);
                HostSeal::open(&self.halves(), self.device.tpm()?, &memory, named).map_err(said)
            })?;
            step("the root key opens", || opens(&host))?;
            self.quote(&host)?;
            let host = self.update(host, seal)?;
            step("the root key still opens", || opens(&host))?;
            drop(host);
            step("the host's older file is refused", || {
                let old = self.dir.join("old-halves");
                refused(
                    HostSeal::open(&old, self.device.tpm()?, &memory, Expected::Any),
                    ErrorKind::PolicyViolation,
                )
            })?;
            self.another_secret()?;
            self.store()?;
            self.counters_go_on()
        }

        /// The host's file with another half in it, and so with another secret. The TPM says no to the
        /// first thing that it is asked, which is the seal's counter. That does not count towards its
        /// lockout. If it opened after all, ASR would refuse the file with another error.
        fn another_secret(&self) -> Res<()> {
            let other = self.dir.join("other-halves");
            copy(&self.halves(), &other)?;
            step("the TPM refuses another host's secret", || {
                let path = other.join("host-half");
                let failed = |e: std::io::Error| format!("change {}: {e}", path.display());
                let mut file = std::fs::read(&path).map_err(failed)?;
                // The half follows the magic and the version.
                *file.get_mut(5).ok_or("the file is too short")? ^= 1;
                std::fs::write(&path, file).map_err(failed)?;
                refused(
                    HostSeal::open(
                        &other,
                        self.device.tpm()?,
                        &self.device.memory(),
                        Expected::Any,
                    ),
                    ErrorKind::AuthenticationFailed,
                )
            })
        }

        /// A counter that is removed and made again must not begin from the start: a number that an old
        /// seal or an old store demands would come back.
        fn counters_go_on(&self) -> Res<()> {
            let last = self.open()?.number().map_err(said)?;
            self.retire()?;
            step("a counter that is made again goes on", || {
                let (tpm, memory) = (self.device.tpm()?, self.device.memory());
                let host = HostSeal::create(&self.halves(), tpm, &memory).map_err(said)?;
                host.make_counter().map_err(said)?;
                let now = host.number().map_err(said)?;
                println!("                 the store's counter was at {last}, and is at {now}");
                check(now > last, "it went back")
            })
        }

        /// The TPM's part of an attestation. No verifier takes part.
        fn quote(&self, host: &HostSeal) -> Res<()> {
            let mut key = [0; asr_tpm::QUOTE_KEY_LEN];
            random::fill(&mut key).map_err(said)?;
            let stored = step("enrol a key for quotes", || host.enrol(&key).map_err(said))?;
            step("a quote of 9 PCRs, and its HMAC", || {
                let quote = host.quote(&stored, &PCRS, &[4; 48]).map_err(said)?;
                let tag = hmac_sha384(&key, &[&sha384(&quote.statement)]).map_err(said)?;
                check(quote.tag == tag, "the HMAC is another one")?;
                check(quote.pcrs.len() == PCRS.len(), "PCRs are missing")?;
                let mut zeros = Vec::new();
                for (pcr, value) in PCRS.iter().zip(&quote.pcrs) {
                    if value.iter().all(|byte| *byte == 0) {
                        zeros.push(*pcr);
                    }
                    let hex: String = value.iter().map(|byte| format!("{byte:02X}")).collect();
                    let kernels = self.device.kernels_pcr(*pcr)?;
                    check(
                        kernels.is_none_or(|kernels| kernels == hex),
                        "a PCR differs from what the kernel reads",
                    )?;
                }
                println!("                 PCRs that are all zeros: {zeros:?} of {PCRS:?}");
                Ok(())
            })
        }

        /// The two steps of a planned update, in which nothing changes.
        fn update(&self, host: HostSeal, seal: u32) -> Res<HostSeal> {
            let memory = self.device.memory();
            copy(&self.halves(), &self.dir.join("old-halves"))?;
            step("prepare an update", || host.prepare_update().map_err(said))?;
            drop(host);
            step("no normal start while an update is prepared", || {
                refused(
                    HostSeal::open(&self.halves(), self.device.tpm()?, &memory, Expected::Any),
                    ErrorKind::InvalidState,
                )
            })?;
            step("finish the update", || {
                HostSeal::finish_update(&self.halves(), self.device.tpm()?, &memory, seal)
                    .map_err(said)
            })
        }

        /// A store with the TPM as its anchor.
        fn store(&self) -> Res<()> {
            let (store, old) = (self.dir.join("store"), self.dir.join("old-store"));
            let sink = || Arc::new(MemorySink::new(64));
            let open = |dir: &Path| -> Res<asr_core::Result<StoredVault>> {
                let (host, memory) = (Arc::new(self.open()?), self.device.memory());
                Ok(StoredVault::open_anchored(
                    dir,
                    config()?,
                    memory,
                    sink(),
                    host,
                ))
            };
            let host = self.open()?;
            step("make the store's counter", || {
                host.make_counter().map_err(said)
            })?;
            let new = step("make a store with the TPM as its anchor", || {
                let (memory, host) = (self.device.memory(), Arc::new(host));
                StoredVault::create_anchored(&store, config()?, memory, sink(), PASSPHRASE, host)
                    .map_err(said)
            })?;
            let id = step("unlock it, and store a secret", || {
                new.vault.unlock(PASSPHRASE).map_err(said)?;
                new.vault
                    .encrypt(SecretClass::RecoverablePassword, b"kept")
                    .map_err(said)
            })?;
            copy(&store, &old)?;
            step("rotate the store's key (a commit)", || {
                new.vault.rotate_key().map_err(said)
            })?;
            drop(new);
            step("the older copy of the store is refused", || {
                refused(open(&old)?, ErrorKind::IntegrityFailure)
            })?;
            step("the present store opens, with its secret", || {
                let vault = open(&store)?.map_err(said)?;
                vault.unlock(PASSPHRASE).map_err(said)?;
                let handle = vault
                    .open_object(&id, SecretClass::RecoverablePassword)
                    .map_err(said)?;
                let same = vault.with_plaintext(handle, |bytes| bytes == b"kept");
                check(same.map_err(said)?, "another secret came back")
            })
        }

        /// End the seal and remove its counters. After an error, say what a person does: the same again
        /// helps only if the TPM could not do it now ([`HostSeal::retire`]).
        fn retire(&self) -> Res<()> {
            let again = "Its counters may still be in the TPM: run `clean` on the folder";
            let by_hand = "Its counters may still be in the TPM, and `clean` alone does not help: \
                 see \"If `clean` cannot end the seal\" in ASR's TPM document";
            let (seal, listed, gone) = step("retire: end the seal, remove the counters", || {
                let (_, new) = self.changes().map_err(|e| format!("{e}. {again}"))?;
                // `retire` wants the seal's index from elsewhere than the file, and changes nothing for a
                // wrong one. So it gets those that this run may have made, and never one from before.
                for index in new {
                    let mut tpm = self.device.tpm().map_err(|e| format!("{e}. {again}"))?;
                    let (halves, memory) = (self.halves(), self.device.memory());
                    // An error in it waits: first the seal has to end.
                    let listed = tpm.counters_like_ours().map_err(said);
                    match HostSeal::retire(&halves, tpm, &memory, Export::Checked, index) {
                        Err(e) if e.kind() == ErrorKind::InvalidArgument => {}
                        Err(e) if e.kind() == ErrorKind::Platform => {
                            return Err(format!("{}. {again}", said(e)));
                        }
                        Err(e) => return Err(format!("{}. {by_hand}", said(e))),
                        Ok(gone) => return Ok((index, listed, gone)),
                    }
                }
                Err(format!("no index that is new is the seal's. {by_hand}"))
            })?;
            if !gone.counters_left.is_empty() {
                println!("      it could not remove {}", list(&gone.counters_left));
            }
            step(
                "the TPM lists the seal before, and no counter of this run after",
                || lists(seal, &listed?, gone.other_counters.as_deref(), &self.before),
            )
        }

        /// End the seal and remove its counters, see that the TPM holds what it held before, and remove
        /// the folder. The folder stays after an error: it names what is left.
        fn clean(&self) -> Res<()> {
            let kept = |e: String| format!("{e}. KEPT {}", self.dir.display());
            let there = self.halves().join("host-half").try_exists();
            if there.map_err(|e| kept(e.to_string()))? {
                self.retire().map_err(kept)?;
            }
            step("the TPM's list of indices is as it was before", || {
                self.compare()
            })
            .map_err(kept)?;
            self.remove().map_err(|e| kept(format!("remove it: {e}")))
        }

        /// The indices that are gone from the TPM since the run began, and those that are new.
        fn changes(&self) -> Res<(Vec<u32>, Vec<u32>)> {
            let now = indices(&mut *self.device.raw()?)?;
            Ok((only_in(&self.before, &now), only_in(&now, &self.before)))
        }

        /// Say what differs, and touch none of it: another program may have made or removed it meanwhile.
        fn compare(&self) -> Res<()> {
            let (gone, new) = self.changes()?;
            if new.is_empty() && gone.is_empty() {
                return Ok(());
            }
            Err(format!(
                "new since the run began: {}; gone since: {}. Another program's may be among them: \
                 \"Counters that are left\" in ASR's TPM document says how to look",
                list(&new),
                list(&gone)
            ))
        }

        /// Remove what a run makes, by name, and the folder only if nothing else is in it.
        fn remove(&self) -> std::io::Result<()> {
            for name in ["halves", "old-halves", "other-halves", "store", "old-store"] {
                match std::fs::remove_dir_all(self.dir.join(name)) {
                    Err(e) if e.kind() != Io::NotFound => return Err(e),
                    _ => {}
                }
            }
            std::fs::remove_file(self.dir.join("note"))?;
            std::fs::remove_dir(&self.dir)
        }
    }

    fn step<T>(name: &str, f: impl FnOnce() -> Res<T>) -> Res<T> {
        let start = Instant::now();
        let result = f();
        let ms = start.elapsed().as_millis();
        match &result {
            Ok(_) => println!("ok    {ms:>6} ms  {name}"),
            Err(e) => println!("FAIL  {ms:>6} ms  {name}: {e}"),
        }
        result.map_err(|e| format!("{name}: {e}"))
    }

    fn said(error: asr_core::Error) -> String {
        format!("{:?}: {}", error.kind(), error.context())
    }

    fn check(ok: bool, otherwise: &str) -> Res<()> {
        if ok { Ok(()) } else { Err(otherwise.into()) }
    }

    fn only_in(all: &[u32], other: &[u32]) -> Vec<u32> {
        all.iter().filter(|i| !other.contains(i)).copied().collect()
    }

    /// Whether the lists of counters that look like ours are right: the one from before `retire`, which has
    /// the seal's, and the one that `retire` gave, which has none that the TPM did not have `before` the run.
    /// An empty list alone says nothing: the TPM may have no other.
    fn lists(seal: u32, listed: &[u32], others: Option<&[u32]>, before: &[u32]) -> Res<()> {
        check(
            listed.contains(&seal),
            "the list from before does not have the seal's counter",
        )?;
        let others = others.ok_or("`retire` did not get the whole list from the TPM")?;
        let new = only_in(others, before);
        check(
            new.is_empty(),
            &format!(
                "`retire` lists what was not there before the run: {}",
                list(&new)
            ),
        )
    }

    fn refused<T>(result: asr_core::Result<T>, with: ErrorKind) -> Res<()> {
        match result {
            Ok(_) => Err("it was accepted".into()),
            Err(error) if error.kind() == with => Ok(()),
            Err(error) => Err(format!("refused for another reason, {}", said(error))),
        }
    }

    fn list(indices: &[u32]) -> String {
        if indices.is_empty() {
            return "none".into();
        }
        let hex: Vec<String> = indices.iter().map(|i| format!("{i:#x}")).collect();
        hex.join(", ")
    }

    fn config() -> Res<VaultConfig> {
        let name = |name: &str| Identifier::new(name).map_err(said);
        Ok(VaultConfig {
            scope: SecurityScope::new(TrustDomain::PersonalSecrets, name("real-tpm-test")?),
            vault: name("throwaway")?,
            policy: name("throwaway")?,
            kdf: Argon2idParams::FLOOR,
            max_wraps_per_key: 1_000,
            auth_failure_limit: 3,
            idle_timeout: Duration::from_secs(600),
            max_session: Duration::from_secs(600),
            on_integrity_failure: IntegrityResponse::Reject,
        })
    }

    /// Copy a folder, as someone with the disk could.
    fn copy(from: &Path, to: &Path) -> Res<()> {
        fn all(from: &Path, to: &Path) -> std::io::Result<()> {
            DirBuilder::new().mode(0o700).create(to)?;
            for entry in std::fs::read_dir(from)? {
                let entry = entry?;
                let to = to.join(entry.file_name());
                if entry.file_type()?.is_dir() {
                    all(&entry.path(), &to)?;
                } else {
                    std::fs::copy(entry.path(), to)?;
                }
            }
            Ok(())
        }
        all(from, to).map_err(|e| format!("copy {}: {e}", from.display()))
    }

    /// `TPM2_GetCapability`: at most 64 things of a kind, from `first` on, as numbers, and whether there
    /// are more. It changes nothing in the TPM.
    fn capability(tpm: &mut dyn Stream, kind: u32, first: u32) -> Res<(bool, Vec<u32>)> {
        const GET_CAPABILITY: u32 = 0x017a;
        let mut command = vec![0x80, 0x01];
        for word in [22, GET_CAPABILITY, kind, first, 64] {
            command.extend(u32::to_be_bytes(word));
        }
        let failed = |e: std::io::Error| format!("ask the TPM what it has: {e}");
        tpm.write_all(&command).map_err(failed)?;
        // The kernel gives the answer in one read, a socket perhaps in pieces.
        let mut answer = vec![0; 4096];
        let mut got = 0;
        loop {
            let room = answer.get_mut(got..).unwrap_or_default();
            let n = tpm.read(room).map_err(failed)?;
            got += n;
            let whole = match answer.first_chunk::<HEADER_LEN>() {
                Some(header) if got >= HEADER_LEN => Some(Answer::length(header).map_err(said)?),
                _ => None,
            };
            if whole.is_some_and(|len| got >= len) {
                break;
            }
            check(n != 0, "the TPM's answer ended early")?;
        }
        answer.truncate(got);
        let answer = Answer::parse(&answer, false, false).map_err(said)?;
        if answer.code != 0 {
            let code = answer.code;
            return Err(format!("the TPM does not say what it has ({code:#x})"));
        }
        capabilities(answer.parameters, kind).map_err(said)
    }

    /// Every index in the TPM's own memory, whoever made it, from the lowest up.
    fn indices(tpm: &mut dyn Stream) -> Res<Vec<u32>> {
        let mut all = Vec::new();
        let mut first = 0x0100_0000;
        loop {
            let (more, some) = capability(tpm, HANDLES, first)?;
            let ordered = some.is_sorted_by(|a, b| a < b) && some.iter().all(|i| *i >= first);
            check(ordered, "the TPM's list of indices is out of order")?;
            all.extend(&some);
            match some.last() {
                Some(last) if more => first = last.saturating_add(1),
                _ => return Ok(all),
            }
        }
    }

    /// Who made the TPM, and a line that says that and its firmware's version, as it says itself.
    fn maker(tpm: &mut dyn Stream) -> Res<(String, String)> {
        let (_, properties) = capability(tpm, PROPERTIES, 0x100)?;
        let (pairs, _) = properties.as_chunks::<2>();
        let value = |name| {
            let pair = pairs.iter().find(|[named, _]| *named == name);
            pair.map_or(0, |[_, value]| *value)
        };
        let text = |names: &[u32]| -> String {
            let bytes = names.iter().flat_map(|name| value(*name).to_be_bytes());
            let shown = bytes.filter(|b| b.is_ascii_graphic() || *b == b' ');
            shown.map(char::from).collect()
        };
        let maker = text(&[0x105]);
        let line = format!(
            "TPM: maker {maker:?}, model {:?}, firmware {:#010x} {:#010x}",
            text(&[0x106, 0x107, 0x108, 0x109]),
            value(0x10b),
            value(0x10c)
        );
        Ok((maker, line))
    }

    /// What the kernel says there, or nothing.
    fn read(path: &str) -> String {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        text.trim().to_owned()
    }

    /// What this ran on, for the record of the chips that were tried. No serial number.
    fn host() -> String {
        let cpus = read("/proc/cpuinfo");
        let cpu = cpus.lines().find_map(|l| l.strip_prefix("model name"));
        let build = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        format!(
            "Host: {} {}, firmware {}, {}, Linux {}\nASR {}, {build} build",
            read("/sys/class/dmi/id/board_vendor"),
            read("/sys/class/dmi/id/board_name"),
            read("/sys/class/dmi/id/bios_version"),
            cpu.unwrap_or("").trim_start_matches([' ', '\t', ':']),
            read("/proc/sys/kernel/osrelease"),
            env!("CARGO_PKG_VERSION"),
        )
    }

    #[cfg(test)]
    mod tests {
        use std::sync::{Mutex, MutexGuard, PoisonError};

        use super::*;

        /// One at a time, for each test that starts a process or takes a folder: a process that another
        /// test starts holds a copy of this one's file locks for a moment, between its `fork` and its
        /// `exec`.
        fn alone() -> MutexGuard<'static, ()> {
            static ALONE: Mutex<()> = Mutex::new(());
            ALONE.lock().unwrap_or_else(PoisonError::into_inner)
        }

        #[test]
        fn a_list_that_is_missing_or_wrong_is_no_pass() {
            let (seal, product) = (0x0180_0005, 0x0180_0001);
            let judged =
                |listed: &[u32], others: Option<&[u32]>| lists(seal, listed, others, &[product]);
            judged(&[product, seal], Some(&[product])).unwrap();
            judged(&[seal], Some(&[])).unwrap();
            for (listed, others, why) in [
                (&[seal][..], None, "the whole list"),
                (&[product], Some(&[product][..]), "the list from before"),
                (
                    &[seal],
                    Some(&[product, 0x0180_0006]),
                    "before the run: 0x1800006",
                ),
            ] {
                let error = judged(listed, others).unwrap_err();
                assert!(error.contains(why), "{error}");
            }
        }

        /// A folder of a test's own, which goes with it.
        struct Place(PathBuf);

        impl Place {
            fn new() -> Self {
                let tag = u64::from_be_bytes(random::array().unwrap());
                let dir = std::env::temp_dir().join(format!("asr-real-tpm-{tag:016x}"));
                DirBuilder::new().mode(0o700).create(&dir).unwrap();
                Self(dir)
            }
        }

        impl Drop for Place {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        /// `clean` must not remove what somebody names by mistake.
        #[test]
        fn a_folder_that_no_run_made_is_left_alone() {
            let _alone = alone();
            let place = Place::new();
            std::fs::create_dir(place.0.join("halves")).unwrap();
            assert!(Run::again(Device::Host, &place.0).is_err());
            for note in ["", "mine", &format!("{NOTE}\nmine")] {
                std::fs::write(place.0.join("note"), note).unwrap();
                assert!(Run::again(Device::Host, &place.0).is_err(), "{note}");
            }
            std::fs::write(place.0.join("note"), format!("{NOTE}\n0x1800001")).unwrap();
            let run = Run::again(Device::Host, &place.0).unwrap();
            assert_eq!(run.before, [0x0180_0001]);
            assert!(Run::again(Device::Host, &place.0).is_err(), "in use");
            std::fs::write(place.0.join("mine"), "").unwrap();
            assert!(run.remove().is_err());
            assert!(place.0.join("mine").exists());
        }

        #[test]
        fn a_guest_and_a_software_tpm_are_told_from_a_real_one() {
            let (real, guest) = ("flags\t\t: fpu vme\n", "flags\t\t: fpu hypervisor vme\n");
            assert!(!no_real_tpm(real, "AMD"));
            assert!(no_real_tpm(guest, "AMD"));
            assert!(no_real_tpm(real, "IBM"));
        }

        #[cfg(feature = "test-hooks")]
        pub(super) use software::patiently;

        /// The same steps on a software TPM. **They say nothing about any real chip.** They are built
        /// where `asr-tpm` has its `test-hooks`: in a test of the whole workspace, as in CI, or with
        /// `--features test-hooks`.
        #[cfg(feature = "test-hooks")]
        mod software {
            use std::process::{Child, Command, Stdio};

            use super::*;

            /// The last connection may still be closing.
            pub(in super::super) fn patiently<T, E: core::fmt::Debug>(
                f: impl Fn() -> Result<T, E>,
            ) -> Res<T> {
                for _ in 0..200 {
                    if let Ok(it) = f() {
                        return Ok(it);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                f().map_err(|e| format!("no software TPM answers: {e:?}"))
            }

            /// Write a line to the log, for a test that did not run or not all of it, with the test's name. Not
            /// `eprintln!`: the test harness keeps to itself what a passing test prints that way.
            fn to_log(line: &str) {
                let test = std::thread::current();
                let test = test.name().unwrap_or("a test");
                let _written = writeln!(std::io::stderr().lock(), "{line} ({test})");
            }

            struct Machine {
                process: Child,
                place: Place,
                _alone: MutexGuard<'static, ()>,
            }

            impl Machine {
                /// `None` if there is no `swtpm`, which a run that needs one takes for a failure.
                fn new() -> Option<Self> {
                    if !cfg!(debug_assertions) {
                        to_log("SKIPPED: a release build refuses a software TPM");
                        return None;
                    }
                    let alone = alone();
                    if Command::new("swtpm").arg("--version").output().is_err() {
                        assert!(
                            std::env::var_os("ASR_REQUIRE_SWTPM").is_none(),
                            "ASR_REQUIRE_SWTPM is set and swtpm is not installed"
                        );
                        to_log("SKIPPED: swtpm is not installed");
                        return None;
                    }
                    let place = Place::new();
                    let (state, socket) = (place.0.join("tpm"), place.0.join("sock"));
                    std::fs::create_dir(&state).unwrap();
                    let process = Command::new("swtpm")
                        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
                        .arg("--tpmstate")
                        .arg(format!("dir={}", state.display()))
                        .arg("--server")
                        .arg(format!("type=unixio,path={}", socket.display()))
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    let machine = Self {
                        process,
                        place,
                        _alone: alone,
                    };
                    let mut tpm = machine.device().tpm().unwrap();
                    tpm.extend(7, &sha384(b"secure boot")).unwrap();
                    Some(machine)
                }

                fn device(&self) -> Device {
                    Device::Software(self.place.0.join("sock"))
                }

                fn dir(&self) -> PathBuf {
                    self.place.0.join("run")
                }

                fn begin(&self) -> Run {
                    Run::new(self.device(), &self.dir()).unwrap()
                }

                fn clean(&self) -> Res<&'static str> {
                    clean(self.device(), &self.dir())
                }

                /// How many wrong secrets the TPM has counted towards its lockout.
                fn lockout_count(&self) -> u32 {
                    let mut raw = self.device().raw().unwrap();
                    let (_, properties) = capability(&mut *raw, PROPERTIES, 0x20e).unwrap();
                    assert_eq!(properties[0], 0x20e);
                    properties[1]
                }

                fn indices(&self) -> Vec<u32> {
                    indices(&mut *self.device().raw().unwrap()).unwrap()
                }

                fn create(&self, dir: &Path) -> HostSeal {
                    let device = self.device();
                    HostSeal::create(dir, device.tpm().unwrap(), &device.memory()).unwrap()
                }

                /// Another product's halves on the same host, which a run must leave as they are.
                fn other(&self) -> PathBuf {
                    self.place.0.join("other")
                }

                fn with_other(self) -> Self {
                    self.create(&self.other()).make_counter().unwrap();
                    assert_eq!(self.indices().len(), 3);
                    self
                }

                fn other_opens(&self) {
                    let device = self.device();
                    let (tpm, memory) = (device.tpm().unwrap(), device.memory());
                    HostSeal::open(&self.other(), tpm, &memory, Expected::Any).unwrap();
                }
            }

            impl Drop for Machine {
                fn drop(&mut self) {
                    let _ = self.process.kill();
                    let _ = self.process.wait();
                }
            }

            #[test]
            fn every_step_passes_and_nothing_stays() {
                let Some(machine) = Machine::new().map(Machine::with_other) else {
                    return;
                };
                let before = machine.indices();
                machine.begin().whole().unwrap();
                assert_eq!(machine.indices(), before);
                assert_eq!(machine.lockout_count(), 0);
                assert!(!machine.dir().exists());
                machine.other_opens();
                let (maker, _) = maker(&mut *machine.device().raw().unwrap()).unwrap();
                assert!(no_real_tpm("", &maker), "{maker}");
            }

            #[test]
            fn a_step_that_fails_or_panics_leaves_no_counter() {
                let Some(machine) = Machine::new().map(Machine::with_other) else {
                    return;
                };
                let before = machine.indices();
                let after = |run: Run, error: &str, expected: &str| {
                    drop(run);
                    assert!(error.contains(expected), "{error}");
                    assert!(error.contains("removed again"), "{error}");
                    assert_eq!(machine.indices(), before);
                    assert!(!machine.dir().exists());
                };
                // The first is in the way when there are two counters, the second when there are three.
                for in_the_way in ["old-halves", "old-store"] {
                    let run = machine.begin();
                    std::fs::create_dir(run.dir.join(in_the_way)).unwrap();
                    let error = run.whole().unwrap_err();
                    after(run, &error, "copy ");
                }
                let run = machine.begin();
                let steps = || {
                    machine.create(&run.halves()).make_counter().unwrap();
                    assert_eq!(machine.indices().len(), before.len() + 3);
                    panic!("a test's own");
                };
                let error = run.and_clean(steps).unwrap_err();
                after(run, &error, "a step panicked");
                machine.other_opens();
            }

            #[test]
            fn clean_ends_a_run_that_was_cut_off() {
                let Some(machine) = Machine::new() else {
                    return;
                };
                let run = machine.begin();
                let host = machine.create(&run.halves());
                host.make_counter().unwrap();
                host.prepare_update().unwrap();
                drop((host, run));
                assert_eq!(machine.indices().len(), 3);
                assert!(Run::new(machine.device(), &machine.dir()).is_err());
                let line = machine.clean().unwrap();
                assert_eq!(line, CLEANED);
                assert!(!line.contains(PASSED));
                assert_eq!(machine.indices(), []);
                assert!(!machine.dir().exists());
            }

            /// `docs/tpm.md`, "If `clean` cannot end the seal".
            #[test]
            fn a_seal_that_clean_cannot_end_is_ended_by_hand() {
                let Some(machine) = Machine::new() else {
                    return;
                };
                let run = machine.begin();
                let host = machine.create(&run.halves());
                let seal = host.seal_index();
                drop((host, run));
                // Somebody removes the counters, and the file still names it.
                let (halves, copied) = (machine.dir().join("halves"), machine.place.0.join("copy"));
                copy(&halves, &copied).unwrap();
                let device = machine.device();
                let (tpm, memory) = (device.tpm().unwrap(), device.memory());
                let gone = HostSeal::retire(&copied, tpm, &memory, Export::Checked, seal).unwrap();
                assert!(gone.counters_left.is_empty());
                for _ in 0..2 {
                    let error = machine.clean().unwrap_err();
                    assert!(error.contains("does not help"), "{error}");
                    assert!(error.contains("KEPT"), "{error}");
                }
                std::fs::remove_file(halves.join("host-half")).unwrap();
                assert_eq!(machine.clean().unwrap(), CLEANED);
                assert!(!machine.dir().exists());
            }

            /// Its index was in the TPM before the run, so `retire` is never given it.
            #[test]
            fn the_seal_of_another_product_is_not_ended() {
                let Some(machine) = Machine::new().map(Machine::with_other) else {
                    return;
                };
                let before = machine.indices();
                let run = machine.begin();
                drop((machine.create(&run.halves()), run));
                let half = machine.dir().join("halves/host-half");
                std::fs::copy(machine.other().join("host-half"), &half).unwrap();
                let error = machine.clean().unwrap_err();
                assert!(error.contains("does not help"), "{error}");
                assert_eq!(machine.indices().len(), before.len() + 2);
                machine.other_opens();
            }

            #[test]
            fn a_counter_that_no_file_names_is_reported_and_not_touched() {
                let Some(machine) = Machine::new() else {
                    return;
                };
                let run = machine.begin();
                drop((machine.create(&run.halves()), run));
                std::fs::remove_file(machine.dir().join("halves/host-half")).unwrap();
                let left = machine.indices();
                assert_eq!(left.len(), 2);
                let error = machine.clean().unwrap_err();
                assert!(error.contains(&list(&left)), "{error}");
                assert!(error.contains("KEPT"), "{error}");
                assert_eq!(machine.indices(), left);
                assert!(machine.dir().exists());
            }
        }
    }
}
