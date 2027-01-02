// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A host's two halves, what is derived from them, and the counter.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use asr_core::{ANCHOR_TAG_LEN, Error, ErrorKind, Result, StoreAnchor};
use asr_crypto::hash::{hmac_sha384, hmac_sha384_verify, sha384};
use asr_crypto::key_wrap::{self, WRAPPING_KEY_LEN, WrapContext};
use asr_crypto::{kdf, random};
use asr_memory::{SecretBuf, SensitiveMemory};

use crate::file::{HALF_LEN, HostFile, MAX_LEN, Parsed, Update};
use crate::folder::{Folder, REPLACED};
use crate::object::{AUTH_LEN, Counter, Demand, Found, Of, Sealed, end_in_no_zero, no_free_place};
use crate::tpm::Tpm;
use crate::wire::{In, Out};

/// The length of the part that a verifier gives out.
pub const VERIFIER_PART_LEN: usize = 32;

const MAC_KEY_LEN: usize = 48;

/// The length of the key that a host and a verifier share.
pub const QUOTE_KEY_LEN: usize = 48;

/// What the TPM says of its PCRs, under a key that a verifier has too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// The TPM's statement (`TPMS_ATTEST`).
    pub statement: Vec<u8>,
    /// HMAC-SHA-384 over its SHA-384 digest, as a TPM signs.
    pub tag: [u8; 48],
    /// The values that the statement has the digest of, from the lowest PCR up.
    pub pcrs: Vec<[u8; 48]>,
}

/// What the caller says about the export of the root key.
///
/// A dead main board takes the TPM's half with it, and nothing brings that back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Export {
    /// There is none, or nobody has tried it.
    NotChecked,
    /// A person made one, kept it off this host, and opened it again to see that it works.
    Checked,
}

impl Export {
    fn require(self) -> Result<()> {
        if self == Self::Checked {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::PolicyViolation,
            "no checked export of the root key",
        ))
    }
}

/// Which seal the caller of [`HostSeal::open`] means. A folder says only which one it has now, and who
/// writes there can put another host's file in it, or that of an earlier set-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expected {
    /// The one with this index: what [`HostSeal::seal_index`] gave when the host was set up, **never from
    /// the folder**. Any other is refused before the TPM is asked.
    Index(u32),
    /// Whichever is in the folder. Only for a caller that learns which one it is from what it opens next: a
    /// start, whose root key opens with the halves that wrapped it and no others. **No update is prepared
    /// on such a host,** and it is no anchor for a restore.
    Any,
}

struct Inner {
    tpm: Tpm,
    file: HostFile,
    /// The last write of the file failed, so the disk may not have what is here.
    unsaved: bool,
    /// An update was begun in the file, and the files from before it may still open.
    earlier_open: bool,
}

impl Inner {
    /// The second object is in the file on the disk, and no file from before the update opens.
    fn prepared(&self) -> bool {
        self.file.update_sealed() && !self.unsaved && !self.earlier_open
    }
}

/// A host that can open what was sealed to it: the open halves, and the TPM.
///
/// The key that wraps a root key needs both halves, and on a host that a verifier checks at every
/// start its part too. As a [`StoreAnchor`] it authenticates the record of **one** store and refuses
/// an old copy of it.
pub struct HostSeal {
    memory: SensitiveMemory,
    /// `TPM's half || host's half`.
    halves: SecretBuf,
    host_secret: SecretBuf,
    record_key: SecretBuf,
    file_key: SecretBuf,
    inner: Mutex<Inner>,
    folder: Folder,
    /// The caller said which seal this is, or made it.
    named: bool,
}

impl core::fmt::Debug for HostSeal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HostSeal").finish_non_exhaustive()
    }
}

/// `len` bytes for `purpose`, from `parts` one after the other.
fn derive(
    memory: &SensitiveMemory,
    ikm: &[u8],
    purpose: &'static str,
    len: usize,
) -> Result<SecretBuf> {
    let mut out = memory.alloc(len)?;
    kdf::hkdf_sha384(ikm, &[], &kdf::label(purpose, &[])?, out.expose_mut())?;
    Ok(out)
}

/// The authorisation value of the objects that this crate makes in the TPM. Those of the counters come
/// from it ([`Counter::auth`]).
fn host_secret(memory: &SensitiveMemory, half: &[u8]) -> Result<SecretBuf> {
    let mut secret = derive(memory, half, "tpm/v1/host-secret", AUTH_LEN)?;
    end_in_no_zero(secret.expose_mut());
    Ok(secret)
}

fn auth(secret: &SecretBuf) -> Result<&[u8; AUTH_LEN]> {
    secret
        .expose()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::InvalidState, "the host secret's length"))
}

const NO_COUNTER: &str = "this host has no counter, or its file is an older copy";
const NOT_PREPARED: &str = "no update was prepared";

/// The context of the error for a folder with no file in it, which [`HostSeal::retire`] gives only if
/// the TPM has no such counter either. **It does not say that a seal has ended.**
pub const NO_HALVES: &str = "this host has no halves";

const fn state(context: &'static str) -> Error {
    Error::new(ErrorKind::InvalidState, context)
}

const fn gave_something_else() -> Error {
    Error::new(
        ErrorKind::IntegrityFailure,
        "the TPM gave back something else",
    )
}

/// Refuse a file of another seal than the one that the caller means.
fn require(file: &HostFile, seal_index: u32) -> Result<()> {
    if file.seal.0.index == seal_index {
        return Ok(());
    }
    Err(Error::new(
        ErrorKind::InvalidArgument,
        "the host's half is of another seal than the one that was named",
    ))
}

impl HostFile {
    /// What the first object demands.
    pub(crate) const fn demand(&self) -> Demand {
        Demand::StartUp {
            seal: self.seal,
            attempts: self.attempts,
        }
    }
}

/// `TPM's half || host's half`.
fn join(memory: &SensitiveMemory, tpm_half: &SecretBuf, half: &[u8]) -> Result<SecretBuf> {
    let mut halves = memory.alloc(2 * HALF_LEN)?;
    for (to, from) in halves
        .expose_mut()
        .iter_mut()
        .zip(tpm_half.expose().iter().chain(half))
    {
        *to = *from;
    }
    Ok(halves)
}

fn file_key(memory: &SensitiveMemory, halves: &SecretBuf) -> Result<SecretBuf> {
    derive(memory, halves.expose(), "tpm/v1/host-file", MAC_KEY_LEN)
}

fn write(
    folder: &Folder,
    file: &HostFile,
    halves: &SecretBuf,
    key: &SecretBuf,
    memory: &SensitiveMemory,
) -> Result<()> {
    let (_, half) = split(halves)?;
    let body = file.body(half, memory)?;
    let tag = hmac_sha384(key.expose(), &[body.bytes()])?;
    // An empty body is one that had no room.
    if body.bytes().is_empty() || body.bytes().len() + tag.len() > MAX_LEN {
        return Err(Error::new(ErrorKind::ResourceLimit, "the host's half"));
    }
    folder.write([body.bytes(), &tag])
}

/// The TPM's half, and the host's.
fn split(halves: &SecretBuf) -> Result<(&[u8], &[u8])> {
    halves
        .expose()
        .split_at_checked(HALF_LEN)
        .ok_or(state("the halves' length"))
}

/// Open what was just sealed, and see that it is `half`.
fn open_and_compare(
    tpm: &mut Tpm,
    sealed: &Sealed,
    demand: Demand,
    secret: &SecretBuf,
    memory: &SensitiveMemory,
    half: &[u8],
) -> Result<()> {
    let opened = tpm.unseal(sealed, demand, auth(secret)?, memory, HALF_LEN)?;
    if opened.ct_eq(half) {
        Ok(())
    } else {
        Err(gave_something_else())
    }
}

/// The number that the seal's counter has now.
fn seal_number(tpm: &mut Tpm, file: &HostFile, secret: &SecretBuf) -> Result<u64> {
    let secret = auth(secret)?;
    tpm.with_object(&file.sealed, |tpm, object| {
        tpm.number(file.seal.0, object, secret)
    })
}

/// Raise one of the host's counters by one, from `from` if that is given. Gives its number then. **It
/// counts from the TPM's number and never from the file's,** which anyone who writes the folder can put
/// back.
fn count_up(
    tpm: &mut Tpm,
    sealed: &Sealed,
    counter: Counter,
    from: Option<u64>,
    secret: &SecretBuf,
) -> Result<u64> {
    let secret = auth(secret)?;
    tpm.with_object(sealed, |tpm, object| {
        tpm.count_up(counter, from, object, secret)
    })
}

/// Raise the attempts counter to the number that the file's first object demands, if it is the next one. Of a
/// file that nothing has authenticated yet, see first that it has such an object ([`Tpm::demands`]).
fn reach_attempts(tpm: &mut Tpm, file: &HostFile, secret: &SecretBuf) -> Result<()> {
    let (counter, wanted) = file.attempts;
    let secret = auth(secret)?;
    tpm.with_object(&file.sealed, |tpm, object| {
        let now = tpm.number(counter, object, secret)?;
        if now.checked_add(1) == Some(wanted) {
            tpm.count_up(counter, Some(now), object, secret)?;
        }
        Ok(())
    })
}

/// What [`HostSeal::retire`] left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "it names the counters that are left, and those of any other seal"]
pub struct Retired {
    /// The NV indices of the host's counters that the TPM did not remove. Empty, as a rule. They are what
    /// the file named, and where this host's store counter would be. **One that the TPM would not let us
    /// read may be another program's**, if the file was changed, or not there at all. So a person looks at
    /// each before removing it: `docs/tpm.md`, "Counters that are left".
    pub counters_left: Vec<u32>,
    /// The NV indices of every other counter in the TPM that looks like one of ASR's. `None` if the TPM did not
    /// give the whole list: **then nothing is known of them.**
    ///
    /// **A person compares them with their notes.** Each seal has two counters, and a third with a store, so
    /// other products on this TPM account for some. One that nobody can account for may be of the seal that was
    /// meant: if the host's file and the record of its index were changed together, this call ended another
    /// seal, and the one that was meant still opens. A counter made by another program can look the same, and
    /// the TPM's answer has no HMAC. `docs/tpm.md`, "Other seals in the TPM".
    pub other_counters: Option<Vec<u32>>,
}

impl HostSeal {
    /// Make this host's halves: random, one sealed in the TPM and one in `folder`, which holds none
    /// yet; and two counters in the TPM, whose numbers the sealed half demands. The host's secret crosses
    /// the wire to the TPM in the clear here, so this is for the day a host is set up.
    ///
    /// **Write down [`Self::seal_index`],** away from this host: [`Self::retire`] asks for it.
    ///
    /// **It does not look for an earlier seal in the TPM,** and gives no warning of one. If this host had one,
    /// [`Self::retire`] that first: until then it opens with a copy of its file.
    ///
    /// After an error or a stop at any step, call it again. An error leaves no counter in the TPM. A stop
    /// can leave up to two that no file names, which take up places (`docs/known-limitations.md`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::CapabilityUnavailable`] for `tpm2` if the TPM does not qualify;
    /// [`ErrorKind::PolicyViolation`] if Secure Boot is off; [`ErrorKind::InvalidState`] if the folder
    /// has a half already or is in use; [`ErrorKind::AuthenticationFailed`] if the TPM's owner has a
    /// password; the memory's and the disk's own errors.
    pub fn create(folder: &Path, mut tpm: Tpm, memory: &SensitiveMemory) -> Result<Self> {
        tpm.require_secure_boot()?;
        let folder = Folder::take(folder, true)?;
        if folder.read(MAX_LEN, memory)?.is_some() {
            return Err(state("this host has its halves already"));
        }
        let mut halves = memory.alloc(2 * HALF_LEN)?;
        random::fill(halves.expose_mut())?;
        let secret = host_secret(memory, split(&halves)?.1)?;
        let pcr = tpm.start_up_pcr()?;
        let secret_auth = auth(&secret)?;
        let tpm_half = split(&halves)?.0;
        let (sealed, seal, attempts) = tpm.with_secret(secret_auth, memory, |tpm, object| {
            let seal = tpm.make_counter(Of::Seal, object, secret_auth)?;
            let mut made = vec![seal.0];
            tpm.make_counter(Of::Attempts, object, secret_auth)
                .and_then(|attempts| {
                    made.push(attempts.0);
                    let demand = Demand::StartUp { seal, attempts };
                    let sealed = tpm.seal(object, demand, &pcr, secret_auth, memory, tpm_half)?;
                    Ok((sealed, seal, attempts))
                })
                .inspect_err(|_| {
                    for counter in made {
                        let _ = tpm.remove_counter(counter, true, object, secret_auth);
                    }
                })
        })?;
        let file = HostFile {
            sealed,
            seal,
            attempts,
            counter: None,
            update: None,
        };
        // Nothing rests on it before it has opened once.
        let stored = Self::store_new(&folder, &mut tpm, memory, &file, &halves, &secret);
        if let Err(e) = stored {
            // Nobody has this seal, unless the file is there after all.
            if e.context() == REPLACED || matches!(folder.read(MAX_LEN, memory), Ok(None)) {
                let _ = tpm.with_object(&file.sealed, |tpm, object| {
                    for (counter, _) in [seal, attempts] {
                        let _ = tpm.remove_counter(counter, true, object, secret_auth);
                    }
                    Ok(())
                });
            }
            return Err(e);
        }
        Self::assemble(folder, tpm, memory, file, halves, secret, true)
    }

    /// Open what was just sealed, and store the file.
    fn store_new(
        folder: &Folder,
        tpm: &mut Tpm,
        memory: &SensitiveMemory,
        file: &HostFile,
        halves: &SecretBuf,
        secret: &SecretBuf,
    ) -> Result<()> {
        let tpm_half = split(halves)?.0;
        open_and_compare(tpm, &file.sealed, file.demand(), secret, memory, tpm_half)?;
        write(folder, file, halves, &file_key(memory, halves)?, memory)
    }

    /// Open this host's halves. The TPM gives its half only if the host started with Secure Boot as it
    /// did when it was sealed (PCR 7), only to who has the host's half, and only from the file that the
    /// last [`Self::create`] or [`Self::finish_update`] wrote: an older copy demands older numbers of the
    /// seal's counters. **More than one seal can be good in one TPM,** another product's or an earlier set-up's
    /// that nobody retired, so the caller says which one it means.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the file is of another seal than `expected`.
    /// [`ErrorKind::PolicyViolation`] if the host started otherwise, or the file is an older copy;
    /// [`ErrorKind::InvalidState`] if the
    /// folder has no half, is in use, **or an update was prepared and not finished**, so that a host
    /// cannot stay that way unnoticed ([`Self::finish_update`]); [`ErrorKind::IntegrityFailure`] if the
    /// file was changed or is another TPM's; [`ErrorKind::UnsupportedFormat`] for a file of versions
    /// 1 to 3; [`ErrorKind::CapabilityUnavailable`] for `tpm2`;
    /// [`ErrorKind::Platform`] if the TPM cannot be reached or is busy, **which says nothing about the
    /// host**. The first [`ErrorKind::InvalidState`] of all, "the counter is gone from the TPM", is for
    /// good if the TPM said it: only the export has the root key then. **An error has no HMAC,** so on a
    /// board with a separate chip someone on the wire can have said it: try again first
    /// (`docs/tpm.md`, "The counter is gone").
    ///
    /// If it says that an update was prepared and nobody prepared one, the file is not this host's present
    /// one: put the kept copy back.
    pub fn open(
        folder: &Path,
        tpm: Tpm,
        memory: &SensitiveMemory,
        expected: Expected,
    ) -> Result<Self> {
        let (folder, bytes) = Self::load(folder, memory)?;
        let Parsed { file, .. } = HostFile::parse(bytes.expose())?;
        let named = match expected {
            Expected::Index(index) => require(&file, index).map(|()| true)?,
            Expected::Any => false,
        };
        if file.update.is_some() {
            return Err(state("an update was prepared: finish it first"));
        }
        Self::open_start_up(folder, tpm, memory, &bytes, named)
    }

    fn load(folder: &Path, memory: &SensitiveMemory) -> Result<(Folder, SecretBuf)> {
        let folder = Folder::take(folder, false)?;
        let bytes = folder.read(MAX_LEN, memory)?.ok_or(state(NO_HALVES))?;
        Ok((folder, bytes))
    }

    /// Open the object that demands PCR 7, and check the file.
    fn open_start_up(
        folder: Folder,
        tpm: Tpm,
        memory: &SensitiveMemory,
        bytes: &SecretBuf,
        named: bool,
    ) -> Result<Self> {
        Self::open_one(folder, tpm, memory, bytes, named, |file| {
            Some((&file.sealed, file.demand()))
        })
    }

    /// Open the object of the file that `which` gives, and check the file with it. What comes back has all
    /// of the file, which nothing reads again.
    fn open_one(
        folder: Folder,
        mut tpm: Tpm,
        memory: &SensitiveMemory,
        bytes: &SecretBuf,
        named: bool,
        which: impl FnOnce(&HostFile) -> Option<(&Sealed, Demand)>,
    ) -> Result<Self> {
        let Parsed {
            file,
            half,
            body,
            tag,
        } = HostFile::parse(bytes.expose())?;
        let secret = host_secret(memory, half)?;
        let (sealed, demand) = which(&file).ok_or(state(NOT_PREPARED))?;
        let tpm_half = tpm.unseal(sealed, demand, auth(&secret)?, memory, HALF_LEN)?;
        let halves = join(memory, &tpm_half, half)?;
        hmac_sha384_verify(file_key(memory, &halves)?.expose(), &[body], tag)?;
        Self::assemble(folder, tpm, memory, file, halves, secret, named)
    }

    fn assemble(
        folder: Folder,
        tpm: Tpm,
        memory: &SensitiveMemory,
        file: HostFile,
        halves: SecretBuf,
        host_secret: SecretBuf,
        named: bool,
    ) -> Result<Self> {
        Ok(Self {
            memory: memory.clone(),
            record_key: derive(memory, halves.expose(), "tpm/v1/store-record", MAC_KEY_LEN)?,
            file_key: file_key(memory, &halves)?,
            halves,
            host_secret,
            inner: Mutex::new(Inner {
                tpm,
                file,
                unsaved: false,
                earlier_open: false,
            }),
            folder,
            named,
        })
    }

    /// The NV index of the seal's counter, which is this seal's name: no two in one TPM have the same. It
    /// is no secret. **Write it down when the host is set up, away from the host.** The calls that change a
    /// seal ask for it: [`Self::open`] before an update, [`Self::finish_update`] and [`Self::retire`]. None of
    /// them may get it from the folder.
    #[must_use]
    pub fn seal_index(&self) -> u32 {
        self.inner().file.seal.0.index
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        // Every change to it is a whole field.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, inner: &mut Inner) -> Result<()> {
        inner.unsaved = true;
        write(
            &self.folder,
            &inner.file,
            &self.halves,
            &self.file_key,
            &self.memory,
        )?;
        inner.unsaved = false;
        Ok(())
    }

    fn wrapping_key(&self, part: Option<&[u8; VERIFIER_PART_LEN]>) -> Result<SecretBuf> {
        let Some(part) = part else {
            return derive(
                &self.memory,
                self.halves.expose(),
                "tpm/v1/wrapping-key/two-parts",
                WRAPPING_KEY_LEN,
            );
        };
        let mut all = self.memory.alloc(2 * HALF_LEN + VERIFIER_PART_LEN)?;
        for (to, from) in all
            .expose_mut()
            .iter_mut()
            .zip(self.halves.expose().iter().chain(part))
        {
            *to = *from;
        }
        derive(
            &self.memory,
            all.expose(),
            "tpm/v1/wrapping-key/three-parts",
            WRAPPING_KEY_LEN,
        )
    }

    /// Wrap a root key for this host, in the format of [`key_wrap`]. On a host that a
    /// verifier checks at every start, `part` is the verifier's, and the key opens only with it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] unless `export` is [`Export::Checked`]; as [`key_wrap::wrap`].
    pub fn wrap(
        &self,
        export: Export,
        part: Option<&[u8; VERIFIER_PART_LEN]>,
        context: WrapContext,
        aad: &[u8],
        root: &[u8],
    ) -> Result<Vec<u8>> {
        export.require()?;
        let key = self.wrapping_key(part)?;
        key_wrap::wrap(as_key(&key)?, context, aad, root)
    }

    /// Open a root key that [`Self::wrap`] wrapped, with the same part, context and data.
    ///
    /// # Errors
    ///
    /// As [`key_wrap::unwrap_into`].
    pub fn unwrap(
        &self,
        part: Option<&[u8; VERIFIER_PART_LEN]>,
        context: WrapContext,
        aad: &[u8],
        wrapped: &[u8],
    ) -> Result<SecretBuf> {
        let key = self.wrapping_key(part)?;
        let mut root = self.memory.alloc(key_wrap::unwrapped_len(wrapped)?)?;
        key_wrap::unwrap_into(as_key(&key)?, context, aad, wrapped, root.expose_mut())?;
        Ok(root)
    }

    /// Make the counter of this host's store. A server that keeps its keys in a database needs none.
    ///
    /// **A host has one, whatever its file says.** If the file names none and the TPM has it, as with an
    /// earlier copy of the file or after a stop in this call, that one is taken up again and none is made.
    /// It does not count as new then ([`StoreAnchor::unused`]), as nobody knows what it has served: the
    /// store that it serves opens again, and no other is made on it. After a stop before any store was
    /// made, [`Self::retire`] the host and [`Self::create`] it again.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if the file names one, or if the folder was replaced by another, where
    /// nothing is written then; [`ErrorKind::AuthenticationFailed`] if the TPM's
    /// owner has a password; [`ErrorKind::ResourceLimit`] if the TPM has no room; the TPM's and the disk's
    /// own.
    pub fn make_counter(&self) -> Result<()> {
        let mut inner = self.inner();
        if inner.file.counter.is_some() {
            return Err(state("this host has its counter already"));
        }
        let secret = auth(&self.host_secret)?;
        let Inner { tpm, file, .. } = &mut *inner;
        let (made, new) = tpm.with_object(&file.sealed, |tpm, object| {
            Ok(match tpm.find_store_counter(object, secret)? {
                Found::Counter(counter) => ((counter, 0), false),
                Found::Nothing(free) => {
                    // If something is there after all, this fails, and no other place is tried.
                    let counter = free.ok_or(no_free_place())?;
                    let number = tpm.make_counter_there(counter, object, secret)?;
                    ((counter, number), true)
                }
            })
        })?;
        file.counter = Some(made);
        self.save(&mut inner).inspect_err(|e| {
            // Not on the disk for certain, so not here either.
            inner.file.counter = None;
            if !new {
                // A store may rest on it.
                return;
            }
            // A file that is there may be another host's, if the folder was replaced.
            let without_it = e.context() == REPLACED
                || self.folder.read(MAX_LEN, &self.memory).is_ok_and(|bytes| {
                    bytes
                        .and_then(|bytes| {
                            HostFile::parse(bytes.expose()).ok().map(|p| p.file.counter)
                        })
                        .is_some_and(|counter| counter.is_none())
                });
            if without_it {
                let Inner { tpm, file, .. } = &mut *inner;
                let _ = tpm.with_object(&file.sealed, |tpm, object| {
                    tpm.remove_counter(made.0, true, object, secret)
                });
            }
        })
    }

    fn count(&self, inner: &mut Inner) -> Result<(Counter, u64)> {
        let (counter, _) = inner.file.counter.ok_or(state(NO_COUNTER))?;
        let secret = auth(&self.host_secret)?;
        let Inner { tpm, file, .. } = inner;
        let number = tpm.with_object(&file.sealed, |tpm, object| {
            tpm.number(counter, object, secret)
        })?;
        Ok((counter, number))
    }

    /// Before a planned change that PCR 7 will show (firmware, `dbx`, Secure Boot's keys, the boot loader
    /// shim, its SBAT level or its keys): make a second object that opens without PCR 7, once, for
    /// [`Self::finish_update`]. The host goes on as before, but does not open again until the update is
    /// finished. **No earlier copy of its file opens either,** as this raises a counter in the TPM: nobody can
    /// put one back to hide that an update is prepared. So a copy that you keep must be made after this.
    ///
    /// The second object is made only once the earlier files have ended. So an error leaves either a host that
    /// opens as before and no such object, or one that does not open until [`Self::finish_update`].
    ///
    /// **After an error the update is not prepared: call this again before the change,** as the host may open
    /// with PCR 7 as it is now and with no other. If the process has
    /// ended meanwhile and [`Self::open`] says that an update was prepared, [`Self::finish_update`] comes
    /// first, and then this again.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidState`] if an update is prepared already, if the host was opened as
    /// [`Expected::Any`], or if the folder was replaced by another; the TPM's and the disk's own.
    pub fn prepare_update(&self) -> Result<()> {
        if !self.named {
            return Err(state(
                "the host was opened without the index of its seal: no update is prepared on it",
            ));
        }
        let mut inner = self.inner();
        if inner.prepared() {
            return Err(state("an update is prepared already"));
        }
        self.seal_for_update(&mut inner)
    }

    /// Make the second object, and store it. **Before it is made, every file that opens this host and names no
    /// update has ended.** Otherwise one of those, put back, would hide that the object is there, also when
    /// this fails: what was to be stored may have been read.
    ///
    /// 1. Seal for the next number of the attempts counter, under PCR 7 as it is, and store that in a file that
    ///    says that an update was begun. Nothing in it opens without PCR 7.
    /// 2. Raise the counter. From here on only such a file opens the host, and only [`Self::finish_update`]
    ///    takes it.
    /// 3. Make the second object, and store it beside the first.
    ///
    /// After an error, again goes on from where it stopped.
    fn seal_for_update(&self, inner: &mut Inner) -> Result<()> {
        if !inner.file.update_sealed() && !inner.earlier_open {
            self.begin_update(inner)?;
        }
        if inner.unsaved {
            // The file is replaced whole, so again is safe.
            self.save(inner)?;
        }
        if inner.earlier_open {
            let Inner { tpm, file, .. } = &mut *inner;
            reach_attempts(tpm, file, &self.host_secret)?;
            inner.earlier_open = false;
        }
        if inner.file.update_sealed() {
            return Ok(());
        }
        let secret = auth(&self.host_secret)?;
        let (tpm_half, _) = split(&self.halves)?;
        let Inner { tpm, file, .. } = &mut *inner;
        let (counter, number) = file.seal;
        let demand = Demand::Update(counter, number);
        let pcr = tpm.start_up_pcr()?;
        let sealed = tpm.with_object(&file.sealed, |tpm, object| {
            tpm.seal(object, demand, &pcr, secret, &self.memory, tpm_half)
        })?;
        let again = tpm.unseal(&sealed, demand, secret, &self.memory, HALF_LEN)?;
        if !again.ct_eq(tpm_half) {
            return Err(gave_something_else());
        }
        file.update = Some(Update { number, sealed });
        // If this fails, the file may or may not have it, and the next call stores it again.
        self.save(inner)
    }

    /// Step 1 of [`Self::seal_for_update`], up to the store.
    fn begin_update(&self, inner: &mut Inner) -> Result<()> {
        let Inner { tpm, file, .. } = &mut *inner;
        let (seal, (attempts, last)) = (file.seal, file.attempts);
        let next = last
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::ResourceLimit, "the attempts counter"))?;
        // The seal's counter is past this number, so what stands beside it can open nothing.
        let passed = seal
            .1
            .checked_sub(1)
            .ok_or(state("the seal's counter has no number before its own"))?;
        let demand = |number| Demand::StartUp {
            seal,
            attempts: (attempts, number),
        };
        let sealed = self.seal_for_next(tpm, file, demand(next), demand(last))?;
        file.update = Some(Update {
            number: passed,
            sealed: sealed.clone(),
        });
        file.sealed = sealed;
        file.attempts = (attempts, next);
        inner.earlier_open = true;
        inner.unsaved = true;
        Ok(())
    }

    /// Seal for `next`, which the TPM's counters have not reached, under PCR 7 as it is now. It cannot be
    /// opened yet, and once the counters move there is no way back. So one that differs in the number alone, for
    /// `now`, is opened in its place, and the new one is loaded, which this TPM does only with what it made.
    fn seal_for_next(
        &self,
        tpm: &mut Tpm,
        file: &HostFile,
        next: Demand,
        now: Demand,
    ) -> Result<Sealed> {
        let secret = auth(&self.host_secret)?;
        let (tpm_half, _) = split(&self.halves)?;
        let pcr = tpm.start_up_pcr()?;
        let (sealed, tried) = tpm.with_object(&file.sealed, |tpm, object| {
            let mut seal = |demand| tpm.seal(object, demand, &pcr, secret, &self.memory, tpm_half);
            Ok((seal(next)?, seal(now)?))
        })?;
        let (secret, memory) = (&self.host_secret, &self.memory);
        open_and_compare(tpm, &tried, now, secret, memory, tpm_half)?;
        tpm.with_object(&sealed, |_, _| Ok(()))?;
        Ok(sealed)
    }

    /// Whether [`Self::prepare_update`] succeeded: the update is in the file, and no earlier file opens.
    #[must_use]
    pub fn update_prepared(&self) -> bool {
        self.inner().prepared()
    }

    /// After the change and the restart, **in the operator's tool and nowhere else**: open the second
    /// object, seal under PCR 7 as it is now, and raise the seal's counter. **Nothing that was sealed
    /// before opens after that,** neither a copy of the second object nor an older copy of the host's
    /// file, nor what an update left that stopped, whatever is put back in the firmware. It also ends an
    /// update that did not take place.
    ///
    /// `seal_index` is what [`Self::seal_index`] gave when the host was set up, **from the operator's notes
    /// and never from the folder**: a prepared file of another seal in this TPM would finish that one's update,
    /// and leave this one's second object good.
    ///
    /// **"No update was prepared", after [`Self::prepare_update`] succeeded,** means that an earlier call of
    /// this ended the update, or that the file is not the one that `prepare_update` wrote. If [`Self::open`]
    /// opens the host, no object that opens without PCR 7 is left: the update is finished. If not, put that file back. If no copy of it is left,
    /// [`Self::retire`] the host, which works with the earlier file that is there.
    ///
    /// After a stop at any step, call this again, **before the firmware is changed once more**: for a moment
    /// between two writes, only PCR 7 as it is now opens the host.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::PolicyViolation`] if Secure Boot is off; [`ErrorKind::InvalidArgument`] if the file is of
    /// another seal than `seal_index`: nothing was changed; [`ErrorKind::InvalidState`] if no update
    /// was prepared, or the file is an older copy; as [`Self::open`].
    pub fn finish_update(
        folder: &Path,
        mut tpm: Tpm,
        memory: &SensitiveMemory,
        seal_index: u32,
    ) -> Result<Self> {
        tpm.require_secure_boot()?;
        // Read once. Whatever is put in the folder from here on is not looked at.
        let (folder, bytes) = Self::load(folder, memory)?;
        let Parsed { file, half, .. } = HostFile::parse(bytes.expose())?;
        require(&file, seal_index)?;
        let prepared = file.update.as_ref().ok_or(state(NOT_PREPARED))?.number;
        let number = seal_number(&mut tpm, &file, &host_secret(memory, half)?)?;
        let host = if number == prepared {
            Self::open_one(folder, tpm, memory, &bytes, true, |file| {
                let update = file.update.as_ref()?;
                Some((&update.sealed, Demand::Update(file.seal.0, update.number)))
            })?
        } else if number == file.seal.1 {
            // Stopped after the counter went up, or a copy of the file from such a moment, which opens until
            // an update is prepared again. Or stopped as an update was begun. What the file has in the place of
            // the second object opens nothing, but there may be one, of a call that could not store it. So this
            // is a host that opens as it is, and its update begins again.
            //
            // The TPM may not have counted yet. It does so only for an object that this TPM made for that
            // number and PCR 7 as it is: a number that somebody wrote in the file would end the good files.
            tpm.demands(&file.sealed, file.demand())?;
            reach_attempts(&mut tpm, &file, &host_secret(memory, half)?)?;
            let host = Self::open_start_up(folder, tpm, memory, &bytes, true)?;
            host.seal_for_update(&mut host.inner())?;
            host
        } else {
            return Err(state(
                "the seal's counter moved since the update was prepared",
            ));
        };
        host.seal_again()?;
        Ok(host)
    }

    /// Seal under PCR 7 as it is now, and end every seal of before: the second half of an update, on a
    /// host whose second object opens.
    fn seal_again(&self) -> Result<()> {
        let (tpm_half, _) = split(&self.halves)?;
        let mut inner = self.inner();
        let Inner { tpm, file, .. } = &mut *inner;
        let (counter, _) = file.seal;
        let last = file.update.as_ref().ok_or(state(NOT_PREPARED))?.number;
        let next = last
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::ResourceLimit, "the seal's counter"))?;
        // A stop may have left a seal for the next number, under keys that the firmware had then. So this
        // attempt has a number of its own, which only the TPM gives out, and which ends all the others.
        let attempts = file.attempts.0;
        let attempt = count_up(tpm, &file.sealed, attempts, None, &self.host_secret)?;
        let demand = |number| Demand::StartUp {
            seal: (counter, number),
            attempts: (attempts, attempt),
        };
        let sealed = self.seal_for_next(tpm, file, demand(next), demand(last))?;
        file.sealed = sealed;
        file.seal = (counter, next);
        file.attempts = (attempts, attempt);
        // Beside the second object, which still opens.
        self.save(&mut inner)?;
        let Inner { tpm, file, .. } = &mut *inner;
        // From here on, the second object does not open, and the first one does.
        count_up(tpm, &file.sealed, counter, Some(last), &self.host_secret)?;
        let (secret, memory) = (&self.host_secret, &self.memory);
        open_and_compare(tpm, &file.sealed, demand(next), secret, memory, tpm_half)?;
        file.update = None;
        inner.earlier_open = false;
        self.save(&mut inner)
    }

    /// End every seal of this host, and remove its file: before [`Self::create`] makes new halves after
    /// an update that nobody planned, or when the host is given up. Without it, a copy of the file opens
    /// again once the firmware's old keys are put back. It needs neither PCR 7 nor Secure Boot, and
    /// **after it only the export has the root key**.
    ///
    /// `seal_index` is what [`Self::seal_index`] gave when the host was set up, **from the operator's
    /// notes and never from the folder**: the file cannot be checked here, and a file of another host would
    /// end that one's seal and leave this one's.
    ///
    /// It then removes this host's counters from the TPM, which has room for few: also the store's, if the
    /// file does not name it. The seals stay ended. One that could not be removed is no error: [`Retired`]
    /// names it, as nothing else does by then.
    ///
    /// **`Ok` is about the seal at `seal_index`, and no other.** If that number was not from notes kept away from
    /// this host, somebody may have changed it together with the file. So [`Retired::other_counters`] lists what
    /// else in the TPM looks like a seal's.
    ///
    /// After a stop at any step, call this again.
    ///
    /// **Only `Ok` says that the seals have ended.** A folder with no half in it does not: someone can have
    /// taken the file away, and a copy of it may still open. If the TPM still has a counter at `seal_index`, the
    /// error says that the seal may be good. Put a copy of the file back and call this again, or remove that
    /// counter by hand (`docs/tpm.md`, "The folder has no half"). If the TPM says that it has none, the error
    /// is [`NO_HALVES`]. That answer has no HMAC, so it is no proof either.
    ///
    /// # Errors
    ///
    /// The file stays where it is, and **so may the old seal**: `docs/tpm.md` has what a person does.
    /// [`ErrorKind::PolicyViolation`] unless `export` is [`Export::Checked`].
    /// [`ErrorKind::InvalidArgument`] if the file is of another seal than `seal_index`: nothing was changed.
    /// [`ErrorKind::Platform`] if the TPM cannot be reached or is busy: call this again.
    /// [`ErrorKind::IntegrityFailure`] with another TPM than the one that it was made on, or after that one
    /// was cleared: only then is there nothing to end. **A file that was changed or damaged gives the same
    /// error,** and then an unchanged copy of it still opens. It can also give
    /// [`ErrorKind::UnsupportedFormat`], [`ErrorKind::AuthenticationFailed`] (it names a counter that is
    /// not this host's, or not of that kind) or [`ErrorKind::InvalidState`] (a counter that "is gone from
    /// the TPM"). Calling this again does not help with any of those.
    /// [`ErrorKind::InvalidState`] also if the folder has no half or is in use. With no half,
    /// [`ErrorKind::InvalidArgument`] if `seal_index` is none that a seal can have.
    pub fn retire(
        folder: &Path,
        mut tpm: Tpm,
        memory: &SensitiveMemory,
        export: Export,
        seal_index: u32,
    ) -> Result<Retired> {
        export.require()?;
        // A folder that is gone is as one with nothing in it.
        let gone = matches!(folder.try_exists(), Ok(false));
        let loaded = if gone {
            Err(state(NO_HALVES))
        } else {
            Self::load(folder, memory)
        };
        let (folder, bytes) = match loaded {
            Err(e) if e.context() == NO_HALVES && tpm.has_counter_at(seal_index)? => {
                return Err(state(
                    "the folder has no half, and the TPM still has the seal's counter: the seal may be good",
                ));
            }
            loaded => loaded?,
        };
        let Parsed { file, half, .. } = HostFile::parse(bytes.expose())?;
        require(&file, seal_index)?;
        // The TPM takes that counter only with the secret of the host that made it. So from here on the
        // half is the right one, whatever else in the file was changed.
        let secret = host_secret(memory, half)?;
        seal_number(&mut tpm, &file, &secret)?;
        // The attempts first: an update that stopped left a seal for the seal's next number.
        for (counter, _) in [file.attempts, file.seal] {
            count_up(&mut tpm, &file.sealed, counter, None, &secret)?;
        }
        folder.remove()?;
        // The file goes first: without the counters that it names, nobody could tell what became of it.
        let secret = auth(&secret)?;
        let mut left = vec![file.seal.0, file.attempts.0];
        left.extend(file.counter.map(|(counter, _)| counter));
        // An error here leaves them all in the list.
        let _ = tpm.with_object(&file.sealed, |tpm, object| {
            // An older file does not name the store's counter.
            let store = match tpm.find_store_counter(object, secret) {
                Ok(Found::Counter(counter)) => Some(counter),
                Ok(Found::Nothing(_)) => None,
                // It may be there, and most likely at the first place.
                Err(_) => Some(Counter::of_the_store(secret, 0)?),
            };
            left.extend(store.filter(|store| !left.contains(store)));
            left.retain(|counter| match tpm.number(*counter, object, secret) {
                Ok(_) => tpm.remove_counter(*counter, true, object, secret).is_err(),
                // The file is not authenticated. A counter that does not take this host's secret is not
                // this host's, whatever the file says, and one that is gone is not left.
                Err(e) => !matches!(
                    e.kind(),
                    ErrorKind::AuthenticationFailed | ErrorKind::InvalidState
                ),
            });
            Ok(())
        });
        let counters_left: Vec<u32> = left.iter().map(|counter| counter.index).collect();
        // The seal has ended, so an error here is no error of this call. But it must not read like "none".
        let other_counters = tpm.counters_like_ours().ok().map(|mut others| {
            others.retain(|index| !counters_left.contains(index));
            others
        });
        Ok(Retired {
            counters_left,
            other_counters,
        })
    }

    /// Put a verifier's key for quotes into the TPM, and get what to store of it: encrypted by this
    /// TPM, for it alone. It crosses the wire to the TPM encrypted, under a key that comes from the host's
    /// secret. **A host is enrolled on the day it is set up, all the same**: a verifier
    /// would believe whatever it is then. The caller wipes `key`.
    ///
    /// # Errors
    ///
    /// The TPM's own.
    pub fn enrol(&self, key: &[u8; QUOTE_KEY_LEN]) -> Result<Vec<u8>> {
        let secret = auth(&self.host_secret)?;
        let mut inner = self.inner();
        let Inner { tpm, file, .. } = &mut *inner;
        let made = tpm.with_object(&file.sealed, |tpm, object| {
            tpm.make_quote_key(object, secret, &self.memory, key)
        })?;
        Ok(Out::new()
            .sized(&made.private)
            .sized(&made.public)
            .bytes()
            .to_vec())
    }

    /// Have the TPM say what these PCRs are, under the key that [`Self::enrol`] stored, with `data` in
    /// its statement.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if `key` is none, or for a PCR above 23;
    /// [`ErrorKind::Platform`] if the PCRs changed each time while they were read; the TPM's own.
    pub fn quote(&self, key: &[u8], pcrs: &[u8], data: &[u8; 48]) -> Result<Quote> {
        let mut input = In(key);
        let key = Sealed {
            private: input.sized()?.to_vec(),
            public: input.sized()?.to_vec(),
        };
        input.end()?;
        let mut order = pcrs.to_vec();
        order.sort_unstable();
        order.dedup();
        let secret = auth(&self.host_secret)?;
        let tpm = &mut self.inner().tpm;
        // The values are read apart from the quote. If one changed in between, as the kernel's list does
        // when a program starts, read them again.
        for _ in 0..8 {
            let (statement, tag) = tpm.quote(&key, secret, &order, data)?;
            let mut values = Vec::new();
            for some in order.chunks(8) {
                values.extend(tpm.pcrs(some)?);
            }
            if statement.ends_with(&sha384(values.as_flattened())) {
                return Ok(Quote {
                    statement,
                    tag,
                    pcrs: values,
                });
            }
        }
        Err(Error::new(
            ErrorKind::Platform,
            "the PCRs change faster than they are read",
        ))
    }

    /// The TPM, for a call of its own. The host's lock is held meanwhile.
    ///
    /// # Errors
    ///
    /// `f`'s own.
    pub fn with_tpm<T>(&self, f: impl FnOnce(&mut Tpm) -> Result<T>) -> Result<T> {
        f(&mut self.inner().tpm)
    }
}

fn as_key(key: &SecretBuf) -> Result<&[u8; WRAPPING_KEY_LEN]> {
    key.expose()
        .try_into()
        .map_err(|_| state("the wrapping key's length"))
}

impl StoreAnchor for HostSeal {
    fn tag(&self, record: &[u8]) -> Result<[u8; ANCHOR_TAG_LEN]> {
        hmac_sha384(self.record_key.expose(), &[record])
    }

    fn verify(&self, record: &[u8], tag: &[u8; ANCHOR_TAG_LEN]) -> Result<()> {
        hmac_sha384_verify(self.record_key.expose(), &[record], tag)
    }

    fn number(&self) -> Result<u64> {
        self.count(&mut self.inner()).map(|(_, number)| number)
    }

    fn unused(&self) -> Result<bool> {
        let mut inner = self.inner();
        let (_, number) = self.count(&mut inner)?;
        Ok(inner.file.counter.is_some_and(|(_, first)| first == number))
    }

    fn named(&self) -> bool {
        self.named
    }

    fn raise(&self, from: u64) -> Result<()> {
        let mut inner = self.inner();
        let (counter, _) = inner.file.counter.ok_or(state(NO_COUNTER))?;
        let Inner { tpm, file, .. } = &mut *inner;
        count_up(tpm, &file.sealed, counter, Some(from), &self.host_secret).map(drop)
    }
}

/// Seal something that is worth nothing, and open it again.
pub(crate) fn try_it(tpm: &mut Tpm, memory: &SensitiveMemory) -> Result<()> {
    let mut data = memory.alloc(HALF_LEN)?;
    random::fill(data.expose_mut())?;
    let secret = host_secret(memory, data.expose())?;
    random::fill(data.expose_mut())?;
    let pcr = tpm.start_up_pcr()?;
    let sealed = tpm.with_secret(auth(&secret)?, memory, |tpm, object| {
        let auth = auth(&secret)?;
        tpm.seal(object, Demand::Probe, &pcr, auth, memory, data.expose())
    })?;
    open_and_compare(tpm, &sealed, Demand::Probe, &secret, memory, data.expose()).map_err(|e| {
        match e.kind() {
            ErrorKind::IntegrityFailure => crate::tpm::unqualified(e.context()),
            _ => e,
        }
    })
}

/// Enough memory for a test's own look into a file.
#[cfg(test)]
fn test_memory() -> SensitiveMemory {
    SensitiveMemory::new(asr_memory::MemoryConfig {
        max_sensitive_bytes: 1 << 12,
        max_buffers: 8,
        lock: asr_memory::LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

/// The host's secret, from the host's half.
#[cfg(test)]
pub(crate) fn host_secret_of(half: &[u8]) -> [u8; AUTH_LEN] {
    host_secret(&test_memory(), half)
        .ok()
        .and_then(|secret| secret.expose().try_into().ok())
        .unwrap_or([0; AUTH_LEN])
}

/// A file of these bytes, with the tag that goes with these halves.
#[cfg(test)]
pub(crate) fn tagged(tpm_half: &SecretBuf, half: &[u8], body: &[u8]) -> Vec<u8> {
    let memory = test_memory();
    let tag = join(&memory, tpm_half, half)
        .and_then(|halves| file_key(&memory, &halves))
        .and_then(|key| hmac_sha384(key.expose(), &[body]));
    [body, &tag.unwrap_or([0; MAC_KEY_LEN])].concat()
}
