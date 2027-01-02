// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What this crate makes in a TPM: a storage key, sealed objects, and a counter.
//!
//! Every template here names AES-256, SHA-384 and nothing classical.

use asr_core::{Error, ErrorKind, Result};
use asr_crypto::hash::{SHA384_LEN, sha384};
use asr_crypto::kdf;
use asr_crypto::pcr::says_nothing;
use asr_memory::{SecretBuf, SensitiveMemory};
use zeroize::Zeroizing;

use crate::answer::{HANDLES, capabilities, created, pcr_values, selection};
use crate::tpm::{
    Authority, COUNTER_GONE, Command, ENCRYPT_COMMAND, Entity, NO_SCHEME, NV_TAKEN, PCRS_MOVED,
    RH_OWNER, Session, SessionKind, Tpm, handle_name, name_of, unqualified,
};
use crate::wire::{ALG_AES, ALG_CFB, ALG_HMAC, ALG_KEYEDHASH, ALG_SHA384, ALG_SYMCIPHER, In, Out};

/// The host secret, as the authorisation value of what we make. As long as SHA-384 allows.
pub(crate) const AUTH_LEN: usize = SHA384_LEN;
pub(crate) type Digest = [u8; SHA384_LEN];

// Object attributes (part 2, section 8.3).
const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const MADE_BY_TPM: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const ADMIN_WITH_POLICY: u32 = 1 << 7;
/// A wrong secret does not count towards the TPM's lockout: ours has 384 bits, and a lockout would
/// stop the host.
const NO_LOCKOUT: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;

// Attributes of a counter (part 2, section 13.4). The owner may not read or raise it, only remove it.
const NV_AUTH_WRITE: u32 = 1 << 2;
const NV_COUNTER: u32 = 1 << 4;
const NV_AUTH_READ: u32 = 1 << 18;
const NV_NO_LOCKOUT: u32 = 1 << 25;
const NV_WRITTEN: u32 = 1 << 29;
/// Where an owner's counters may be (the TCG's registry of handles).
pub(crate) const NV_FIRST: u32 = 0x0180_0000;
pub(crate) const NV_COUNT: u32 = 0x0040_0000;

/// What a sealed object demands before it opens.
///
/// **There is no kind that names PCRs alone,** nor one without the host's secret:
/// [`Demand::policy`] always ends with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Demand {
    /// That the seal's counter has this number and the attempts counter that one, PCR 7, and the host's
    /// secret: what a host opens with. Without the first number, an older seal would open again once the
    /// firmware's old keys were put back. The second is never the same for two seals, so one that a
    /// stopped update left does not open in the place of the one that was made after it.
    StartUp {
        seal: (Counter, u64),
        attempts: (Counter, u64),
    },
    /// The seal's number and the host's secret, without PCR 7: for a planned change of firmware. An
    /// attempt that stops must leave it good, so it does not name that counter.
    Update(Counter, u64),
    /// PCR 7 and the host's secret, **for bytes that are worth nothing**: the probe, which may not
    /// write to the TPM's memory at each start. No host file opens with it.
    Probe,
}

/// The PCR that says that Secure Boot is on, and with which keys (point 7).
pub(crate) const PCR_SECURE_BOOT: u8 = 7;

/// A counter in the TPM. One that is made starts past the highest number that any **removed** counter of
/// this TPM had, so nobody can take one back by removing it. That is all that the specification promises:
/// a new one need not be past the counters that are still there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Counter {
    pub(crate) index: u32,
    pub(crate) of: Of,
}

/// What a counter is for. Each kind has an authorisation value of its own, so the TPM refuses one in
/// the place of the other, whatever a file says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Of {
    /// The number of the seal that a host opens with. It goes up when an update is finished.
    Seal,
    /// How often this host was sealed. It goes up before each new seal is made.
    Attempts,
    Store,
}

/// How many indices one answer is asked for, and how many answers are read: far more than any chip has room for.
const LISTED_AT_ONCE: u32 = 64;
const MAX_LISTS: usize = 256;

/// How many places a host's store counter may be at. The first is another's in one case of four million.
const STORE_PLACES: u8 = 16;

/// What was found when a host looked for its store's counter.
pub(crate) enum Found {
    Counter(Counter),
    /// It has none. The first place that is free for one, if there is any.
    Nothing(Option<Counter>),
}

impl Counter {
    /// What the TPM wants to read or raise it. It comes from the host's secret, so whoever has that
    /// has this too.
    pub(crate) fn auth(self, host: &[u8; AUTH_LEN]) -> Result<Zeroizing<[u8; AUTH_LEN]>> {
        let purpose = match self.of {
            Of::Seal => "tpm/v1/seal-counter",
            Of::Attempts => "tpm/v1/attempts-counter",
            Of::Store => "tpm/v1/store-counter",
        };
        let mut auth = Zeroizing::new([0; AUTH_LEN]);
        kdf::hkdf_sha384(host, &[], &kdf::label(purpose, &[])?, auth.as_mut_slice())?;
        end_in_no_zero(auth.as_mut_slice());
        Ok(auth)
    }

    /// Where a host's store counter is: at places that come from the host's secret, so that the host
    /// finds it again whatever its file says, and never makes a second one beside it.
    pub(crate) fn of_the_store(host: &[u8; AUTH_LEN], turn: u8) -> Result<Self> {
        let mut place = [0; 4];
        let label = kdf::label("tpm/v1/store-counter-place", &[&[turn]])?;
        kdf::hkdf_sha384(host, &[], &label, &mut place)?;
        Ok(Self::at(u32::from_be_bytes(place), Of::Store))
    }

    /// At a place that a random number gives.
    const fn at(random: u32, of: Of) -> Self {
        Self {
            index: NV_FIRST | (random % NV_COUNT),
            of,
        }
    }

    fn public(self, written: bool) -> Vec<u8> {
        let mut attributes = NV_AUTH_WRITE | NV_COUNTER | NV_AUTH_READ | NV_NO_LOCKOUT;
        if written {
            attributes |= NV_WRITTEN;
        }
        let public = Out::new()
            .u32(self.index)
            .u16(ALG_SHA384)
            .u32(attributes)
            .sized(&[])
            .u16(8);
        public.bytes().to_vec()
    }

    pub(crate) fn name(self) -> Vec<u8> {
        name_of(&self.public(true))
    }
}

/// A TPM cuts zeros off the end of an authorisation value. A last byte that is never zero keeps both
/// sides at the same key.
pub(crate) fn end_in_no_zero(auth: &mut [u8]) {
    if let Some(last) = auth.last_mut() {
        *last |= 1;
    }
}

/// Room for the parameters of the commands that carry a secret.
const PARAMETERS_LEN: usize = 512;

/// How often a key is tried again because a PCR moved meanwhile.
const PCR_TRIES: u32 = 15;

/// `selection` as the TPM reads it: one bank, SHA-384.
fn pcr_selection(pcrs: u32) -> Out {
    let [a, b, c, _] = pcrs.to_le_bytes();
    Out::new().u32(1).u16(ALG_SHA384).u8(3).raw(&[a, b, c])
}

fn extended(policy: &Digest, command: Command, rest: &[&[u8]]) -> Digest {
    sha384(&[&policy[..], &command.code().to_be_bytes(), &rest.concat()].concat())
}

impl Demand {
    /// The digest that the TPM comes to when everything demanded was shown. `pcr` is PCR 7 as it is
    /// to be.
    pub(crate) fn policy(self, pcr: &Digest) -> Result<Digest> {
        let mut policy = [0; SHA384_LEN];
        for (counter, number) in self.numbers().into_iter().flatten() {
            let compared = [&number.to_be_bytes()[..], &[0, 0], &[0, 0]].concat();
            let arguments: [&[u8]; 2] = [&sha384(&compared), &counter.name()];
            policy = extended(&policy, Command::PolicyNv, &arguments);
        }
        if self.start_up() {
            let which = pcr_selection(selection(&[PCR_SECURE_BOOT])?);
            let arguments: [&[u8]; 2] = [which.bytes(), &sha384(pcr)];
            policy = extended(&policy, Command::PolicyPcr, &arguments);
        }
        Ok(extended(&policy, Command::PolicyAuthValue, &[]))
    }

    /// The numbers that it demands, in the order in which they are shown.
    const fn numbers(self) -> [Option<(Counter, u64)>; 2] {
        match self {
            Self::StartUp { seal, attempts } => [Some(seal), Some(attempts)],
            Self::Update(counter, number) => [Some((counter, number)), None],
            Self::Probe => [None; 2],
        }
    }

    const fn start_up(self) -> bool {
        matches!(self, Self::StartUp { .. } | Self::Probe)
    }
}

/// The public area of a sealed object, up to the part that the TPM fills in. With no policy it never
/// opens.
fn sealed_public(policy: &[u8]) -> Out {
    Out::new()
        .u16(ALG_KEYEDHASH)
        .u16(ALG_SHA384)
        .u32(FIXED_TPM | FIXED_PARENT | ADMIN_WITH_POLICY | NO_LOCKOUT)
        .sized(policy)
        .u16(NO_SCHEME)
}

/// The public area of a key for quotes, up to the part that the TPM fills in. **Restricted:** the TPM
/// uses it on what it says itself, and on nothing that it is given.
///
/// A TPM takes a restricted key that was made elsewhere only without `fixedTPM` and `fixedParent`. It
/// still never leaves: to copy it, `TPM2_Duplicate` wants the key's policy, and it has none.
fn quote_public() -> Out {
    Out::new()
        .u16(ALG_KEYEDHASH)
        .u16(ALG_SHA384)
        .u32(USER_WITH_AUTH | NO_LOCKOUT | RESTRICTED | SIGN)
        .sized(&[])
        .u16(ALG_HMAC)
        .u16(ALG_SHA384)
}

/// A sealed object, as it is stored: encrypted by the TPM, for that TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sealed {
    pub(crate) private: Vec<u8>,
    pub(crate) public: Vec<u8>,
}

pub(crate) const fn no_free_place() -> Error {
    Error::new(
        ErrorKind::ResourceLimit,
        "the TPM has no free place for a counter",
    )
}

impl Tpm {
    /// The storage key: AES-256 in CFB mode, made again from the TPM's own seed each time.
    ///
    /// Its handle and its name.
    fn storage_key(&mut self) -> Result<(u32, Vec<u8>)> {
        let public = Out::new()
            .u16(ALG_SYMCIPHER)
            .u16(ALG_SHA384)
            .u32(
                FIXED_TPM
                    | FIXED_PARENT
                    | MADE_BY_TPM
                    | USER_WITH_AUTH
                    | NO_LOCKOUT
                    | RESTRICTED
                    | DECRYPT,
            )
            .sized(&[])
            .u16(ALG_AES)
            .u16(256)
            .u16(ALG_CFB)
            .sized(&[]);
        let parameters = Out::new()
            .sized(&[0, 0, 0, 0]) // No password and no data of ours.
            .sized(public.bytes())
            .sized(&[])
            .u32(0);
        let owner = [Entity {
            handle: RH_OWNER,
            name: &[],
        }];
        let done = self.run(
            Command::CreatePrimary,
            &owner,
            parameters,
            Authority::EmptyPassword,
        )?;
        // What it made is what was asked for, or it is not used.
        let made = In(&done.parameters).sized()?;
        let asked = public.bytes();
        let same = asked.split_last_chunk::<2>().map(|(front, _)| front);
        match (done.handle, same) {
            (Some(handle), Some(front)) if made.starts_with(front) => Ok((handle, name_of(made))),
            _ => Err(unqualified("the TPM made another storage key")),
        }
    }

    /// Run `work` with the storage key loaded, and remove the key after it.
    pub(crate) fn with_storage_key<T>(
        &mut self,
        work: impl FnOnce(&mut Self, Entity<'_>) -> Result<T>,
    ) -> Result<T> {
        let (handle, name) = self.storage_key()?;
        let key = Entity {
            handle,
            name: &name,
        };
        let result = work(self, key);
        self.flush(handle);
        result
    }

    /// Run `work` with an object loaded that holds nothing and never opens, but has `auth`: what the
    /// first sessions of a host are bound to. Its making sends `auth` over the wire in the clear.
    pub(crate) fn with_secret<T>(
        &mut self,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        work: impl FnOnce(&mut Self, Entity<'_>) -> Result<T>,
    ) -> Result<T> {
        let empty = self.make(&sealed_public(&[]), None, auth, memory, &[0])?;
        self.with_object(&empty, work)
    }

    /// Seal `data`, in a session that is bound to `object`, which is loaded and has the same `auth`. So
    /// it is encrypted on its way, and the TPM seals nothing that someone on the wire changed.
    pub(crate) fn seal(
        &mut self,
        object: Entity<'_>,
        demand: Demand,
        pcr: &Digest,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        data: &[u8],
    ) -> Result<Sealed> {
        let public = sealed_public(&demand.policy(pcr)?);
        self.make(&public, Some(object), auth, memory, data)
    }

    /// Give the TPM a key for quotes that a verifier has too, in a session that is bound to `object`, as
    /// [`Self::seal`] does. So neither the key nor `auth` crosses the wire in the clear.
    pub(crate) fn make_quote_key(
        &mut self,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        key: &[u8],
    ) -> Result<Sealed> {
        self.make(&quote_public(), Some(object), auth, memory, key)
    }

    /// Make an object of `public` with `data` in it, under the storage key: in a session that is bound
    /// to `object`, or with none.
    fn make(
        &mut self,
        public: &Out,
        object: Option<Entity<'_>>,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        data: &[u8],
    ) -> Result<Sealed> {
        let sensitive = Out::secret(memory, PARAMETERS_LEN)?.sized(auth).sized(data);
        let whole = Out::new().raw(public.bytes()).sized(&[]);
        let parameters = Out::secret(memory, PARAMETERS_LEN)?
            .sized(sensitive.bytes())
            .sized(whole.bytes())
            .sized(&[])
            .u32(0);
        let done = self.with_storage_key(|tpm, key| {
            let authority = match object {
                None => Authority::EmptyPassword,
                Some(object) => {
                    let session = tpm.session(SessionKind::Hmac, object.handle, auth)?;
                    Authority::Session(session.with_key_alone(), ENCRYPT_COMMAND)
                }
            };
            tpm.run(Command::Create, &[key], parameters, authority)
        })?;
        let (private, made) = created(&done.parameters)?;
        if !made.starts_with(public.bytes()) {
            return Err(Error::new(
                ErrorKind::IntegrityFailure,
                "the TPM made another object",
            ));
        }
        Ok(Sealed {
            private: private.to_vec(),
            public: made.to_vec(),
        })
    }

    /// Run `work` with a sealed object loaded.
    pub(crate) fn with_object<T>(
        &mut self,
        sealed: &Sealed,
        work: impl FnOnce(&mut Self, Entity<'_>) -> Result<T>,
    ) -> Result<T> {
        let handle = self.with_storage_key(|tpm, key| {
            let parameters = Out::new().sized(&sealed.private).sized(&sealed.public);
            let done = tpm.run(Command::Load, &[key], parameters, Authority::EmptyPassword)?;
            done.handle
                .ok_or(Error::new(ErrorKind::Platform, "the TPM gave no handle"))
        })?;
        let name = name_of(&sealed.public);
        let result = work(
            self,
            Entity {
                handle,
                name: &name,
            },
        );
        self.flush(handle);
        result
    }

    /// Open a sealed object that makes this demand. `out` is as long as what was sealed.
    pub(crate) fn unseal(
        &mut self,
        sealed: &Sealed,
        demand: Demand,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        len: usize,
    ) -> Result<SecretBuf> {
        let mut tries = 0;
        loop {
            match self.unseal_once(sealed, demand, auth, memory, len) {
                // The policy must be shown again, to a new session.
                Err(e) if e.context() == PCRS_MOVED && tries < PCR_TRIES => tries += 1,
                done => return done,
            }
        }
    }

    /// Refuse an object whose public area does not make this demand, with PCR 7 as it is now. That the area is
    /// the object's own is what the TPM sees to when it loads it.
    pub(crate) fn demands(&mut self, sealed: &Sealed, demand: Demand) -> Result<()> {
        let pcr = self.start_up_pcr()?;
        if sealed
            .public
            .starts_with(sealed_public(&demand.policy(&pcr)?).bytes())
        {
            return Ok(());
        }
        Err(Error::new(
            ErrorKind::PolicyViolation,
            if demand.start_up() {
                "the host did not start as it did when the key was sealed (PCR 7)"
            } else {
                "the sealed key makes another demand"
            },
        ))
    }

    fn unseal_once(
        &mut self,
        sealed: &Sealed,
        demand: Demand,
        auth: &[u8; AUTH_LEN],
        memory: &SensitiveMemory,
        len: usize,
    ) -> Result<SecretBuf> {
        self.demands(sealed, demand)?;
        self.with_object(sealed, |tpm, object| {
            let session = tpm.session(SessionKind::Policy, object.handle, auth)?;
            let handle = session.handle;
            tpm.show(demand, &session, object.handle, auth)
                .inspect_err(|_| tpm.flush(handle))?;
            let mut out = memory.alloc(len)?;
            tpm.run_for(
                Command::Unseal,
                &[object],
                Out::new(),
                Authority::Session(session, 0),
                Some(&mut out),
            )?;
            Ok(out)
        })
    }

    /// Show the TPM what the object demands.
    fn show(
        &mut self,
        demand: Demand,
        policy: &Session<'_>,
        object: u32,
        auth: &[u8; AUTH_LEN],
    ) -> Result<()> {
        let name = handle_name(policy.handle);
        let session = Entity {
            handle: policy.handle,
            name: &name,
        };
        for (counter, number) in demand.numbers().into_iter().flatten() {
            let own = counter.auth(auth)?;
            let reader = self.session(SessionKind::Hmac, object, auth)?;
            let reader = reader.used_on(own.as_slice());
            let name = counter.name();
            let index = Entity {
                handle: counter.index,
                name: &name,
            };
            let parameters = Out::new().sized(&number.to_be_bytes()).u16(0).u16(0);
            self.run(
                Command::PolicyNv,
                &[index, index, session],
                parameters,
                Authority::Session(reader, 0),
            )?;
        }
        // After the numbers, as the TPM drops it when a PCR is extended.
        if demand.start_up() {
            // Empty in place of the digest: the TPM takes the PCR as it is.
            let which = pcr_selection(selection(&[PCR_SECURE_BOOT])?);
            let parameters = Out::new().sized(&[]).raw(which.bytes());
            self.run(Command::PolicyPcr, &[session], parameters, Authority::None)?;
        }
        self.run(
            Command::PolicyAuthValue,
            &[session],
            Out::new(),
            Authority::None,
        )
        .map(drop)
    }

    /// Have the TPM say what these PCRs are, with `data` in what it says: the statement, and its
    /// HMAC-SHA-384.
    pub(crate) fn quote(
        &mut self,
        key: &Sealed,
        auth: &[u8; AUTH_LEN],
        pcrs: &[u8],
        data: &Digest,
    ) -> Result<(Vec<u8>, Digest)> {
        // Any other object that the file might hold is refused before the TPM sees it.
        if !key.public.starts_with(quote_public().bytes()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "not a key for quotes",
            ));
        }
        let which = pcr_selection(selection(pcrs)?);
        let done = self.with_object(key, |tpm, object| {
            let session = tpm.session(SessionKind::Hmac, object.handle, auth)?;
            let parameters = Out::new().sized(data).u16(NO_SCHEME).raw(which.bytes());
            tpm.run(
                Command::Quote,
                &[object],
                parameters,
                Authority::Session(session.with_key_alone(), 0),
            )
        })?;
        let mut input = In(&done.parameters);
        let statement = input.sized()?.to_vec();
        let scheme = (input.u16()?, input.u16()?);
        let tag = input.array()?;
        input.end()?;
        if scheme != (ALG_HMAC, ALG_SHA384) {
            return Err(unqualified("the TPM signs quotes otherwise"));
        }
        Ok((statement, tag))
    }

    /// The SHA-384 values of these PCRs, from the lowest up.
    ///
    /// The answer has no HMAC: anyone between us and the TPM could change it. It is enough for what
    /// it is used for, because the TPM compares its own PCR when it opens an object.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::CapabilityUnavailable`] for `tpm2` if the TPM keeps no SHA-384 PCRs;
    /// [`ErrorKind::InvalidArgument`] for more than eight PCRs, or one above 23.
    pub fn pcrs(&mut self, pcrs: &[u8]) -> Result<Vec<Digest>> {
        let asked = selection(pcrs)?;
        if !(1..=8).contains(&asked.count_ones()) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "one to eight PCRs at a time",
            ));
        }
        let done = self.run(Command::PcrRead, &[], pcr_selection(asked), Authority::None)?;
        let (read, values) = pcr_values(&done.parameters)?;
        if read != asked {
            return Err(unqualified("the TPM keeps no SHA-384 PCRs"));
        }
        Ok(values)
    }

    /// PCR 7. A value that is known to be the same on every host ([`says_nothing`]) says nothing about
    /// Secure Boot, so a key is never sealed to it. Firmware may have others, which only a person sees who
    /// turns Secure Boot off once (`docs/tpm.md`).
    pub(crate) fn start_up_pcr(&mut self) -> Result<Digest> {
        let values = self.pcrs(&[PCR_SECURE_BOOT])?;
        match values.first() {
            Some(value) if !says_nothing(value) => Ok(*value),
            _ => Err(unqualified(
                "the firmware measures nothing into PCR 7 of SHA-384",
            )),
        }
    }

    /// Make a counter that needs `auth` to read or raise, at an index that is free, and raise it once:
    /// a counter that was never raised has no number. `object` is loaded and has the same `auth`. Gives
    /// the counter and its number. After an error there is no counter, unless the TPM stopped answering.
    pub(crate) fn make_counter(
        &mut self,
        of: Of,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<(Counter, u64)> {
        for _ in 0..16 {
            let random = u32::from_be_bytes(asr_crypto::random::array()?);
            let counter = Counter::at(random, of);
            match self.make_counter_there(counter, object, auth) {
                Err(e) if e.context() == NV_TAKEN => {}
                Err(e) => return Err(e),
                Ok(number) => return Ok((counter, number)),
            }
        }
        Err(no_free_place())
    }

    /// As [`Self::make_counter`], at this place alone. Gives its number.
    pub(crate) fn make_counter_there(
        &mut self,
        counter: Counter,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<u64> {
        let own = counter.auth(auth)?;
        let owner = [Entity {
            handle: RH_OWNER,
            name: &handle_name(RH_OWNER),
        }];
        // The owner has no password, so the session's own key is what guards this: the host secret
        // is encrypted on its way.
        let session = self.session(SessionKind::Hmac, object.handle, auth)?;
        let session = session.with_key_alone();
        let parameters = Out::new()
            .sized(own.as_slice())
            .sized(&counter.public(false));
        self.run(
            Command::NvDefineSpace,
            &owner,
            parameters,
            Authority::Session(session, ENCRYPT_COMMAND),
        )?;
        self.raise(counter, false, object, auth)
            .and_then(|()| self.number(counter, object, auth))
            .inspect_err(|_| {
                // Whether it was raised is not known, and its name depends on that.
                if self.remove_counter(counter, true, object, auth).is_err() {
                    let _ = self.remove_counter(counter, false, object, auth);
                }
            })
    }

    /// Look for this host's store counter at every place where it may be. **Any error but "not this
    /// host's" and "nothing there" is given back:** a TPM that is busy must not pass for one that has none.
    pub(crate) fn find_store_counter(
        &mut self,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<Found> {
        let mut free = None;
        for turn in 0..STORE_PLACES {
            let counter = Counter::of_the_store(auth, turn)?;
            match self.number(counter, object, auth) {
                Ok(_) => return Ok(Found::Counter(counter)),
                Err(e) if e.context() == COUNTER_GONE => free = free.or(Some(counter)),
                Err(e) if e.kind() == ErrorKind::AuthenticationFailed => {}
                Err(e) => return Err(e),
            }
        }
        Ok(Found::Nothing(free))
    }

    /// Whether the TPM says that it has a counter of the form of ours at `index`, whoever made it. Nobody's
    /// secret is needed for that, **and the answer has no HMAC:** it is enough for a warning, and never for
    /// saying that a seal has ended.
    pub(crate) fn has_counter_at(&mut self, index: u32) -> Result<bool> {
        if !(NV_FIRST..NV_FIRST + NV_COUNT).contains(&index) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "no seal has this index",
            ));
        }
        // All three kinds look the same from outside.
        let ours = Counter {
            index,
            of: Of::Seal,
        };
        let there = [Entity {
            handle: index,
            name: &[],
        }];
        match self.run(Command::NvReadPublic, &there, Out::new(), Authority::None) {
            Ok(done) => Ok(In(&done.parameters).sized()? == ours.public(true)),
            Err(e) if e.context() == COUNTER_GONE => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Every index at which the TPM says that it has a counter of the form of ours, whoever made it, from the
    /// lowest up: what [`crate::Retired::other_counters`] is made of. [`crate::HostSeal::retire`] gives no list with an
    /// error, [`crate::NO_HALVES`] among them, so a caller that wants one then asks for it first.
    /// **The TPM's answer has no HMAC.** `docs/tpm.md`, "Other seals in the TPM".
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Platform`], or what reading the answer gives, if the TPM does not give the whole list: a part of
    /// it must not pass for all.
    pub fn counters_like_ours(&mut self) -> Result<Vec<u32>> {
        let malformed = || Error::new(ErrorKind::Platform, "the TPM's list of its indices");
        let end = NV_FIRST + NV_COUNT;
        let (mut found, mut from) = (Vec::new(), NV_FIRST);
        for _ in 0..MAX_LISTS {
            let asked = Out::new().u32(HANDLES).u32(from).u32(LISTED_AT_ONCE);
            let done = self.run(Command::GetCapability, &[], asked, Authority::None)?;
            let (more, indices) = capabilities(&done.parameters, HANDLES)?;
            // In rising order, or the next question would miss some.
            let ordered = indices.is_sorted_by(|a, b| a < b);
            if !ordered || indices.first().is_some_and(|first| *first < from) {
                return Err(malformed());
            }
            for index in indices.iter().copied().filter(|index| *index < end) {
                if self.has_counter_at(index)? {
                    found.push(index);
                }
            }
            match indices.last() {
                Some(last) if more && *last < end - 1 => from = last + 1,
                None if more => return Err(malformed()),
                _ => return Ok(found),
            }
        }
        Err(malformed())
    }

    /// Remove a counter, as the TPM's owner may. **Its number does not come back:** the next counter that
    /// this TPM makes starts past the highest number that any removed one had.
    pub(crate) fn remove_counter(
        &mut self,
        counter: Counter,
        written: bool,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<()> {
        let name = name_of(&counter.public(written));
        let owner = handle_name(RH_OWNER);
        let handles = [(RH_OWNER, &owner[..]), (counter.index, &name[..])]
            .map(|(handle, name)| Entity { handle, name });
        // In a session, so that the TPM holds the index to the name of our counter: the owner could
        // remove anything there.
        let session = self.session(SessionKind::Hmac, object.handle, auth)?;
        self.run(
            Command::NvUndefineSpace,
            &handles,
            Out::new(),
            Authority::Session(session.with_key_alone(), 0),
        )
        .map(drop)
    }

    /// Raise the counter by one.
    pub(crate) fn raise(
        &mut self,
        counter: Counter,
        written: bool,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<()> {
        let name = name_of(&counter.public(written));
        let index = Entity {
            handle: counter.index,
            name: &name,
        };
        let own = counter.auth(auth)?;
        let session = self.session(SessionKind::Hmac, object.handle, auth)?;
        let session = session.used_on(own.as_slice());
        self.run(
            Command::NvIncrement,
            &[index, index],
            Out::new(),
            Authority::Session(session, 0),
        )
        .map(drop)
    }

    /// Raise the counter by one, from `from` if that is given, and read back that it was one. Gives the
    /// number that it has then.
    pub(crate) fn count_up(
        &mut self,
        counter: Counter,
        from: Option<u64>,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<u64> {
        let state = |context| Error::new(ErrorKind::InvalidState, context);
        let was = self.number(counter, object, auth)?;
        if from.is_some_and(|from| from != was) {
            return Err(state("the TPM has another number"));
        }
        self.raise(counter, true, object, auth)?;
        let now = self.number(counter, object, auth)?;
        if was.checked_add(1) == Some(now) {
            Ok(now)
        } else {
            Err(state("the TPM did not count by one"))
        }
    }

    /// The counter's number, from the TPM that has the host's secret.
    pub(crate) fn number(
        &mut self,
        counter: Counter,
        object: Entity<'_>,
        auth: &[u8; AUTH_LEN],
    ) -> Result<u64> {
        let name = counter.name();
        let index = Entity {
            handle: counter.index,
            name: &name,
        };
        let own = counter.auth(auth)?;
        let session = self.session(SessionKind::Hmac, object.handle, auth)?;
        let session = session.used_on(own.as_slice());
        let done = self.run(
            Command::NvRead,
            &[index, index],
            Out::new().u16(8).u16(0),
            Authority::Session(session, 0),
        )?;
        let mut input = In(&done.parameters);
        let number = In(input.sized()?).u64()?;
        input.end()?;
        Ok(number)
    }
}
