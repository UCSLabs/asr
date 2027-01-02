// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The verifier's side: the hosts that it knows, what is good for each, and the check.
//!
//! It holds no root key, and a host's part opens nothing without that host's TPM and disk. Keeping the
//! keys and parts between two starts of the verifier is its program's work: they are secrets, and
//! belong under a root key that its own TPM sealed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant};

use asr_core::{Error, ErrorKind, Identifier, Result};
use asr_crypto::hash::{ct_eq, hmac_sha384_verify, sha384};
use asr_crypto::kem::{self, MlKem1024EncapsulationKey};
use asr_crypto::key_wrap::WrapContext;
use asr_crypto::pcr::says_nothing;
use asr_crypto::random;
use asr_memory::{SecretBuf, SensitiveMemory};

use crate::message::{Evidence, Purpose, Question};
use crate::programs::{Fault, Programs};
use crate::statement::{Statement, bits};
use crate::{KEY_LEN, PART_LEN, PROGRAMS_PCR, Pcr, START_UP_PCRS, StartUp};

/// How long an answer to a question is good.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(60);

/// What a check comes to.
pub type Checked<T> = core::result::Result<T, Refusal>;

/// Fresh random bytes: a host's key ([`KEY_LEN`]), or its part ([`PART_LEN`]). Each of two verifiers
/// makes a key of its own for a host; both have the same part.
///
/// # Errors
///
/// [`ErrorKind::Platform`] if the random source fails; as [`SensitiveMemory::alloc`].
pub fn fresh(memory: &SensitiveMemory, len: usize) -> Result<SecretBuf> {
    let mut secret = memory.alloc(len)?;
    random::fill(secret.expose_mut())?;
    Ok(secret)
}

struct Host {
    key: SecretBuf,
    part: SecretBuf,
    start_ups: BTreeSet<StartUp>,
    programs: Option<Programs>,
}

/// A verifier, and what it knows.
pub struct Verifier {
    name: Identifier,
    hosts: BTreeMap<String, Host>,
}

/// A question that was asked. It is used up by the check of one answer, so no answer counts twice.
#[derive(Debug)]
#[must_use]
pub struct Asked {
    host: Identifier,
    question: Question,
    at: Instant,
}

impl Asked {
    /// The bytes to send to the host.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.question.encode()
    }
}

/// Why a host gets nothing. **Tell a person**, and the host only that it was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No such host was enrolled.
    UnknownHost,
    /// The answer came later than [`ANSWER_WITHIN`].
    Late,
    /// It is not in the form of an answer.
    Malformed,
    /// It is not from this host's TPM under this verifier's key, or was changed on the way.
    NotThisHost,
    /// It answers another question, or its public key was exchanged.
    OtherQuestion,
    /// **The host started in a way that is not on the list.** After an update that was planned, a person
    /// may add these values.
    StartUp {
        /// What it started as.
        found: Box<StartUp>,
        /// The PCRs in which that differs from the start-up on the list that is nearest to it.
        differs: Vec<u8>,
    },
    /// **A program ran that is not on the list**, or the kernel's list is not to be believed.
    Programs(Fault),
    /// The verifier itself failed.
    Failed(Error),
}

impl Refusal {
    /// Whether this host's own TPM says that something is not as the lists have it.
    ///
    /// **`true` proves that. `false` proves nothing, and is no all-clear.** Anyone who can reach the
    /// verifier, or who changes an answer on its way, can cause a `false`. So can a changed host: it leaves a
    /// program out of the kernel's list, or spoils its answer. One program whose path is not UTF-8 is
    /// enough. So a refusal that comes again is an alarm too, and so is a host that does not answer.
    #[must_use]
    pub const fn is_about_the_host(&self) -> bool {
        matches!(
            self,
            Self::StartUp { .. }
                | Self::Programs(Fault::Violation | Fault::Unknown { .. } | Fault::Missing(_))
        )
    }
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownHost => f.write_str("no such host is enrolled"),
            Self::Late => f.write_str("the answer came too late"),
            Self::Malformed => f.write_str("the answer is not in a form we read"),
            Self::NotThisHost => f.write_str("the answer is not from this host's TPM"),
            Self::OtherQuestion => f.write_str("the answer is to another question or key"),
            Self::StartUp { differs, .. } => {
                write!(
                    f,
                    "the host started otherwise than is known: PCRs {differs:?}"
                )
            }
            Self::Programs(fault) => fault.fmt(f),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

fn no_host() -> Error {
    Error::new(ErrorKind::InvalidArgument, "no such host is enrolled")
}

impl Verifier {
    /// A verifier that knows no host yet.
    #[must_use]
    pub const fn new(name: Identifier) -> Self {
        Self {
            name,
            hosts: BTreeMap::new(),
        }
    }

    /// Know a host by the key that its TPM was given and the part that its root key was wrapped with.
    /// Nothing is good for it yet. **Only for a host that was set up just now, by a person**, or one that this verifier knew before it was started again.
    ///
    /// **Its programs are not checked** until [`Self::check_programs`] is called for it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if a length is wrong; [`ErrorKind::InvalidState`] if it knows a host
    /// of that name: [`Self::forget`] it first.
    pub fn enrol(&mut self, host: &Identifier, key: SecretBuf, part: SecretBuf) -> Result<()> {
        if key.len() != KEY_LEN || part.len() != PART_LEN {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the length of a host's key or part",
            ));
        }
        if self.hosts.contains_key(host.as_str()) {
            return Err(Error::new(
                ErrorKind::InvalidState,
                "a host of that name is enrolled",
            ));
        }
        let new = Host {
            key,
            part,
            start_ups: BTreeSet::new(),
            programs: None,
        };
        self.hosts.insert(host.as_str().to_owned(), new);
        Ok(())
    }

    /// Know a host no more. Its key and part are wiped, and **its list of programs goes too**: after a new
    /// [`Self::enrol`], call [`Self::check_programs`] again. `false` if it was not known.
    pub fn forget(&mut self, host: &Identifier) -> bool {
        self.hosts.remove(host.as_str()).is_some()
    }

    /// A start-up is good for this host. Before an update, add what the host will be after it; after the
    /// update, [`Self::refuse_start_up`] what it was.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the host is not enrolled; if PCR 0, 4 or 7 holds nothing but
    /// values known to be the same on every host ([`says_nothing`]), as every start of such a host looks the
    /// same; or if PCRs 8, 9, 11 and 12 all do, as then nothing measured the kernel's command line. **One of
    /// the four is enough to pass, and it may show the initrd alone; and firmware may have fixed values that
    /// are not known here.** So change the command line once, and turn Secure Boot off once, and see that
    /// the check refuses each (`docs/attestation.md`).
    pub fn allow_start_up(&mut self, host: &Identifier, start_up: StartUp) -> Result<()> {
        let [firmware, _, loader, secure_boot, grub @ .., image, line, _] = &start_up;
        if [firmware, loader, secure_boot]
            .into_iter()
            .any(says_nothing)
        {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "the firmware measured nothing",
            ));
        }
        if grub.iter().chain([image, line]).all(says_nothing) {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "nothing measured the kernel's command line",
            ));
        }
        self.host_mut(host)?.start_ups.insert(start_up);
        Ok(())
    }

    /// A start-up is good no more. `false` if it was not.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the host is not enrolled.
    pub fn refuse_start_up(&mut self, host: &Identifier, start_up: &StartUp) -> Result<bool> {
        Ok(self.host_mut(host)?.start_ups.remove(start_up))
    }

    /// Check from now on which programs ran too (part 2), against this list.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if the host is not enrolled, or the list requires no program: a
    /// kernel that measures nothing would pass it.
    pub fn check_programs(&mut self, host: &Identifier, programs: Programs) -> Result<()> {
        if !programs.requires_any() {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a list of programs that requires none",
            ));
        }
        self.host_mut(host)?.programs = Some(programs);
        Ok(())
    }

    fn host_mut(&mut self, host: &Identifier) -> Result<&mut Host> {
        self.hosts.get_mut(host.as_str()).ok_or(no_host())
    }

    /// Ask a host how it is. Keep what comes back with the connection that the question goes out on.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::InvalidArgument`] if it is not enrolled; [`ErrorKind::Platform`] if the random source
    /// fails.
    pub fn ask(&self, host: &Identifier, purpose: Purpose) -> Result<Asked> {
        let known = self.hosts.get(host.as_str()).ok_or(no_host())?;
        Ok(Asked {
            host: host.clone(),
            question: Question {
                purpose,
                programs: known.programs.is_some(),
                nonce: random::array()?,
            },
            at: Instant::now(),
        })
    }

    /// Check a host's answer. At a start it gives the host's part, wrapped to the key that the host's
    /// TPM vouched for; at a regular check, nothing.
    ///
    /// # Errors
    ///
    /// The [`Refusal`]. Nothing is given out.
    pub fn check(&self, asked: Asked, evidence: &[u8]) -> Checked<Option<Vec<u8>>> {
        self.check_at(asked, evidence, Instant::now())
    }

    pub(crate) fn check_at(
        &self,
        asked: Asked,
        evidence: &[u8],
        now: Instant,
    ) -> Checked<Option<Vec<u8>>> {
        let Asked { host, question, at } = asked;
        if now.saturating_duration_since(at) > ANSWER_WITHIN {
            return Err(Refusal::Late);
        }
        let known = self.hosts.get(host.as_str()).ok_or(Refusal::UnknownHost)?;
        let evidence = Evidence::parse(evidence).map_err(|_| Refusal::Malformed)?;

        // First of all, whether this host's TPM said it. Everything after rests on the statement.
        let signed = sha384(evidence.statement);
        hmac_sha384_verify(known.key.expose(), &[&signed], evidence.tag)
            .map_err(|_| Refusal::NotThisHost)?;
        let statement = Statement::parse(evidence.statement).map_err(|_| Refusal::Malformed)?;
        let binding = question.binding(&host, &self.name, evidence.public_key)?;
        if !ct_eq(statement.data, &binding) {
            return Err(Refusal::OtherQuestion);
        }

        let (start_up, programs) = values(&question, &statement, evidence.pcrs)?;
        if !known.start_ups.contains(&start_up) {
            return Err(Refusal::StartUp {
                differs: nearest(&known.start_ups, &start_up),
                found: Box::new(start_up),
            });
        }
        // The question says whether the list is wanted; if that changed since, ask again.
        match (&known.programs, programs) {
            (None, None) => {}
            (Some(list), Some(pcr)) => {
                list.check(evidence.list, &pcr).map_err(Refusal::Programs)?;
            }
            _ => return Err(Refusal::OtherQuestion),
        }

        if question.purpose == Purpose::Regular {
            return Ok(None);
        }
        let recipient = MlKem1024EncapsulationKey::from_bytes(evidence.public_key)?;
        let aad = question.answer_aad(&host, &self.name)?;
        let part = known.part.expose();
        Ok(Some(kem::wrap(
            &recipient,
            WrapContext::HOST_PART,
            &aad,
            part,
        )?))
    }
}

/// The PCR values, once they come to the digest that the TPM signed: the start-up, and PCR 10 if the
/// question asked for it.
fn values(
    question: &Question,
    statement: &Statement<'_>,
    pcrs: &[Pcr],
) -> Checked<(StartUp, Option<Pcr>)> {
    let mut wanted = START_UP_PCRS.to_vec();
    if question.programs {
        wanted.push(PROGRAMS_PCR);
        wanted.sort_unstable();
    }
    if statement.pcrs != bits(&wanted) || pcrs.len() != wanted.len() {
        return Err(Refusal::OtherQuestion);
    }
    if sha384(pcrs.as_flattened()) != statement.digest {
        return Err(Refusal::Malformed);
    }
    let mut programs = None;
    let mut start_up = Vec::new();
    for (pcr, value) in wanted.iter().zip(pcrs) {
        if *pcr == PROGRAMS_PCR {
            programs = Some(*value);
        } else {
            start_up.push(*value);
        }
    }
    let start_up = start_up.try_into().map_err(|_| Refusal::Malformed)?;
    Ok((start_up, programs))
}

/// The PCRs in which `found` differs from the known start-up that is nearest to it. All, if none is
/// known.
fn nearest(known: &BTreeSet<StartUp>, found: &StartUp) -> Vec<u8> {
    known
        .iter()
        .map(|start_up| {
            START_UP_PCRS
                .iter()
                .zip(start_up.iter().zip(found))
                .filter(|(_, (a, b))| a != b)
                .map(|(pcr, _)| *pcr)
                .collect::<Vec<_>>()
        })
        .min_by_key(Vec::len)
        .unwrap_or_else(|| START_UP_PCRS.to_vec())
}
