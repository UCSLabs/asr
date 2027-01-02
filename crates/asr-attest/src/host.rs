// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The host's side: it answers a verifier's question, and opens its root key with what comes back.

use core::time::Duration;
use std::fs::File;
use std::io::Read;

use asr_core::{Error, ErrorKind, Identifier, Result};
use asr_crypto::kem::{self, MlKem1024DecapsulationKey, SEED_LEN};
use asr_crypto::key_wrap::WrapContext;
use asr_crypto::random;
use asr_memory::{SecretBuf, SensitiveMemory};
use asr_tpm::HostSeal;

use crate::message::{Evidence, MAX_LIST, Purpose, Question};
use crate::{PART_LEN, PROGRAMS_PCR, START_UP_PCRS};

/// The kernel's list of the programs that it ran, in the form that [`crate::programs`] reads.
const KERNELS_LIST: &str = "/sys/kernel/security/ima/binary_runtime_measurements";
/// The first pause between two rounds, and the longest: each is twice the one before.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// What a host keeps about one verifier. None of it is a secret: the key is encrypted by the TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolment {
    /// This host's name, as the verifier knows it.
    pub host: Identifier,
    /// The verifier's name.
    pub verifier: Identifier,
    /// What [`HostSeal::enrol`] gave for the key that the verifier made.
    pub key: Vec<u8>,
}

/// The key that an answer is wrapped to, for one question. It is in memory only.
pub struct Waiting {
    key: MlKem1024DecapsulationKey,
    aad: Vec<u8>,
}

/// Read the kernel's list by its path. The kernel lets root read it, and a group if the host was set up
/// so. A product without that right gets the list in another way: [`Surroundings::programs`].
///
/// # Errors
///
/// [`ErrorKind::Platform`] if the kernel has none or it may not be read; [`ErrorKind::ResourceLimit`]
/// if it is longer than [`MAX_LIST`].
pub fn kernels_list() -> Result<Vec<u8>> {
    let failed = |_| Error::new(ErrorKind::Platform, "the kernel's list of programs");
    let mut list = Vec::new();
    let limit = u64::try_from(MAX_LIST).unwrap_or(u64::MAX);
    File::open(KERNELS_LIST)
        .map_err(failed)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut list)
        .map_err(failed)?;
    if list.len() > MAX_LIST {
        return Err(Error::new(
            ErrorKind::ResourceLimit,
            "the kernel's list of programs is too long",
        ));
    }
    Ok(list)
}

impl Enrolment {
    /// Answer a question: the bytes to send, and what opens the verifier's answer. `list` reads the
    /// programs that ran, and is called only if the verifier asks for them: [`kernels_list`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::UnsupportedFormat`] if it is no question; the TPM's own; what `list` says.
    pub fn answer(
        &self,
        seal: &HostSeal,
        memory: &SensitiveMemory,
        question: &[u8],
        list: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<(Vec<u8>, Waiting)> {
        let question = Question::parse(question)?;
        let mut seed = memory.alloc(SEED_LEN)?;
        random::fill(seed.expose_mut())?;
        let key = seed
            .expose()
            .try_into()
            .map(MlKem1024DecapsulationKey::from_seed)
            .map_err(|_| Error::new(ErrorKind::CryptoFailure, "a seed's length"))?;
        let public_key = key.encapsulation_key().to_bytes();
        let binding = question.binding(&self.host, &self.verifier, &public_key)?;

        let mut pcrs = START_UP_PCRS.to_vec();
        if question.programs {
            pcrs.push(PROGRAMS_PCR);
        }
        let quote = seal.quote(&self.key, &pcrs, &binding)?;
        // After the quote, so that it has every line that the quote has.
        let list = if question.programs {
            list()?
        } else {
            Vec::new()
        };
        let evidence = Evidence {
            public_key: &public_key,
            statement: &quote.statement,
            tag: &quote.tag,
            pcrs: &quote.pcrs,
            list: &list,
        };
        let waiting = Waiting {
            key,
            aad: question.answer_aad(&self.host, &self.verifier)?,
        };
        Ok((evidence.encode()?, waiting))
    }
}

impl Waiting {
    /// Open the verifier's answer: this host's part. **It does not say who sent it.** A forged one opens
    /// no root key. Drop it as soon as the root key is open; that wipes it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::IntegrityFailure`] if it was wrapped to another key or for another question;
    /// [`ErrorKind::UnsupportedFormat`] or [`ErrorKind::InvalidArgument`] if it is no part.
    pub fn open(self, memory: &SensitiveMemory, answer: &[u8]) -> Result<SecretBuf> {
        if kem::unwrapped_len(answer)? != PART_LEN {
            return Err(Error::new(
                ErrorKind::InvalidArgument,
                "a host's part has another length",
            ));
        }
        let mut part = memory.alloc(PART_LEN)?;
        kem::unwrap_into(
            &self.key,
            WrapContext::HOST_PART,
            &self.aad,
            answer,
            part.expose_mut(),
        )?;
        Ok(part)
    }
}

/// The product's connection to one verifier. Each call must come to an end by itself.
pub trait Connection {
    /// Say that this host starts, and get the verifier's question.
    ///
    /// # Errors
    ///
    /// Whatever stopped it.
    fn question(&mut self) -> Result<Vec<u8>>;

    /// Send the evidence, and get the wrapped part. A verifier that refuses says nothing more.
    ///
    /// # Errors
    ///
    /// Whatever stopped it.
    fn part(&mut self, evidence: &[u8]) -> Result<Vec<u8>>;
}

/// One verifier that a host can ask.
pub struct Verifier<'a> {
    /// What the host keeps about it.
    pub enrolment: &'a Enrolment,
    /// The way to it.
    pub connection: &'a mut dyn Connection,
}

/// What a start needs from around it.
pub trait Surroundings {
    /// What was opened with the part.
    type Opened;

    /// Open the root key with this part ([`HostSeal::unwrap`]). **Never make one**, whatever happened: a
    /// part that opens nothing is a forged one, or another host's.
    ///
    /// # Errors
    ///
    /// Whatever stopped it. The next verifier is asked.
    fn open(&mut self, part: &[u8; PART_LEN]) -> Result<Self::Opened>;

    /// Tell a person that this verifier gave nothing that opens the key.
    fn failed(&mut self, verifier: &Identifier, error: Error);

    /// The programs that the kernel ran, if the verifier asks for them. A product that may not open the
    /// kernel's file gives it here, from what its service manager passed on for example.
    ///
    /// **Read it at each call, from its beginning, never ahead of time:** the TPM's quote was made just
    /// before, and a list that lacks one of its lines is refused. The verifier believes no list that does not
    /// come to the quote, whoever gave it.
    ///
    /// # Errors
    ///
    /// Whatever stopped it, and the next verifier is asked. As [`kernels_list`], which is the default.
    fn programs(&mut self) -> Result<Vec<u8>> {
        kernels_list()
    }

    /// Wait this long before every verifier is asked again. `false` gives up: the product stops.
    fn wait(&mut self, pause: Duration) -> bool;
}

/// Ask the verifiers in turn until the part of one of them opens the root key. Between two rounds it
/// waits for one second, then two, and so on up to a minute.
///
/// There is no other way in, and no setting that skips this.
///
/// # Errors
///
/// [`ErrorKind::InvalidArgument`] if there is no verifier to ask; the last failure, after
/// [`Surroundings::wait`] gave up.
pub fn open_with_a_verifier<S: Surroundings>(
    seal: &HostSeal,
    memory: &SensitiveMemory,
    verifiers: &mut [Verifier<'_>],
    around: &mut S,
) -> Result<S::Opened> {
    let mut last = Error::new(ErrorKind::InvalidArgument, "no verifier to ask");
    let mut pause = FIRST_PAUSE;
    if verifiers.is_empty() {
        return Err(last);
    }
    loop {
        for verifier in &mut *verifiers {
            match ask(seal, memory, verifier, around) {
                Ok(opened) => return Ok(opened),
                Err(error) => {
                    around.failed(&verifier.enrolment.verifier, error);
                    last = error;
                }
            }
        }
        if !around.wait(pause) {
            return Err(last);
        }
        pause = pause.saturating_mul(2).min(LONGEST_PAUSE);
    }
}

fn ask<S: Surroundings>(
    seal: &HostSeal,
    memory: &SensitiveMemory,
    verifier: &mut Verifier<'_>,
    around: &mut S,
) -> Result<S::Opened> {
    let question = verifier.connection.question()?;
    if Question::parse(&question)?.purpose != Purpose::Start {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            "a verifier's question is not for a start",
        ));
    }
    let (evidence, waiting) = verifier
        .enrolment
        .answer(seal, memory, &question, || around.programs())?;
    let answer = verifier.connection.part(&evidence)?;
    let part = waiting.open(memory, &answer)?;
    let part = part
        .expose()
        .try_into()
        .map_err(|_| Error::new(ErrorKind::CryptoFailure, "a part's length"))?;
    around.open(part)
}
