// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What a host and its verifier read of each other: a question, evidence, and in it the TPM's
//! statement and the kernel's list of programs. A verifier reads all but the first from a host that
//! may be bad.

use asr_attest::message::{Evidence, Question};
use asr_attest::programs::{Fault, Programs};
use asr_attest::statement::Statement;

/// Every reader gets the same bytes. Each message has one encoding, and a list that does not come to
/// the quoted value is never good.
pub fn check(data: &[u8]) {
    if let Ok(question) = Question::parse(data) {
        assert_eq!(question.encode(), data);
    }
    if let Ok(evidence) = Evidence::parse(data) {
        assert_eq!(evidence.encode().as_deref(), Ok(data));
        statement(evidence.statement);
        list(evidence.list);
    }
    statement(data);
    list(data);
}

fn statement(data: &[u8]) {
    if let Ok(statement) = Statement::parse(data) {
        assert!(statement.pcrs < 1 << 24);
        assert!(statement.data.len() < data.len());
    }
}

/// No input can be made that comes to this value, so the whole list is read.
fn list(data: &[u8]) {
    let fault = Programs::default().check(data, &[0xa5; 48]);
    assert!(matches!(
        fault,
        Err(Fault::Malformed | Fault::NotTheKernels)
    ));
}

/// Messages of version 1, written by the code of the time, under ASR's earlier label.
#[cfg(test)]
#[test]
fn messages_of_version_1_are_refused() {
    let question = include_bytes!("../corpus/attest_messages/question-v1");
    let evidence = include_bytes!("../corpus/attest_messages/evidence-v1");
    assert_eq!(question[..5], *b"ASRQ\x01");
    assert_eq!(evidence[..5], *b"ASRE\x01");
    assert!(Question::parse(question).is_err());
    assert!(Evidence::parse(evidence).is_err());
    // It is the version alone that is refused: with the present one, both are read.
    let (mut question, mut evidence) = (question.to_vec(), evidence.to_vec());
    (question[4], evidence[4]) = (2, 2);
    assert!(Question::parse(&question).is_ok());
    assert!(Evidence::parse(&evidence).is_ok());
}
