// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What `asr-tpm` reads: a TPM's answers, which come from a chip or from whoever sits on the
//! wire to it, and the host's own file, which anyone who can write the disk can change.

use asr_tpm::answer::{Answer, HANDLES, HEADER_LEN, PROPERTIES, capabilities, created, pcr_values};
use asr_tpm::host_file_form;

/// Every reader gets the same bytes. An answer holds no more than what came, and the host's file has
/// one spelling.
pub fn check(data: &[u8]) {
    for (handle, session) in [(false, false), (true, false), (false, true), (true, true)] {
        if let Ok(answer) = Answer::parse(data, handle, session) {
            assert!(answer.parameters.len() <= data.len() - HEADER_LEN);
            if answer.code == 0 {
                assert_eq!(answer.handle.is_some(), handle);
                assert_eq!(answer.session.is_some(), session);
            } else {
                assert!(data.len() == HEADER_LEN && answer.parameters.is_empty());
            }
        }
    }
    if let Ok((private, public)) = created(data) {
        assert!(private.len() + public.len() + 4 <= data.len());
    }
    if let Ok((read, values)) = pcr_values(data) {
        assert_eq!(read.count_ones() as usize, values.len());
        assert!(read < 1 << 24);
    }
    for (kind, each) in [(HANDLES, 1), (PROPERTIES, 2)] {
        if let Ok((_, numbers)) = capabilities(data, kind) {
            assert_eq!(9 + 4 * numbers.len(), data.len());
            assert_eq!(numbers.len() % each, 0);
        }
    }
    assert_ne!(host_file_form(data), Some(false));
}

/// The host's file in each earlier form. The seeds are made by hand, as a real one holds a secret.
#[cfg(test)]
#[test]
fn a_host_file_of_an_earlier_version_is_refused() {
    let earlier: [(&[u8], u8); 3] = [
        (include_bytes!("../corpus/tpm_answers/host-file-v1"), 1),
        (include_bytes!("../corpus/tpm_answers/host-file-v2"), 2),
        (include_bytes!("../corpus/tpm_answers/host-file-v3"), 3),
    ];
    for (file, version) in earlier {
        assert_eq!((&file[..4], file[4]), (&b"ASRT"[..], version));
        assert_eq!(host_file_form(file), None, "version {version}");
    }
    // Version 3 had the present layout, so there it is the version alone that is refused.
    let mut file = earlier[2].0.to_vec();
    file[4] = 4;
    assert_eq!(host_file_form(&file), Some(true));
}
