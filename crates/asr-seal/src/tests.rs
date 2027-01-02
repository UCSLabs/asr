// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT

use super::*;

const VECTORS: &str = include_str!("../../asr-crypto/src/vectors/rfc8452_aes256gcmsiv.txt");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn first() -> [u8; KEY_LEN] {
    core::array::from_fn(|i| 1 + i as u8)
}

fn second() -> [u8; KEY_LEN] {
    core::array::from_fn(|i| 101 + i as u8)
}

fn end(end: End) -> (Sealer, Opener) {
    let key = |mut bytes| ChannelKey::take(&mut bytes).unwrap();
    channel(end, key(first()), key(second())).unwrap()
}

type Frame = (Vec<u8>, [u8; TAG_LEN]);

fn sealed(by: &mut Sealer, header: &[u8], body: &[u8]) -> Frame {
    let mut body = body.to_vec();
    let tag = by.seal(header, &mut body).unwrap();
    (body, tag)
}

/// A refused frame leaves no plaintext, and ends both halves for good.
fn assert_refused(sealer: &mut Sealer, opener: &mut Opener, header: &[u8], frame: &Frame) {
    let mut body = frame.0.clone();
    let error = opener.open(header, &mut body, &frame.1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::IntegrityFailure);
    assert!(body.iter().all(|b| *b == 0), "the body was not wiped");
    assert_ended(sealer, opener);
}

fn assert_ended(sealer: &mut Sealer, opener: &mut Opener) {
    let mut body = *b"plain";
    let error = opener.open(b"", &mut body, &[0; TAG_LEN]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidState);
    let error = sealer.seal(b"", &mut b"plain".to_vec()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidState);
    // And neither key is left
    assert!(sealer.0.key.expose().iter().all(|b| *b == 0));
    assert!(opener.0.key.expose().iter().all(|b| *b == 0));
}

#[test]
fn every_rfc_8452_vector_seals_and_opens() {
    let mut count = 0;
    for line in VECTORS.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(';').collect();
        let (key, nonce, aad, plain, result) =
            (hex(f[1]), hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]));
        let nonce: [u8; NONCE_LEN] = nonce.try_into().unwrap();
        let (cipher, tag) = result.split_at(plain.len());
        let mut body = plain.clone();
        assert_eq!(
            seal(&key, &nonce, &aad, &mut body).unwrap(),
            tag,
            "{}",
            f[0]
        );
        assert_eq!(body, cipher, "{}", f[0]);
        open(&key, &nonce, &aad, &mut body, tag.try_into().unwrap()).unwrap();
        assert_eq!(body, plain, "{}", f[0]);
        count += 1;
    }
    assert_eq!(count, 26, "24 of appendix C.2 and 2 of C.3");
}

/// Made with pyca/cryptography 50.0.0, `AESGCMSIV(key).encrypt(nonce, body, header)`, with the
/// nonce written out by hand: the direction, three zeros, the number in 8 big-endian bytes. It
/// holds the nonce's form, which both ends must agree on.
#[test]
fn a_channel_seals_what_another_implementation_does() {
    let (mut a, _) = end(End::First);
    let (mut b, _) = end(End::Second);
    let check = |sealer: &mut Sealer, header: &[u8], body: &[u8], expected: &str| {
        let (mut got, tag) = sealed(sealer, header, body);
        got.extend_from_slice(&tag);
        assert_eq!(got, hex(expected));
    };
    check(
        &mut a,
        b"head-0",
        b"the first frame",
        "e93730fa226ef64979235dcbb33160359dbec7d5d32792c8c3e4c943e9e021",
    );
    check(&mut a, b"head-1", b"", "78cc58ba68815af75bbb50e2b3aab2be");
    // The first frame again is another ciphertext: the number moved on
    check(
        &mut a,
        b"head-0",
        b"the first frame",
        "d694be4c577fbd5b96e3bcfa83deee86d2cd8dcddfab0d1ad0dfc69b6f28ba",
    );
    check(
        &mut b,
        b"",
        b"the answer, longer than one block of 16",
        "0e2b9ab26566ca598a2001f5fe8d1d3d2ef7c719354d7e7a85dbeef64b161700681490da77d3423f76bc944a90318370c6861de4a5d69e",
    );
    a.0.next = MAX_FRAMES - 1;
    check(
        &mut a,
        b"last",
        b"the last frame",
        "b0ac75c3ca80e9465d742982bc254206989911fe656513f933f2e650ea0d",
    );
}

#[test]
fn both_directions_carry_frames_of_every_length_around_a_block() {
    let (mut a_out, mut a_in) = end(End::First);
    let (mut b_out, mut b_in) = end(End::Second);
    for len in (0..=33).chain([4095, 4096, 65_537]) {
        let body: Vec<u8> = (0..len).map(|i| i as u8).collect();
        for (out, into) in [(&mut a_out, &mut b_in), (&mut b_out, &mut a_in)] {
            let (mut got, tag) = sealed(out, b"header", &body);
            assert!(len < 16 || got != body);
            into.open(b"header", &mut got, &tag).unwrap();
            assert_eq!(got, body);
        }
    }
}

#[test]
fn a_repeated_dropped_or_reordered_frame_is_refused() {
    // Given three frames, when they arrive in any order but theirs
    for order in [[0, 0], [1, 0], [0, 2], [2, 0], [1, 1], [2, 1]] {
        let (mut out, _) = end(End::First);
        let (mut back, mut into) = end(End::Second);
        let frames: Vec<Frame> = (0..3).map(|_| sealed(&mut out, b"h", b"same")).collect();
        // Then the first one out of its place is refused
        for (place, which) in order.into_iter().enumerate() {
            if place == which {
                let (mut body, tag) = frames[which].clone();
                into.open(b"h", &mut body, &tag).unwrap();
                assert_eq!(body, b"same");
            } else {
                assert_refused(&mut back, &mut into, b"h", &frames[which]);
                break;
            }
        }
        assert_ended(&mut back, &mut into);
    }
}

#[test]
fn a_frame_turned_round_is_refused() {
    // Given an end's own first frame, sent back to it
    let (mut out, mut into) = end(End::First);
    let own = sealed(&mut out, b"h", b"body");
    assert_refused(&mut out, &mut into, b"h", &own);
    // And two ends that were both told they are the first
    let (mut out, _) = end(End::First);
    let (mut back, mut into) = end(End::First);
    let frame = sealed(&mut out, b"h", b"body");
    assert_refused(&mut back, &mut into, b"h", &frame);
}

#[test]
fn a_frame_of_another_channel_is_refused() {
    let key = |byte| ChannelKey::take(&mut [byte; KEY_LEN]).unwrap();
    for (first, second) in [(3, 2), (3, 4), (2, 1)] {
        let (mut out, _) = channel(End::First, key(1), key(2)).unwrap();
        let (mut back, mut into) = channel(End::Second, key(first), key(second)).unwrap();
        let frame = sealed(&mut out, b"h", b"body");
        assert_refused(&mut back, &mut into, b"h", &frame);
    }
}

#[test]
fn any_change_and_any_cut_is_refused() {
    let (header, plain) = (*b"head", *b"a body of more than sixteen bytes");
    let (mut out, _) = end(End::First);
    let good = sealed(&mut out, &header, &plain);
    let refuse = |header: &[u8], frame: &Frame| {
        let (mut back, mut into) = end(End::Second);
        assert_refused(&mut back, &mut into, header, frame);
    };
    for bit in 0..header.len() * 8 {
        let mut header = header;
        header[bit / 8] ^= 1 << (bit % 8);
        refuse(&header, &good);
    }
    for bit in 0..good.0.len() * 8 {
        let mut frame = good.clone();
        frame.0[bit / 8] ^= 1 << (bit % 8);
        refuse(&header, &frame);
    }
    for bit in 0..TAG_LEN * 8 {
        let mut frame = good.clone();
        frame.1[bit / 8] ^= 1 << (bit % 8);
        refuse(&header, &frame);
    }
    for len in 0..good.0.len() {
        let mut frame = good.clone();
        frame.0.truncate(len);
        refuse(&header, &frame);
    }
    let mut longer = good.clone();
    longer.0.push(0);
    refuse(&header, &longer);
    refuse(&header[..3], &good);
    // And unchanged it opens
    let (_, mut into) = end(End::Second);
    let mut body = good.0.clone();
    into.open(&header, &mut body, &good.1).unwrap();
    assert_eq!(body, plain);
}

#[test]
fn the_last_number_is_used_and_the_counter_never_wraps() {
    let (mut out, _) = end(End::First);
    let (mut back, mut into) = end(End::Second);
    out.0.next = MAX_FRAMES - 1;
    into.0.next = MAX_FRAMES - 1;
    // Given the last frame of a direction, then it goes through
    let (mut body, tag) = sealed(&mut out, b"h", b"last");
    into.open(b"h", &mut body, &tag).unwrap();
    // When one more is asked for, then it is refused, again and again, and nothing is sealed
    for _ in 0..3 {
        let mut body = *b"more";
        let error = out.seal(b"h", &mut body).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceLimit);
        assert_eq!(&body, b"more");
        assert_eq!(out.0.next, MAX_FRAMES);
    }
    // And one more that arrives ends the channel
    let error = into.open(b"h", &mut body, &tag).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceLimit);
    assert_ended(&mut back, &mut into);
}

#[test]
fn a_frame_that_is_too_long_is_refused_and_takes_no_number() {
    let (mut out, _) = end(End::First);
    let (mut back, mut into) = end(End::Second);
    let long = vec![0; MAX_HEADER_LEN + 1];
    let mut body = vec![7; MAX_BODY_LEN + 1];
    for (header, body) in [(&long[..], &mut b"x".to_vec()), (b"h", &mut body)] {
        let error = out.seal(header, body).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ResourceLimit);
    }
    // The next good frame is still the first one
    let (mut got, tag) = sealed(&mut out, &long[1..], b"ok");
    into.open(&long[1..], &mut got, &tag).unwrap();
    // One that arrives is a fault of the other end
    let error = into.open(&long, &mut got, &tag).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceLimit);
    assert_ended(&mut back, &mut into);
}

#[test]
fn either_half_ends_the_channel_by_hand() {
    let (mut out, mut into) = end(End::First);
    out.end();
    assert_ended(&mut out, &mut into);
    let (mut out, mut into) = end(End::First);
    into.end();
    assert_ended(&mut out, &mut into);
}

#[test]
fn a_key_nobody_drew_and_two_keys_alike_are_refused() {
    let error = ChannelKey::take(&mut [0; KEY_LEN]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
    let key = || ChannelKey::take(&mut [9; KEY_LEN]).unwrap();
    let error = channel(End::First, key(), key()).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
}

#[test]
fn a_key_is_moved_and_never_printed() {
    let mut source = [0xC7; KEY_LEN];
    let key = ChannelKey::take(&mut source).unwrap();
    assert_eq!(source, [0; KEY_LEN], "the source was not wiped");
    assert!(key.0.is_locked());
    assert_eq!(key.expose(), [0xC7; KEY_LEN]);
    let other = ChannelKey::take(&mut [0xC8; KEY_LEN]).unwrap();
    assert_eq!(format!("{key:?}"), "ChannelKey");
    let halves = channel(End::First, key, other).unwrap();
    let mut shown = format!("{halves:?}");
    // Nor does an error show anything of a frame
    let (_, mut into) = halves;
    let error = into.open(b"canary", &mut b"canary".to_vec(), &[0xC7; TAG_LEN]);
    shown += &format!("{error:?}");
    for canary in ["199", "200", "c7", "C7", "canary"] {
        assert!(!shown.contains(canary), "{shown}");
    }
}

#[test]
fn the_self_test_passes_and_can_fail() {
    self_test().unwrap();
    let mut wrong = SELF_TEST_TAG;
    wrong[15] ^= 1;
    let error = self_test_with(&wrong).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CryptoFailure);
}
