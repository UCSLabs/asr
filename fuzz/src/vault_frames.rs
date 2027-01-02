// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! What the two ends of a vault's socket read of each other (`asr_vault_protocol`): the
//! headers, a key row, and the host's list of users.

use asr_vault_protocol::frame::{
    MAX_BODY, MAX_LABEL, MAX_SECOND, REPLY_LEN, REQUEST_LEN, Reply, Request, Status,
};
use asr_vault_protocol::row::{HEADER_LEN, Row};
use asr_vault_protocol::user::find;

/// Every reader gets the same bytes. What one accepts has one spelling, and no length above its bound.
pub fn check(data: &[u8]) {
    if let Some(head) = data.first_chunk::<REQUEST_LEN>()
        && let Ok(request) = Request::parse(head)
    {
        assert_eq!(request.encode(), Ok(*head));
        assert!(request.label <= MAX_LABEL && request.body <= MAX_BODY);
    }
    if let Some(head) = data.first_chunk::<REPLY_LEN>()
        && let Ok(reply) = Reply::parse(head)
    {
        assert_eq!(reply.encode(), Ok(*head));
        assert!(reply.first <= MAX_BODY && reply.second <= MAX_SECOND);
        assert!(reply.status == Status::Done || (reply.first, reply.second) == (0, 0));
    }
    if let Ok(row) = Row::parse(data) {
        assert_eq!(
            data.split_at_checked(HEADER_LEN),
            Some((&row.header()[..], &row.wrapped[..]))
        );
    }
    if let Ok(user) = find(data, "app") {
        assert!(user.uid != 0 && user.uid != u32::MAX);
    }
}
