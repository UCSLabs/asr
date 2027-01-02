// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A product's keys in a process of their own, which gives out results and never a key.
//!
//! The product's vault program is small: it starts through `asr_runtime::start`, states a [`Policy`]
//! in its code, takes its [`Roots`] from wherever the host keeps them, and calls [`Service::run`].
//! The product talks to it with `asr_vault_protocol::Vault`.
//!
//! - **What it gives out:** a signature, sealed data, opened data, and key rows wrapped under its own
//!   root. No request returns a private key, a wrapping key or a root.
//! - **What it may do is compiled in** ([`policy`]). For each caller, operation and kind of key there
//!   is one [`Rule`]: the longest message, a check of its form, and a rate. A caller cannot name a
//!   signature context, and what has no rule is refused.
//! - **It stores nothing.** The product keeps the rows ([`asr_vault_protocol::row`]) and hands one
//!   over with the context it is bound to.
//! - **Keys are in secret memory:** [`Service::new`] refuses to put them in any other kind of buffer. A
//!   root stays where the program put it with [`Root::take`], so take it from the same memory. A signing
//!   key is expanded for one signature at a time, in ordinary memory, and wiped after it
//!   (`asr_crypto::sign`, "What stays in memory").
//! - **No caller waits for another.** Each has a socket, a thread that accepts, and a number of
//!   connections of its own, and a connection counts until its socket is closed.
//! - **A key does not outlast its time:** a request, a reply, a key that is not used and a quiet
//!   connection all end, and the keys are wiped then. Closing the socket after that can wait without an
//!   end, if the caller wants it to. It then keeps its own place, and can so lock itself out until the
//!   vault starts again.
//!
//! **What it does not stop.** A product that was broken into gets the results that its rules allow, at
//! their rate, until it is stopped. The vault cannot tell that a row is old: whoever has the product
//! and an old copy of its rows can use the keys in them, as long as the vault holds their root. So only
//! a caller that does nothing else may move rows to a new root. The
//! rates are counted in memory, so the product must not be able to restart the vault. And root on the
//! host has every key in the end.
//!
//! It signs with a context only: keys for JOSE tokens and certificates, which have none, are not kinds
//! that this version knows. The service runs on Linux only.

pub mod policy;

#[cfg(target_os = "linux")]
mod data;
#[cfg(target_os = "linux")]
mod keys;
#[cfg(target_os = "linux")]
mod log;
#[cfg(target_os = "linux")]
mod rate;
#[cfg(target_os = "linux")]
mod server;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests;

pub use asr_vault_protocol::frame::Operation;
#[cfg(target_os = "linux")]
pub use keys::{Root, Roots};
#[cfg(target_os = "linux")]
pub use log::{Count, Reason, Refusal, RefusalLog, StderrLog};
pub use policy::{Caller, KeyKind, Limits, MemoryNeed, Policy, Purpose, Rate, Rule};
#[cfg(target_os = "linux")]
pub use server::Service;
