// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! A whole vault program, for tests by hand and as something to start from. It is not a product's.
//!
//! `example-vault.service` beside this file is its unit, `example-vault.tmpfiles.conf` makes the folders
//! of its sockets, and `caller.rs` is the product's side.
//!
//! What a product does otherwise: it starts in [`RuntimeMode::Production`] with its signed policy and
//! its own trust anchors. This one has no signature, so it starts in development mode, in which
//! anyone who could change its policy could weaken it.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    match linux::run() {
        Ok(never) => match never {},
        Err(error) => {
            eprintln!("the vault does not run: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the vault runs on Linux only");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::error::Error;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use asr_core::{EventSink, Identifier, SecurityEvent, TrustDomain};
    use asr_crypto::key_wrap::WrapContext;
    use asr_crypto::sign::SignatureContext;
    use asr_memory::process::{HardenOptions, harden};
    use asr_policy::{RuntimeMode, TrustAnchors};
    use asr_runtime::{ExpectedPolicy, StartOptions, start};
    use asr_storage::PolicyFloor;
    use asr_vault_service::{
        Caller, KeyKind, Limits, Operation, Policy, Purpose, Rate, Root, Roots, Rule, Service,
        StderrLog,
    };
    use zeroize::Zeroizing;

    const HARDEN: HardenOptions = HardenOptions {
        lock_all_memory: false,
        suppress_core_dumps: true,
        protect_from_debuggers: true,
        limit_core_files_only: false,
        forbid_new_privileges: true,
        windows_core_dumps: None,
    };

    /// 50 at once, and 20 a second.
    const RATE: Rate = Rate {
        burst: 50,
        every: Duration::from_millis(50),
    };

    fn token(_: &[u8], message: &[u8]) -> bool {
        message.starts_with(b"token:") && message.is_ascii()
    }

    fn tenant(context: &[u8], _: &[u8]) -> bool {
        context.starts_with(b"tenant/")
    }

    const fn rule(operation: Operation, kind: u16, max_len: usize) -> Rule {
        Rule {
            caller: "example-app",
            operation,
            kind,
            max_len,
            form: tenant,
            rate: RATE,
        }
    }

    const RULES: &[Rule] = &[
        Rule {
            form: token,
            ..rule(Operation::Sign, 1, 4096)
        },
        rule(Operation::Make, 1, 64),
        rule(Operation::Seal, 2, 65536),
        rule(Operation::Open, 2, 65536),
        rule(Operation::Make, 2, 64),
        moving(1),
        moving(2),
    ];

    /// Rows move to a new root at the request of the operator's tool, never of the product, which could
    /// have a retired key moved with the others (docs/vault-process.md, "A new root").
    const fn moving(kind: u16) -> Rule {
        Rule {
            caller: "example-mover",
            ..rule(Operation::Rewrap, kind, 64)
        }
    }

    const CALLERS: &[Caller] = &[
        Caller {
            user: "example-app",
            socket: "/run/example-vault-app/socket",
            connections: 8,
            loads: RATE,
        },
        Caller {
            user: "example-mover",
            socket: "/run/example-vault-mover/socket",
            connections: 1,
            loads: RATE,
        },
    ];

    fn policy() -> asr_core::Result<Policy> {
        let kinds = [
            KeyKind {
                number: 1,
                name: "token",
                purpose: Purpose::Sign(SignatureContext::new(b"example/token/v1")?),
            },
            KeyKind {
                number: 2,
                name: "field",
                purpose: Purpose::Seal(b"example/field/v1"),
            },
        ];
        Ok(Policy {
            rows: WrapContext::new(b"example/vault-row/v1")?,
            kinds: Box::leak(Box::new(kinds)),
            callers: CALLERS,
            rules: RULES,
            limits: Limits {
                handles: 64,
                request: Duration::from_secs(5),
                idle: Duration::from_secs(60),
            },
        })
    }

    #[derive(Debug)]
    struct Events;

    impl EventSink for Events {
        fn record(&self, event: &SecurityEvent) {
            eprintln!("asr: {event:?}");
        }
    }

    pub(super) fn run() -> Result<std::convert::Infallible, Box<dyn Error>> {
        // Before anything else: no other process of this user may look into this one.
        harden(&mut asr_core::CapabilityReport::baseline(), HARDEN);
        let expected = ExpectedPolicy {
            product: Identifier::new("example")?,
            trust_domain: TrustDomain::Infrastructure,
            policy: Identifier::new("example-vault")?,
        };
        let state = std::env::var("STATE_DIRECTORY")?;
        let folder = Path::new(&state).join("floor");
        let floor = PolicyFloor::open(&folder, &expected.product, &expected.policy)
            .or_else(|_| PolicyFloor::create(&folder, &expected.product, &expected.policy))?;
        let options = StartOptions {
            mode: RuntimeMode::Development,
            harden: HARDEN,
            release: None,
            vault: None,
            tpm: false,
        };
        let events: Arc<dyn EventSink> = Arc::new(Events);
        let text = include_bytes!("vault-policy.toml");
        let anchors = TrustAnchors::new();
        let started = start(text, None, &anchors, &expected, &floor, options, &events)?;

        let memory = started.memory();
        let credentials = std::env::var("CREDENTIALS_DIRECTORY")?;
        // Made here and filled in place, so that there is one copy, wiped on every way out.
        let mut root = Zeroizing::new([0; 32]);
        read_root(&Path::new(&credentials).join("vault-root-1"), &mut root)?;
        let roots = Roots::new(Root::take(&memory, 1, &mut root)?, None)?;
        let service = Service::new(policy()?, roots, memory, Arc::new(StderrLog))?;
        let service = Arc::new(service);
        let counting = Arc::clone(&service);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(600));
                let seen = |c: &asr_vault_service::Count| c.done > 0 || c.refused > 0;
                for count in counting.counts().into_iter().filter(seen) {
                    eprintln!("{count}");
                }
            }
        });
        service.run().map_err(Into::into)
    }

    /// The 32 bytes of the file, straight into the caller's buffer: a value that is returned can leave
    /// copies on the stack that nobody wipes.
    fn read_root(path: &Path, root: &mut Zeroizing<[u8; 32]>) -> Result<(), Box<dyn Error>> {
        use std::io::Read;
        let mut file = std::fs::File::open(path)?;
        file.read_exact(root.as_mut_slice())?;
        if file.read(Zeroizing::new([0]).as_mut_slice())? != 0 {
            return Err("the vault's root is not 32 bytes".into());
        }
        Ok(())
    }
}
