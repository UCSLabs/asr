// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! The product's side of the example vault (`vault.rs`): it asks for what it may have and for what it
//! may not, and measures what the vault adds to a signature. Run it as the user `example-app`.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the vault runs on Linux only");
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    use asr_core::{Capability, CapabilityReport, ErrorKind};
    use asr_crypto::sign::{MlDsa87SigningKey, MlDsa87VerifyingKey, SignatureContext};
    use asr_vault_protocol::{InstalledVault, Vault, probe};

    const VAULT: InstalledVault<'static> = InstalledVault {
        socket: "/run/example-vault-app/socket",
        user: "example-vault",
    };
    const TIMES: u32 = 200;

    let mut report = CapabilityReport::baseline();
    probe(&mut report, Some(&VAULT));
    let own = Capability::IsolatedService;
    println!(
        "isolated-service: {:?} {:?}",
        report.status(own),
        report.reason(own)
    );

    let mut vault = Vault::connect(&VAULT, Duration::from_secs(5))?;
    let made = vault.make(1, b"tenant/1")?;
    let key = vault.load(b"tenant/1", &made.row)?;
    let signature = vault.sign(key, b"token: hello")?;
    let context = SignatureContext::new(b"example/token/v1")?;
    let public = MlDsa87VerifyingKey::from_bytes(&made.public_key)?;
    public.verify(b"token: hello", context, &signature)?;
    println!("signed and verified");

    let made = vault.make(2, b"tenant/1")?;
    let field = vault.load(b"tenant/1", &made.row)?;
    let sealed = vault.seal(field, b"tenant/1/row/7", b"a value")?;
    let mut opened = [0; 64];
    let len = vault.open(field, b"tenant/1/row/7", &sealed, &mut opened)?;
    println!(
        "sealed and opened: {}",
        opened.get(..len) == Some(b"a value")
    );

    let refused = [
        ("another form", vault.sign(key, b"note: hello").err()),
        ("another context", vault.make(1, b"elsewhere").err()),
        ("another kind", vault.make(3, b"tenant/1").err()),
        (
            "another label",
            vault.open(field, b"tenant/2", &sealed, &mut opened).err(),
        ),
    ];
    for (what, error) in refused {
        println!("{what}: {:?}", error.map(|e| e.kind()));
    }

    // 20 a second is the rate, so wait it out in between.
    let mut through = Duration::ZERO;
    let mut done = 0;
    while done < TIMES {
        let started = Instant::now();
        match vault.sign(key, b"token: hello") {
            Ok(_) => {
                through += started.elapsed();
                done += 1;
            }
            Err(e) if e.kind() == ErrorKind::ResourceLimit => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut here = Duration::ZERO;
    for _ in 0..TIMES {
        let started = Instant::now();
        MlDsa87SigningKey::from_seed(&[1; 32]).sign(b"token: hello", context)?;
        here += started.elapsed();
    }
    println!(
        "a signature: {:?} from the vault, {:?} here",
        through / TIMES,
        here / TIMES
    );
    Ok(())
}
