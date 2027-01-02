// SPDX-FileCopyrightText: 2026 UCS Labs Limited
// SPDX-License-Identifier: MIT
//! `asr-policy`: validate, verify, sign and check ASR security policies.
//!
//! Exit codes: 0 success, 1 a check failed (invalid policy, bad signature, missing capability),
//! 2 usage or I/O error. Arguments are parsed by hand: this is a security tool with a small
//! surface and no argument-parsing dependency.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use asr_core::{CapabilityReport, CapabilityStatus};
use asr_crypto::slh_dsa::{
    PUBLIC_KEY_LEN, SEED_LEN, SlhDsaSha2_256sSigningKey, SlhDsaSha2_256sVerifyingKey,
};
use asr_memory::process::{HardenOptions, harden};
use asr_memory::{LockRequirement, MemoryConfig, SecretBuf, SensitiveMemory};
use asr_policy::{
    ArtefactProperty, MAX_POLICY_BYTES, MAX_SIGNATURE_FILE_BYTES, Policy, PolicyMode, RuntimeMode,
    TrustAnchors, hex, load, sign_policy,
};

const HELP: &str = "\
asr-policy: validate, verify, sign and check ASR security policies (schema v1)

USAGE
  asr-policy --version
  asr-policy validate FILE...
  asr-policy verify FILE --signature SIG --anchor PUBKEY [--anchor PUBKEY]...
  asr-policy sign FILE --seed SEEDFILE --out SIG
  asr-policy keygen --seed-out FILE --public-out FILE
  asr-policy capabilities
  asr-policy check FILE
  asr-policy artefact-requirements FILE --out REQFILE [--signature SIG --anchor PUBKEY...]

COMMANDS
  validate      Parse and validate each policy file. No signature check.
  verify        Load FILE as a production runtime would: it needs a signature from one of
                the anchors and mode = \"production\". PUBKEY files hold the raw 64-byte
                SLH-DSA-SHA2-256s public key or its hex.
  sign          OFFLINE signing with SLH-DSA-SHA2-256s. Reads the 96-byte seed (SK.seed,
                SK.prf and PK.seed; raw, or 192 hex characters) into a secret buffer, signs
                the exact bytes of FILE, writes the signature file. The secret buffer uses a
                best-effort page lock (a failure to lock is not an error here: this is an
                offline tool). Refuses to overwrite SIG. On Unix it refuses a seed file its
                group or others may read or write. Signing keys must never be on build or CI
                machines (INV-021). Before it reads the seed it checks this build against
                NIST known answers, signing included (a failure exits 1, nothing signed).
                Takes about 0.6 s in a release build, half of it those checks.
  keygen        OFFLINE key generation. Writes the raw 96-byte seed and the hex public key.
                Refuses to overwrite existing files. On Unix the seed file is created with
                mode 0600; on Windows the operator must restrict the seed file's ACL. Runs
                the same known-answer checks as sign first.
  capabilities  Probe this host and print every capability with its status. Also suppresses
                core dumps and keeps debuggers out of this process, so those capabilities are
                reported truthfully. This tool does not link asr-ffi, so on Windows it reports
                core-dump suppression as unavailable.
  check         Validate FILE, probe this host and check the policy's capabilities.
  artefact-requirements
                Write the [build.artefact] lists of a production policy to REQFILE, for
                'asr-inspect --requirements'. With --signature it first verifies FILE as
                'verify' does; without, it only validates it. A development-mode policy is
                refused. A format whose list is empty gets no line, so asr-inspect fails a
                binary of that format. Refuses to overwrite REQFILE.

EXIT CODES
  0 ok    1 a check failed    2 usage or I/O error
";

type SplitArgs = (Vec<PathBuf>, Vec<(String, PathBuf)>);
type Outcome = Result<ExitCode, String>;

fn ok() -> ExitCode {
    ExitCode::SUCCESS
}

fn failed() -> ExitCode {
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("asr-policy: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[OsString]) -> Outcome {
    let Some(command) = args.first().and_then(|a| a.to_str()) else {
        eprint!("{HELP}");
        return Err("a command is required".to_owned());
    };
    let rest = args.get(1..).unwrap_or_default();
    match command {
        "--version" | "-V" if rest.is_empty() => {
            println!("asr-policy {}", env!("CARGO_PKG_VERSION"));
            Ok(ok())
        }
        "--help" | "-h" | "help" => {
            print!("{HELP}");
            Ok(ok())
        }
        "validate" => cmd_validate(rest),
        "verify" => cmd_verify(rest),
        "sign" => cmd_sign(rest),
        "keygen" => cmd_keygen(rest),
        "capabilities" if rest.is_empty() => {
            let report = probe_host();
            for (capability, status) in report.iter() {
                println!("{}: {}", capability.name(), status_text(status));
            }
            Ok(ok())
        }
        "check" => cmd_check(rest),
        "artefact-requirements" => cmd_artefact_requirements(rest),
        _ => Err(format!(
            "unknown command or arguments for '{command}' (try --help)"
        )),
    }
}

/// Split `args` into positional values and `--flag value` pairs for the listed flags.
fn split_args(args: &[OsString], flags: &[&str]) -> Result<SplitArgs, String> {
    let mut positional = Vec::new();
    let mut valued = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some(flag) if flag.starts_with("--") => {
                let name = flags
                    .iter()
                    .find(|f| **f == flag)
                    .ok_or(format!("unknown option {flag}"))?;
                let value = iter.next().ok_or(format!("{flag} needs a value"))?;
                valued.push(((*name).to_owned(), PathBuf::from(value)));
            }
            _ => positional.push(PathBuf::from(arg)),
        }
    }
    Ok((positional, valued))
}

fn single(valued: &[(String, PathBuf)], flag: &str) -> Result<PathBuf, String> {
    let mut found = valued.iter().filter(|(n, _)| n == flag);
    let first = found.next().ok_or(format!("{flag} is required"))?;
    if found.next().is_some() {
        return Err(format!("{flag} given more than once"));
    }
    Ok(first.1.clone())
}

fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let file =
        File::open(path).map_err(|e| format!("cannot open {}: {}", path.display(), e.kind()))?;
    let mut out = Vec::new();
    file.take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e.kind()))?;
    Ok(out)
}

fn read_policy(path: &Path) -> Result<Vec<u8>, String> {
    // One byte more than the limit, so the library refuses an oversized file itself.
    read_limited(path, MAX_POLICY_BYTES)
}

fn cmd_validate(args: &[OsString]) -> Outcome {
    let (files, _) = split_args(args, &[])?;
    if files.is_empty() {
        return Err("validate needs at least one FILE".to_owned());
    }
    let mut all_ok = true;
    for file in &files {
        let bytes = read_policy(file)?;
        match Policy::parse(&bytes) {
            Ok(policy) => println!("{}: ok ({})", file.display(), summary(&policy)),
            Err(e) => {
                all_ok = false;
                println!("{}: INVALID: {e}", file.display());
            }
        }
    }
    Ok(if all_ok { ok() } else { failed() })
}

fn summary(policy: &Policy) -> String {
    format!(
        "{} v{}, {}, {} {}",
        policy.id(),
        policy.version(),
        policy.mode().name(),
        policy.profile().name(),
        policy.profile().summary()
    )
}

fn read_public_key(path: &Path) -> Result<SlhDsaSha2_256sVerifyingKey, String> {
    let bad = || {
        format!(
            "{} is not an SLH-DSA-SHA2-256s public key (raw or hex)",
            path.display()
        )
    };
    let bytes = read_limited(path, 8192)?;
    if bytes.len() == PUBLIC_KEY_LEN {
        return SlhDsaSha2_256sVerifyingKey::from_bytes(&bytes).map_err(|_| bad());
    }
    let text = core::str::from_utf8(&bytes).map_err(|_| bad())?;
    let decoded = hex::decode(text.trim()).ok_or_else(bad)?;
    SlhDsaSha2_256sVerifyingKey::from_bytes(&decoded).map_err(|_| bad())
}

fn read_anchors(valued: &[(String, PathBuf)], command: &str) -> Result<TrustAnchors, String> {
    let mut anchors = TrustAnchors::new();
    for (_, path) in valued.iter().filter(|(n, _)| n == "--anchor") {
        anchors.add(read_public_key(path)?);
    }
    if anchors.is_empty() {
        return Err(format!("{command} needs at least one --anchor"));
    }
    Ok(anchors)
}

fn cmd_verify(args: &[OsString]) -> Outcome {
    let (files, valued) = split_args(args, &["--signature", "--anchor"])?;
    let [file] = files.as_slice() else {
        return Err("verify needs exactly one FILE".to_owned());
    };
    let signature_path = single(&valued, "--signature")?;
    let anchors = read_anchors(&valued, "verify")?;
    let policy_bytes = read_policy(file)?;
    let signature = read_limited(&signature_path, MAX_SIGNATURE_FILE_BYTES)?;
    match load(
        &policy_bytes,
        Some(&signature),
        &anchors,
        RuntimeMode::Production,
    ) {
        Ok(verified) => {
            let signer = verified
                .signer()
                .map(|f| hex::encode(f))
                .unwrap_or_default();
            println!(
                "{}: verified ({}), signer sha384:{signer}",
                file.display(),
                summary(verified.policy())
            );
            Ok(ok())
        }
        Err(e) => {
            println!("{}: NOT VERIFIED: {e}", file.display());
            Ok(failed())
        }
    }
}

fn scratch_memory() -> SensitiveMemory {
    SensitiveMemory::new(MemoryConfig {
        max_sensitive_bytes: 4096,
        max_buffers: 8,
        lock: LockRequirement::BestEffort,
        buffers: asr_memory::BufferKind::Heap,
    })
}

/// On Unix, refuse a seed file that its group or others may read or write, as `keygen` never
/// creates one (mode 0600). Checked on the open file, so the file read is the file checked. On
/// Windows the ACL is not checked (`docs/known-limitations.md`).
#[cfg(unix)]
fn refuse_shared_seed(file: &File) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|e| format!("cannot read seed file: {}", e.kind()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "seed file mode is {:04o}: its group or others may read or write it; \
             restrict it to its owner (chmod 600)",
            mode & 0o7777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn refuse_shared_seed(_file: &File) -> Result<(), String> {
    Ok(())
}

/// Read a seed (raw [`SEED_LEN`] bytes, or twice as many hex characters with optional trailing
/// whitespace) straight into secret buffers: no `Vec` or `String` ever holds it. A 32-byte
/// ML-DSA-87 seed, which this tool wrote before policy keys moved to SLH-DSA, is refused by its
/// length.
fn read_seed(memory: &SensitiveMemory, path: &Path) -> Result<SecretBuf, String> {
    const MAX_FILE: usize = SEED_LEN * 2 + 3;
    let io = |e: std::io::Error| format!("cannot read seed file: {}", e.kind());
    let mut raw = memory.alloc(MAX_FILE).map_err(|e| e.to_string())?;
    let mut file = File::open(path).map_err(io)?;
    refuse_shared_seed(&file).map_err(|e| e.to_string())?;
    let mut n = 0usize;
    loop {
        let dst = raw
            .expose_mut()
            .get_mut(n..)
            .ok_or("seed file is too large")?;
        if dst.is_empty() {
            return Err("seed file is too large".to_owned());
        }
        let read = file.read(dst).map_err(io)?;
        if read == 0 {
            break;
        }
        n = n.saturating_add(read);
    }
    let mut seed = memory.alloc(SEED_LEN).map_err(|e| e.to_string())?;
    let bad = || "seed file must hold 96 raw bytes or 192 hex characters".to_owned();
    let content = raw.expose().get(..n).ok_or_else(bad)?;
    if n == SEED_LEN {
        seed.expose_mut().copy_from_slice(content);
        return Ok(seed);
    }
    let mut end = n;
    while end > 0 && matches!(content.get(end - 1), Some(b'\n' | b'\r' | b' ')) {
        end -= 1;
    }
    let text = content
        .get(..end)
        .filter(|t| t.len() == SEED_LEN * 2)
        .ok_or_else(bad)?;
    for (out, [hi, lo]) in seed.expose_mut().iter_mut().zip(text.as_chunks::<2>().0) {
        let hi = hex::digit(*hi).ok_or_else(bad)?;
        let lo = hex::digit(*lo).ok_or_else(bad)?;
        *out = (hi << 4) | lo;
    }
    Ok(seed)
}

fn seed_array(seed: &SecretBuf) -> Result<&[u8; SEED_LEN], String> {
    <&[u8; SEED_LEN]>::try_from(seed.expose()).map_err(|_| "seed has the wrong length".to_owned())
}

fn create_new(path: &Path, secret: bool) -> Result<File, String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    options
        .open(path)
        .map_err(|e| format!("cannot create {}: {}", path.display(), e.kind()))
}

/// Create `path` (never over an existing file), run `write` on it, then sync it. If the write or
/// the sync fails, the file is closed and removed, so no partial signature or seed is left
/// behind. Closed first: Windows cannot remove an open file.
fn write_new_with<F>(path: &Path, secret: bool, write: F) -> Result<(), String>
where
    F: FnOnce(&mut File) -> std::io::Result<()>,
{
    let mut file = create_new(path, secret)?;
    let result = write(&mut file)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {}: {}", path.display(), e.kind()));
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    result
}

fn write_new(path: &Path, secret: bool, bytes: &[u8]) -> Result<(), String> {
    write_new_with(path, secret, |file| file.write_all(bytes))
}

/// The known answers this build must give before it makes or uses a policy key: the start-up
/// self-test (SLH-DSA key generation and verification among it) and one SLH-DSA signature
/// compared whole. About 0.3 s in a release build, as long again as the signature it guards.
fn signer_self_test() -> Result<(), String> {
    asr_crypto::self_test()
        .and_then(|()| asr_crypto::slh_dsa::signing_self_test())
        .map_err(|e| e.to_string())
}

fn cmd_sign(args: &[OsString]) -> Outcome {
    let (files, valued) = split_args(args, &["--seed", "--out"])?;
    let [file] = files.as_slice() else {
        return Err("sign needs exactly one FILE".to_owned());
    };
    let seed_path = single(&valued, "--seed")?;
    let out_path = single(&valued, "--out")?;
    let policy_bytes = read_policy(file)?;
    if let Err(e) = Policy::parse(&policy_bytes) {
        println!("{}: INVALID, not signed: {e}", file.display());
        return Ok(failed());
    }
    if let Err(e) = signer_self_test() {
        println!("REFUSED, nothing signed: the crypto self-test failed ({e})");
        return Ok(failed());
    }
    let memory = scratch_memory();
    let seed = read_seed(&memory, &seed_path)?;
    let key = SlhDsaSha2_256sSigningKey::from_seed(seed_array(&seed)?);
    drop(seed);
    let text = sign_policy(&policy_bytes, &key).map_err(|e| e.to_string())?;
    // A partial signature file would only fail later, far from the cause, so it is removed.
    write_new(&out_path, false, text.as_bytes())?;
    println!("signed {} -> {}", file.display(), out_path.display());
    Ok(ok())
}

fn cmd_keygen(args: &[OsString]) -> Outcome {
    let (extra, valued) = split_args(args, &["--seed-out", "--public-out"])?;
    if !extra.is_empty() {
        return Err("keygen takes no positional arguments".to_owned());
    }
    let seed_path = single(&valued, "--seed-out")?;
    let public_path = single(&valued, "--public-out")?;
    if let Err(e) = signer_self_test() {
        println!("REFUSED, no key made: the crypto self-test failed ({e})");
        return Ok(failed());
    }
    let memory = scratch_memory();
    let mut seed = memory.alloc(SEED_LEN).map_err(|e| e.to_string())?;
    asr_crypto::random::fill(seed.expose_mut()).map_err(|e| e.to_string())?;
    let key = SlhDsaSha2_256sSigningKey::from_seed(seed_array(&seed)?);
    let public_hex = format!("{}\n", hex::encode(&key.verifying_key().to_bytes()));

    write_new(&public_path, false, public_hex.as_bytes())?;
    // Never leave part of a seed behind: `write_new` removes it on a failed write.
    if let Err(e) = write_new(&seed_path, true, seed.expose()) {
        // Best effort: do not leave a public key without its seed.
        let _ = std::fs::remove_file(&public_path);
        return Err(e);
    }
    println!(
        "wrote seed {} and public key {}; keep the seed offline and restrict its permissions",
        seed_path.display(),
        public_path.display()
    );
    Ok(ok())
}

fn probe_host() -> CapabilityReport {
    let mut report = CapabilityReport::baseline();
    asr_memory::probe(
        &SensitiveMemory::new(MemoryConfig::strict(1 << 16, 4)),
        &mut report,
    );
    harden(
        &mut report,
        HardenOptions {
            suppress_core_dumps: true,
            protect_from_debuggers: true,
            forbid_new_privileges: true,
            ..HardenOptions::default()
        },
    );
    asr_crypto::probe(&mut report);
    report
}

fn status_text(status: CapabilityStatus) -> String {
    match status {
        CapabilityStatus::Available => "available".to_owned(),
        CapabilityStatus::Unavailable(reason) => format!("unavailable ({})", reason.name()),
        CapabilityStatus::NotImplemented => "not-implemented".to_owned(),
    }
}

fn cmd_check(args: &[OsString]) -> Outcome {
    let (files, _) = split_args(args, &[])?;
    let [file] = files.as_slice() else {
        return Err("check needs exactly one FILE".to_owned());
    };
    let bytes = read_policy(file)?;
    let policy = match Policy::parse(&bytes) {
        Ok(policy) => policy,
        Err(e) => {
            println!("{}: INVALID: {e}", file.display());
            return Ok(failed());
        }
    };
    let report = probe_host();
    match policy.check_capabilities(&report) {
        Ok(()) => {
            println!(
                "{}: ok, this host meets the policy ({})",
                file.display(),
                summary(&policy)
            );
            Ok(ok())
        }
        Err(e) => {
            println!("{}: FAILED: {e}", file.display());
            Ok(failed())
        }
    }
}

/// The header of the requirements file `asr-inspect --requirements` reads (version 1). The
/// format is defined in `asr-inspect`'s `requirements` module; the two crates may not depend on
/// each other (`crate-boundaries.toml`), so the header and the vocabulary are pinned by tests on
/// both sides.
const REQUIREMENTS_HEADER: &str = "asr-artefact-requirements 1";

/// The requirements file for `policy`: the header, a comment naming the policy and how it was
/// checked, then one line per format with a non-empty list.
fn requirements_text(policy: &Policy, checked: &str) -> String {
    let mut text = format!(
        "{REQUIREMENTS_HEADER}\n# from policy {} version {} ({}), {checked}\n",
        policy.id(),
        policy.version(),
        policy.product()
    );
    let build = policy.build();
    for (format, list) in [
        ("elf", &build.elf),
        ("pe", &build.pe),
        ("macho", &build.macho),
    ] {
        if list.is_empty() {
            continue;
        }
        let names: Vec<&str> = list.iter().map(|p: &ArtefactProperty| p.name()).collect();
        text.push_str(&format!("{format} {}\n", names.join(",")));
    }
    text
}

fn cmd_artefact_requirements(args: &[OsString]) -> Outcome {
    let (files, valued) = split_args(args, &["--out", "--signature", "--anchor"])?;
    let [file] = files.as_slice() else {
        return Err("artefact-requirements needs exactly one FILE".to_owned());
    };
    let out_path = single(&valued, "--out")?;
    let signed = valued.iter().any(|(n, _)| n == "--signature");
    let policy_bytes = read_policy(file)?;
    let (policy, checked) = if signed {
        let signature_path = single(&valued, "--signature")?;
        let anchors = read_anchors(&valued, "artefact-requirements --signature")?;
        let signature = read_limited(&signature_path, MAX_SIGNATURE_FILE_BYTES)?;
        match load(
            &policy_bytes,
            Some(&signature),
            &anchors,
            RuntimeMode::Production,
        ) {
            Ok(verified) => {
                let signer = verified
                    .signer()
                    .map(|f| hex::encode(f))
                    .unwrap_or_default();
                let policy = verified.policy().clone();
                (
                    policy,
                    format!("signature verified, signer sha384:{signer}"),
                )
            }
            Err(e) => {
                println!("{}: NOT VERIFIED, nothing written: {e}", file.display());
                return Ok(failed());
            }
        }
    } else {
        if valued.iter().any(|(n, _)| n == "--anchor") {
            return Err("--anchor needs --signature".to_owned());
        }
        match Policy::parse(&policy_bytes) {
            Ok(policy) => (policy, "signature not checked".to_owned()),
            Err(e) => {
                println!("{}: INVALID, nothing written: {e}", file.display());
                return Ok(failed());
            }
        }
    };
    if policy.mode() != PolicyMode::Production {
        println!(
            "{}: REFUSED, nothing written: release requirements come from a production policy",
            file.display()
        );
        return Ok(failed());
    }
    let build = policy.build();
    if build.elf.is_empty() && build.pe.is_empty() && build.macho.is_empty() {
        println!(
            "{}: REFUSED, nothing written: the policy lists no artefact property for any format",
            file.display()
        );
        return Ok(failed());
    }
    write_new(
        &out_path,
        false,
        requirements_text(&policy, &checked).as_bytes(),
    )?;
    println!(
        "wrote the artefact requirements of {} to {}",
        file.display(),
        out_path.display()
    );
    Ok(ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh directory under the system temp directory, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let mut seed = [0u8; 8];
            asr_crypto::random::fill(&mut seed).unwrap();
            let path = std::env::temp_dir().join(format!(
                "asr-policy-tool-{tag}-{}-{}",
                std::process::id(),
                hex::encode(&seed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn failing_after_some_bytes(file: &mut File) -> std::io::Result<()> {
        file.write_all(b"partial")?;
        Err(std::io::Error::other("disk full"))
    }

    /// The names `asr-inspect` reads. The same list is checked against `asr-inspect`'s
    /// `Property` in its own tests, so neither vocabulary can drift alone.
    const INSPECT_VOCABULARY: [&str; 12] = [
        "pie",
        "nx",
        "wx-segments-absent",
        "full-relro",
        "stack-protector",
        "high-entropy-aslr",
        "control-flow-guard",
        "cet-shadow-stack",
        "indirect-branch-tracking",
        "no-rpath",
        "debug-info-separated",
        "code-signature-blob-present",
    ];

    #[test]
    fn the_vocabulary_matches_the_inspector_side() {
        let names: Vec<&str> = ArtefactProperty::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(names, INSPECT_VOCABULARY);
    }

    #[test]
    fn requirements_text_is_the_version_1_format() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles/example-server.toml");
        let policy = Policy::parse(&std::fs::read(path).unwrap()).unwrap();
        let text = requirements_text(&policy, "signature not checked");
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("asr-artefact-requirements 1"));
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with("# from policy example-server version ")
        );
        for line in lines {
            let (format, list) = line.split_once(' ').unwrap();
            assert!(["elf", "pe", "macho"].contains(&format), "{line}");
            for name in list.split(',') {
                assert!(INSPECT_VOCABULARY.contains(&name), "{line}");
            }
        }
    }

    #[test]
    fn a_failed_write_leaves_no_partial_file() {
        for secret in [false, true] {
            let dir = TempDir::new("partial");
            let path = dir.0.join("out");
            let err = write_new_with(&path, secret, failing_after_some_bytes).unwrap_err();
            assert!(err.starts_with("cannot write "), "{err}");
            assert!(
                !path.exists(),
                "secret = {secret}: the partial file is left"
            );
        }
    }

    #[test]
    fn a_good_write_keeps_the_file_and_never_overwrites() {
        let dir = TempDir::new("good");
        let path = dir.0.join("out");
        write_new(&path, true, b"bytes").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"bytes");
        // The file exists now: a second write is refused and must not remove or change it.
        let err = write_new(&path, true, b"other").unwrap_err();
        assert!(err.starts_with("cannot create "), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), b"bytes");
    }
}
