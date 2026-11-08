//! Sigsum proofs for ledger entries (M10 plan C4, D2, D4): the trust
//! policy compiled in (production in a shipped build, the test log's under
//! `test-seams`), the submitter key from `--keys-pub`, C1 over a ledger
//! entry's signed prefix, and the stored proofs `proofs/<v:010>.proof`.
//! The tool compiles in the policy only, never the key.

use std::fs;
use std::path::{Path, PathBuf};

use sigsum_wire::{Accepted, Policy, Proof};

use crate::seams::POLICY_TEXT;

/// The submitter's public key, in the `--keys-pub` directory (D4).
pub const SUBMITTER_FILE: &str = "sigsum-submitter.pub";

pub fn trust_policy() -> Result<Policy, String> {
    sigsum_wire::policy::parse(POLICY_TEXT).map_err(|e| format!("the compiled-in trust policy does not parse: {e:?}"))
}

/// The submitter key in `keys_pub`: absent, unreadable, all zero or not a
/// sound key is a named refusal, never "no proof" (C4).
pub fn load_submitter(keys_pub: &Path) -> Result<[u8; 32], String> {
    load_key_file(&keys_pub.join(SUBMITTER_FILE), "the submitter key")
}

/// The current submitter key and the retired ones,
/// `sigsum-submitter.retired-<n>.pub` beside it (C4): history survives a
/// rotation, so `verify --ledger`, `restore` and `approve-restore` accept
/// a stored proof under any of them; every command that makes a slot or
/// attaches a proof takes the current key alone.
pub struct Submitters {
    pub current: [u8; 32],
    pub retired: Vec<[u8; 32]>,
}

fn load_key_file(path: &Path, what: &str) -> Result<[u8; 32], String> {
    let text = fs::read(path).map_err(|e| format!("{what} {}: {e}", path.display()))?;
    let key = sigsum_wire::ssh::parse_openssh_ed25519(&text)
        .ok_or_else(|| format!("{what} {} is not an OpenSSH ssh-ed25519 public key line", path.display()))?;
    if key == [0; 32] {
        return Err(format!("{what} {} is all zero (the placeholder): no proof verifies under it", path.display()));
    }
    if !sigsum_wire::key_is_sound(&key) {
        return Err(format!("{what} {} is not a sound Ed25519 key", path.display()));
    }
    Ok(key)
}

pub fn load_submitters(keys_pub: &Path) -> Result<Submitters, String> {
    let current = load_submitter(keys_pub)?;
    let mut names = Vec::new();
    for entry in fs::read_dir(keys_pub).map_err(|e| format!("{}: {e}", keys_pub.display()))? {
        let name = entry.map_err(|e| format!("{}: {e}", keys_pub.display()))?.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(n) = name.strip_prefix("sigsum-submitter.retired-").and_then(|r| r.strip_suffix(".pub")) else { continue };
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{}: {name} is not sigsum-submitter.retired-<n>.pub", keys_pub.display()));
        }
        names.push(name.to_string());
    }
    names.sort();
    let mut retired: Vec<[u8; 32]> = Vec::new();
    for name in names {
        let path = keys_pub.join(&name);
        let key = load_key_file(&path, "the retired submitter key")?;
        if key == current || retired.contains(&key) {
            return Err(format!("the submitter key in {} is listed twice (current and retired): ambiguous", path.display()));
        }
        retired.push(key);
    }
    Ok(Submitters { current, retired })
}

/// C1 for `proof` against the slot `entry`'s signed prefix (D2's message).
pub fn check(entry: &[u8], proof: &[u8], submitter: &[u8; 32], policy: &Policy) -> Result<Accepted, String> {
    let signed = policy_wire::split(entry).map_err(|e| format!("the entry does not split: {e:?}"))?.signed();
    sigsum_wire::verify(proof, &sigsum_wire::bundle_message(signed), submitter, policy)
        .map_err(|r| format!("the Sigsum proof is refused: {r:?}"))
}

/// `proof` with only the policy's witnesses' cosignatures (what is stored).
pub fn canonical(proof: &[u8], policy: &Policy) -> Result<Vec<u8>, String> {
    let parsed = Proof::parse(proof).map_err(|r| format!("the Sigsum proof is refused: {r:?}"))?;
    let mut out = vec![0u8; sigsum_wire::PROOF_MAX];
    let n = parsed.canonical(policy).render(&mut out).ok_or("the canonical proof does not fit PROOF_MAX")?;
    out.truncate(n);
    Ok(out)
}

pub fn proof_path(ledger: &Path, version: u32) -> PathBuf {
    ledger.join("proofs").join(format!("{version:010}.proof"))
}

/// Every stored proof checked against its entry: each `proofs/` file must
/// name an existing version and pass C1 under the current or a retired
/// submitter key. Returns how many were checked.
pub fn check_stored(ledger: &Path, read_entry: &dyn Fn(u32) -> Result<Vec<u8>, String>, submitters: &Submitters, policy: &Policy) -> Result<usize, String> {
    let dir = ledger.join("proofs");
    let mut names = match fs::read_dir(&dir) {
        Ok(rd) => rd.map(|e| e.map(|e| e.file_name())).collect::<Result<Vec<_>, _>>().map_err(|e| format!("{}: {e}", dir.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    // In version order, so a refusal names the same file on every run.
    names.sort();
    let mut n = 0;
    for name in names {
        let name = name.to_str().ok_or_else(|| format!("{}: a file name that is not UTF-8", dir.display()))?.to_string();
        let version = name
            .strip_suffix(".proof")
            .filter(|s| s.len() == 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| format!("{}: {name} is not a <version:010>.proof file", dir.display()))?;
        let proof = fs::read(dir.join(&name)).map_err(|e| format!("{}: {e}", dir.join(&name).display()))?;
        let entry = read_entry(version)?;
        let current = check(&entry, &proof, &submitters.current, policy);
        if current.is_err() && submitters.retired.iter().any(|k| check(&entry, &proof, k, policy).is_ok()) {
            n += 1;
            continue;
        }
        current.map_err(|e| format!("proofs/{name}: {e}"))?;
        n += 1;
    }
    Ok(n)
}

/// sigsum-go's verdict on `proof` for `entry` (D8): `Ok(true)` accepted,
/// `Ok(false)` refused as a proof, `Err` when it did not examine the proof
/// (missing, another version, a usage error): never a pass.
pub fn sigsum_verify(entry: &[u8], proof: &[u8], keys_pub: &Path) -> Result<bool, String> {
    let (tool, source) = crate::seams::sigsum_verify_paths();
    let version = fs::read_to_string(&source).map_err(|e| format!("sigsum-go's version record {}: {e}", source.display()))?;
    if version.trim_end() != "v1.0.0" {
        return Err(format!("sigsum-go is {:?} ({}), not v1.0.0", version.trim_end(), source.display()));
    }
    let signed = policy_wire::split(entry).map_err(|e| format!("the entry does not split: {e:?}"))?.signed();
    let message = crate::hex(&sigsum_wire::bundle_message(signed));
    let dir = std::env::temp_dir().join(format!("policy-sigsum-{}-{}", std::process::id(), crate::hex(&rand_tag())));
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let run = || -> Result<bool, String> {
        fs::write(dir.join("policy"), POLICY_TEXT).map_err(|e| e.to_string())?;
        fs::write(dir.join("proof"), proof).map_err(|e| e.to_string())?;
        let mut child = std::process::Command::new(&tool)
            .args(["--raw-hash", "-k"])
            .arg(keys_pub.join(SUBMITTER_FILE))
            .arg("-p")
            .arg(dir.join("policy"))
            .arg(dir.join("proof"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("sigsum-verify {}: {e}", tool.display()))?;
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().ok_or("sigsum-verify: no stdin")?;
            stdin.write_all(format!("{message}\n").as_bytes()).map_err(|e| format!("sigsum-verify: {e}"))?;
        }
        let out = child.wait_with_output().map_err(|e| format!("sigsum-verify: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) if stderr.starts_with("Sigsum proof failed to verify:") || stderr.starts_with("Invalid proof:") => Ok(false),
            code => Err(format!("sigsum-verify did not examine the proof (exit {code:?}): {}", stderr.trim())),
        }
    };
    let verdict = run();
    let _ = fs::remove_dir_all(&dir);
    verdict
}

fn rand_tag() -> [u8; 8] {
    let mut b = [0u8; 8];
    let _ = crate::sig::urandom(&mut b);
    b
}
