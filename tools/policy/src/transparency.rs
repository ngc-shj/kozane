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
    let path = keys_pub.join(SUBMITTER_FILE);
    let text = fs::read(&path).map_err(|e| format!("the submitter key {}: {e}", path.display()))?;
    let key = sigsum_wire::ssh::parse_openssh_ed25519(&text)
        .ok_or_else(|| format!("the submitter key {} is not an OpenSSH ssh-ed25519 public key line", path.display()))?;
    if key == [0; 32] {
        return Err(format!("the submitter key {} is all zero (the placeholder): no proof verifies under it", path.display()));
    }
    if !sigsum_wire::key_is_sound(&key) {
        return Err(format!("the submitter key {} is not a sound Ed25519 key", path.display()));
    }
    Ok(key)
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
/// name an existing version and pass C1. Returns how many were checked.
pub fn check_stored(ledger: &Path, read_entry: &dyn Fn(u32) -> Result<Vec<u8>, String>, submitter: &[u8; 32], policy: &Policy) -> Result<usize, String> {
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
        check(&entry, &proof, submitter, policy).map_err(|e| format!("proofs/{name}: {e}"))?;
        n += 1;
    }
    Ok(n)
}
