//! The release verifier as a library (M9 plan C4): the `release` tool and
//! the host launcher `kozane-vm` link the same manifest parser and the same
//! signature check, so `pin-firmware` accepts exactly what `release verify`
//! accepts.

pub mod manifest;
pub mod seams;
pub mod sig;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::Path;

use libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey;
use zeroize::Zeroizing;

/// The decoded file. Both the text and the bytes are wiped on drop: the
/// signing keys pass through here (L12).
pub fn read_hex(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
    sig::unhex(text.trim_end_matches('\n'))
        .map(Zeroizing::new)
        .ok_or(format!("{}: not lowercase hex", path.display()))
}

fn fixed<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], String> {
    bytes.try_into().map_err(|_| format!("{what}: wrong length"))
}

/// The public halves `keygen` writes into `dir`.
pub fn load_verifying(dir: &Path) -> Result<sig::VerifyingKeys, String> {
    let text = |name: &str| fs::read_to_string(dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()));
    verifying_from_hex(&text("ed25519.pub")?, &text("ml-dsa-65.pub")?)
}

/// The public halves from their files' text (lowercase hex and a newline),
/// for a caller that read them from descriptors it checked.
pub fn verifying_from_hex(ed25519: &str, ml_dsa: &str) -> Result<sig::VerifyingKeys, String> {
    let ed = sig::unhex(ed25519.trim_end_matches('\n')).ok_or("ed25519.pub: not lowercase hex")?;
    let ed = fixed::<32>(&ed, "ed25519.pub")?;
    let bytes = sig::unhex(ml_dsa.trim_end_matches('\n')).ok_or("ml-dsa-65.pub: not lowercase hex")?;
    if bytes.len() != MLDSA65VerificationKey::len() {
        return Err("ml-dsa-65.pub: wrong length".into());
    }
    let mut ml = MLDSA65VerificationKey::zero();
    ml.as_ref_mut().copy_from_slice(&bytes);
    Ok(sig::VerifyingKeys { ed25519: ed, ml_dsa: ml })
}

/// The submitter key file's name in a release keys directory (M10 plan C5).
pub const SUBMITTER_FILE: &str = "sigsum-submitter.pub";

/// A stored release proof's bound: C1's.
pub const PROOF_MAX: u64 = sigsum_wire::PROOF_MAX as u64;

/// The submitter key from its OpenSSH line. The all-zero placeholder parses
/// (the image check compares the default config's blob with it);
/// `verify_release` refuses it.
pub fn parse_submitter(text: &[u8]) -> Result<[u8; 32], String> {
    let key = sigsum_wire::ssh::parse_openssh_ed25519(text).ok_or(format!("{SUBMITTER_FILE}: not an OpenSSH ssh-ed25519 public key line"))?;
    if key != [0; 32] && !sigsum_wire::key_is_sound(&key) {
        return Err(format!("{SUBMITTER_FILE}: not a sound Ed25519 key"));
    }
    Ok(key)
}

/// The trust policy this build compiled in (M10 plan C5, `seams`).
pub fn trust_policy() -> Result<sigsum_wire::Policy, String> {
    sigsum_wire::policy::parse(seams::POLICY_TEXT).map_err(|e| format!("the compiled-in trust policy does not parse: {e:?}"))
}

/// The trust blob an image built for this verifier must carry: its
/// compiled-in policy and `submitter`, in `crates/config`'s encoding.
pub fn expected_blob(submitter: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut out = [0u8; 2048];
    let n = sigsum_wire::blob::encode(&trust_policy()?, submitter, &mut out).ok_or("the trust blob does not fit 2048 bytes")?;
    Ok(out[..n].to_vec())
}

/// C2's image check: the image holds the `KZTP` magic exactly once
/// (overlapping occurrences count), and the blob there is `expected`, byte
/// for byte. No other rule: the placeholder key compares like any other.
pub fn check_image(image: &[u8], expected: &[u8]) -> Result<(), String> {
    let at: Vec<usize> = image.windows(sigsum_wire::blob::MAGIC.len()).enumerate().filter(|(_, w)| w == sigsum_wire::blob::MAGIC).map(|(i, _)| i).collect();
    match at[..] {
        [] => Err("the image holds no trust blob (no KZTP magic)".into()),
        [i] if image.get(i..i + expected.len()) == Some(expected) => Ok(()),
        [_] => Err("the image's trust blob is not this verifier's (another trust policy or submitter key)".into()),
        _ => Err(format!("the image holds the KZTP magic {} times, expected once", at.len())),
    }
}

/// A release's files, as read by the caller (M10 plan C5).
pub struct Release<'a> {
    pub manifest: &'a [u8],
    pub sig: &'a [u8],
    pub proof: &'a [u8],
    pub image: &'a [u8],
    pub desc: &'a [u8],
}

/// The fields of a release that holds: a canonical manifest whose two
/// signatures verify under `keys`, whose `seams` is this build's, whose
/// media are the ones it signs, whose image carries this verifier's trust
/// blob for `submitter`, and whose Sigsum proof for D2's release message
/// passes C1. The one adjudicator: `release verify` and `pin-firmware` both
/// call it. Anything else is refused.
pub fn verify_release(keys: &sig::VerifyingKeys, submitter: &[u8; 32], r: &Release) -> Result<Vec<(String, String)>, String> {
    let fields = manifest::parse(r.manifest).map_err(|e| e.to_string())?;
    sig::verify(keys, r.manifest, r.sig).map_err(|e| e.to_string())?;
    let get = |key: &str| fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or_default();
    let want = if seams::SEAMS { "1" } else { "0" };
    if get("seams") != want {
        return Err(format!("seams={}: this verifier accepts seams={want} only", get("seams")));
    }
    for (key, bytes, name) in [("loader_img_sha256", r.image, "published.img"), ("boot_desc_sha256", r.desc, "boot.desc")] {
        let shipped = sig::hex(&libcrux_sha2::sha256(bytes));
        if shipped != get(key) {
            return Err(format!("{key}: the release's {name} is {shipped}, the signed manifest says {}", get(key)));
        }
    }
    if *submitter == [0; 32] {
        return Err(format!("{SUBMITTER_FILE} is all zero (the placeholder): no release proof verifies under it"));
    }
    check_image(r.image, &expected_blob(submitter)?)?;
    sigsum_wire::verify(r.proof, &sigsum_wire::release_message(r.manifest, r.sig), submitter, &trust_policy()?)
        .map_err(|e| format!("the Sigsum proof is refused: {e:?}"))?;
    Ok(fields)
}

/// A rebuild attestation's first line (M11 plan D16).
pub const REBUILD_DOMAIN_LINE: &[u8] = b"kozane-rebuild-v1\n";
/// A rebuild attestation's bound: a handful of `key=value` lines.
pub const ATTESTATION_MAX: u64 = 4 << 10;

/// A rebuild attestation's signature (M11 plan D16, T63): the domain line
/// first, then raw 64-byte Ed25519 over the attestation's bytes under the
/// rebuilder's OpenSSH key, the key and R each a sound point as sigsum-go
/// requires of a leaf signature.
pub fn check_rebuild_sig(key_line: &[u8], attestation: &[u8], sig: &[u8]) -> Result<(), String> {
    let key = sigsum_wire::ssh::parse_openssh_ed25519(key_line).ok_or("the rebuilder key is not an OpenSSH ssh-ed25519 public key line")?;
    if !sigsum_wire::key_is_sound(&key) {
        return Err("the rebuilder key is not a sound Ed25519 key".into());
    }
    if !attestation.starts_with(REBUILD_DOMAIN_LINE) {
        return Err("the attestation does not begin with the kozane-rebuild-v1 line".into());
    }
    let sig: &[u8; 64] = sig.try_into().map_err(|_| format!("the attestation signature is {} bytes, not 64", sig.len()))?;
    let sound_r = sig.first_chunk::<32>().is_some_and(sigsum_wire::key_is_sound);
    if !sound_r || libcrux_ed25519::verify(attestation, &key, sig).is_err() {
        return Err("the attestation signature does not verify under the rebuilder key".into());
    }
    Ok(())
}
