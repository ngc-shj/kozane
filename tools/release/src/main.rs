//! Release signing and verification (M5 plan C13).
//!
//!   release keygen --dir <new dir> [--forbid <path>]...
//!   release render <key=value>...                 (canonical manifest on stdout)
//!   release sign --keys <dir> --manifest <file> --out <file>
//!   release verify --pub <dir> --release <dir>
//!   release check-image --image <file> --submitter <file>
//!   release trust-blob --submitter <file>          (the expected blob, hex)
//!   release check-proof --pub <dir> --release <dir> --proof <file> --out <file>
//!   release check-rebuild-sig --pub <file> --attestation <file> --sig <file>
//!   release check-rebuild-proof --submitter <file> --attestation <file> --sig <file> --proof <file>
//!   release --build-info                           (SEAMS=0, or 1 in a test-seams build)
//!
//! `verify` is `verify_release` over a release directory (M10 plan C5):
//! `manifest`, `manifest.sig`, `manifest.sigsum-proof`, `published.img` and
//! `boot.desc`, under `--pub`'s keys and its `sigsum-submitter.pub`.
//! `check-image` is C2's image check against this build's policy and the
//! given submitter key. `check-proof` checks a Sigsum proof for a signed
//! release with C1 and writes its canonical form (the policy's witnesses'
//! cosignatures alone) to a new `--out`, for `release.py attach-proof`.
//! `check-rebuild-sig` and `check-rebuild-proof` are M11 plan D16-D17's: an
//! attestation's raw Ed25519 signature under its rebuilder's key, and its
//! Sigsum proof under the rebuilder's submitter key.
//!
//! Keys are dev keys (owner decision, residual RM5-1): `keygen` refuses a
//! directory under any `--forbid` root (the Makefile passes the repo, build/
//! and the cache volumes, as L6 does for secrets), creates it 0700 and the
//! private key files 0600. `verify` reads only the public files.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey;
use release::{SUBMITTER_FILE, load_verifying, manifest, read_hex, seams, sig};
use zeroize::Zeroizing;

fn urandom(buf: &mut [u8]) -> bool {
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf)).is_ok()
}

fn arg(args: &[String], name: &str) -> Result<String, String> {
    let i = args.iter().position(|a| a == name).ok_or(format!("missing {name}"))?;
    args.get(i + 1).cloned().ok_or(format!("{name} needs a value"))
}

fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut f| f.write_all(data))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// A key directory must not resolve under any forbidden root.
fn check_location(dir: &Path, forbid: &[PathBuf]) -> Result<(), String> {
    let parent = dir.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = parent.canonicalize().map_err(|e| format!("{}: {e}", parent.display()))?;
    for root in forbid {
        let root = root.canonicalize().map_err(|e| format!("{}: {e}", root.display()))?;
        if parent.starts_with(&root) {
            return Err(format!("{} is inside {}; keys must live elsewhere", dir.display(), root.display()));
        }
    }
    Ok(())
}

fn keygen(args: &[String]) -> Result<(), String> {
    let dir = PathBuf::from(arg(args, "--dir")?);
    let forbid: Vec<PathBuf> =
        args.windows(2).filter(|w| w[0] == "--forbid").map(|w| PathBuf::from(&w[1])).collect();
    check_location(&dir, &forbid)?;
    fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (sk, pk) = sig::keygen(&mut urandom).map_err(|e| e.to_string())?;
    // The hex text of a private key is wiped once written (L12).
    let ed_hex = Zeroizing::new(format!("{}\n", sig::hex(&sk.ed25519)));
    write_new(&dir.join("ed25519.key"), ed_hex.as_bytes(), 0o600)?;
    let ml_hex = Zeroizing::new(format!("{}\n", sig::hex(sk.ml_dsa.as_ref())));
    write_new(&dir.join("ml-dsa-65.key"), ml_hex.as_bytes(), 0o600)?;
    write_new(&dir.join("ed25519.pub"), format!("{}\n", sig::hex(&pk.ed25519)).as_bytes(), 0o644)?;
    write_new(&dir.join("ml-dsa-65.pub"), format!("{}\n", sig::hex(pk.ml_dsa.as_ref())).as_bytes(), 0o644)?;
    println!("release: dev keys in {}", dir.display());
    Ok(())
}

/// Filled in place, so no copy of either key outlives this call unwiped:
/// `SigningKeys` wipes itself on drop, `read_hex`'s buffers wipe themselves.
fn load_signing(dir: &Path) -> Result<sig::SigningKeys, String> {
    let mut keys = sig::SigningKeys { ed25519: [0; 32], ml_dsa: MLDSA65SigningKey::zero() };
    let ed = read_hex(&dir.join("ed25519.key"))?;
    if ed.len() != keys.ed25519.len() {
        return Err("ed25519.key: wrong length".into());
    }
    keys.ed25519.copy_from_slice(&ed);
    let ml = read_hex(&dir.join("ml-dsa-65.key"))?;
    if ml.len() != MLDSA65SigningKey::len() {
        return Err("ml-dsa-65.key: wrong length".into());
    }
    keys.ml_dsa.as_ref_mut().copy_from_slice(&ml);
    Ok(keys)
}

/// A manifest, signature or descriptor larger than this is no release; the
/// same bound as kozane-vm's pin.rs MANIFEST_MAX.
const MANIFEST_MAX: u64 = 64 * 1024;
/// The published image's bound: kozane-vm's MEDIUM_MAX.
const IMAGE_MAX: u64 = 0x1000_0000;
/// A submitter key file's bound: one OpenSSH public key line, and room
/// (kozane-vm's pin.rs KEY_FILE_MAX).
const KEY_FILE_MAX: u64 = 8 << 10;

/// A file of at most `max` bytes; a larger one is refused, not truncated.
fn read_bounded(p: &Path, max: u64) -> Result<Vec<u8>, String> {
    let f = fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut bytes = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut bytes).map_err(|e| format!("{}: {e}", p.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{}: larger than {max} bytes", p.display()));
    }
    Ok(bytes)
}

fn read_release_file(dir: &Path, name: &str, max: u64) -> Result<Vec<u8>, String> {
    read_bounded(&dir.join(name), max)
}

fn load_submitter(dir: &Path) -> Result<[u8; 32], String> {
    release::parse_submitter(&read_bounded(&dir.join(SUBMITTER_FILE), KEY_FILE_MAX)?)
}

/// `--proof` in the canonical form (the policy's witness order) and its
/// verdict for `message` under `submitter` and this build's trust policy.
fn canonical_proof(args: &[String], message: &[u8; 32], submitter: &[u8; 32]) -> Result<(Vec<u8>, sigsum_wire::Accepted), String> {
    let proof = read_bounded(Path::new(&arg(args, "--proof")?), release::PROOF_MAX)?;
    let policy = release::trust_policy()?;
    let parsed = sigsum_wire::proof::Proof::parse(&proof).map_err(|r| format!("the Sigsum proof is refused: {r:?}"))?;
    let mut canonical = vec![0u8; sigsum_wire::PROOF_MAX];
    let n = parsed.canonical(&policy).render(&mut canonical).ok_or("the canonical proof does not fit PROOF_MAX")?;
    canonical.truncate(n);
    let accepted = sigsum_wire::verify(&canonical, message, submitter, &policy).map_err(|r| format!("the Sigsum proof is refused: {r:?}"))?;
    Ok((canonical, accepted))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("--build-info") => {
            println!("SEAMS={}", u8::from(seams::SEAMS));
            Ok(())
        }
        Some("check-image") => {
            let image = read_bounded(Path::new(&arg(args, "--image")?), IMAGE_MAX)?;
            let submitter = release::parse_submitter(&read_bounded(Path::new(&arg(args, "--submitter")?), KEY_FILE_MAX)?)?;
            release::check_image(&image, &release::expected_blob(&submitter)?)?;
            println!("release: the image carries this verifier's trust blob");
            Ok(())
        }
        Some("trust-blob") => {
            let submitter = release::parse_submitter(&read_bounded(Path::new(&arg(args, "--submitter")?), KEY_FILE_MAX)?)?;
            println!("{}", sig::hex(&release::expected_blob(&submitter)?));
            Ok(())
        }
        // M10 review S6: what `sigsum-submit --release` checks before it
        // logs a release: its manifest and both signatures, nothing else
        // (the proof does not exist yet).
        Some("check-sig") => {
            let keys = load_verifying(&PathBuf::from(arg(args, "--pub")?))?;
            let rel = PathBuf::from(arg(args, "--release")?);
            let (m, s) = (read_release_file(&rel, "manifest", MANIFEST_MAX)?, read_release_file(&rel, "manifest.sig", MANIFEST_MAX)?);
            manifest::parse(&m).map_err(|e| e.to_string())?;
            sig::verify(&keys, &m, &s).map_err(|e| e.to_string())?;
            println!("release: the manifest and both signatures verify");
            Ok(())
        }
        Some("check-proof") => {
            let keys_dir = PathBuf::from(arg(args, "--pub")?);
            let keys = load_verifying(&keys_dir)?;
            let submitter = load_submitter(&keys_dir)?;
            if submitter == [0; 32] {
                return Err(format!("{SUBMITTER_FILE} is all zero (the placeholder): no release proof verifies under it"));
            }
            let rel = PathBuf::from(arg(args, "--release")?);
            let (m, s) = (read_release_file(&rel, "manifest", MANIFEST_MAX)?, read_release_file(&rel, "manifest.sig", MANIFEST_MAX)?);
            manifest::parse(&m).map_err(|e| e.to_string())?;
            sig::verify(&keys, &m, &s).map_err(|e| e.to_string())?;
            let (canonical, accepted) = canonical_proof(args, &sigsum_wire::release_message(&m, &s), &submitter)?;
            write_new(Path::new(&arg(args, "--out")?), &canonical, 0o644)?;
            println!("release: the Sigsum proof verifies; log={} size={} root={}", accepted.log, accepted.size, sig::hex(&accepted.root));
            Ok(())
        }
        // M11 plan D16, T63: what `sigsum-submit --rebuild` checks before it
        // logs an attestation.
        Some("check-rebuild-sig") => {
            let key = read_bounded(Path::new(&arg(args, "--pub")?), KEY_FILE_MAX)?;
            let att = read_bounded(Path::new(&arg(args, "--attestation")?), release::ATTESTATION_MAX)?;
            let s = read_bounded(Path::new(&arg(args, "--sig")?), 64)?;
            release::check_rebuild_sig(&key, &att, &s)?;
            println!("release: the attestation's signature verifies");
            Ok(())
        }
        // M11 plan D17: an attestation's Sigsum proof under its rebuilder's
        // submitter key, over D16's rebuild message.
        Some("check-rebuild-proof") => {
            let submitter = release::parse_submitter(&read_bounded(Path::new(&arg(args, "--submitter")?), KEY_FILE_MAX)?)?;
            if submitter == [0; 32] {
                return Err("the submitter key is all zero (the placeholder): no rebuild proof verifies under it".into());
            }
            let att = read_bounded(Path::new(&arg(args, "--attestation")?), release::ATTESTATION_MAX)?;
            let s = read_bounded(Path::new(&arg(args, "--sig")?), 64)?;
            let (_, accepted) = canonical_proof(args, &sigsum_wire::rebuild_message(&att, &s), &submitter)?;
            println!("release: the rebuild proof verifies; log={} size={} root={}", accepted.log, accepted.size, sig::hex(&accepted.root));
            Ok(())
        }
        Some("keygen") => keygen(args),
        Some("render") => {
            let pairs: Vec<(&str, &str)> = args[1..]
                .iter()
                .map(|a| a.split_once('=').ok_or(format!("render: `{a}` is not key=value")))
                .collect::<Result<_, _>>()?;
            let bytes = manifest::render(&pairs).map_err(|e| e.to_string())?;
            std::io::stdout().write_all(&bytes).map_err(|e| e.to_string())
        }
        Some("sign") => {
            let keys = load_signing(Path::new(&arg(args, "--keys")?))?;
            let m = read_bounded(Path::new(&arg(args, "--manifest")?), MANIFEST_MAX)?;
            manifest::parse(&m).map_err(|e| e.to_string())?;
            let s = sig::sign(&keys, &m, &mut urandom).map_err(|e| e.to_string())?;
            write_new(Path::new(&arg(args, "--out")?), &s, 0o644)
        }
        Some("verify") => {
            let keys_dir = PathBuf::from(arg(args, "--pub")?);
            let keys = load_verifying(&keys_dir)?;
            let submitter = load_submitter(&keys_dir)?;
            let rel = PathBuf::from(arg(args, "--release")?);
            let file = |name: &str, max: u64| read_release_file(&rel, name, max);
            let (manifest, sig) = (file("manifest", MANIFEST_MAX)?, file("manifest.sig", MANIFEST_MAX)?);
            let proof = file("manifest.sigsum-proof", release::PROOF_MAX)?;
            let (image, desc) = (file("published.img", IMAGE_MAX)?, file("boot.desc", MANIFEST_MAX)?);
            let r = release::Release { manifest: &manifest, sig: &sig, proof: &proof, image: &image, desc: &desc };
            for (k, v) in release::verify_release(&keys, &submitter, &r)? {
                println!("{k}={v}");
            }
            println!("release: both signatures, the media, the trust blob and the Sigsum proof verify");
            Ok(())
        }
        _ => Err("usage: release keygen|render|sign|verify|check-image|trust-blob|check-sig|check-proof|check-rebuild-sig|check-rebuild-proof|--build-info ...".into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("release: {e}");
            ExitCode::FAILURE
        }
    }
}
