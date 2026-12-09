//! M5 plan C13's allow and deny fixtures.

use crate::manifest::{self, ManifestError};
use crate::sig::{self, SigError};
use crate::{Release, check_image, expected_blob, seams, verify_release};

fn counter_rng() -> impl FnMut(&mut [u8]) -> bool {
    let mut n = 1u8;
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            *b = n;
            n = n.wrapping_add(7);
        }
        true
    }
}

fn good_manifest() -> Vec<u8> {
    manifest::render(&[
        ("version", "m5-dev"),
        ("commit", "0123456789abcdef0123456789abcdef01234567"),
        ("dev_image", "sha256:aa"),
        ("loader_img_sha256", "bb"),
        ("boot_desc_sha256", "cc"),
        ("firmware_sha256", "ab"),
        ("pcrs", "d0,d1,d2,d3,d4,d5,d6,d7,d8"),
        ("cargo_lock_sha256", "ee"),
        ("release_seq", "1"),
        ("seams", "0"),
        ("verus", "0.2026.10.04.426d8b0"),
        ("kani", "0.68.0"),
        ("kozane_vm_sha256", "ff"),
    ])
    .unwrap()
}

fn signed() -> (sig::VerifyingKeys, Vec<u8>, Vec<u8>) {
    let mut rng = counter_rng();
    let (sk, pk) = sig::keygen(&mut rng).unwrap();
    let m = good_manifest();
    let s = sig::sign(&sk, &m, &mut rng).unwrap();
    (pk, m, s)
}

#[test]
fn a_valid_dual_signed_manifest_verifies() {
    let (pk, m, s) = signed();
    assert_eq!(sig::verify(&pk, &m, &s), Ok(()));
    assert_eq!(manifest::parse(&m).unwrap().len(), manifest::KEYS.len());
}

#[test]
fn a_flipped_manifest_byte_fails_both() {
    let (pk, mut m, s) = signed();
    m[3] ^= 1;
    assert_eq!(sig::verify(&pk, &m, &s), Err(SigError::Ed25519Invalid));
}

#[test]
fn a_bad_ed25519_signature_alone_fails() {
    let (pk, m, s) = signed();
    let mut t = String::from_utf8(s).unwrap();
    let flip = if t.as_bytes()[8] == b'0' { "1" } else { "0" };
    t.replace_range(8..9, flip);
    assert_eq!(sig::verify(&pk, &m, t.as_bytes()), Err(SigError::Ed25519Invalid));
}

#[test]
fn a_bad_ml_dsa_signature_alone_fails() {
    let (pk, m, s) = signed();
    let mut t = String::from_utf8(s).unwrap();
    let at = t.find("ml-dsa-65=").unwrap() + "ml-dsa-65=".len() + 10;
    let flip = if t.as_bytes()[at] == b'0' { "1" } else { "0" };
    t.replace_range(at..at + 1, flip);
    assert_eq!(sig::verify(&pk, &m, t.as_bytes()), Err(SigError::MlDsaInvalid));
}

#[test]
fn a_missing_ml_dsa_line_is_refused() {
    let (pk, m, s) = signed();
    let t = String::from_utf8(s).unwrap();
    let first = t.split_inclusive('\n').next().unwrap();
    assert_eq!(sig::verify(&pk, &m, first.as_bytes()), Err(SigError::Format("expected exactly two lines")));
}

#[test]
fn another_keys_signatures_are_refused() {
    let (_, m, s) = signed();
    let mut rng = |buf: &mut [u8]| {
        buf.fill(0x5a);
        true
    };
    let (_, other) = sig::keygen(&mut rng).unwrap();
    assert_eq!(sig::verify(&other, &m, &s), Err(SigError::Ed25519Invalid));
}

#[test]
fn the_domain_prefix_is_part_of_what_is_signed() {
    let (pk, m, s) = signed();
    let mut unprefixed = m.clone();
    unprefixed.splice(0..0, b"x".iter().copied());
    assert!(sig::verify(&pk, &unprefixed, &s).is_err());
    assert_eq!(sig::DOMAIN, b"kozane-release-v1\0");
}

/// The pre-rename domain is refused even under the right keys: the
/// verifier knows only `DOMAIN`, never both (post-M6 plan P7).
#[test]
fn a_signature_over_the_old_domain_is_refused() {
    let mut rng = counter_rng();
    let (sk, pk) = sig::keygen(&mut rng).unwrap();
    let m = good_manifest();
    let old = [b"secureos-release-v1\0".as_slice(), &m].concat();
    let ed = libcrux_ed25519::sign(&old, &sk.ed25519).unwrap();
    let ml = libcrux_ml_dsa::ml_dsa_65::sign(&sk.ml_dsa, &old, b"", [9; 32]).unwrap();
    let file = format!("ed25519={}\nml-dsa-65={}\n", sig::hex(&ed), sig::hex(ml.as_ref()));
    assert_eq!(sig::verify(&pk, &m, file.as_bytes()), Err(SigError::Ed25519Invalid));
    // The same construction over the current domain verifies, so the refusal
    // above is the domain's doing.
    let new = [sig::DOMAIN, &m].concat();
    let ed = libcrux_ed25519::sign(&new, &sk.ed25519).unwrap();
    let ml = libcrux_ml_dsa::ml_dsa_65::sign(&sk.ml_dsa, &new, b"", [9; 32]).unwrap();
    let file = format!("ed25519={}\nml-dsa-65={}\n", sig::hex(&ed), sig::hex(ml.as_ref()));
    assert_eq!(sig::verify(&pk, &m, file.as_bytes()), Ok(()));
}

#[test]
fn a_duplicate_key_is_refused() {
    let mut m = good_manifest();
    m.extend_from_slice(b"version=again\n");
    assert_eq!(manifest::parse(&m), Err(ManifestError::Duplicate("version".into())));
}

#[test]
fn an_unknown_key_is_refused() {
    let m = [good_manifest(), b"zzz=1\n".to_vec()].concat();
    assert_eq!(manifest::parse(&m), Err(ManifestError::Unknown("zzz".into())));
}

#[test]
fn a_missing_key_is_refused() {
    let m: Vec<u8> = good_manifest().split_inclusive(|&b| b == b'\n').filter(|l| !l.starts_with(b"pcrs=")).flatten().copied().collect();
    assert_eq!(manifest::parse(&m), Err(ManifestError::Missing("pcrs".into())));
}

#[test]
fn unsorted_keys_are_refused() {
    let lines: Vec<&[u8]> = good_manifest().leak().split_inclusive(|&b| b == b'\n').collect();
    let mut swapped = lines.clone();
    swapped.swap(0, 1);
    assert_eq!(manifest::parse(&swapped.concat()), Err(ManifestError::Unsorted("boot_desc_sha256".into())));
}

#[test]
fn a_crlf_line_end_is_refused() {
    let m = String::from_utf8(good_manifest()).unwrap().replacen('\n', "\r\n", 1);
    assert_eq!(manifest::parse(m.as_bytes()), Err(ManifestError::BadValue(1)));
}

#[test]
fn a_missing_final_newline_is_refused() {
    let mut m = good_manifest();
    m.pop();
    assert_eq!(manifest::parse(&m), Err(ManifestError::NoFinalNewline));
}

#[test]
fn uppercase_hex_in_a_signature_file_is_refused() {
    let (pk, m, s) = signed();
    let t = String::from_utf8(s).unwrap().to_uppercase().replace("ED25519=", "ed25519=").replace("ML-DSA-65=", "ml-dsa-65=");
    assert_eq!(sig::verify(&pk, &m, t.as_bytes()), Err(SigError::Format("bad Ed25519 signature")));
}

/// M8 plan C9: `release_seq` is signed with the rest and has one spelling.
#[test]
fn release_seq_is_a_signed_canonical_key() {
    let m = good_manifest();
    let text = String::from_utf8(m.clone()).unwrap();
    assert!(text.contains("\npcrs=d0,d1,d2,d3,d4,d5,d6,d7,d8\nrelease_seq=1\nseams=0\nversion="));
    let (pk, _, s) = signed();
    let raised = text.replace("release_seq=1\n", "release_seq=2\n");
    assert_eq!(sig::verify(&pk, raised.as_bytes(), &s), Err(SigError::Ed25519Invalid));
    for bad in ["01", "+1", "-1", "1x", "4294967296", " 1"] {
        let m = text.replace("release_seq=1\n", &format!("release_seq={bad}\n"));
        assert!(matches!(manifest::parse(m.as_bytes()), Err(ManifestError::BadValue(_))), "{bad}");
    }
    for good in ["0", "7", "4294967295"] {
        let m = text.replace("release_seq=1\n", &format!("release_seq={good}\n"));
        assert!(manifest::parse(m.as_bytes()).is_ok(), "{good}");
    }
    let missing: Vec<u8> = m.split_inclusive(|&b| b == b'\n').filter(|l| !l.starts_with(b"release_seq=")).flatten().copied().collect();
    assert_eq!(manifest::parse(&missing), Err(ManifestError::Missing("release_seq".into())));
}

/// M9 plan C4: the launcher's digest is signed with the rest, and a manifest
/// without it is not a release.
#[test]
fn kozane_vm_sha256_is_a_signed_key() {
    let m = good_manifest();
    let text = String::from_utf8(m.clone()).unwrap();
    assert!(text.contains("\nkani=0.68.0\nkozane_vm_sha256=ff\nloader_img_sha256="));
    let (pk, _, s) = signed();
    let swapped = text.replace("kozane_vm_sha256=ff\n", "kozane_vm_sha256=fe\n");
    assert_eq!(sig::verify(&pk, swapped.as_bytes(), &s), Err(SigError::Ed25519Invalid));
    let missing: Vec<u8> = m.split_inclusive(|&b| b == b'\n').filter(|l| !l.starts_with(b"kozane_vm_sha256=")).flatten().copied().collect();
    assert_eq!(manifest::parse(&missing), Err(ManifestError::Missing("kozane_vm_sha256".into())));
}

/// M10 plan C5: `seams` is a signed key with two spellings, and a manifest
/// from before it (v0.2.0) is no release.
#[test]
fn seams_is_a_signed_key_of_two_values() {
    let m = good_manifest();
    let text = String::from_utf8(m.clone()).unwrap();
    assert!(text.contains("\nrelease_seq=1\nseams=0\nversion="));
    for bad in ["2", "01", "00", "true", " 0"] {
        let m = text.replace("seams=0\n", &format!("seams={bad}\n"));
        assert!(matches!(manifest::parse(m.as_bytes()), Err(ManifestError::BadValue(_))), "{bad}");
    }
    assert!(manifest::parse(text.replace("seams=0\n", "seams=1\n").as_bytes()).is_ok());
    let missing: Vec<u8> = m.split_inclusive(|&b| b == b'\n').filter(|l| !l.starts_with(b"seams=")).flatten().copied().collect();
    assert_eq!(manifest::parse(&missing), Err(ManifestError::Missing("seams".into())));
}

/// A sound submitter key (the test's own; no log signs with it).
fn submitter() -> [u8; 32] {
    let mut public = [0u8; 32];
    libcrux_ed25519::secret_to_public(&mut public, &[9u8; 32]);
    public
}

/// The blob of the policy this build did not compile in: the test log's in
/// a shipped build, the production one in a test-seams build.
fn other_policy_blob(key: &[u8; 32]) -> Vec<u8> {
    let text: &[u8] = if seams::SEAMS {
        include_bytes!("../../../crates/sigsum-wire/policy/sigsum-generic-2025-1.policy")
    } else {
        include_bytes!("../../../crates/sigsum-wire/policy/test.policy")
    };
    let mut out = [0u8; 2048];
    let n = sigsum_wire::blob::encode(&sigsum_wire::policy::parse(text).unwrap(), key, &mut out).unwrap();
    out[..n].to_vec()
}

/// A release over `image` signed with `seams_value`; its proof is the
/// caller's.
struct Signed {
    pk: sig::VerifyingKeys,
    manifest: Vec<u8>,
    sig: Vec<u8>,
    image: Vec<u8>,
    desc: Vec<u8>,
}

impl Signed {
    fn release<'a>(&'a self, proof: &'a [u8]) -> Release<'a> {
        Release { manifest: &self.manifest, sig: &self.sig, proof, image: &self.image, desc: &self.desc }
    }
}

fn signed_release(image: Vec<u8>, seams_value: &str) -> Signed {
    let desc = b"boot descriptor stand-in".to_vec();
    let digest = |b: &[u8]| sig::hex(&libcrux_sha2::sha256(b));
    let (img_hash, desc_hash) = (digest(&image), digest(&desc));
    let m = manifest::render(&[
        ("version", "m10-dev"),
        ("commit", "0123456789abcdef0123456789abcdef01234567"),
        ("dev_image", "sha256:aa"),
        ("loader_img_sha256", &img_hash),
        ("boot_desc_sha256", &desc_hash),
        ("firmware_sha256", "ab"),
        ("pcrs", "d0"),
        ("cargo_lock_sha256", "ee"),
        ("release_seq", "2"),
        ("seams", seams_value),
        ("verus", "x"),
        ("kani", "x"),
        ("kozane_vm_sha256", "ff"),
    ])
    .unwrap();
    let mut rng = counter_rng();
    let (sk, pk) = sig::keygen(&mut rng).unwrap();
    let s = sig::sign(&sk, &m, &mut rng).unwrap();
    Signed { pk, manifest: m, sig: s, image, desc }
}

fn this_seams() -> &'static str {
    if seams::SEAMS { "1" } else { "0" }
}

fn image_with(blob: &[u8]) -> Vec<u8> {
    [b"code before ".as_slice(), blob, b" code after"].concat()
}

/// Every check before the proof holds, so the refusal is C1's: no proof.
#[test]
fn verify_release_reaches_the_proof_only_when_the_rest_holds() {
    let key = submitter();
    let r = signed_release(image_with(&expected_blob(&key).unwrap()), this_seams());
    let err = verify_release(&r.pk, &key, &r.release(b"")).unwrap_err();
    assert!(err.starts_with("the Sigsum proof is refused"), "{err}");
}

#[test]
fn verify_release_refuses_the_other_seams_value_by_field() {
    let key = submitter();
    let other = if seams::SEAMS { "0" } else { "1" };
    let r = signed_release(image_with(&expected_blob(&key).unwrap()), other);
    let err = verify_release(&r.pk, &key, &r.release(b"")).unwrap_err();
    assert_eq!(err, format!("seams={other}: this verifier accepts seams={} only", this_seams()));
}

#[test]
fn verify_release_refuses_the_other_policys_image_by_blob() {
    let key = submitter();
    let r = signed_release(image_with(&other_policy_blob(&key)), this_seams());
    let err = verify_release(&r.pk, &key, &r.release(b"")).unwrap_err();
    assert!(err.contains("trust blob is not this verifier's"), "{err}");
}

#[test]
fn verify_release_refuses_media_other_than_the_signed() {
    let key = submitter();
    let mut r = signed_release(image_with(&expected_blob(&key).unwrap()), this_seams());
    r.image.push(0);
    let err = verify_release(&r.pk, &key, &r.release(b"")).unwrap_err();
    assert!(err.starts_with("loader_img_sha256: the release's published.img is"), "{err}");
    r.image.pop();
    r.desc[0] ^= 1;
    let err = verify_release(&r.pk, &key, &r.release(b"")).unwrap_err();
    assert!(err.starts_with("boot_desc_sha256: the release's boot.desc is"), "{err}");
}

#[test]
fn verify_release_refuses_the_placeholder_submitter() {
    let r = signed_release(image_with(&expected_blob(&[0; 32]).unwrap()), this_seams());
    let err = verify_release(&r.pk, &[0; 32], &r.release(b"")).unwrap_err();
    assert!(err.contains("all zero (the placeholder)"), "{err}");
}

#[test]
fn verify_release_refuses_a_forged_or_unparsable_manifest() {
    let key = submitter();
    let mut r = signed_release(image_with(&expected_blob(&key).unwrap()), this_seams());
    // The last value byte: still canonical, no longer what was signed.
    let at = r.manifest.len() - 2;
    r.manifest[at] ^= 1;
    assert!(verify_release(&r.pk, &key, &r.release(b"")).unwrap_err().contains("Ed25519"));
    r.manifest[at] ^= 1;
    r.manifest.extend_from_slice(b"zzz=1\n");
    assert_eq!(verify_release(&r.pk, &key, &r.release(b"")), Err("manifest key zzz is unknown".into()));
}

/// The owner's first release (M10 plan OWN), the whole directory as
/// published, read at run time (the image is 23 MB). A missing file fails
/// by its name.
struct Own {
    keys: sig::VerifyingKeys,
    submitter: [u8; 32],
    manifest: Vec<u8>,
    sig: Vec<u8>,
    proof: Vec<u8>,
    attached: Vec<u8>,
    image: Vec<u8>,
    desc: Vec<u8>,
}

impl Own {
    fn release<'a>(&'a self, manifest: &'a [u8], proof: &'a [u8]) -> Release<'a> {
        Release { manifest, sig: &self.sig, proof, image: &self.image, desc: &self.desc }
    }
}

fn own() -> Own {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/own/release");
    let read = |rel: &str| std::fs::read(dir.join(rel)).unwrap_or_else(|e| panic!("OWN fixture tests/fixtures/own/release/{rel}: {e}"));
    let keys = crate::load_verifying(&dir.join("release-pub")).unwrap();
    let submitter = crate::parse_submitter(&read("release-pub/sigsum-submitter.pub")).unwrap();
    Own {
        keys,
        submitter,
        manifest: read("release/manifest"),
        sig: read("release/manifest.sig"),
        proof: read("release.proof"),
        attached: read("release/manifest.sigsum-proof"),
        image: read("release/published.img"),
        desc: read("release/boot.desc"),
    }
}

/// The shipped (non-seams) build only, the one `make pins` tests: the
/// release is `seams=0`. Both copies of the proof verify.
#[test]
fn verify_release_accepts_the_owners_first_release() {
    assert_eq!(this_seams(), "0", "the owner's release is seams=0");
    let o = own();
    for proof in [&o.proof, &o.attached] {
        let fields = verify_release(&o.keys, &o.submitter, &o.release(&o.manifest, proof)).unwrap();
        assert!(fields.contains(&("release_seq".into(), "2".into())), "{fields:?}");
    }
}

#[test]
fn verify_release_refuses_the_owners_release_for_another_submitter_by_blob() {
    let o = own();
    let err = verify_release(&o.keys, &submitter(), &o.release(&o.manifest, &o.proof)).unwrap_err();
    assert_eq!(err, "the image's trust blob is not this verifier's (another trust policy or submitter key)");
}

/// The first hex digit of the proof's leaf signature changed: C1's refusal.
#[test]
fn verify_release_refuses_the_owners_release_with_a_proof_byte_flipped() {
    let o = own();
    let mut bad = o.proof.clone();
    let at = String::from_utf8_lossy(&bad).find("\nleaf=").unwrap() + "\nleaf=".len() + 65;
    bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
    let err = verify_release(&o.keys, &o.submitter, &o.release(&o.manifest, &bad)).unwrap_err();
    assert_eq!(err, "the Sigsum proof is refused: LeafSignature");
}

#[test]
fn verify_release_refuses_the_owners_release_with_cosignatures_below_quorum() {
    let o = own();
    let mut seen = 0;
    let keep_one: String = String::from_utf8(o.proof.clone())
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("cosignature=") || {
            seen += 1;
            seen == 1
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let err = verify_release(&o.keys, &o.submitter, &o.release(&o.manifest, keep_one.as_bytes())).unwrap_err();
    assert_eq!(err, "the Sigsum proof is refused: Quorum");
}

/// One hex digit of the signed commit changed: still a canonical manifest,
/// refused by the signature before anything else is looked at.
#[test]
fn verify_release_refuses_the_owners_release_with_a_signed_byte_flipped() {
    let o = own();
    let mut bad = o.manifest.clone();
    let at = String::from_utf8_lossy(&bad).find("\ncommit=").unwrap() + "\ncommit=".len();
    bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
    let err = verify_release(&o.keys, &o.submitter, &o.release(&bad, &o.proof)).unwrap_err();
    assert_eq!(err, "the Ed25519 signature does not verify");
}

/// C2's image check: the magic once, and the expected bytes there.
#[test]
fn check_image_wants_the_expected_blob_exactly_once() {
    let key = submitter();
    let blob = expected_blob(&key).unwrap();
    assert_eq!(check_image(&image_with(&blob), &blob), Ok(()));
    assert_eq!(check_image(b"no magic here", &blob), Err("the image holds no trust blob (no KZTP magic)".into()));
    let twice = [image_with(&blob), blob.clone()].concat();
    assert_eq!(check_image(&twice, &blob), Err("the image holds the KZTP magic 2 times, expected once".into()));
    let mut flipped = image_with(&blob);
    let last = 12 + blob.len() - 1;
    flipped[last] ^= 1;
    assert!(check_image(&flipped, &blob).unwrap_err().contains("not this verifier's"));
    let other_key = expected_blob(&[0; 32]).unwrap();
    assert!(check_image(&image_with(&other_key), &blob).unwrap_err().contains("not this verifier's"));
    // A blob cut short by the image's end is not the expected one either.
    assert!(check_image(&[b"code ".as_slice(), &blob[..blob.len() - 1]].concat(), &blob).is_err());
}

/// C2: a decoder without the magic check would accept this; the blob
/// decoder does not.
#[test]
fn a_blob_without_its_magic_does_not_decode() {
    let mut blob = expected_blob(&submitter()).unwrap();
    blob[0] = b'X';
    assert!(sigsum_wire::blob::decode(&blob).is_err());
}

/// An OpenSSH `ssh-ed25519` line for `key`, as `ssh-keygen` writes it.
fn openssh_line(key: &[u8; 32]) -> Vec<u8> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let wire = [b"\0\0\0\x0bssh-ed25519\0\0\0\x20".as_slice(), key].concat();
    let mut line = b"ssh-ed25519 ".to_vec();
    for chunk in wire.chunks(3) {
        let n = u32::from(chunk[0]) << 16 | u32::from(chunk[1]) << 8 | u32::from(chunk[2]);
        line.extend([18, 12, 6, 0].map(|s| B64[(n >> s & 63) as usize]));
    }
    line.extend(b" rebuilder\n");
    line
}

/// A rebuilder's key line, an attestation and its raw signature (M11 plan D16).
fn attested(sk: &[u8; 32], attestation: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut pk = [0u8; 32];
    libcrux_ed25519::secret_to_public(&mut pk, sk);
    (openssh_line(&pk), libcrux_ed25519::sign(attestation, sk).unwrap().to_vec())
}

const ATTESTATION: &[u8] = b"kozane-rebuild-v1\nmanifest_sha256=00\ncommit=0123\nresult=match\n";

#[test]
fn a_rebuild_attestation_under_its_rebuilders_key_verifies() {
    let (key, s) = attested(&[7; 32], ATTESTATION);
    assert_eq!(crate::check_rebuild_sig(&key, ATTESTATION, &s), Ok(()));
}

#[test]
fn a_rebuild_attestation_with_one_byte_flipped_is_refused() {
    let (key, s) = attested(&[7; 32], ATTESTATION);
    let mut att = ATTESTATION.to_vec();
    att[30] ^= 1;
    assert_eq!(crate::check_rebuild_sig(&key, &att, &s), Err("the attestation signature does not verify under the rebuilder key".into()));
}

#[test]
fn a_rebuild_attestation_under_another_key_is_refused() {
    let (_, s) = attested(&[7; 32], ATTESTATION);
    let (other, _) = attested(&[9; 32], ATTESTATION);
    assert_eq!(crate::check_rebuild_sig(&other, ATTESTATION, &s), Err("the attestation signature does not verify under the rebuilder key".into()));
}

#[test]
fn a_rebuild_attestation_without_its_domain_line_first_is_refused() {
    let att = b"manifest_sha256=00\nkozane-rebuild-v1\n";
    let (key, s) = attested(&[7; 32], att);
    assert_eq!(crate::check_rebuild_sig(&key, att, &s), Err("the attestation does not begin with the kozane-rebuild-v1 line".into()));
}

#[test]
fn a_rebuild_signature_not_64_bytes_is_refused() {
    let (key, s) = attested(&[7; 32], ATTESTATION);
    assert_eq!(crate::check_rebuild_sig(&key, ATTESTATION, &s[..63]), Err("the attestation signature is 63 bytes, not 64".into()));
}

/// tools/sigsum-testlog's Key("rebuild-identity-r"): its seed, and
/// `sign_with_r(01 00…00, 0, ATTESTATION)`, a signature whose R is the
/// identity point and which cofactorless verification accepts.
const IDENTITY_R_SEED: [u8; 32] = [
    0xef, 0x71, 0xb0, 0x40, 0xc8, 0x47, 0x42, 0x0b, 0xd3, 0xe7, 0x73, 0xff, 0x3d, 0x9e, 0xf6, 0x01, 0x1a, 0xd7, 0x50, 0xb3, 0xf3,
    0x74, 0xbd, 0xaa, 0xe8, 0xb8, 0x3c, 0xdd, 0xb6, 0xd3, 0xbb, 0x29,
];
const IDENTITY_R_SIG: [u8; 64] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0xd0, 0x25, 0x66, 0x7c, 0x52, 0x34, 0x42, 0xb1, 0x73,
    0x57, 0x79, 0x56, 0x4d, 0xf7, 0x9e, 0x4d, 0xc5, 0x81, 0xe0, 0x70, 0x0e, 0xf9, 0xa1, 0x14, 0x0f, 0xb1, 0xb7, 0x0e, 0x50, 0x22,
    0x08,
];

#[test]
fn a_rebuild_attestation_under_the_identity_r_key_with_a_normal_signature_verifies() {
    let (key, s) = attested(&IDENTITY_R_SEED, ATTESTATION);
    assert_eq!(crate::check_rebuild_sig(&key, ATTESTATION, &s), Ok(()));
}

#[test]
fn a_rebuild_signature_whose_r_is_the_identity_point_is_refused() {
    let mut pk = [0u8; 32];
    libcrux_ed25519::secret_to_public(&mut pk, &IDENTITY_R_SEED);
    assert!(libcrux_ed25519::verify(ATTESTATION, &pk, &IDENTITY_R_SIG).is_ok(), "the vector must pass plain verification");
    assert_eq!(crate::check_rebuild_sig(&openssh_line(&pk), ATTESTATION, &IDENTITY_R_SIG), Err("the attestation signature does not verify under the rebuilder key".into()));
}

#[test]
fn a_small_order_rebuilder_key_is_refused() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let (_, s) = attested(&[7; 32], ATTESTATION);
    assert_eq!(crate::check_rebuild_sig(&openssh_line(&identity), ATTESTATION, &s), Err("the rebuilder key is not a sound Ed25519 key".into()));
}
