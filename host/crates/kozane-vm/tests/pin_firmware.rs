//! I4.3 (M9 plan C4): `kozane-vm pin-firmware` pins only a release whose
//! manifest verifies under the pinned release keys and whose RELEASE_SEQ is
//! not below the pin; every refusal leaves the pin as it was. M10 plan C5:
//! the release also carries a Sigsum proof that passes C1 under the pinned
//! submitter key, media that are the signed ones, and an image with the
//! verifier's trust blob. Runs only in a `test-seams` build (`--root-prefix`,
//! `--user-map`, and the test log's policy), so the proofs come from
//! tools/sigsum-testlog.

// The stand-ins and the root prefix need the test seams.
#![cfg(feature = "test-seams")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use release::{manifest, sig};

const BIN: &str = env!("CARGO_BIN_EXE_kozane-vm");
const FIRMWARE: &[u8] = b"u-boot stand-in, as released\n";
const DESC: &[u8] = b"boot descriptor stand-in\n";
const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");

/// tools/sigsum-testlog's output for `args`.
fn testlog(args: &[&str]) -> Vec<u8> {
    let out = Command::new("python3").arg("-B").arg(format!("{ROOT}/tools/sigsum-testlog")).args(args).output().unwrap();
    assert!(out.status.success(), "sigsum-testlog {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn submitter_ssh() -> Vec<u8> {
    testlog(&["submitter", "--ssh"])
}

/// An image that carries the seams verifier's trust blob for the test
/// log's submitter, between code-like bytes.
fn image() -> Vec<u8> {
    let key = release::parse_submitter(&submitter_ssh()).unwrap();
    [b"image code before ".as_slice(), &release::expected_blob(&key).unwrap(), b" image code after"].concat()
}

/// A test-log proof for D2's message in `domain` over `manifest ‖ sig`.
fn proof(domain: &[u8], manifest: &[u8], sig: &[u8], cosigners: &str) -> Vec<u8> {
    let message = hex(&libcrux_sha2::sha256(&[domain, manifest, sig].concat()));
    testlog(&["proof", "--message", &message, "--cosigners", cosigners])
}

const RELEASE_DOMAIN: &[u8] = b"kozane-release-v1\0";

fn sha256_hex(b: &[u8]) -> String {
    libcrux_sha2::sha256(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn rng(seed: u8) -> impl FnMut(&mut [u8]) -> bool {
    let mut n = seed;
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            *b = n;
            n = n.wrapping_add(13);
        }
        true
    }
}

struct Case {
    root: PathBuf,
    keys: sig::SigningKeys,
    other: sig::SigningKeys,
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn case(name: &str) -> Case {
    let root = std::env::temp_dir().join(format!("kozane-vm-pin-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (keys, public) = sig::keygen(&mut rng(1)).unwrap();
    let (other, _) = sig::keygen(&mut rng(2)).unwrap();
    let c = Case { root, keys, other };
    let root = &c.root;
    std::fs::create_dir_all(root.join("etc/kozane/release-keys")).unwrap();
    // Modes set, not left to the umask: the checks refuse shared ones.
    for d in [root.clone(), root.join("etc"), root.join("etc/kozane"), root.join("etc/kozane/release-keys")] {
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ssh = String::from_utf8(submitter_ssh()).unwrap();
    for (name, text) in [
        ("ed25519.pub", format!("{}\n", hex(&public.ed25519))),
        ("ml-dsa-65.pub", format!("{}\n", hex(public.ml_dsa.as_ref()))),
        ("sigsum-submitter.pub", ssh),
    ] {
        let p = root.join("etc/kozane/release-keys").join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    c
}

impl Case {
    fn pin_path(&self) -> PathBuf {
        self.root.join("etc/kozane/firmware.pin")
    }

    fn set_pin(&self, seq: u32) -> String {
        let h = "cd".repeat(32);
        self.set_pin_text(&format!("boot_desc_sha256={h}\nfirmware_sha256={h}\nloader_img_sha256={h}\nrelease_seq={seq}\n"))
    }

    /// M9's shape: no media digests.
    fn set_m9_pin(&self, seq: u32) -> String {
        self.set_pin_text(&format!("firmware_sha256={}\nrelease_seq={seq}\n", "cd".repeat(32)))
    }

    fn set_pin_text(&self, text: &str) -> String {
        std::fs::write(self.pin_path(), text).unwrap();
        std::fs::set_permissions(self.pin_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
        text.to_string()
    }

    fn pin(&self) -> Option<String> {
        std::fs::read_to_string(self.pin_path()).ok()
    }

    /// A release directory signed by `by`, with `release_seq` = `seq`,
    /// whose media are the signed ones and whose proof is the test log's.
    fn release(&self, name: &str, seq: u32, by: &sig::SigningKeys) -> PathBuf {
        self.release_with(name, seq, by, |_| {})
    }

    /// As `release`, with the manifest's fields edited before signing.
    fn release_with(&self, name: &str, seq: u32, by: &sig::SigningKeys, edit: impl Fn(&mut Vec<(&'static str, String)>)) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let img = image();
        let mut fields: Vec<(&'static str, String)> = vec![
            ("boot_desc_sha256", sha256_hex(DESC)),
            ("cargo_lock_sha256", "bb".into()),
            ("commit", "0123456789abcdef0123456789abcdef01234567".into()),
            ("dev_image", "x".into()),
            ("firmware_sha256", sha256_hex(FIRMWARE)),
            ("kani", "x".into()),
            ("kozane_vm_sha256", "cc".into()),
            ("loader_img_sha256", sha256_hex(&img)),
            ("pcrs", "x".into()),
            ("release_seq", seq.to_string()),
            ("seams", "1".into()),
            ("verus", "x".into()),
            ("version", "m10-test".into()),
        ];
        edit(&mut fields);
        let mut pairs: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        pairs.sort();
        // Rendered by hand when the edit leaves no canonical manifest.
        let m = manifest::render(&pairs).unwrap_or_else(|_| pairs.iter().map(|(k, v)| format!("{k}={v}\n")).collect::<String>().into_bytes());
        let s = sig::sign(by, &m, &mut rng(3)).unwrap();
        std::fs::write(dir.join("manifest.sigsum-proof"), proof(RELEASE_DOMAIN, &m, &s, "0,1,2")).unwrap();
        std::fs::write(dir.join("manifest"), m).unwrap();
        std::fs::write(dir.join("manifest.sig"), s).unwrap();
        std::fs::write(dir.join("u-boot.bin"), FIRMWARE).unwrap();
        std::fs::write(dir.join("published.img"), img).unwrap();
        std::fs::write(dir.join("boot.desc"), DESC).unwrap();
        dir
    }

    fn pin_firmware(&self, release: &Path) -> Output {
        Command::new(BIN).arg("--root-prefix").arg(&self.root).arg("--user-map").arg("pin-firmware").arg(release).output().unwrap()
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn want_pin(seq: u32) -> String {
    format!(
        "boot_desc_sha256={}\nfirmware_sha256={}\nloader_img_sha256={}\nrelease_seq={seq}\n",
        sha256_hex(DESC),
        sha256_hex(FIRMWARE),
        sha256_hex(&image())
    )
}

#[test]
fn i4_3_allow_a_verified_release_is_pinned_0600() {
    let c = case("first");
    let rel = c.release("rel", 3, &c.keys);
    let out = c.pin_firmware(&rel);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(c.pin(), Some(want_pin(3)));
    assert_eq!(std::fs::metadata(c.pin_path()).unwrap().permissions().mode() & 0o7777, 0o600);
}

#[test]
fn i4_3_allow_a_newer_or_equal_release_replaces_the_pin() {
    let c = case("newer");
    c.set_pin(5);
    for seq in [5, 6] {
        let out = c.pin_firmware(&c.release(&format!("rel{seq}"), seq, &c.keys));
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(c.pin(), Some(want_pin(seq)));
    }
}

#[test]
fn i4_3_deny_a_release_signed_by_another_key() {
    let c = case("other-key");
    let before = c.set_pin(1);
    let out = c.pin_firmware(&c.release("rel", 2, &c.other));
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: unsigned release pinned\n{}", text(&out));
    assert!(text(&out).contains("does not verify"), "{}", text(&out));
}

#[test]
fn a_release_key_file_past_its_bound_is_refused() {
    // Read from the checked descriptor, bounded (code review S4): padding
    // past 8 KiB is refused, though the key itself is intact.
    let c = case("key-bound");
    let before = c.set_pin(1);
    let path = c.root.join("etc/kozane/release-keys/ml-dsa-65.pub");
    let mut padded = std::fs::read_to_string(&path).unwrap();
    padded.push_str(&"\n".repeat(8 << 10));
    std::fs::write(&path, padded).unwrap();
    let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: pinned with an oversized key file\n{}", text(&out));
    assert!(text(&out).contains("ml-dsa-65.pub") && text(&out).contains("larger than"), "{}", text(&out));
}

#[test]
fn i4_3_deny_a_manifest_edited_after_signing() {
    let c = case("edited");
    let before = c.set_pin(1);
    let rel = c.release("rel", 2, &c.keys);
    let m = std::fs::read_to_string(rel.join("manifest")).unwrap().replace("release_seq=2", "release_seq=9");
    std::fs::write(rel.join("manifest"), m).unwrap();
    let out = c.pin_firmware(&rel);
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: unsigned release pinned\n{}", text(&out));
}

#[test]
fn i4_3_deny_a_release_without_a_signature() {
    let c = case("unsigned");
    let rel = c.release("rel", 2, &c.keys);
    std::fs::remove_file(rel.join("manifest.sig")).unwrap();
    let out = c.pin_firmware(&rel);
    assert!(!out.status.success() && c.pin().is_none(), "pin-firmware: unsigned release pinned\n{}", text(&out));
}

#[test]
fn i4_3_deny_an_older_release() {
    let c = case("older");
    let before = c.set_pin(5);
    let out = c.pin_firmware(&c.release("rel", 4, &c.keys));
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: older release pinned\n{}", text(&out));
    assert!(text(&out).contains("release_seq 4 is below the pinned 5"), "{}", text(&out));
}

#[test]
fn deny_a_release_whose_u_boot_is_not_the_signed_one() {
    let c = case("swapped-fw");
    let rel = c.release("rel", 2, &c.keys);
    std::fs::write(rel.join("u-boot.bin"), b"another u-boot").unwrap();
    let out = c.pin_firmware(&rel);
    assert!(!out.status.success() && c.pin().is_none(), "{}", text(&out));
    assert!(text(&out).contains("its signed firmware_sha256 is"), "{}", text(&out));
}

#[test]
fn deny_release_keys_writable_by_others() {
    let c = case("loose-keys");
    std::fs::set_permissions(c.root.join("etc/kozane/release-keys"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
    assert!(!out.status.success() && c.pin().is_none(), "{}", text(&out));
    assert!(text(&out).contains("writable by others"), "{}", text(&out));
}

/// Asserts `pin-firmware` refused `rel` with `needle`, the pin unchanged.
fn assert_refused(c: &Case, rel: &Path, needle: &str) {
    let before = c.set_pin(1);
    let out = c.pin_firmware(rel);
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: pinned a release without {needle}\n{}", text(&out));
    assert!(text(&out).contains(needle), "{}", text(&out));
}

#[test]
fn m10_deny_a_release_without_a_proof() {
    let c = case("no-proof");
    let rel = c.release("rel", 2, &c.keys);
    std::fs::remove_file(rel.join("manifest.sigsum-proof")).unwrap();
    assert_refused(&c, &rel, "manifest.sigsum-proof");
}

#[test]
fn m10_deny_a_proof_for_another_manifest() {
    let c = case("other-manifest");
    let rel = c.release("rel", 2, &c.keys);
    let other = c.release("other", 3, &c.keys);
    std::fs::copy(other.join("manifest.sigsum-proof"), rel.join("manifest.sigsum-proof")).unwrap();
    assert_refused(&c, &rel, "the Sigsum proof is refused");
}

#[test]
fn m10_deny_a_bundle_proof_offered_for_a_release() {
    let c = case("bundle-proof");
    let rel = c.release("rel", 2, &c.keys);
    let (m, s) = (std::fs::read(rel.join("manifest")).unwrap(), std::fs::read(rel.join("manifest.sig")).unwrap());
    std::fs::write(rel.join("manifest.sigsum-proof"), proof(b"kozane-bundle-v2\0", &m, &s, "0,1,2")).unwrap();
    assert_refused(&c, &rel, "the Sigsum proof is refused");
}

#[test]
fn m10_deny_a_proof_below_quorum() {
    let c = case("quorum");
    let rel = c.release("rel", 2, &c.keys);
    let (m, s) = (std::fs::read(rel.join("manifest")).unwrap(), std::fs::read(rel.join("manifest.sig")).unwrap());
    std::fs::write(rel.join("manifest.sigsum-proof"), proof(RELEASE_DOMAIN, &m, &s, "0")).unwrap();
    assert_refused(&c, &rel, "the Sigsum proof is refused");
}

#[test]
fn m10_deny_a_manifest_without_seams() {
    let c = case("v020");
    let rel = c.release_with("rel", 2, &c.keys, |f| f.retain(|(k, _)| *k != "seams"));
    assert_refused(&c, &rel, "manifest key seams is missing");
}

#[test]
fn m10_deny_seams_values_other_than_this_verifiers() {
    for (name, value, needle) in [
        ("seams0", "0", "seams=0: this verifier accepts seams=1 only"),
        ("seams2", "2", "manifest line 11: value is empty or not printable ASCII"),
        ("seams01", "01", "manifest line 11: value is empty or not printable ASCII"),
    ] {
        let c = case(name);
        let rel = c.release_with("rel", 2, &c.keys, |f| f.iter_mut().filter(|(k, _)| *k == "seams").for_each(|(_, v)| *v = value.into()));
        assert_refused(&c, &rel, needle);
    }
}

#[test]
fn m10_deny_media_other_than_the_signed() {
    for (file, needle) in [("published.img", "loader_img_sha256: the release's published.img is"), ("boot.desc", "boot_desc_sha256: the release's boot.desc is")] {
        let c = case(&format!("media-{file}"));
        let rel = c.release("rel", 2, &c.keys);
        let mut bytes = std::fs::read(rel.join(file)).unwrap();
        bytes[0] ^= 1;
        std::fs::write(rel.join(file), bytes).unwrap();
        assert_refused(&c, &rel, needle);
    }
}

#[test]
fn m10_deny_a_missing_or_oversized_image() {
    let c = case("image-missing");
    let rel = c.release("rel", 2, &c.keys);
    std::fs::remove_file(rel.join("published.img")).unwrap();
    assert_refused(&c, &rel, "published.img");
    let c = case("image-bound");
    let rel = c.release("rel", 2, &c.keys);
    // Sparse: past MEDIUM_MAX without writing it.
    std::fs::OpenOptions::new().write(true).open(rel.join("published.img")).unwrap().set_len(0x1000_0001).unwrap();
    assert_refused(&c, &rel, "larger than");
}

#[test]
fn m10_deny_the_placeholder_submitter_key() {
    let c = case("placeholder");
    let rel = c.release("rel", 2, &c.keys);
    let key = c.root.join("etc/kozane/release-keys/sigsum-submitter.pub");
    std::fs::copy(format!("{ROOT}/config/placeholder-submitter.pub"), &key).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_refused(&c, &rel, "all zero (the placeholder)");
}

#[test]
fn m10_an_m9_pin_is_replaced_by_the_four_key_pin() {
    let c = case("m9-migrate");
    c.set_m9_pin(1);
    let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(c.pin(), Some(want_pin(2)));
    assert_eq!(std::fs::metadata(c.pin_path()).unwrap().permissions().mode() & 0o7777, 0o600);
}

#[test]
fn m10_an_m9_pin_keeps_its_floor() {
    let c = case("m9-floor");
    let before = c.set_m9_pin(3);
    let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
    assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: older release pinned over an M9 pin\n{}", text(&out));
    assert!(text(&out).contains("release_seq 2 is below the pinned 3"), "{}", text(&out));
    let c = case("m9-equal");
    c.set_m9_pin(2);
    let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(c.pin(), Some(want_pin(2)));
}

#[test]
fn m10_a_pin_of_neither_shape_is_refused() {
    let h = "cd".repeat(32);
    for (name, pin, needle) in [
        ("pin-three", format!("firmware_sha256={h}\nloader_img_sha256={h}\nrelease_seq=1\n"), "3 lines, expected exactly 4"),
        (
            "pin-unknown",
            format!("boot_desc_sha256={h}\nfirmware_sha256={h}\nloader_img_sha512={h}\nrelease_seq=1\n"),
            "key `loader_img_sha512`, expected `loader_img_sha256`",
        ),
    ] {
        let c = case(name);
        let before = c.set_pin_text(&pin);
        let out = c.pin_firmware(&c.release("rel", 2, &c.keys));
        assert!(!out.status.success() && c.pin() == Some(before), "pin-firmware: replaced a malformed pin\n{}", text(&out));
        assert!(text(&out).contains(needle), "{}", text(&out));
    }
}
