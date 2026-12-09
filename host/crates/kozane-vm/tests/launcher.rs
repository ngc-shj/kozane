//! I4.1 and I4.2 (M9 plan C4, the media pin of M10 plan C5): `kozane-vm`
//! boots a node whose QEMU and
//! swtpm are argv-recording stand-ins, in a user and network namespace
//! (`unshare -rn`, VE26) where it can create its taps and join them to two
//! bridges. Runs only in a `test-seams` build:
//! `cargo test --locked --features kozane-vm/test-seams`.

// The stand-ins and the root prefix need the test seams.
#![cfg(feature = "test-seams")]

use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_kozane-vm");
const MEDIA: [&str; 8] =
    ["published.img", "boot.desc", "secrets.env", "pq_secrets.env", "tls_secrets.env", "audit_secrets.env", "slot-a.bin", "slot-b.bin"];
/// The counter as install-release seeds it on a fresh host: the bytes
/// host-setup's own suite holds it to (tests/fixtures/generation).
const SEED_ABSENT: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tests/fixtures/generation/seed-absent"));
const FIRMWARE: &[u8] = b"u-boot stand-in for the launcher's pin\n";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo() -> PathBuf {
    crate_dir().join("../../..")
}

fn sha256_hex(b: &[u8]) -> String {
    libcrux_sha2::sha256(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn write(p: &Path, data: &[u8], mode: u32) {
    std::fs::write(p, data).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Every directory from `root` down, 0755.
fn set_tree_modes(root: &Path) {
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
    for e in std::fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() && !p.is_symlink() {
            set_tree_modes(&p);
        }
    }
}

/// A test's root prefix, removed on drop (a failing test's too).
struct Node(PathBuf);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for Node {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

/// A node under a fresh root prefix: the launcher's /etc/kozane, the node
/// directory, the swtpm state and log directories, and the stand-ins.
fn node(name: &str) -> Node {
    let root = std::env::temp_dir().join(format!("kozane-vm-it-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let root = Node(root);
    for d in ["etc/kozane", "var/lib/kozane/node", "var/lib/kozane/swtpm", "var/log/kozane", "stubs"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    // Modes set, not left to the umask (or the checkout's): the launcher
    // refuses a shared directory or program before the check a test means.
    set_tree_modes(&root);
    for stub in ["qemu", "swtpm", "inventory.py"] {
        std::fs::copy(crate_dir().join("tests/stubs").join(stub), root.join("stubs").join(stub)).unwrap();
        std::fs::set_permissions(root.join("stubs").join(stub), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let conf = format!(
        "inside_bridge=kzbr-in\noutside_bridge=kzbr-out\nqemu={}\nswtpm={}\n",
        root.join("stubs/qemu").display(),
        root.join("stubs/swtpm").display()
    );
    write(&root.join("etc/kozane/vm.conf"), conf.as_bytes(), 0o644);
    write(&root.join("etc/kozane/firmware.pin"), pin_text(&sha256_hex(FIRMWARE), 1).as_bytes(), 0o600);
    write(&root.join("etc/kozane/swtpm.key"), b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n", 0o600);
    write(&root.join("var/lib/kozane/node/u-boot.bin"), FIRMWARE, 0o644);
    for m in MEDIA {
        write(&root.join("var/lib/kozane/node").join(m), &medium(m), 0o644);
    }
    // The generation counter as install-release seeds it on a fresh host
    // (M11 plan D3).
    write(&root.join("var/log/kozane/console.gen"), SEED_ABSENT, 0o600);
    root
}

fn medium(name: &str) -> Vec<u8> {
    format!("{name} bytes\n").into_bytes()
}

/// The pin over firmware `hash` and the node's media as `node()` writes them.
fn pin_text(hash: &str, seq: u32) -> String {
    format!(
        "boot_desc_sha256={}\nfirmware_sha256={hash}\nloader_img_sha256={}\nrelease_seq={seq}\n",
        sha256_hex(&medium("boot.desc")),
        sha256_hex(&medium("published.img"))
    )
}

/// `kozane-vm` as root of a new user and network namespace holding the two
/// bridges its config names.
fn boot(root: &Path) -> Output {
    boot_with(root, &[])
}

fn boot_with(root: &Path, env: &[(&str, &str)]) -> Output {
    Command::new("unshare")
        .envs(env.iter().copied())
        .args([
            "-rn",
            "sh",
            "-c",
            "ip link add kzbr-out type bridge && ip link add kzbr-in type bridge && exec \"$0\" --root-prefix \"$1\" --user-map",
            BIN,
        ])
        .arg(root)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn ran(root: &Path) -> bool {
    root.join("stubs/qemu.json").exists() || root.join("stubs/swtpm.json").exists()
}

#[test]
fn i4_1_the_children_get_vm_py_argv_and_exactly_their_checked_fds() {
    let root = node("allow");
    let out = boot(&root);
    let log = text(&out);
    assert!(out.status.success(), "kozane-vm failed:\n{log}");
    let check = Command::new("python3").arg(crate_dir().join("tests/stubs/check_launch.py")).arg(repo()).arg(&*root).output().unwrap();
    assert!(check.status.success(), "{}\nlauncher:\n{log}", text(&check));
    // The reader child teed the console and reported the heartbeat; root
    // never parsed it.
    let console = std::fs::read_to_string(root.join("var/log/kozane/console.log")).unwrap();
    assert!(console.contains("audit: Heartbeat ticks=60\r"), "console log: {console:?}");
    assert!(log.contains("kozane-vm: guest heartbeat"), "vm-launcher: heartbeat not reported\n{log}");
    assert!(!log.contains("U-Boot stand-in"), "vm-launcher: guest console outside the root-only log\n{log}");
    let mode = std::fs::metadata(root.join("var/log/kozane/console.log")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_console_closed_before_qemu_exits_still_ends_cleanly() {
    let root = node("console-first");
    write(&root.join("stubs/console-first"), b"0", 0o644);
    let out = boot(&root);
    assert!(out.status.success(), "vm-launcher: the reader's EOF before QEMU's exit failed the boot\n{}", text(&out));
}

#[test]
fn a_qemu_failing_after_its_console_closed_fails_the_boot() {
    let root = node("console-first-fail");
    write(&root.join("stubs/console-first"), b"3", 0o644);
    let out = boot(&root);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("qemu exited (exit status: 3)"), "{}", text(&out));
}

#[test]
fn i4_2_a_firmware_other_than_the_pinned_one_is_refused() {
    let root = node("deny-hash");
    write(&root.join("etc/kozane/firmware.pin"), pin_text(&sha256_hex(b"another u-boot"), 1).as_bytes(), 0o600);
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: unpinned firmware ran\n{}", text(&out));
    assert!(text(&out).contains("is not the pinned"), "{}", text(&out));
}

#[test]
fn i4_2_a_firmware_file_changed_after_pinning_is_refused() {
    let root = node("deny-file");
    write(&root.join("var/lib/kozane/node/u-boot.bin"), b"u-boot stand-in, one byte changed\n", 0o644);
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: unpinned firmware ran\n{}", text(&out));
}

#[test]
fn a_medium_other_than_the_pinned_one_is_refused() {
    for name in ["published.img", "boot.desc"] {
        let root = node(&format!("deny-medium-{name}"));
        write(&root.join("var/lib/kozane/node").join(name), b"another medium\n", 0o644);
        let out = boot(&root);
        assert!(!out.status.success() && !ran(&root), "vm-launcher: unpinned {name} ran\n{}", text(&out));
        assert!(text(&out).contains(&format!("{name} {} is not the pinned", sha256_hex(b"another medium\n"))), "{}", text(&out));
    }
}

#[test]
fn an_m9_pin_is_refused_by_name() {
    let root = node("deny-m9-pin");
    write(&root.join("etc/kozane/firmware.pin"), format!("firmware_sha256={}\nrelease_seq=1\n", sha256_hex(FIRMWARE)).as_bytes(), 0o600);
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: an M9 pin booted\n{}", text(&out));
    assert!(text(&out).contains("an M9 pin (release_seq 1) does not bind the boot media; re-pin"), "{}", text(&out));
}

#[test]
fn a_pin_of_neither_shape_is_refused() {
    let good = pin_text(&sha256_hex(FIRMWARE), 1);
    let three = good.lines().skip(1).map(|l| format!("{l}\n")).collect::<String>();
    let unknown = good.replace("boot_desc_sha256", "boot_desc_sha512");
    for (name, pin, needle) in [("three", three, "3 lines, expected exactly 4"), ("unknown", unknown, "key `boot_desc_sha512`, expected `boot_desc_sha256`")] {
        let root = node(&format!("deny-pin-{name}"));
        write(&root.join("etc/kozane/firmware.pin"), pin.as_bytes(), 0o600);
        let out = boot(&root);
        assert!(!out.status.success() && !ran(&root), "vm-launcher: a malformed pin booted\n{}", text(&out));
        assert!(text(&out).contains(needle), "{}", text(&out));
    }
}

#[test]
fn i4_2_no_pin_means_no_boot() {
    let root = node("deny-nopin");
    std::fs::remove_file(root.join("etc/kozane/firmware.pin")).unwrap();
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: unpinned firmware ran\n{}", text(&out));
    assert!(text(&out).contains("firmware.pin"), "{}", text(&out));
}

#[test]
fn a_pin_or_key_readable_by_others_is_refused() {
    for file in ["firmware.pin", "swtpm.key"] {
        let root = node(&format!("deny-mode-{file}"));
        std::fs::set_permissions(root.join("etc/kozane").join(file), std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = boot(&root);
        assert!(!out.status.success() && !ran(&root), "{file}: {}", text(&out));
        assert!(text(&out).contains("mode 0644, expected 0600"), "{}", text(&out));
    }
}

#[test]
fn a_qemu_program_others_can_write_is_refused_before_any_child_starts() {
    let root = node("deny-program");
    std::fs::set_permissions(root.join("stubs/qemu"), std::fs::Permissions::from_mode(0o775)).unwrap();
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: a writable qemu ran\n{}", text(&out));
    assert!(text(&out).contains("stubs/qemu: mode 0775 is writable by others"), "{}", text(&out));
}

#[test]
fn a_swtpm_program_others_can_write_is_refused_before_any_child_starts() {
    let root = node("deny-swtpm-program");
    std::fs::set_permissions(root.join("stubs/swtpm"), std::fs::Permissions::from_mode(0o775)).unwrap();
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "vm-launcher: a writable swtpm ran\n{}", text(&out));
    assert!(text(&out).contains("stubs/swtpm: mode 0775 is writable by others"), "{}", text(&out));
}

#[test]
fn a_missing_bridge_is_refused_before_any_child_starts() {
    let root = node("deny-bridge");
    let conf = std::fs::read_to_string(root.join("etc/kozane/vm.conf")).unwrap().replace("kzbr-in", "kzbr-none");
    write(&root.join("etc/kozane/vm.conf"), conf.as_bytes(), 0o644);
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "{}", text(&out));
    assert!(text(&out).contains("to bridge kzbr-none"), "{}", text(&out));
}

#[test]
fn a_boot_without_the_generation_counter_is_refused_before_any_child_starts() {
    let root = node("deny-nocounter");
    std::fs::remove_file(root.join("var/log/kozane/console.gen")).unwrap();
    let out = boot(&root);
    assert!(!out.status.success() && !ran(&root), "{}", text(&out));
    assert!(text(&out).contains("console.gen: missing"), "{}", text(&out));
}

#[test]
fn the_launcher_rotates_the_log_the_reader_fills() {
    // M11 plan C1: the real launcher and reader, the threshold small
    // through the test-seams variable.
    let root = node("rotate");
    write(&root.join("stubs/console-lines"), b"300", 0o644);
    let out = boot_with(&root, &[("KOZANE_TEST_ROTATE_AT", "2000")]);
    assert!(out.status.success(), "{}", text(&out));
    let logs = root.join("var/log/kozane");
    let mut text_all = String::new();
    let mut g = 0;
    while let Ok(b) = std::fs::read_to_string(logs.join(format!("console.log.{g}"))) {
        assert!(b.ends_with('\n'), "generation {g} ends mid-line");
        assert!(logs.join(format!("console.side.{g}")).exists());
        text_all.push_str(&b);
        g += 1;
    }
    assert!(g >= 2, "{g} renamed generations");
    text_all.push_str(&std::fs::read_to_string(logs.join("console.log")).unwrap());
    let numbered: Vec<&str> = text_all.lines().filter(|l| l.starts_with("stand-in line ")).collect();
    assert_eq!(numbered.len(), 300);
    // `lines()` takes the console's CRLF off.
    assert!(numbered.iter().enumerate().all(|(i, l)| *l == format!("stand-in line {i:05}")));
}

/// A directory on /dev/shm, removed on drop.
struct Shm(PathBuf);

impl Drop for Shm {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_bytes(dir: &Path) -> u64 {
    let out = Command::new("df").args(["-B1", "--output=avail"]).arg(dir).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().nth(1).and_then(|l| l.trim().parse().ok()).unwrap_or(0)
}

#[test]
fn below_the_free_space_floor_the_log_stops_before_its_filesystem_is_full() {
    // Review 1 F2, on a filesystem smaller than the launcher's floor: the
    // dev container's /dev/shm (64 MiB; from 8 MiB, below the rotation
    // threshold, review 2). Every rotation is refused there, or none is
    // asked for, and the console is more than the filesystem holds. Elsewhere the
    // case has no such filesystem and proves nothing (rotate/tests.rs
    // holds the same case over a counted one).
    // Another run of this case (a second `cargo test` in the same
    // container) fills the same filesystem: one at a time, the lock held to
    // the end, declared first so it is released last.
    let lock = std::fs::OpenOptions::new().create(true).append(true).open("/dev/shm/kozane-vm-it-floor.lock").unwrap();
    // SAFETY: flock on a descriptor `lock` owns for the whole call.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0, "{}", std::io::Error::last_os_error());
    let shm = Shm(PathBuf::from(format!("/dev/shm/kozane-vm-it-{}-floor", std::process::id())));
    // A killed run's directory (its Drop never ran) holds the space this
    // case measures: it goes once its pid is gone. A live one's is never
    // taken from under it.
    for stale in std::fs::read_dir("/dev/shm").into_iter().flatten().flatten() {
        let name = stale.file_name().to_string_lossy().into_owned();
        let pid = name.strip_prefix("kozane-vm-it-").and_then(|n| n.strip_suffix("-floor")).filter(|n| n.parse::<u32>().is_ok());
        if pid.is_some_and(|pid| !Path::new("/proc").join(pid).exists()) {
            let _ = std::fs::remove_dir_all(stale.path());
        }
    }
    // Measured under the lock, after the dead runs' space is back.
    let free = free_bytes(Path::new("/dev/shm"));
    if std::fs::create_dir_all(shm.0.join("kozane")).is_err() || !(8 << 20..layout::capture::CAPTURE_MAX * 2).contains(&free) {
        // A skip is asked for, never silent: the run would count as passed.
        let skipped = format!("skipped: /dev/shm is no filesystem below the free-space floor ({free} bytes free)");
        assert!(std::env::var_os("KOZANE_TEST_NO_SMALL_FS").is_some(), "{skipped}; set KOZANE_TEST_NO_SMALL_FS to skip it");
        eprintln!("{skipped}");
        return;
    }
    set_tree_modes(&shm.0);
    let root = node("floor");
    std::fs::remove_dir_all(root.join("var/log")).unwrap();
    std::os::unix::fs::symlink(&shm.0, root.join("var/log")).unwrap();
    let logs = shm.0.join("kozane");
    write(&logs.join("console.gen"), SEED_ABSENT, 0o600);
    // 21 bytes a line and more: a quarter over what is free.
    write(&root.join("stubs/console-lines"), (free / 21 + free / 84).to_string().as_bytes(), 0o644);
    write(&root.join("stubs/console-last-heartbeat"), b"", 0o644);

    let out = boot(&root);
    let log = text(&out);
    assert!(out.status.success(), "the boot failed on a full log:\n{log}");
    let console = std::fs::read(logs.join("console.log")).unwrap();
    // Half of what was free stays free.
    assert!(console.len() as u64 <= free / 2, "the log took {} of {free} bytes", console.len());
    assert!(console.len() as u64 > free / 4, "{} bytes of {free}", console.len());
    assert!(console.ends_with(b"\nkozane-vm: console log full; dropping console output until it is rotated\n"));
    assert!(!logs.join("console.log.0").exists());
    // The heartbeat after the dropped lines is counted.
    assert!(log.contains("kozane-vm: 2 heartbeats"), "{log}");
}
