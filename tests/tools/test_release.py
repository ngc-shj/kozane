"""tools/release.py end to end with ephemeral keys and a synthetic package
(M5 plan C13, C12). The envelope check is mksecrets' own test.

Usage: python3 tests/tools/test_release.py   (after `make release-tool release-seams`)
The launcher is a shell stand-in for `kozane-vm --build-info`; `make` takes
it with the record `launcher-record` writes, and never runs it (M11 D18
split). M10 plan C5:
releases are made and verified with the test-seams verifier
(`--release-bin`), the synthetic image carries its trust blob for the test
log's submitter, and the proofs come from tools/sigsum-testlog.
Prints "RELEASE-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import importlib.machinery
import importlib.util
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import measure  # noqa: E402
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_loader("release_py", importlib.machinery.SourceFileLoader(
    "release_py", str(ROOT / "tools/release.py")))
release_py = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_py)

RELEASE = [sys.executable, str(ROOT / "tools/release.py")]
SEQ = re.search(r"^pub const RELEASE_SEQ: u32 = (\d+);$", (ROOT / "crates/release-seq/src/lib.rs").read_text(), re.M)[1]
BIN = str(ROOT / "build/release/target/release/release")
SEAMS_BIN = str(ROOT / "build/release-seams/target/release/release")
TESTLOG = [sys.executable, "-B", str(ROOT / "tools/sigsum-testlog")]
SLOT = measure.BUNDLE_MAX
# The four envelopes, then the two bundle slots (descriptor v3).
# The firmware the release ships (M9 plan C2): U-Boot stand-in bytes.
FIRMWARE = b"u-boot stand-in " * 64
# The host launcher (M9 plan C4): stand-ins for its --build-info, a release
# build and a test-seams build.
LAUNCHER = b"#!/bin/sh\necho SEAMS=0\n"
LAUNCHER_SEAMS = b"#!/bin/sh\necho SEAMS=1\n"
# Reports SEAMS=0 only when run from the read copy, not from its path.
LAUNCHER_FD = b'#!/bin/sh\ncase "$0" in /proc/self/fd/*) echo SEAMS=0 ;; *) echo SEAMS=1 ;; esac\n'
RANGES = [(0x1000, 0x400), (0x2000, 0x800), (0x3000, 0x400), (0x3800, 0x400), (0x4000, SLOT), (0x4000 + SLOT, SLOT)]


def run(*args, env=None) -> tuple:
    """args run in the checkout; KOZANE_TAG_OID and KOZANE_IMAGE only as
    `env` gives them (make compares the launcher record with them)."""
    if env is None:
        env = {k: v for k, v in os.environ.items() if k not in ("KOZANE_TAG_OID", "KOZANE_IMAGE")}
    r = subprocess.run(list(args), cwd=ROOT, capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr


def tree_commit() -> str:
    """What release.py names this tree by: HEAD, `-dirty` with changes."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    return git("rev-parse", "HEAD") + ("-dirty" if git("status", "--porcelain", "--untracked-files=no") else "")


def testlog(*args) -> bytes:
    r = subprocess.run([*TESTLOG, *args], capture_output=True)
    if r.returncode:
        raise SystemExit(f"sigsum-testlog {args[0]} failed: {r.stderr.decode()}")
    return r.stdout


SUBMITTER = testlog("submitter", "--ssh")
# Another sound key: the blob it gives is not the test submitter's.
OTHER_SUBMITTER = testlog("submitter", "--ssh", "--submitter", "1")


def trust_blob(submitter: pathlib.Path) -> bytes:
    rc, out = run(SEAMS_BIN, "trust-blob", "--submitter", str(submitter))
    if rc:
        raise SystemExit(f"trust-blob failed: {out}")
    return bytes.fromhex(out.strip())


def setup(d: pathlib.Path) -> None:
    for name in ("keys", "other"):
        rc, out = run(BIN, "keygen", "--dir", str(d / name), "--forbid", str(ROOT))
        if rc:
            raise SystemExit(f"keygen failed: {out}")
        (d / name / "sigsum-submitter.pub").write_bytes(SUBMITTER)
    pkg = d / "pkg"
    pkg.mkdir()
    # Code-like bytes everywhere except the six ranges, which hold the zero
    # placeholder as a published image does; the trust blob sits in the code
    # (M10 plan C2), where the `policy` PD's static would.
    image = bytearray(bytes(range(1, 256)) * 65)[:0x4000] + bytes(2 * SLOT) + bytes(range(1, 256))
    blob = trust_blob(d / "keys/sigsum-submitter.pub")
    image[0x200:0x200 + len(blob)] = blob
    for at, length in RANGES:
        image[at:at + length] = bytes(length)
    image = bytes(image)
    desc = measure.pack(len(image), RANGES)
    (pkg / "published.img").write_bytes(image)
    (pkg / "boot.desc").write_bytes(desc)
    (pkg / "u-boot.bin").write_bytes(FIRMWARE)
    write_pcrs(pkg)
    for name, data in (("kozane-vm", LAUNCHER), ("kozane-vm-seams", LAUNCHER_SEAMS), ("kozane-vm-fd", LAUNCHER_FD)):
        (d / name).write_bytes(data)
        (d / name).chmod(0o755)


def write_pcrs(pkg: pathlib.Path):
    pcrs = measure.expected_pcrs((pkg / "boot.desc").read_bytes(), (pkg / "published.img").read_bytes())
    (pkg / "pcrs").write_text("".join(p.hex() + "\n" for p in pcrs))


def launcher_record(d, launcher="kozane-vm") -> tuple:
    """`launcher-record` over d/launcher, to d/<launcher>.record."""
    record = d / f"{launcher}.record"
    record.unlink(missing_ok=True)
    return run(*RELEASE, "launcher-record", "--kozane-vm", str(d / launcher), "--out", str(record))


def hand_record(d, launcher="kozane-vm", **changed) -> pathlib.Path:
    """The record launcher-record would write for d/launcher, written
    without running it, `changed` in place of its fields."""
    fields = {"kozane_vm_sha256": hashlib.sha256((d / launcher).read_bytes()).hexdigest(), "seams": "0",
              "commit": tree_commit(), "tag_oid": "", "image": "", **changed}
    record = d / f"{launcher}.record"
    record.write_text("".join(f"{k}={v}\n" for k, v in fields.items()))
    return record


def make_args(d, out="rel", launcher="kozane-vm", bin=SEAMS_BIN, where=None) -> list:
    """`where`: the launcher's and the record's paths, in place of d's."""
    vm, record = where or (d / launcher, d / f"{launcher}.record")
    return [*RELEASE, "make", "--keys", str(d / "keys"), "--pkg", str(d / "pkg"), "--out", str(d / out),
            "--kozane-vm", str(vm), "--launcher-record", str(record), "--allow-dirty",
            "--release-bin", bin]


def make(d, out="rel", launcher="kozane-vm", attach=True):
    """`launcher-record`, `make`, then (by default) a test-log proof
    attached as the owner would: `sigsum-submit`'s output through
    `attach-proof`."""
    rc, text = launcher_record(d, launcher)
    if rc == 0:
        rc, more = run(*make_args(d, out, launcher))
        text += more
    if rc == 0 and attach:
        rc, more = attach_proof(d, out)
        text += more
    return rc, text


def release_proof(d, rel="rel", domain=b"kozane-release-v1\0", cosigners="0,1,2", submitter="0") -> pathlib.Path:
    """A test-log proof for D2's message over `rel`'s manifest and signature."""
    message = hashlib.sha256(domain + (d / rel / "manifest").read_bytes() + (d / rel / "manifest.sig").read_bytes())
    path = d / f"{rel}.proof"
    path.write_bytes(testlog("proof", "--message", message.hexdigest(), "--cosigners", cosigners, "--submitter", submitter))
    return path


def attach_proof(d, rel="rel", proof=None, env=None):
    proof = proof or release_proof(d, rel)
    r = subprocess.run([*RELEASE, "attach-proof", "--pub", str(d / "keys"), "--release", str(d / rel), "--proof", str(proof),
                        "--release-bin", SEAMS_BIN], cwd=ROOT, capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr


def verify(d, pub="keys", rel="rel", *extra):
    # The test tree may be dirty, so its releases may carry -dirty.
    return run(*RELEASE, "verify", "--pub", str(d / pub), "--release", str(d / rel), "--allow-dirty",
               "--release-bin", SEAMS_BIN, *extra)


def flip(path: pathlib.Path, at: int = 100):
    b = bytearray(path.read_bytes())
    b[at] ^= 1
    path.write_bytes(bytes(b))


def case_allow(d):
    rc, out = make(d)
    rc2, out2 = verify(d)
    signed = (d / "rel/manifest").read_text().splitlines() if rc == 0 else []
    return rc == 0 and rc2 == 0 and "release: verified" in out2 and f"release_seq={SEQ}" in signed \
        and "seams=1" in signed, out + out2


def case_image(d):
    make(d)
    flip(d / "rel/published.img")
    rc, out = verify(d)
    return rc == 1 and "loader_img_sha256: the release's published.img is" in out, out


def case_desc(d):
    make(d)
    flip(d / "rel/boot.desc", 20)
    rc, out = verify(d)
    return rc == 1 and "boot_desc_sha256: the release's boot.desc is" in out, out


def case_firmware(d):
    """M7 plan C11, M9 plan C2: a u-boot.bin byte changed after signing is
    refused (no PCR measures it, so only firmware_sha256 can)."""
    make(d)
    flip(d / "rel/u-boot.bin")
    rc, out = verify(d)
    return rc == 1 and "firmware_sha256" in out, out


def case_manifest(d):
    make(d)
    m = d / "rel/manifest"
    m.write_text(m.read_text().replace("version=m5-dev", "version=m5-forged"))
    rc, out = verify(d)
    return rc == 1 and "does not verify" in out, out


def case_other_key(d):
    make(d)
    rc, out = verify(d, pub="other")
    return rc == 1 and "does not verify" in out, out


def case_pkg_pcrs(d):
    """M9 plan C2: a package whose PCR 0 is not zero."""
    lines = (d / "pkg/pcrs").read_text().split()
    (d / "pkg/pcrs").write_text("".join(l + "\n" for l in ["11" * 32] + lines[1:]))
    rc, out = make(d)
    return rc == 1 and "pcrs differ" in out and not (d / "rel").exists(), out


def case_ships_firmware(d):
    """M9 plan C2: the release ships the package's u-boot.bin, and the signed
    firmware_sha256 is its digest."""
    rc, out = make(d)
    signed = (d / "rel/manifest").read_text().splitlines() if rc == 0 else []
    want = hashlib.sha256(FIRMWARE).hexdigest()
    return rc == 0 and f"firmware_sha256={want}" in signed \
        and (d / "rel/u-boot.bin").read_bytes() == FIRMWARE, out


def case_ships_launcher(d):
    """M9 plan C4: the release ships the launcher it was given, under the
    signed kozane_vm_sha256."""
    rc, out = make(d)
    signed = (d / "rel/manifest").read_text().splitlines() if rc == 0 else []
    want = hashlib.sha256(LAUNCHER).hexdigest()
    return rc == 0 and f"kozane_vm_sha256={want}" in signed \
        and (d / "rel/kozane-vm").read_bytes() == LAUNCHER, out


def case_make_launcher_seams(d):
    """M9 plan C4: a launcher built with the test seams is no release; the
    launcher stage refuses it and writes no record."""
    rc, out = make(d, launcher="kozane-vm-seams")
    return rc == 1 and "built with test seams" in out and not (d / "kozane-vm-seams.record").exists() \
        and not (d / "rel").exists(), out


def case_make_never_runs_launcher(d):
    """M11 D18 split: make ships the launcher without running it, though it
    would leave a mark if run (the stage holding the keys runs no code the
    owner has not reviewed)."""
    mark = d / "ran"
    (d / "kozane-vm-marks").write_bytes(f"#!/bin/sh\n: > {mark}\necho SEAMS=0\n".encode())
    (d / "kozane-vm-marks").chmod(0o755)
    hand_record(d, "kozane-vm-marks")
    rc, out = run(*make_args(d, launcher="kozane-vm-marks"))
    return rc == 0 and not mark.exists() \
        and (d / "rel/kozane-vm").read_bytes() == (d / "kozane-vm-marks").read_bytes(), out


def case_make_runs_no_kani(d):
    """Codex review at 1894980: make, beside the keys, never runs
    cargo-kani; the manifest's kani is the version the dev image's recipe
    pins (cargo kani --version's last word was CBMC's)."""
    mark, bin_dir = d / "ran", d / "bin"
    bin_dir.mkdir()
    (bin_dir / "cargo").write_text(f"#!/bin/sh\n: > {mark}\necho cargo-kani 9.9.9\n")
    (bin_dir / "cargo").chmod(0o755)
    env = {k: v for k, v in os.environ.items() if k not in ("KOZANE_TAG_OID", "KOZANE_IMAGE")}
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    rc, out = launcher_record(d)
    if rc == 0:
        rc, more = run(*make_args(d), env=env)
        out += more
    pin = re.search(r"\nARG KANI_VERSION=(\S+)\n", (ROOT / "docker/Dockerfile").read_text())[1]
    signed = (d / "rel/manifest").read_text().splitlines() if rc == 0 else []
    return rc == 0 and not mark.exists() and f"kani={pin}" in signed, out


def case_kani_pinned_once(d):
    """A recipe that pins Kani twice, or not at all, gives no version."""
    real = release_py.ROOT
    got = []
    for text in ("ARG KANI_VERSION=0.1.0\nARG KANI_VERSION=0.2.0\n", "FROM x\n", "ARG KANI_VERSION=0.1.0\n"):
        (d / "docker").mkdir(exist_ok=True)
        (d / "docker/Dockerfile").write_text(text)
        release_py.ROOT = d
        try:
            got.append(release_py.versions()["kani"])
        except release_py.Refused as e:
            got.append(str(e))
        finally:
            release_py.ROOT = real
    return got[2] == "0.1.0" and all("pins Kani" in g and "not once" in g for g in got[:2]), repr(got)


# A tools/release that logs each subcommand it is given before running it:
# whether make reached the keys (`sign`) shows in the log.
LOGGING_BIN = """#!/bin/sh
echo "$1" >> {log}
exec {bin} "$@"
"""


def logged_make(d, env=None, where=None) -> tuple:
    """make with LOGGING_BIN as --release-bin: (rc, output, subcommands)."""
    log, wrapper = d / "release.log", d / "release-logged"
    log.unlink(missing_ok=True)
    wrapper.write_text(LOGGING_BIN.format(log=log, bin=SEAMS_BIN))
    wrapper.chmod(0o755)
    rc, out = run(*make_args(d, bin=str(wrapper), where=where), env=env)
    return rc, out, log.read_text().split() if log.exists() else []


def case_record_agrees_keys_used(d):
    """The allow beside each refusal below: a record that agrees, under the
    tag object and image the environment names, and the log shows the
    signing it reached."""
    hand_record(d, tag_oid="7a" * 20, image="sha256:" + "5e" * 32)
    rc, out, calls = logged_make(d, env=dict(os.environ, KOZANE_TAG_OID="7a" * 20, KOZANE_IMAGE="sha256:" + "5e" * 32))
    return rc == 0 and "sign" in calls, out + repr(calls)


PINNED = {"KOZANE_TAG_OID": "7a" * 20, "KOZANE_IMAGE": "sha256:" + "5e" * 32}


def recorded_under(d, pins: dict) -> tuple:
    """The real launcher-record under `pins`, as keyhost-docker's launcher
    stage runs it: (rc, output, the record's text)."""
    record = d / "kozane-vm.record"
    record.unlink(missing_ok=True)
    rc, out = run(*RELEASE, "launcher-record", "--kozane-vm", str(d / "kozane-vm"), "--out", str(record),
                  env=dict(os.environ, **pins))
    return rc, out, record.read_text() if record.is_file() else ""


def case_record_written_under_pins(d):
    """launcher-record writes the tag object and image the environment
    names, and make under the same names reaches the keys."""
    rc, out, text = recorded_under(d, PINNED)
    want = (f"kozane_vm_sha256={hashlib.sha256((d / 'kozane-vm').read_bytes()).hexdigest()}\nseams=0\n"
            f"commit={tree_commit()}\ntag_oid={PINNED['KOZANE_TAG_OID']}\nimage={PINNED['KOZANE_IMAGE']}\n")
    rc2, out2, calls = logged_make(d, env=dict(os.environ, **PINNED)) if rc == 0 else (1, "", [])
    return rc == 0 and text == want and rc2 == 0 and "sign" in calls, out + text + out2 + repr(calls)


def case_record_written_other_image(d):
    """make under another image than the one launcher-record ran under is
    refused before tools/release runs."""
    rc, out, _ = recorded_under(d, PINNED)
    rc2, out2, calls = logged_make(d, env=dict(os.environ, **dict(PINNED, KOZANE_IMAGE="sha256:" + "6f" * 32)))
    return rc == 0 and rc2 == 1 and "record differs from this release: image " in out2 and calls == [], \
        out + out2 + repr(calls)


def record_refused(d, field: str, value: str):
    """A record whose `field` differs from the release is refused before
    tools/release runs at all, so before any key is read."""
    env = dict(os.environ, KOZANE_TAG_OID="7a" * 20, KOZANE_IMAGE="sha256:" + "5e" * 32)
    hand_record(d, **{"tag_oid": "7a" * 20, "image": "sha256:" + "5e" * 32, field: value})
    rc, out, calls = logged_make(d, env=env)
    leftovers = [p.name for p in d.iterdir() if p.name.startswith(".rel.")]
    return rc == 1 and f"record differs from this release: {field} " in out and calls == [] \
        and not (d / "rel").exists() and not leftovers, out + repr(calls)


def case_record_digest(d):
    return record_refused(d, "kozane_vm_sha256", "0" * 64)


def case_record_seams(d):
    return record_refused(d, "seams", "1")


def case_record_commit(d):
    return record_refused(d, "commit", "0" * 40)


def case_record_tag_oid(d):
    return record_refused(d, "tag_oid", "8b" * 20)


def case_record_image(d):
    return record_refused(d, "image", "sha256:" + "6f" * 32)


def case_record_shape(d):
    """A record that is not launcher-record's lines, in order, is refused."""
    record = hand_record(d)
    record.write_text("".join(reversed(record.read_text().splitlines(keepends=True))))
    rc, out, calls = logged_make(d)
    return rc == 1 and "is not the launcher stage's record" in out and calls == [], out


def launcher_refused(d, needle: str):
    """make refuses a launcher (or record) by `needle` before tools/release
    runs, leaving nothing."""
    rc, out, calls = logged_make(d)
    leftovers = [p.name for p in d.iterdir() if p.name.startswith(".rel.")]
    return rc == 1 and "the launcher stage's output" in out and needle in out and calls == [] \
        and not (d / "rel").exists() and not leftovers, out + repr(calls)


def case_launcher_taken_symlink(d):
    hand_record(d)
    (d / "kozane-vm").rename(d / "kozane-vm-real")
    (d / "kozane-vm").symlink_to(d / "kozane-vm-real")
    return launcher_refused(d, "Too many levels of symbolic links")


def case_launcher_taken_fifo(d):
    hand_record(d)
    (d / "kozane-vm").unlink()
    os.mkfifo(d / "kozane-vm")
    return launcher_refused(d, "is not a regular file or a directory")


def case_launcher_taken_directory(d):
    hand_record(d)
    (d / "kozane-vm").unlink()
    (d / "kozane-vm").mkdir()
    return launcher_refused(d, "is a directory deeper than the tree may go")


def case_launcher_taken_oversized(d):
    with open(d / "kozane-vm", "r+b") as f:
        f.truncate((64 << 20) + 1)
    hand_record(d)
    return launcher_refused(d, "is larger than 67108864 bytes")


def case_record_taken_symlink(d):
    record = hand_record(d)
    record.rename(d / "record-real")
    record.symlink_to(d / "record-real")
    return launcher_refused(d, "Too many levels of symbolic links")


def case_record_taken_oversized(d):
    record = hand_record(d)
    record.write_text(record.read_text() + "#" * 4096 + "\n")
    return launcher_refused(d, "is larger than 4096 bytes")


def case_launcher_changed(d):
    """A shipped kozane-vm changed after signing is refused, before it runs."""
    make(d)
    with open(d / "rel/kozane-vm", "ab") as f:
        f.write(b"# changed\n")
    rc, out = verify(d)
    return rc == 1 and "kozane_vm_sha256: the shipped kozane-vm gives" in out, out


def case_verify_launcher_seams(d):
    """A signed release whose launcher reports SEAMS=1 is refused, though its
    digest is the signed one."""
    made = signed_release(d, "0" * 40, launcher=LAUNCHER_SEAMS)
    rc, out = verify_default(d)
    return made and rc == 1 and "built with test seams" in out, out


def makefile_rule(name: str) -> tuple:
    """(prerequisites, recipe lines) of the Makefile's rule `name`."""
    lines = (ROOT / "Makefile").read_text().splitlines()
    for i, line in enumerate(lines):
        if line.startswith(f"{name}:"):
            recipe = []
            for more in lines[i + 1:]:
                if not more.startswith("\t"):
                    break
                recipe.append(more)
            return line.split(":", 1)[1].split(), recipe
    return None, []


def case_make_release_builds_no_launcher(d):
    """`make release`, which holds the keys, neither builds the launcher nor
    runs it: launcher-record is its own target, run where no key is (M11
    D18 split), writing launcher_dir, from which release takes both by
    release.py's defaults (S11-5)."""
    deps, recipe = makefile_rule("release")
    rdeps, rrecipe = makefile_rule("launcher-record")
    text = "\n".join(recipe)
    dirs = re.findall(r"^launcher_dir := \$\(BUILD\)/(.*)$", (ROOT / "Makefile").read_text(), re.M)
    return (deps == ["release-tool"] and "launcher-record" not in text and "kozane-vm" not in text
            and "release.py make " in text and rdeps == ["host-launcher"]
            and dirs == [str(release_py.LAUNCHER_DIR.relative_to(ROOT / "build"))]
            and any("release.py launcher-record --dir $(launcher_dir)" in line for line in rrecipe)), \
        repr((deps, recipe, rrecipe, dirs))


def case_make_defaults_launcher_dir(d):
    """make given neither --kozane-vm nor --launcher-record takes both from
    LAUNCHER_DIR, never from the build's target (S11-5)."""
    seen = []
    argv, real = sys.argv, release_py.make
    sys.argv = ["release.py", "make", "--keys", str(d / "keys"), "--pkg", str(d / "pkg"), "--out", str(d / "rel")]
    release_py.make = seen.append
    try:
        rc = release_py.main()
    finally:
        sys.argv, release_py.make = argv, real
    got = [(a.kozane_vm, a.launcher_record) for a in seen]
    want = [(str(release_py.LAUNCHER_DIR / "kozane-vm"), str(release_py.LAUNCHER_DIR / "launcher.record"))]
    return rc == 0 and got == want, repr(got)


def pair_refused(d, *flags):
    """make given one of --kozane-vm and --launcher-record without the
    other: refused before anything runs."""
    rc, out, calls = logged_make_args(d, *flags)
    return rc == 2 and "--kozane-vm and --launcher-record go together" in out and calls == [] \
        and not (d / "rel").exists(), out + repr(calls)


def logged_make_args(d, *flags):
    log, wrapper = d / "release.log", d / "release-logged"
    log.unlink(missing_ok=True)
    wrapper.write_text(LOGGING_BIN.format(log=log, bin=SEAMS_BIN))
    wrapper.chmod(0o755)
    rc, out = run(*RELEASE, "make", "--keys", str(d / "keys"), "--pkg", str(d / "pkg"), "--out", str(d / "rel"),
                  *flags, "--allow-dirty", "--release-bin", str(wrapper))
    return rc, out, log.read_text().split() if log.exists() else []


def case_make_launcher_alone(d):
    return pair_refused(d, "--kozane-vm", str(d / "kozane-vm"))


def case_make_record_alone(d):
    return pair_refused(d, "--launcher-record", str(d / "kozane-vm.record"))


def case_make_launcher_empty(d):
    """An empty --kozane-vm is no launcher at all."""
    return pair_refused(d, "--kozane-vm", "", "--launcher-record", str(d / "kozane-vm.record"))


def case_make_without_launcher_dir(d):
    """make given neither flag, with no LAUNCHER_DIR, names `make
    launcher-record` before anything runs (F12-6)."""
    if release_py.LAUNCHER_DIR.exists():
        return False, f"{release_py.LAUNCHER_DIR} exists in this tree; the case needs it absent"
    rc, out, calls = logged_make_args(d)
    return rc == 1 and "`make launcher-record` makes" in out and calls == [] and not (d / "rel").exists(), \
        out + repr(calls)


def dir_recorded(d) -> tuple:
    """`launcher-record --dir d/launcher` over d/kozane-vm."""
    return run(*RELEASE, "launcher-record", "--kozane-vm", str(d / "kozane-vm"), "--dir", str(d / "launcher"))


def case_record_dir_reaches_keys(d):
    """launcher-record --dir writes the launcher it checked beside its
    record in that new directory, and make taking both from there reaches
    the keys (S11-5)."""
    rc, out = dir_recorded(d)
    names = sorted(p.name for p in (d / "launcher").iterdir()) if (d / "launcher").is_dir() else []
    same = names == ["kozane-vm", "launcher.record"] and (d / "launcher/kozane-vm").read_bytes() == LAUNCHER
    rc2, out2, calls = logged_make(d, where=(d / "launcher/kozane-vm", d / "launcher/launcher.record")) \
        if rc == 0 else (1, "", [])
    return rc == 0 and same and rc2 == 0 and "sign" in calls, out + out2 + repr((names, calls))


def case_record_dir_exists(d):
    """launcher-record --dir refuses a directory that already exists and
    writes nothing into it."""
    (d / "launcher").mkdir()
    rc, out = dir_recorded(d)
    return rc == 1 and "already exists" in out and not any((d / "launcher").iterdir()), out


def case_record_dir_seams(d):
    """launcher-record --dir over a test-seams build leaves no directory."""
    rc, out = run(*RELEASE, "launcher-record", "--kozane-vm", str(d / "kozane-vm-seams"), "--dir", str(d / "launcher"))
    return rc == 1 and "built with test seams" in out and not os.path.lexists(d / "launcher"), out


def link_refused(d, link: pathlib.Path, target: pathlib.Path, where: tuple):
    """launcher-record's directory, sound, reached through `link` (to
    `target`) at a directory level of the paths make is given: refused
    before tools/release runs, leaving nothing."""
    rc, out = dir_recorded(d)
    link.symlink_to(target)
    rc2, out2, calls = logged_make(d, where=where)
    leftovers = [p.name for p in d.iterdir() if p.name.startswith(".rel.")]
    return rc == 0 and rc2 == 1 and "the launcher stage's output" in out2 and "a link at any level" in out2 \
        and calls == [] and not (d / "rel").exists() and not leftovers, out + out2 + repr(calls)


def case_launcher_dir_link(d):
    """S11-5: the launcher's own directory a link."""
    return link_refused(d, d / "linked", d / "launcher", (d / "linked/kozane-vm", d / "linked/launcher.record"))


def case_launcher_parent_link(d):
    """S11-5: a directory above the launcher's a link (build/host, say)."""
    return link_refused(d, d / "up", d, (d / "up/launcher/kozane-vm", d / "up/launcher/launcher.record"))


def case_record_parent_link(d):
    """S11-5: the record's directory a link, the launcher's sound."""
    return link_refused(d, d / "linked", d / "launcher", (d / "launcher/kozane-vm", d / "linked/launcher.record"))


def case_launcher_run_from_its_read(d):
    """launcher-record and verify run the launcher bytes they hashed, from
    the one read of the file, not the path: a swap after the read is never
    run."""
    rc, out = make(d, launcher="kozane-vm-fd")
    rc2, out2 = verify(d) if rc == 0 else (rc, "")
    return rc == 0 and rc2 == 0, out + out2


def case_launcher_symlink(d):
    """A shipped kozane-vm that is a symlink is refused, though its target
    holds the signed bytes: the path can be repointed after the check."""
    make(d)
    (d / "elsewhere").write_bytes((d / "rel/kozane-vm").read_bytes())
    (d / "elsewhere").chmod(0o755)
    (d / "rel/kozane-vm").unlink()
    (d / "rel/kozane-vm").symlink_to(d / "elsewhere")
    rc, out = verify(d)
    return rc == 1 and "kozane-vm" in out and "Too many levels of symbolic links" in out, out


def case_existing_out(d):
    (d / "rel").mkdir()
    rc, out = make(d)
    return rc == 1 and "already exists" in out, out


def case_keys_in_repo(d):
    # Under tools/, never build/: a red-proof copy links build/ to the real
    # one, where a refusal that failed wrote throwaway keys (M10 deploy).
    target = ROOT / "tools/keys-in-repo"
    rc, out = run(BIN, "keygen", "--dir", str(target), "--forbid", str(ROOT))
    return rc == 1 and "keys must live elsewhere" in out and not target.exists(), out


def case_sign_fails_leaves_nothing(d):
    bad = d / "badkeys"
    bad.mkdir()
    for f in ("ed25519.pub", "ml-dsa-65.pub", "ml-dsa-65.key", "sigsum-submitter.pub"):
        (bad / f).write_bytes((d / "keys" / f).read_bytes())
    (bad / "ed25519.key").write_text("00\n")
    launcher_record(d)
    args = make_args(d)
    args[args.index("--keys") + 1] = str(bad)
    rc, out = run(*args)
    leftovers = [p.name for p in d.iterdir() if p.name.startswith(".rel.")]
    rc2, out2 = make(d)
    return rc == 1 and not leftovers and rc2 == 0 and (d / "rel/manifest.sig").exists(), out + out2


def signed_release(d, commit: str, image: bytes = None, seq: str = SEQ, launcher: bytes = LAUNCHER) -> bool:
    """A release signed by hand, bypassing `make`'s own refusals, so each of
    verify's checks can be met on its own: OUT is d/rel, with its proof."""
    rel = d / "rel"
    rel.mkdir()
    img = image if image is not None else (d / "pkg/published.img").read_bytes()
    desc = (d / "pkg/boot.desc").read_bytes()
    fields = {"version": "m5-dev", "commit": commit, "dev_image": "x",
              "loader_img_sha256": hashlib.sha256(img).hexdigest(),
              "boot_desc_sha256": hashlib.sha256(desc).hexdigest(),
              "firmware_sha256": hashlib.sha256(FIRMWARE).hexdigest(),
              "pcrs": ",".join(p.hex() for p in measure.expected_pcrs(desc, img)),
              "cargo_lock_sha256": "x", "release_seq": seq, "verus": "x", "kani": "x",
              "kozane_vm_sha256": hashlib.sha256(launcher).hexdigest(), "seams": "1"}
    rc, manifest = run(BIN, "render", *(f"{k}={v}" for k, v in fields.items()))
    (rel / "manifest").write_text(manifest)
    rc2, _ = run(BIN, "sign", "--keys", str(d / "keys"), "--manifest", str(rel / "manifest"),
                 "--out", str(rel / "manifest.sig"))
    (rel / "published.img").write_bytes(img)
    (rel / "boot.desc").write_bytes(desc)
    (rel / "u-boot.bin").write_bytes(FIRMWARE)
    (rel / "kozane-vm").write_bytes(launcher)
    (rel / "kozane-vm").chmod(0o755)
    (rel / "manifest.sigsum-proof").write_bytes(release_proof(d).read_bytes())
    return rc == 0 and rc2 == 0


def verify_default(d, *extra):
    return run(*RELEASE, "verify", "--pub", str(d / "keys"), "--release", str(d / "rel"), "--release-bin", SEAMS_BIN,
               *extra)


def case_dirty_refused(d):
    made = signed_release(d, "0" * 40 + "-dirty")
    rc1, out1 = verify_default(d)
    rc2, out2 = verify(d)
    return made and rc1 == 1 and "dirty tree" in out1 and rc2 == 0, out1 + out2


def case_clean_default_verify(d):
    made = signed_release(d, "0" * 40)
    rc, out = verify_default(d)
    return made and rc == 0 and "release: verified" in out, out


def case_verify_placeholder(d):
    img = bytearray((d / "pkg/published.img").read_bytes())
    img[0x1000] = 1
    made = signed_release(d, "0" * 40, bytes(img))
    rc, out = verify_default(d)
    return made and rc == 1 and "zero placeholder" in out, out


def case_range_over_code(d, at=0x1000):
    img = bytearray((d / "pkg/published.img").read_bytes())
    img[at] = 1
    (d / "pkg/published.img").write_bytes(bytes(img))
    desc = (d / "pkg/boot.desc").read_bytes()
    write_pcrs(d / "pkg")
    rc, out = make(d)
    return rc == 1 and "zero placeholder" in out, out


def case_range2_over_code(d):
    ok, out = case_range_over_code(d, at=0x33ff)
    return ok and "range 2" in out, out


def case_audit_over_code(d):
    """The audit envelope's range, the fourth envelope (M8 plan C10)."""
    ok, out = case_range_over_code(d, at=0x3bff)
    return ok and "range 3" in out, out


def case_slot_over_code(d):
    """A bundle slot's range is checked like an envelope's (M8 plan C4)."""
    ok, out = case_range_over_code(d, at=0x4000 + 2 * SLOT - 1)
    return ok and "range 5" in out, out


def case_v2_descriptor(d):
    """M6's 80-byte, three-envelope descriptor is refused (M8 plan C4)."""
    image = (d / "pkg/published.img").read_bytes()
    desc = struct.pack("<8sIIQQQQQQQQ", measure.MAGIC, 2, 3, len(image), *RANGES[0], *RANGES[1], *RANGES[2], 0)
    (d / "pkg/boot.desc").write_bytes(desc)
    rc, out = make(d)
    return rc == 1 and "descriptor is 80 bytes, expected 128" in out and not (d / "rel").exists(), out


def fault_inject_image(d) -> bytes:
    """The package's image with the fault-inject marker in its code bytes."""
    img = bytearray((d / "pkg/published.img").read_bytes())
    img[0x100:0x100 + len(measure.FAULT_INJECT_MARKER)] = measure.FAULT_INJECT_MARKER
    return bytes(img)


def case_make_fault_inject(d):
    """M7 plan C8: a package built from fault-inject PDs is no release."""
    (d / "pkg/published.img").write_bytes(fault_inject_image(d))
    write_pcrs(d / "pkg")
    rc, out = make(d)
    return rc == 1 and "fault-inject feature" in out and not (d / "rel").exists(), out


def case_verify_fault_inject(d):
    made = signed_release(d, "0" * 40, fault_inject_image(d))
    rc, out = verify_default(d)
    return made and rc == 1 and "fault-inject feature" in out, out


def case_release_seq_other(d):
    """M8 plan C9: a release signed with another release_seq than the
    source's is refused, though every other field and both signatures hold."""
    made = signed_release(d, "0" * 40, seq=str(int(SEQ) + 1))
    rc, out = verify_default(d)
    return made and rc == 1 and f"release_seq: crates/release-seq says {SEQ}" in out, out


def case_release_seq_given(d):
    """keyhost-ops release --existing: an older release (release 2 under a
    checkout at 3) verifies against the number given."""
    made = signed_release(d, "0" * 40, seq=str(int(SEQ) - 1))
    rc, out = verify_default(d, "--release-seq", str(int(SEQ) - 1))
    return made and rc == 0 and "release: verified" in out, out


def case_release_seq_given_other(d):
    made = signed_release(d, "0" * 40)
    rc, out = verify_default(d, "--release-seq", str(int(SEQ) - 1))
    return made and rc == 1 and f"release_seq: --release-seq says {int(SEQ) - 1}, the signed manifest says {SEQ}" \
        in out, out


def case_release_seq_given_malformed(d):
    made = signed_release(d, "0" * 40)
    outs = [verify_default(d, "--release-seq", bad) for bad in ("02", "", "1234567890", "2 ")]
    return made and all(rc == 1 and "is not a release number" in out for rc, out in outs), str(outs)


def case_release_seq_missing(d):
    """A manifest without release_seq does not render, so it cannot be
    signed (the tool's canonical key set)."""
    rc, out = run(BIN, "render", "version=x", "commit=x", "dev_image=x", "loader_img_sha256=x", "boot_desc_sha256=x",
                  "firmware_sha256=x", "pcrs=x", "cargo_lock_sha256=x", "verus=x", "kani=x",
                  "kozane_vm_sha256=x", "seams=0")
    return rc == 1 and "manifest key release_seq is missing" in out, out


def case_kind_tls_audit(d):
    """`--kind tls` and `--kind audit` are choices: only the --envelope
    pairing refuses them."""
    rc, out = verify(d, "keys", "rel", "--kind", "tls")
    rc_audit, out_audit = verify(d, "keys", "rel", "--kind", "audit")
    rc2, out2 = verify(d, "keys", "rel", "--kind", "bogus")
    return rc == 2 and "--envelope and --kind go together" in out and rc_audit == 2 \
        and "--envelope and --kind go together" in out_audit and rc2 == 2 and "invalid choice" in out2, \
        out + out_audit + out2


# M10 plan C5: the proof, the seams builds and the image check.

def case_no_proof(d):
    make(d, attach=False)
    rc, out = verify(d)
    return rc == 1 and "manifest.sigsum-proof" in out, out


def case_verify_proof_oversize(d):
    """A proof past PROOF_MAX is refused by its size, not truncated to it."""
    make(d)
    with open(d / "rel/manifest.sigsum-proof", "ab") as f:
        f.write(b"\n" * (1 << 20))
    rc, out = verify(d)
    return rc == 1 and "manifest.sigsum-proof: larger than" in out, out


def case_trust_blob_key_oversize(d):
    """A submitter key file past its bound is refused by its size (D-24's
    bounds, swept to check-image and trust-blob)."""
    key = d / "big.pub"
    key.write_bytes(SUBMITTER.rstrip(b"\n") + b" " + b"x" * (8 << 10) + b"\n")
    rc, out = run(BIN, "trust-blob", "--submitter", str(key))
    return rc != 0 and "larger than 8192 bytes" in out, out


def case_attach_other_manifest(d):
    make(d, attach=False)
    make(d, out="rel2", attach=False)
    rc, out = attach_proof(d, proof=release_proof(d, "rel2"))
    return rc == 1 and "the Sigsum proof is refused" in out and not (d / "rel/manifest.sigsum-proof").exists(), out


def case_attach_bundle_proof(d):
    make(d, attach=False)
    rc, out = attach_proof(d, proof=release_proof(d, domain=b"kozane-bundle-v2\0"))
    return rc == 1 and "the Sigsum proof is refused" in out and not (d / "rel/manifest.sigsum-proof").exists(), out


def case_attach_below_quorum(d):
    make(d, attach=False)
    rc, out = attach_proof(d, proof=release_proof(d, cosigners="0"))
    return rc == 1 and "the Sigsum proof is refused" in out and not (d / "rel/manifest.sigsum-proof").exists(), out


def case_verify_swapped_proof(d):
    """A proof attached to one release, copied beside another, is refused
    by verify too."""
    make(d)
    make(d, out="rel2", attach=False)
    shutil.copyfile(d / "rel/manifest.sigsum-proof", d / "rel2/manifest.sigsum-proof")
    rc, out = verify(d, rel="rel2")
    return rc == 1 and "the Sigsum proof is refused" in out, out


def case_attach_existing(d):
    make(d)
    rc, out = attach_proof(d)
    return rc == 1 and "already exists" in out, out


def go_stub(d, verdict: str) -> dict:
    """A sigsum-verify stand-in and its version record, for the seams
    verifier only."""
    stub = d / "sigsum-verify"
    stub.write_text("#!/bin/sh\ncat > /dev/null\n" + verdict + "\n")
    stub.chmod(0o755)
    (d / "SOURCE").write_text("v1.0.0\n")
    return {**os.environ, "KOZANE_SIGSUM_VERIFY": str(stub), "KOZANE_SIGSUM_SOURCE": str(d / "SOURCE")}


def case_attach_disagreement(d):
    """C1 accepts, sigsum-verify refuses: nothing is attached (D8)."""
    make(d, attach=False)
    env = go_stub(d, "echo 'Sigsum proof failed to verify: stub' >&2; exit 1")
    rc, out = attach_proof(d, env=env)
    left = [p.name for p in (d / "rel").iterdir() if "sigsum-proof" in p.name]
    return rc == 1 and "the verifiers disagree" in out and not left, out


def case_attach_unusable_go(d):
    """A sigsum-verify that did not examine the proof is no verdict."""
    make(d, attach=False)
    env = go_stub(d, "echo 'usage: sigsum-verify' >&2; exit 2")
    rc, out = attach_proof(d, env=env)
    (d / "SOURCE").write_text("v0.9.0\n")
    rc2, out2 = attach_proof(d, env=env)
    return rc == 1 and "did not examine the proof" in out and rc2 == 1 and "not v1.0.0" in out2 \
        and not (d / "rel/manifest.sigsum-proof").exists(), out + out2


def case_make_placeholder_key(d):
    shutil.copyfile(ROOT / "config/placeholder-submitter.pub", d / "keys/sigsum-submitter.pub")
    rc, out = make(d)
    return rc == 1 and "all zero (the placeholder)" in out and not (d / "rel").exists(), out


def case_make_other_blob(d):
    """An image built for another submitter key fails `check-image` before
    anything is signed."""
    (d / "keys/sigsum-submitter.pub").write_bytes(OTHER_SUBMITTER)
    rc, out = make(d)
    return rc == 1 and "not this verifier's" in out and not (d / "rel").exists(), out


def case_shipped_refuses_seams_release(d):
    """The shipped verifier refuses a seams=1 release by its field."""
    make(d)
    rc, out = run(BIN, "verify", "--pub", str(d / "keys"), "--release", str(d / "rel"))
    return rc == 1 and "seams=1: this verifier accepts seams=0 only" in out, out


def case_release_bin_shipped(d):
    """--release-bin names the test-seams build; the shipped one is refused."""
    launcher_record(d)
    rc, out = run(*make_args(d, bin=BIN))
    return rc == 1 and "reports 'SEAMS=0', want SEAMS=1" in out and not (d / "rel").exists(), out


def case_default_bin_seams(d):
    """A seams build at RELEASE_BIN is refused: tools/release.py run from a
    copy of the tree whose shipped path holds the seams binary."""
    tree = d / "tree"
    for rel in ("tools/release.py", "tools/measure.py", "tools/hostspec.py", "tools/safecopy.py",
                "crates/release-seq/src/lib.rs", "crates/limits/src/lib.rs"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tree / rel)
    shipped = tree / "build/release/target/release/release"
    shipped.parent.mkdir(parents=True)
    shutil.copyfile(SEAMS_BIN, shipped)
    shipped.chmod(0o755)
    make(d)
    rc, out = run(sys.executable, str(tree / "tools/release.py"), "verify", "--pub", str(d / "keys"),
                  "--release", str(d / "rel"), "--allow-dirty")
    return rc == 1 and "reports 'SEAMS=1', want SEAMS=0" in out, out


def case_relative_paths(d):
    """Paths relative to the caller's directory name the caller's files,
    though the release binary runs in the checkout (the owner's first
    `keyhost log-release --release release/release`)."""
    make(d)
    r = subprocess.run([*RELEASE, "verify", "--pub", "keys", "--release", "rel", "--allow-dirty",
                        "--release-bin", SEAMS_BIN], cwd=d, capture_output=True, text=True)
    return r.returncode == 0 and "release: verified" in r.stdout, r.stdout + r.stderr


def case_envelope_shipped_mksecrets(d):
    """--envelope runs `make mksecrets-tool`'s build, never cargo (a host
    has none): refused naming the target without it, and with it (a
    stand-in) handed exactly check-envelope and the signed PCRs."""
    tree = d / "tree"
    for rel in ("tools/release.py", "tools/measure.py", "tools/hostspec.py", "tools/safecopy.py",
                "crates/release-seq/src/lib.rs", "crates/limits/src/lib.rs"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tree / rel)
    make(d)
    env_file = d / "secrets.env"
    env_file.write_bytes(b"SYNTHETIC envelope")
    args = [sys.executable, str(tree / "tools/release.py"), "verify", "--pub", str(d / "keys"), "--release",
            str(d / "rel"), "--allow-dirty", "--release-bin", SEAMS_BIN, "--envelope", str(env_file), "--kind", "key"]
    rc, out = run(*args)
    missing = rc == 1 and "mksecrets is missing; run make mksecrets-tool" in out
    stand_in = tree / "build/mksecrets/target/release/mksecrets"
    stand_in.parent.mkdir(parents=True)
    log = d / "mksecrets.args"
    stand_in.write_text(f"#!/bin/sh\necho \"$@\" > {log}\n")
    stand_in.chmod(0o755)
    rc2, out2 = run(*args)
    called = log.read_text() if log.exists() else ""
    return missing and rc2 == 0 and "envelope sealed to its PCRs 0-8" in out2 \
        and called.startswith(f"check-envelope --kind key --envelope {env_file} --pcrs "), out + out2 + called


def rebuild_check(d, domain=b"kozane-rebuild-v1\0", cosigners="0,1,2", submitter="0", key=None, flip_at=None):
    """M11 plan D17: `check-rebuild-proof` over an attestation and its raw
    signature, the proof a test-log proof for `domain`'s message."""
    att, sig = b"kozane-rebuild-v1\nresult=match\n", bytes(range(64))
    message = hashlib.sha256(domain + att + sig).hexdigest()
    (d / "attestation").write_bytes(att if flip_at is None else att[:flip_at] + b"X" + att[flip_at + 1:])
    (d / "attestation.sig").write_bytes(sig)
    (d / "rebuild.proof").write_bytes(testlog("proof", "--message", message, "--cosigners", cosigners, "--submitter", submitter))
    (d / "submitter.pub").write_bytes(key or SUBMITTER)
    return run(SEAMS_BIN, "check-rebuild-proof", "--submitter", str(d / "submitter.pub"), "--attestation",
               str(d / "attestation"), "--sig", str(d / "attestation.sig"), "--proof", str(d / "rebuild.proof"))


def case_rebuild_proof(d):
    rc, out = rebuild_check(d)
    return rc == 0 and "the rebuild proof verifies" in out, out


def case_rebuild_proof_release_domain(d):
    rc, out = rebuild_check(d, domain=b"kozane-release-v1\0")
    return rc == 1 and "the Sigsum proof is refused" in out, out


def case_rebuild_proof_other_submitter(d):
    rc, out = rebuild_check(d, key=OTHER_SUBMITTER)
    return rc == 1 and "the Sigsum proof is refused" in out, out


def case_rebuild_proof_below_quorum(d):
    rc, out = rebuild_check(d, cosigners="0")
    return rc == 1 and "the Sigsum proof is refused" in out, out


def case_rebuild_proof_other_attestation(d):
    rc, out = rebuild_check(d, flip_at=20)
    return rc == 1 and "the Sigsum proof is refused" in out, out


def case_rebuild_proof_placeholder(d):
    rc, out = rebuild_check(d, key=(ROOT / "config/placeholder-submitter.pub").read_bytes())
    return rc == 1 and "all zero (the placeholder)" in out, out


CASES = [
    ("a release made and verified with its own key", case_allow),
    ("--envelope runs the built mksecrets, never cargo", case_envelope_shipped_mksecrets),
    ("make runs no cargo-kani beside the keys; kani is the recipe's pin", case_make_runs_no_kani),
    ("a recipe pinning Kani other than once is refused", case_kani_pinned_once),
    ("paths relative to the caller's directory", case_relative_paths),
    ("a published image changed after signing is refused", case_image),
    ("a boot descriptor changed after signing is refused", case_desc),
    ("a firmware image changed after signing is refused", case_firmware),
    ("an edited manifest is refused", case_manifest),
    ("another key's public half refuses the release", case_other_key),
    ("a package whose pcrs disagree with measure.py is refused", case_pkg_pcrs),
    ("the release ships u-boot.bin under the signed firmware_sha256", case_ships_firmware),
    ("the release ships kozane-vm under the signed kozane_vm_sha256", case_ships_launcher),
    ("launcher-record refuses a kozane-vm built with test seams", case_make_launcher_seams),
    # M11 D18 split: make takes the launcher in, never runs it.
    ("make ships a kozane-vm it never runs", case_make_never_runs_launcher),
    ("make release builds and runs no launcher", case_make_release_builds_no_launcher),
    # S11-5: make release takes launcher-record's own directory.
    ("make takes the launcher and record from LAUNCHER_DIR by default", case_make_defaults_launcher_dir),
    ("make refuses --kozane-vm without --launcher-record", case_make_launcher_alone),
    ("make refuses --launcher-record without --kozane-vm", case_make_record_alone),
    ("make refuses an empty --kozane-vm beside a record", case_make_launcher_empty),
    ("make with no launcher directory names make launcher-record", case_make_without_launcher_dir),
    ("launcher-record --dir writes both, and make from there reaches the keys", case_record_dir_reaches_keys),
    ("launcher-record --dir refuses an existing directory", case_record_dir_exists),
    ("launcher-record --dir over a test-seams build leaves no directory", case_record_dir_seams),
    ("make refuses a launcher directory that is a link before the keys", case_launcher_dir_link),
    ("make refuses a link above the launcher's directory before the keys", case_launcher_parent_link),
    ("make refuses a record directory that is a link before the keys", case_record_parent_link),
    ("make with an agreeing record reaches the keys", case_record_agrees_keys_used),
    ("launcher-record writes the environment's tag object and image, and make under them reaches the keys",
     case_record_written_under_pins),
    ("make under another image than launcher-record's is refused before the keys", case_record_written_other_image),
    ("make refuses a record of another digest before the keys", case_record_digest),
    ("make refuses a record of seams=1 before the keys", case_record_seams),
    ("make refuses a record of another commit before the keys", case_record_commit),
    ("make refuses a record of another tag object before the keys", case_record_tag_oid),
    ("make refuses a record of another image before the keys", case_record_image),
    ("make refuses a record out of shape before the keys", case_record_shape),
    ("make refuses a kozane-vm that is a symlink before the keys", case_launcher_taken_symlink),
    ("make refuses a kozane-vm that is a FIFO before the keys", case_launcher_taken_fifo),
    ("make refuses a kozane-vm that is a directory before the keys", case_launcher_taken_directory),
    ("make refuses an oversized kozane-vm before the keys", case_launcher_taken_oversized),
    ("make refuses a record that is a symlink before the keys", case_record_taken_symlink),
    ("make refuses an oversized record before the keys", case_record_taken_oversized),
    ("a kozane-vm changed after signing is refused", case_launcher_changed),
    ("verify refuses a signed kozane-vm built with test seams", case_verify_launcher_seams),
    ("launcher-record and verify run the kozane-vm bytes they hashed", case_launcher_run_from_its_read),
    ("verify refuses a kozane-vm that is a symlink", case_launcher_symlink),
    ("an existing OUT is refused", case_existing_out),
    ("release keys inside the repo are refused", case_keys_in_repo),
    ("a failed signing leaves no OUT and no staging, and the retry succeeds", case_sign_fails_leaves_nothing),
    ("a release from a dirty tree is refused unless accepted", case_dirty_refused),
    ("a clean release verifies by default, no flag", case_clean_default_verify),
    ("verify refuses a release_seq other than the source's", case_release_seq_other),
    ("verify --release-seq N accepts an older release signed at N", case_release_seq_given),
    ("verify --release-seq N refuses a release signed at another number", case_release_seq_given_other),
    ("verify refuses a --release-seq that is not a release number", case_release_seq_given_malformed),
    ("a manifest without release_seq does not render", case_release_seq_missing),
    ("verify refuses a signed range over non-zero image bytes", case_verify_placeholder),
    ("make refuses an image holding a fault-inject PD", case_make_fault_inject),
    ("verify refuses a signed image holding a fault-inject PD", case_verify_fault_inject),
    ("a descriptor range over non-zero image bytes is refused", case_range_over_code),
    ("a descriptor range 2 over non-zero image bytes is refused", case_range2_over_code),
    ("the audit envelope range over non-zero image bytes is refused", case_audit_over_code),
    ("a bundle slot range over non-zero image bytes is refused", case_slot_over_code),
    ("a version-2 descriptor is refused", case_v2_descriptor),
    ("verify takes --kind tls and --kind audit", case_kind_tls_audit),
    ("verify refuses a release without a Sigsum proof", case_no_proof),
    ("verify refuses an oversized proof by its size", case_verify_proof_oversize),
    ("trust-blob refuses an oversized submitter key file by its size", case_trust_blob_key_oversize),
    ("attach-proof refuses a proof for another manifest", case_attach_other_manifest),
    ("attach-proof refuses a bundle proof offered for a release", case_attach_bundle_proof),
    ("attach-proof refuses a proof below the quorum", case_attach_below_quorum),
    ("verify refuses another release's proof", case_verify_swapped_proof),
    ("attach-proof never replaces a proof", case_attach_existing),
    ("attach-proof needs sigsum-verify to agree", case_attach_disagreement),
    ("attach-proof refuses an unusable sigsum-verify", case_attach_unusable_go),
    ("make refuses the placeholder submitter key", case_make_placeholder_key),
    ("make refuses an image without this verifier's trust blob", case_make_other_blob),
    ("the shipped verifier refuses a seams=1 release", case_shipped_refuses_seams_release),
    ("--release-bin refuses the shipped build", case_release_bin_shipped),
    ("RELEASE_BIN refuses a seams build", case_default_bin_seams),
    # M11 plan D17: a rebuild attestation's proof.
    ("check-rebuild-proof accepts a rebuild message's proof", case_rebuild_proof),
    ("check-rebuild-proof refuses a release message's proof over the same bytes", case_rebuild_proof_release_domain),
    ("check-rebuild-proof refuses a proof under another submitter", case_rebuild_proof_other_submitter),
    ("check-rebuild-proof refuses a proof below the quorum", case_rebuild_proof_below_quorum),
    ("check-rebuild-proof refuses another attestation's proof", case_rebuild_proof_other_attestation),
    ("check-rebuild-proof refuses the placeholder submitter key", case_rebuild_proof_placeholder),
]


def main() -> int:
    failures = 0
    for name, case in CASES:
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            setup(d)
            ok, out = case(d)
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {out.strip()[-300:]}"))
    print(f"RELEASE-FIXTURES {len(CASES)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
