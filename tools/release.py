#!/usr/bin/env python3
"""Signed releases and their verification (M5 plan C13, C12).

  release.py launcher-record (--out FILE | --dir DIR) [--kozane-vm FILE]
  release.py make --keys DIR --pkg DIR --out DIR [--kozane-vm FILE --launcher-record FILE] [--version V]
                  [--allow-dirty] [--release-bin BIN]
  release.py attach-proof --pub DIR --release DIR --proof FILE [--release-bin BIN]
  release.py verify --pub DIR --release DIR [--envelope FILE --kind key|pq|tls|audit] [--allow-dirty] [--release-seq N]
                    [--release-bin BIN]

`make` writes OUT/{manifest, manifest.sig, published.img, boot.desc,
u-boot.bin, kozane-vm}. The manifest's image, descriptor and firmware digests and its
PCRs 0-8 come from the files it ships, the PCRs through tools/measure.py (the
one host model of the boot command's measurements, M9 plan C2), and must
agree with the package's own pcrs. Its release_seq is read from
crates/release-seq, the constant the `policy` PD compiles in (M8 plan C9,
D5), never given on the command line. Its kozane_vm_sha256 is the host
launcher's (M9 plan C4), taken from the copy the release ships. `make` never
runs the launcher (M11 D18 split): the launcher is code the owner has not
reviewed, and `make` holds the release keys. `launcher-record`, run where
the launcher was built and no key is (tools/keyhost-docker's launcher
stage), checks that it reports `SEAMS=0` (a build without the test seams)
and writes FILE: its digest, `seams=0`, the commit, and KOZANE_TAG_OID and
KOZANE_IMAGE as that stage's environment held them. With --dir it makes the
new directory DIR and writes there both the record and the launcher bytes it
checked (`make launcher-record`: LAUNCHER_DIR, where `make` takes both from
by default), so a direct `make release` takes neither from a directory the
build wrote. `make` copies the
launcher and the record once each, through no link at any level of their
paths (S11-5), regular files of at
most safecopy's LIMIT and RECORD_MAX bytes; before anything reads the keys
it recomputes the copy's digest and refuses a record that differs from the
copy, from `seams=0`, from this tree's commit, or from its own environment's
two variables. `verify` runs the launcher's `--build-info` again on the
gateway host. A tree with
uncommitted changes to tracked files is refused: the commit a release names
must be the tree it was built from. Before signing, `release check-image`
checks that the image carries the verifier's trust blob for the keys
directory's `sigsum-submitter.pub`, which must not be the all-zero
placeholder (M10 plan C2, C5). `make` stays offline and writes no proof.

`attach-proof` adds `manifest.sigsum-proof`, the canonical form of a Sigsum
proof for D2's release message, once both tools/release (C1) and sigsum-go's
`sigsum-verify` accept it (M10 plan C5, D8).

`verify` runs tools/release's `verify_release` (both signatures, the
image and descriptor digests, the trust blob and the Sigsum proof), then recomputes every digest
and PCRs 0-8 from the shipped files and compares them with the signed
fields, and refuses a release_seq other than crates/release-seq's: the
release is checked against the source it claims to be; --release-seq N
checks an older release against N instead. The shipped
kozane-vm must match kozane_vm_sha256 and then report `SEAMS=0`: it is read
once, and the bytes hashed are the bytes run, from a sealed memfd, so a file
swapped after the read is neither hashed nor run. With --envelope it
also checks that the envelope (of --kind: `key`'s,
`pqkey`'s, `tlskey`'s or `auditkey`'s) has a sealed object that enforces the signed PCRs
(`mksecrets check-envelope`, the PDs' own parser).

tools/release runs only after its `--build-info` prints exactly `SEAMS=0`
(the production trust policy). `--release-bin` (the fixtures only) names a
test-seams build instead, which must print `SEAMS=1`; `make` then signs
`seams=1`, which no shipped verifier accepts. No flag selects a policy; the
binary's build does.

Control class: fail-closed verification gate; a missing file, a failing tool
or any disagreement is a refusal.
"""

import argparse
import base64
import fcntl
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import measure  # noqa: E402
import hostspec  # noqa: E402
import safecopy  # noqa: E402

RELEASE_BIN = ROOT / "build/release/target/release/release"
# `make mksecrets-tool`'s build: a host has no cargo (host-setup build makes
# it in the dev image), so --envelope never runs `cargo run`.
MKSECRETS_BIN = ROOT / hostspec.MKSECRETS_BIN_REL
# The tools/release build in use, set once its build info is checked.
release_bin = None
SUBMITTER_FILE = "sigsum-submitter.pub"
POLICIES = {"SEAMS=0": ROOT / "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy",
            "SEAMS=1": ROOT / "crates/sigsum-wire/policy/test.policy"}
# sigsum-go's verifier and its version record (probe P2).
SIGSUM_VERIFY = "/opt/sigsum/bin/sigsum-verify"
SIGSUM_SOURCE = "/opt/sigsum/SOURCE"
RELEASE_SEQ_SRC = ROOT / "crates/release-seq/src/lib.rs"
# The launcher's release build: `cargo build --release -p kozane-vm --locked`
# in host/, no --features (M9 plan C4).
KOZANE_VM_BIN = ROOT / "build/host/target/release/kozane-vm"
# `make launcher-record`'s fresh directory: the launcher it checked and its
# record, what `make release` takes (S11-5).
LAUNCHER_DIR = ROOT / "build/host/launcher"
# The launcher stage's record of what it built (M11 D18 split), in order.
LAUNCHER_RECORD = ("kozane_vm_sha256", "seams", "commit", "tag_oid", "image")
RECORD_MAX = 4096


class Refused(Exception):
    pass


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked_release_bin(a) -> str:
    """tools/release, checked by its build info before any use: the shipped
    build (`SEAMS=0`) at RELEASE_BIN, or the test-seams build (`SEAMS=1`)
    `--release-bin` names. Returns the build's line."""
    global release_bin
    path, want = (a.release_bin, "SEAMS=1") if a.release_bin else (str(RELEASE_BIN), "SEAMS=0")
    try:
        r = subprocess.run([path, "--build-info"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"tools/release {path} --build-info: {e}")
    if r.returncode != 0 or r.stdout != want + "\n":
        got = r.stdout.strip() or f"no build info (exit {r.returncode})"
        raise Refused(f"tools/release {path} reports {got!r}, want {want}"
                      + (" (--release-bin is the test-seams build)" if a.release_bin else " (the shipped build)"))
    release_bin = path
    return want


def submitter_is_placeholder(path: pathlib.Path) -> bool:
    """Whether an OpenSSH ssh-ed25519 line holds the all-zero key; anything
    unparsable is left to tools/release to refuse by name."""
    parts = path.read_text().split()
    try:
        blob = base64.b64decode(parts[1], validate=True) if len(parts) >= 2 else b""
    except ValueError:
        return False
    return len(blob) >= 32 and blob[-32:] == bytes(32)


def tool(*args, capture=True) -> str:
    r = subprocess.run([release_bin, *args], cwd=ROOT, capture_output=capture, text=True)
    if r.returncode != 0:
        raise Refused((r.stderr or r.stdout or "").strip() or f"tools/release {args[0]} failed")
    return r.stdout


def git(*args) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def release_seq(root: pathlib.Path = ROOT) -> str:
    """crates/release-seq's RELEASE_SEQ, the one place the number is set
    (check-pins P30). `root` is another checkout's: tools/verify-tag records
    each verified tag's (ops automation plan C13)."""
    src = root / RELEASE_SEQ_SRC.relative_to(ROOT)
    found = re.findall(r"^pub const RELEASE_SEQ: u32 = (0|[1-9][0-9]*);$", src.read_text(), re.M)
    if len(found) != 1 or int(found[0]) > 0xFFFFFFFF:
        raise Refused(f"{RELEASE_SEQ_SRC.relative_to(ROOT)}: no single `pub const RELEASE_SEQ: u32 = <n>;`")
    return found[0]


def checked_launcher(path: pathlib.Path, want: str | None = None, keep: pathlib.Path | None = None) -> str:
    """The digest of the launcher at `path`, built without the test seams:
    its `--build-info` reports `SEAMS=0` and nothing else for SEAMS (M9 plan
    C4). With `want`, a digest other than `want` is refused before anything
    runs. The file is read once (not through a symlink), and the bytes
    hashed are the ones run, from a sealed memfd: a path swapped after the
    read changes neither. With `keep`, those bytes are written to the new
    file `keep` once they pass."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise Refused(f"{path}: {e}")
    with os.fdopen(fd, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    if want is not None and digest != want:
        raise Refused(f"kozane_vm_sha256: the shipped kozane-vm gives {digest}, the signed manifest says {want}")
    # Not close-on-exec: the child runs it as /proc/self/fd/<n>, and a
    # script launcher (the fixtures') is read by its interpreter from there.
    mfd = os.memfd_create("kozane-vm", os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(mfd), "wb") as m:
            m.write(data)
        os.fchmod(mfd, 0o500)
        fcntl.fcntl(mfd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        try:
            r = subprocess.run([f"/proc/self/fd/{mfd}", "--build-info"], pass_fds=(mfd,),
                               capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Refused(f"kozane-vm --build-info: {e}")
    finally:
        os.close(mfd)
    seams = [line for line in r.stdout.splitlines() if line.startswith("SEAMS=")]
    if r.returncode != 0 or seams != ["SEAMS=0"]:
        raise Refused(f"kozane-vm: built with test seams, or no build info ({seams or r.returncode})")
    if keep is not None:
        with os.fdopen(os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755), "wb") as f:
            f.write(data)
    return digest


def tree_commit() -> str:
    """HEAD, marked `-dirty` when a tracked file has changes: a dirty tree is
    never named by its HEAD alone (S4)."""
    return git("rev-parse", "HEAD") + ("-dirty" if git("status", "--porcelain", "--untracked-files=no") else "")


def launcher_record(a) -> None:
    """Where the launcher was built and no key is: its build info checked
    (it runs here), and the record `make` checks its copy against; with
    --dir, both in that new directory."""
    out, keep = pathlib.Path(a.out or pathlib.Path(a.dir) / "launcher.record"), None
    if a.dir:
        try:
            os.mkdir(a.dir, 0o755)
        except FileExistsError:
            raise Refused(f"{a.dir} already exists")
        keep = pathlib.Path(a.dir) / "kozane-vm"
    elif os.path.lexists(out):
        raise Refused(f"{out} already exists")
    try:
        digest = checked_launcher(pathlib.Path(a.kozane_vm), keep=keep)
    except Refused:
        if a.dir:
            shutil.rmtree(a.dir)
        raise
    record = {"kozane_vm_sha256": digest, "seams": "0", "commit": tree_commit(),
              "tag_oid": os.environ.get("KOZANE_TAG_OID", ""), "image": os.environ.get("KOZANE_IMAGE", "")}
    out.write_text("".join(f"{k}={record[k]}\n" for k in LAUNCHER_RECORD))
    print(f"release: wrote {out}")


def walked(path: str, held: dict) -> str:
    """`path` as /proc/self/fd/<n>/<name>, <n> its directory opened from /
    one component at a time without following a link: safecopy refuses a
    link only in the last component, and the launcher's directories are
    written by its build (S11-5). `held` maps each descriptor's prefix to
    the directory it names; the caller closes them."""
    parent, name = os.path.split(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in pathlib.Path(parent).parts[1:]:
            fd, up = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd), fd
            os.close(up)
    except OSError as e:
        os.close(fd)
        raise safecopy.CopyError(f"{parent}: {e.strerror} (a link at any level of the path is refused; without "
                                 f"--kozane-vm and --launcher-record, `make launcher-record` makes {LAUNCHER_DIR})")
    held[f"/proc/self/fd/{fd}"] = parent
    return f"/proc/self/fd/{fd}/{name}"


def taken_launcher(a, staging: pathlib.Path, commit: str) -> str:
    """The launcher the release ships, copied into `staging` once and never
    run, and its digest; the launcher stage's record must agree with the
    copy, with `seams=0`, with `commit` and with this environment's
    KOZANE_TAG_OID and KOZANE_IMAGE (M11 D18 split)."""
    record, held = staging / ".launcher-record", {}
    try:
        safecopy.copy_in(walked(a.launcher_record, held), record, RECORD_MAX, depth=0)
        safecopy.copy_in(walked(a.kozane_vm, held), staging / "kozane-vm", safecopy.LIMIT, depth=0)
    except safecopy.CopyError as e:
        shown = str(e)
        for prefix, parent in held.items():
            shown = shown.replace(prefix + "/", parent + "/")
        raise Refused(f"the launcher stage's output: {shown}")
    finally:
        for prefix in held:
            os.close(int(prefix.rsplit("/", 1)[1]))
    lines = record.read_text(errors="replace").splitlines()
    record.unlink()
    got = dict(line.split("=", 1) for line in lines if "=" in line)
    if [line.split("=", 1)[0] for line in lines] != list(LAUNCHER_RECORD):
        raise Refused(f"{a.launcher_record} is not the launcher stage's record ({', '.join(LAUNCHER_RECORD)})")
    digest = sha256(staging / "kozane-vm")
    want = {"kozane_vm_sha256": digest, "seams": "0", "commit": commit,
            "tag_oid": os.environ.get("KOZANE_TAG_OID", ""), "image": os.environ.get("KOZANE_IMAGE", "")}
    differ = [f"{k} {got[k]!r}, not {want[k]!r}" for k in LAUNCHER_RECORD if got[k] != want[k]]
    if differ:
        raise Refused(f"the launcher stage's record differs from this release: {'; '.join(differ)}")
    (staging / "kozane-vm").chmod(0o755)
    return digest


# Kani's version as the dev image's recipe pins it: make runs beside the
# keys, so it reads the version and never runs cargo-kani (whose last word
# was CBMC's version, not Kani's). dev_image fixes the recipe.
KANI_PIN = re.compile(r"ARG KANI_VERSION=([0-9]+\.[0-9]+\.[0-9]+)\n")


def versions() -> dict:
    verus = (pathlib.Path("/opt/verus/SOURCE").read_text().strip() if pathlib.Path("/opt/verus/SOURCE").exists()
             else "absent")
    pins = KANI_PIN.findall((ROOT / "docker/Dockerfile").read_text())
    if len(pins) != 1:
        raise Refused(f"docker/Dockerfile pins Kani {len(pins)} times, not once (ARG KANI_VERSION=x.y.z)")
    return {"verus": verus, "kani": pins[0]}


def make(a) -> None:
    pkg, out = pathlib.Path(a.pkg), pathlib.Path(a.out)
    if out.exists():
        raise Refused(f"{out} already exists")
    commit = tree_commit()
    if commit.endswith("-dirty") and not a.allow_dirty:
        raise Refused("the tree has uncommitted changes; a release must name the commit it was built from")
    # Built in a staging directory beside OUT and renamed into place only
    # once signed and complete (F1): a failure leaves no OUT to block the
    # retry, and no reader ever sees a half-written release. The commit
    # point is the rename, after the signature is written. The launcher is
    # taken in first: nothing reads the keys until its record agrees.
    staging = pathlib.Path(tempfile.mkdtemp(prefix=f".{out.name}.release-", dir=out.parent))
    try:
        launcher = taken_launcher(a, staging, commit)
        seams = checked_release_bin(a)
        submitter = pathlib.Path(a.keys) / SUBMITTER_FILE
        if submitter_is_placeholder(submitter):
            raise Refused(f"{submitter} is all zero (the placeholder): no release proof could verify under it")
        image, desc, firmware = pkg / "published.img", pkg / "boot.desc", pkg / "u-boot.bin"
        try:
            pcrs = [p.hex() for p in measure.expected_pcrs(desc.read_bytes(), image.read_bytes())]
        except measure.DescriptorError as e:
            raise Refused(str(e))
        if (pkg / "pcrs").read_text().split() != pcrs:
            raise Refused("the package's pcrs differ from tools/measure.py's")
        placeholder = measure.check_placeholder(image.read_bytes(), desc.read_bytes()) \
            + measure.check_not_fault_inject(image.read_bytes())
        if placeholder:
            raise Refused("; ".join(placeholder))
        tool("check-image", "--image", str(image), "--submitter", str(submitter))
        fields = {
            "version": a.version,
            # A dirty tree is never named by its HEAD alone (S4); verify
            # refuses it unless asked to accept it.
            "commit": commit,
            # The dev image is identified by its pinned recipe: its digest is
            # not visible from inside the container.
            "dev_image": "dockerfile-sha256:" + sha256(ROOT / "docker/Dockerfile"),
            "loader_img_sha256": sha256(image),
            "boot_desc_sha256": sha256(desc),
            "firmware_sha256": sha256(firmware),
            "pcrs": ",".join(pcrs),
            "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
            "release_seq": release_seq(),
            "seams": seams.removeprefix("SEAMS="),
            **versions(),
            "kozane_vm_sha256": launcher,
        }
        manifest = tool("render", *(f"{k}={v}" for k, v in fields.items()))
        (staging / "manifest").write_text(manifest)
        tool("sign", "--keys", a.keys, "--manifest", str(staging / "manifest"), "--out", str(staging / "manifest.sig"))
        shutil.copyfile(image, staging / "published.img")
        shutil.copyfile(desc, staging / "boot.desc")
        shutil.copyfile(firmware, staging / "u-boot.bin")
        staging.chmod(0o755)
        os.rename(staging, out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    print(f"release: wrote {out}")


def sigsum_verify(message: str, proof: pathlib.Path, submitter: pathlib.Path, policy: pathlib.Path, seams: bool) -> bool:
    """sigsum-go's verdict (M10 plan D8): True accepted, False refused as a
    proof; a missing tool, another version or a usage error is a refusal of
    the attach, never a pass. The fixtures' stand-in replaces the tool
    only with a test-seams tools/release."""
    tool_path = os.environ.get("KOZANE_SIGSUM_VERIFY", SIGSUM_VERIFY) if seams else SIGSUM_VERIFY
    source = os.environ.get("KOZANE_SIGSUM_SOURCE", SIGSUM_SOURCE) if seams else SIGSUM_SOURCE
    try:
        version = pathlib.Path(source).read_text().rstrip()
    except OSError as e:
        raise Refused(f"sigsum-go's version record {source}: {e}")
    if version != "v1.0.0":
        raise Refused(f"sigsum-go is {version!r} ({source}), not v1.0.0")
    try:
        r = subprocess.run([tool_path, "--raw-hash", "-k", str(submitter), "-p", str(policy), str(proof)],
                           input=message + "\n", capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"sigsum-verify {tool_path}: {e}")
    if r.returncode == 0:
        return True
    if r.returncode == 1 and r.stderr.startswith(("Sigsum proof failed to verify:", "Invalid proof:")):
        return False
    raise Refused(f"sigsum-verify did not examine the proof (exit {r.returncode}): {r.stderr.strip()}")


def attach_proof(a) -> None:
    seams = checked_release_bin(a)
    rel = pathlib.Path(a.release)
    target = rel / "manifest.sigsum-proof"
    if os.path.lexists(target):
        raise Refused(f"{target} already exists")
    staged = rel / f".manifest.sigsum-proof.{os.getpid()}"
    try:
        tool("check-proof", "--pub", a.pub, "--release", str(rel), "--proof", a.proof, "--out", str(staged))
        message = hashlib.sha256(b"kozane-release-v1\0" + (rel / "manifest").read_bytes()
                                 + (rel / "manifest.sig").read_bytes()).hexdigest()
        if not sigsum_verify(message, staged, pathlib.Path(a.pub) / SUBMITTER_FILE, POLICIES[seams], seams == "SEAMS=1"):
            raise Refused("sigsum-verify refuses a proof tools/release accepts: the verifiers disagree")
        # A link fails if the name exists: an attach never replaces a proof.
        os.link(staged, target)
    finally:
        if os.path.lexists(staged):
            os.unlink(staged)
    print(f"release: attached {target}")


def verify(a) -> None:
    if a.release_seq is not None and not re.fullmatch(r"0|[1-9][0-9]{0,8}", a.release_seq):
        raise Refused(f"--release-seq {a.release_seq!r} is not a release number (1-9 decimal digits)")
    checked_release_bin(a)
    rel = pathlib.Path(a.release)
    printed = tool("verify", "--pub", a.pub, "--release", str(rel))
    fields = dict(line.split("=", 1) for line in printed.splitlines() if "=" in line)
    image, desc, firmware = rel / "published.img", rel / "boot.desc", rel / "u-boot.bin"
    if fields.get("commit", "").endswith("-dirty") and not a.allow_dirty:
        raise Refused(f"the release was built from a dirty tree ({fields['commit']})")
    placeholder = measure.check_placeholder(image.read_bytes(), desc.read_bytes()) \
        + measure.check_not_fault_inject(image.read_bytes())
    if placeholder:
        raise Refused("; ".join(placeholder))
    try:
        pcrs = measure.expected_pcrs(desc.read_bytes(), image.read_bytes())
    except measure.DescriptorError as e:
        raise Refused(str(e))
    # The image and descriptor digests are verify_release's.
    want = {
        "firmware_sha256": sha256(firmware),
        "pcrs": ",".join(p.hex() for p in pcrs),
    }
    for key, value in want.items():
        if fields.get(key) != value:
            raise Refused(f"{key}: the shipped files give {value}, the signed manifest says {fields.get(key)}")
    if a.release_seq is None:
        seq = release_seq()
        if fields.get("release_seq") != seq:
            raise Refused(f"release_seq: crates/release-seq says {seq}, the signed manifest says {fields.get('release_seq')}")
    elif fields.get("release_seq") != a.release_seq:
        raise Refused(f"release_seq: --release-seq says {a.release_seq}, the signed manifest says "
                      f"{fields.get('release_seq')}")
    # Hash first: only the signed launcher is run for its build info.
    checked_launcher(rel / "kozane-vm", want=fields.get("kozane_vm_sha256", ""))
    if a.envelope:
        if not MKSECRETS_BIN.is_file():
            raise Refused(f"{MKSECRETS_BIN} is missing; run make mksecrets-tool")
        r = subprocess.run([str(MKSECRETS_BIN), "check-envelope",
                            "--kind", a.kind, "--envelope", a.envelope, "--pcrs", fields["pcrs"]],
                           cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            raise Refused(r.stderr.strip() or "mksecrets check-envelope failed")
    print("release: verified" + (" (envelope sealed to its PCRs 0-8)" if a.envelope else ""))


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--keys", required=True)
    m.add_argument("--pkg", required=True)
    m.add_argument("--out", required=True)
    m.add_argument("--version", default="m5-dev")
    # Both given (keyhost-docker, tests), or neither (`make release`: both
    # from LAUNCHER_DIR); never a record paired with the build's own
    # launcher, reached through directories that build wrote.
    m.add_argument("--kozane-vm")
    m.add_argument("--launcher-record")
    m.add_argument("--allow-dirty", action="store_true")
    m.add_argument("--release-bin")
    lr = sub.add_parser("launcher-record")
    lr.add_argument("--kozane-vm", default=str(KOZANE_VM_BIN))
    where = lr.add_mutually_exclusive_group(required=True)
    where.add_argument("--out")
    where.add_argument("--dir")
    ap_attach = sub.add_parser("attach-proof")
    ap_attach.add_argument("--pub", required=True)
    ap_attach.add_argument("--release", required=True)
    ap_attach.add_argument("--proof", required=True)
    ap_attach.add_argument("--release-bin")
    v = sub.add_parser("verify")
    v.add_argument("--pub", required=True)
    v.add_argument("--release", required=True)
    v.add_argument("--envelope")
    v.add_argument("--kind", choices=("key", "pq", "tls", "audit"))
    v.add_argument("--allow-dirty", action="store_true")
    # An older release (release 2 put by keyhost-ops release --existing)
    # checked against its own number instead of this tree's.
    v.add_argument("--release-seq")
    v.add_argument("--release-bin")
    a = ap.parse_args()
    if a.cmd == "verify" and bool(a.envelope) != bool(a.kind):
        ap.error("--envelope and --kind go together")
    # The release binary and git run in the checkout (cwd=ROOT): a path
    # given relative to the caller's directory would name another file
    # there (the owner's first `keyhost log-release --release release/...`).
    if a.cmd == "make" and bool(a.kozane_vm) != bool(a.launcher_record):
        ap.error("--kozane-vm and --launcher-record go together")
    if a.cmd == "make" and not a.launcher_record:
        a.kozane_vm = str(LAUNCHER_DIR / "kozane-vm")
        a.launcher_record = str(LAUNCHER_DIR / "launcher.record")
    for name in ("keys", "pkg", "out", "pub", "release", "proof", "envelope", "kozane_vm", "launcher_record",
                 "dir", "release_bin"):
        if getattr(a, name, None):
            setattr(a, name, os.path.abspath(getattr(a, name)))
    try:
        {"make": make, "launcher-record": launcher_record, "attach-proof": attach_proof, "verify": verify}[a.cmd](a)
    except (Refused, measure.DescriptorError, OSError) as e:
        print(f"release: refused: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
