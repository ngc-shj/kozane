"""tools/rebuild (M11 plan D14-D16, C6) under its test seams: a throwaway
git repository as X (--x), a `docker` on --docker that records each call,
answers `docker inspect` in docker's own JSON shape and, for the build
container, writes the outputs a build of the release would; the release is
a real one made and logged with test keys (`release` render/sign, a
sigsum-testlog proof, the test-seams verifier as --release-bin).

Cases: release 2's shape (tools/package differs from X) attests a match
with CT pass, signed, and `rebuild verify` accepts it; a seeded CT failure
is attested as ct=fail and is not a counted match (T84); a missing or
unknown CT status refuses (T100); a tampered reference manifest signed with
the test key attests a mismatch, and so does a release shipping another
kozane-vm than its commit builds; one mismatch per compared field, the field
names taken from the manifest's keys; a field absent on both sides is not
equal; an unclassified field refuses; a dirty X (a modified file, an
untracked file) and a Dockerfile mismatch are refused; a commit reachable
from neither X nor a listed tag refuses, an ancestor of a listed tag is
accepted (F53, T60); each member of the identity set differing refuses
(F85); each container's `docker inspect` against its own allowed set, the
allowed shapes accepted (S69, S43, S50), and a read-write source refused
before anything starts; the seams refused with the shipped build; init;
verify's refusals; verify --authentic exits 3 for an authentic mismatch or
ct=fail of the manifest, 1 for anything not authentic or not that
manifest's; `--descriptor-only` gives package's descriptor with no secrets
present (F44); what the build container wrote is read only as data
(a link, a FIFO or a file past the bound is absent, review 1 S6); docker,
git or openssl failing, or a container exiting non-zero, is a refusal that
names it and leaves no attestation, container or volume; each input guard
(the manifest's commit, --inputs, --work, --keys, X's toolchain files, the
release's Makefile) refuses before a container starts (review 1 T6).

Usage: python3 -B tests/tools/test_rebuild.py   (after `make release-tool release-seams`)
Prints "REBUILD-CASES <n>" and exits non-zero on any mismatch; a group of
cases that raises is one FAIL line naming it, and the count line is then
withheld.
"""

import contextlib
import copy
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/rebuild"
SEAMS_BIN = ROOT / "build/release-seams/target/release/release"
TESTLOG = [sys.executable, "-B", str(ROOT / "tools/sigsum-testlog")]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import measure  # noqa: E402
import rebuild_attestation  # noqa: E402
import test_package as tp  # noqa: E402  (its package module, fake microkit geometry and envelopes)

loader = importlib.machinery.SourceFileLoader("rebuild", str(TOOL))
spec = importlib.util.spec_from_loader("rebuild", loader)
rb = importlib.util.module_from_spec(spec)
loader.exec_module(rb)

IMAGE = "sha256:" + "5e" * 32
FIRMWARE = b"u-boot stand-in " * 64
SLOT = measure.BUNDLE_MAX
RANGES = [(0x1000, 0x400), (0x2000, 0x800), (0x3000, 0x400), (0x3800, 0x400), (0x4000, SLOT), (0x4000 + SLOT, SLOT)]
GIT_ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
# X's files the fixture repository carries: the identity set and X's tools,
# copied from this tree, and what rebuilt_fields reads from the source.
X_FILES = ("tools/measure.py", "docker/Dockerfile", ".cargo/config.toml", "rust-toolchain.toml", "tools/package",
           "tools/ct_record.py", "tools/waivers.py", "Cargo.lock", "crates/release-seq/src/lib.rs",
           "host/rust-toolchain.toml")
LAUNCHER = b"#!/bin/sh\necho SEAMS=0\n"
IDENTITY_FILES = {"tools/measure.py": "tools/measure.py", "crates/limits": "crates/limits/src/lib.rs",
                  "docker/Dockerfile": "docker/Dockerfile", ".cargo/config.toml": ".cargo/config.toml",
                  "rust-toolchain.toml": "rust-toolchain.toml"}

# docker, as tools/rebuild drives it. Every call is logged; containers and
# volumes live in the state directory. `start` of the build container
# writes FAKE_BUILD's loader.img, u-boot.bin and boot.desc where the
# release's build puts them and FAKE_CT as make ct's status ("none": no
# status file). FAKE_DOCKER_VARIANT: <role>-rw-source (the source mount
# shows read-write), volume-exists; link-loader, link-desc and link-ct (the
# build leaves a link to the true bytes outside its output directory in
# place of loader.img, of the desc directory, of ct.status);
# volume-create-fails, create-fails and inspect-fails (docker itself exits
# 1, as its daemon's refusal does); <role>-exit-1 (the container ran and
# exited 1: the build's with every output written first).
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, pathlib, shutil, sys
state = pathlib.Path(os.environ["FAKE_DOCKER_STATE"])
variant = os.environ.get("FAKE_DOCKER_VARIANT", "")
args = sys.argv[1:]
with open(state / "log", "a") as f:
    f.write(json.dumps(args) + "\n")
box = lambda name: state / "containers" / f"{name}.json"
if args[:2] == ["image", "inspect"]:
    if args[-1] != os.environ["FAKE_DOCKER_IMAGE"]:
        sys.exit("Error response from daemon: No such image: " + args[-1])
    print(args[-1])
    sys.exit(0)
if args[:2] == ["volume", "inspect"]:
    sys.exit(0 if variant == "volume-exists" or (state / "volumes" / args[2]).exists() else 1)
if args[:2] == ["volume", "create"]:
    if variant == "volume-create-fails":
        sys.exit("Error response from daemon: SYNTHETIC: no space left on device")
    (state / "volumes" / args[2]).touch()
    print(args[2])
    sys.exit(0)
if args[:2] == ["volume", "rm"]:
    (state / "volumes" / args[-1]).unlink(missing_ok=True)
    sys.exit(0)
if args[0] == "create":
    if variant == "create-fails":
        sys.exit("Error response from daemon: SYNTHETIC: no space left on device")
    i, name, net, wd, mounts, env, cap_drop, security = 1, None, None, None, [], [], None, None
    while args[i].startswith("-"):
        flag, val = args[i], args[i + 1]
        i += 2
        if flag == "--name":
            name = val
        elif flag == "--network":
            net = val
        elif flag == "-w":
            wd = val
        elif flag == "-e":
            env.append(val)
        elif flag == "--cap-drop":
            cap_drop = (cap_drop or []) + [val]
        elif flag == "--security-opt":
            security = (security or []) + [val]
        elif flag == "--mount":
            parts = val.split(",")
            spec = dict(p.split("=", 1) for p in parts if "=" in p)
            m = {"Type": spec["type"], "Source": spec["src"], "Destination": spec["dst"], "Mode": "",
                 "RW": "readonly" not in parts, "Propagation": "rprivate"}
            if spec["type"] == "volume":
                m.update(Name=spec["src"], Source=f"/var/lib/docker/volumes/{spec['src']}/_data", Driver="local",
                         Mode="z", Propagation="")
            mounts.append(m)
        else:
            sys.exit(f"fake docker: unknown create flag {flag}")
    role = "fetch" if "-fetch-" in name else "build"
    if variant == f"{role}-rw-source":
        for m in mounts:
            if m["Destination"] == "/work":
                m["RW"] = True
    obj = {"Id": "c0ffee" + name, "Name": "/" + name, "Image": args[i], "Mounts": mounts,
           "Config": {"Image": args[i], "Env": env + ["PATH=/usr/local/bin:/usr/bin:/bin"], "WorkingDir": wd,
                      "Cmd": args[i + 1:]},
           "HostConfig": {"NetworkMode": net, "Binds": None, "Privileged": False, "CapAdd": None, "Devices": [],
                          "VolumesFrom": None, "CapDrop": cap_drop, "SecurityOpt": security,
                          "PidMode": "", "IpcMode": "private", "UTSMode": "", "UsernsMode": ""},
           "State": {"Status": "created", "ExitCode": 0}}
    box(name).write_text(json.dumps(obj))
    (state / "inspected" / f"{role}.json").write_text(json.dumps(obj))
    print(obj["Id"])
    sys.exit(0)
if args[0] == "inspect":
    if variant == "inspect-fails" and args[1] != "--format":
        sys.exit("Error response from daemon: SYNTHETIC: the daemon is gone")
    obj = json.loads(box(args[-1]).read_text())
    print(obj["State"]["ExitCode"] if args[1] == "--format" else json.dumps([obj]))
    sys.exit(0)
if args[0] == "start":
    obj = json.loads(box(args[-1]).read_text())
    role = "fetch" if "-fetch-" in args[-1] else "build"
    with open(state / "started", "a") as f:
        f.write(role + "\n")
    if role == "build":
        out = pathlib.Path(next(m["Source"] for m in obj["Mounts"] if m["Destination"] == "/work/build"))
        art = pathlib.Path(os.environ["FAKE_BUILD"])
        (state / "build-saw").write_text(" ".join(sorted(p.name for p in (out / "inputs").iterdir())))
        if variant == "link-loader":
            os.symlink(art / "loader.img", out / "loader.img")
        else:
            shutil.copyfile(art / "loader.img", out / "loader.img")
        (out / "u-boot-shipped").mkdir()
        shutil.copyfile(art / "u-boot.bin", out / "u-boot-shipped/u-boot.bin")
        if variant == "link-desc":
            (state / "desc").mkdir()
            shutil.copyfile(art / "boot.desc", state / "desc/boot.desc")
            os.symlink(state / "desc", out / "desc")
        else:
            (out / "desc").mkdir()
            shutil.copyfile(art / "boot.desc", out / "desc/boot.desc")
        (out / "host/target/release").mkdir(parents=True)
        shutil.copyfile(art / "kozane-vm", out / "host/target/release/kozane-vm")
        ct = os.environ.get("FAKE_CT", "0")
        if variant == "link-ct":
            (state / "ct.status").write_text("0\n")
            os.symlink(state / "ct.status", out / "ct.status")
        elif ct != "none":
            (out / "ct.status").write_text(ct + "\n")
    code = 1 if variant == f"{role}-exit-1" else 0
    obj["State"] = {"Status": "exited", "ExitCode": code}
    box(args[-1]).write_text(json.dumps(obj))
    sys.exit(code)
if args[0] == "rm":
    box(args[-1]).unlink(missing_ok=True)
    sys.exit(0)
sys.exit("fake docker: unexpected " + " ".join(args))
'''


# openssl on a run's PATH: the real one, but for the step FAKE_OPENSSL names.
FAKE_OPENSSL = """#!/bin/sh
case "$FAKE_OPENSSL:$1" in
sign-fails:pkeyutl) echo "SYNTHETIC: the key cannot sign" >&2; exit 1;;
short-signature:pkeyutl) while [ $# -gt 1 ]; do [ "$1" = -out ] && printf short > "$2"; shift; done; exit 0;;
no-public-key:pkey) printf SYNTHETIC; exit 0;;
esac
exec {openssl} "$@"
"""
# git on a path: a whole archive on its output, then a failure.
FAKE_GIT = """#!/bin/sh
{cat} {tar}
echo "fatal: SYNTHETIC: the pack is corrupt" >&2
exit 3
"""


def run(*cmd, env=None, cwd=None) -> tuple:
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, env=env, cwd=cwd)
    return r.returncode, r.stdout + r.stderr


def must(*cmd, env=None, cwd=None) -> str:
    rc, text = run(*cmd, env=env, cwd=cwd)
    if rc:
        raise SystemExit(f"fixture step {cmd[:3]} failed: {text}")
    return text


def testlog(*args) -> bytes:
    r = subprocess.run([*TESTLOG, *args], capture_output=True)
    if r.returncode:
        raise SystemExit(f"sigsum-testlog {args[0]} failed: {r.stderr.decode()}")
    return r.stdout


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Fixture:
    """X's repository, the release keys, the rebuilder's keys, the build's
    true outputs and the fake docker."""

    def __init__(self, d: pathlib.Path):
        self.d = d
        self.keys = d / "release-keys"
        must(SEAMS_BIN, "keygen", "--dir", self.keys, "--forbid", ROOT)
        (self.keys / "sigsum-submitter.pub").write_bytes(testlog("submitter", "--ssh"))
        self.rbkeys = d / "rebuilder-keys"
        self.init_text = must(sys.executable, "-B", TOOL, "init", self.rbkeys, "--domain", "example.org")
        self.truth = d / "truth"
        self.truth.mkdir()
        image = bytearray(bytes(range(1, 256)) * 65)[:0x4000] + bytes(2 * SLOT) + bytes(range(1, 256))
        blob = bytes.fromhex(must(SEAMS_BIN, "trust-blob", "--submitter", self.keys / "sigsum-submitter.pub").strip())
        image[0x200:0x200 + len(blob)] = blob
        for at, length in RANGES:
            image[at:at + length] = bytes(length)
        self.image = bytes(image)
        (self.truth / "loader.img").write_bytes(self.image)
        (self.truth / "boot.desc").write_bytes(measure.pack(len(self.image), RANGES))
        (self.truth / "u-boot.bin").write_bytes(FIRMWARE)
        (self.truth / "kozane-vm").write_bytes(LAUNCHER)
        self.inputs = d / "inputs"
        self.inputs.mkdir()
        (self.inputs / "image.toml").write_text('[gateway]\ntls_cert = "tls.der"\n')
        (self.inputs / "tls.der").write_bytes(b"\x30\x00")
        self.bin = d / "bin"
        self.bin.mkdir()
        self.docker = self.bin / "docker"
        self.docker.write_text(FAKE_DOCKER)
        self.docker.chmod(0o755)
        (self.bin / "openssl").write_text(FAKE_OPENSSL.format(openssl=shutil.which("openssl")))
        (self.bin / "openssl").chmod(0o755)
        self.x = d / "x"
        self.make_x()
        self.runs = 0

    def git(self, *args) -> str:
        return must("git", "-C", self.x, "-c", "init.defaultBranch=main", *args, env=GIT_ENV).strip()

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def make_x(self):
        """main: base (the release's commit R) then X (tools/package
        changed, the tag list). side: R, S1, S2 tagged v0.side (annotated,
        listed). loose: R, U (unlisted). id-<member>: R, one identity member
        changed."""
        x = self.x
        x.mkdir()
        self.git("init", "-q")
        for f in X_FILES:
            (x / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / f, x / f)
        shutil.copytree(ROOT / "crates/limits", x / "crates/limits", ignore=shutil.ignore_patterns("target"))
        (x / "Makefile").write_text("MICROKIT_BOARD := kozane_virt_aarch64_el1\n")
        (x / "docs").mkdir()
        (x / rb.TAG_LIST).write_text("")
        self.base = self.commit("base")
        self.git("checkout", "-q", "-b", "side")
        (x / "side.txt").write_text("1\n")
        self.s1 = self.commit("s1")
        (x / "side.txt").write_text("2\n")
        self.commit("s2")
        self.git("tag", "-a", "-m", "side", "v0.side")
        side_tag = self.git("rev-parse", "v0.side")
        self.git("checkout", "-q", "-b", "loose", self.base)
        (x / "loose.txt").write_text("1\n")
        self.loose = self.commit("loose")
        self.identity = {}
        for member, path in IDENTITY_FILES.items():
            self.git("checkout", "-q", "-b", "id-" + member.replace("/", "-").lstrip("."), self.base)
            with open(x / path, "a") as f:
                f.write("\n# changed\n")
            self.identity[member] = self.commit("id " + member)
        self.git("checkout", "-q", "main")
        with open(x / "tools/package", "a") as f:
            f.write("# X's tools/package differs from the release's (release 2's shape)\n")
        (x / rb.TAG_LIST).write_text(f"{'1' * 40} v0.absent\n{side_tag} v0.side\n")
        self.head = self.commit("x")

    def release(self, name: str, commit: str, image: bytes = None, launcher: bytes = LAUNCHER, named: str = None,
                **override) -> pathlib.Path:
        """A release of `commit` made and logged with the test keys: its
        manifest's fields are what a build of `commit` gives, unless
        overridden; `named`, the commit its manifest names instead."""
        rel = self.d / f"rel-{name}"
        rel.mkdir()
        image = image or self.image
        desc = (self.truth / "boot.desc").read_bytes()
        (rel / "published.img").write_bytes(image)
        (rel / "boot.desc").write_bytes(desc)
        (rel / "u-boot.bin").write_bytes(FIRMWARE)
        (rel / "kozane-vm").write_bytes(launcher)
        seq = rb.RELEASE_SEQ.findall(self.git("show", f"{commit}:crates/release-seq/src/lib.rs") + "\n")[0]
        fields = {
            "boot_desc_sha256": sha(desc),
            "cargo_lock_sha256": sha((ROOT / "Cargo.lock").read_bytes()),
            "commit": named or commit,
            "dev_image": "dockerfile-sha256:" + sha((self.x / "docker/Dockerfile").read_bytes()),
            "firmware_sha256": sha(FIRMWARE),
            "kani": "0.68.0",
            "kozane_vm_sha256": sha((rel / "kozane-vm").read_bytes()),
            "loader_img_sha256": sha(image),
            "pcrs": ",".join(p.hex() for p in measure.expected_pcrs(desc, image)),
            "release_seq": seq,
            "seams": "1",
            "verus": "test",
            "version": "m11-test",
        } | override
        (rel / "manifest").write_text(must(SEAMS_BIN, "render", *(f"{k}={v}" for k, v in fields.items())))
        must(SEAMS_BIN, "sign", "--keys", self.keys, "--manifest", rel / "manifest", "--out", rel / "manifest.sig")
        message = sha(b"kozane-release-v1\0" + (rel / "manifest").read_bytes() + (rel / "manifest.sig").read_bytes())
        (self.d / f"{name}.proof").write_bytes(testlog("proof", "--message", message, "--cosigners", "0,1,2",
                                                       "--submitter", "0"))
        must(SEAMS_BIN, "check-proof", "--pub", self.keys, "--release", rel, "--proof", self.d / f"{name}.proof",
             "--out", rel / "manifest.sigsum-proof")
        return rel

    def rebuild(self, rel: pathlib.Path, *extra, variant="", ct="0", seams=True, image=IMAGE, inputs=None, work=None,
                keys=None, x=None, openssl="") -> dict:
        """One `rebuild` run in a fresh work directory and docker state;
        `openssl` names what the openssl on its PATH does wrong."""
        self.runs += 1
        state = self.d / f"docker-{self.runs}"
        for sub in ("containers", "volumes", "inspected"):
            (state / sub).mkdir(parents=True)
        work = work or self.d / f"work-{self.runs}"
        env = dict(os.environ, FAKE_DOCKER_STATE=str(state), FAKE_DOCKER_IMAGE=IMAGE, FAKE_DOCKER_VARIANT=variant,
                   FAKE_BUILD=str(self.truth), FAKE_CT=ct, FAKE_OPENSSL=openssl,
                   PATH=f"{self.bin}{os.pathsep}{os.environ['PATH']}")
        argv = [sys.executable, "-B", TOOL, "--release", rel, "--release-pub", self.keys, "--inputs",
                inputs or self.inputs, "--image", image, "--keys", keys or self.rbkeys, "--work", work, "--x",
                x or self.x, "--docker", self.docker]
        if seams:
            argv += ["--release-bin", SEAMS_BIN]
        rc, text = run(*argv, *extra, env=env)
        att = work / "attestation"
        started = (state / "started").read_text().split() if (state / "started").exists() else []
        log = [json.loads(line) for line in (state / "log").read_text().splitlines()] if (state / "log").exists() \
            else []
        return {"rc": rc, "text": text, "work": work, "state": state, "started": started, "log": log,
                "attestation": att.read_bytes() if att.exists() else None,
                "fields": rebuild_attestation.parse(att.read_bytes()) if att.exists() else None,
                "left": sorted(p.name for sub in ("containers", "volumes") for p in (state / sub).iterdir())}

    def verify(self, work: pathlib.Path, *extra) -> tuple:
        return run(sys.executable, "-B", TOOL, "verify", "--attestation", work / "attestation", "--sig",
                   work / "attestation.sig", "--pub", self.rbkeys / "rebuilder.pub", "--release-bin", SEAMS_BIN, *extra)


def refused(r: dict, needle: str) -> bool:
    """Refused with `needle`, before any container started and with no
    attestation."""
    return r["rc"] == 1 and needle in r["text"] and r["attestation"] is None and r["started"] == []


def attests(r: dict, rel: pathlib.Path, commit: str, result: str, ct: str) -> bool:
    f = r["fields"] or {}
    return (r["rc"] == 0 and f.get("result") == result and f.get("ct") == ct and f.get("commit") == commit
            and f.get("image") == IMAGE and f.get("manifest_sha256") == sha((rel / "manifest").read_bytes()))


def resign(fx: Fixture, d: pathlib.Path, data: bytes) -> pathlib.Path:
    """`data` as an attestation signed with the rebuilder's key."""
    d.mkdir()
    (d / "attestation").write_bytes(data)
    must("openssl", "pkeyutl", "-sign", "-inkey", fx.rbkeys / "rebuilder.pem", "-rawin", "-in", d / "attestation",
         "-out", d / "attestation.sig")
    return d


def read_data_cases(d: pathlib.Path) -> list:
    """rebuild's one reader of what the build container wrote."""
    out = []
    (d / "sub").mkdir(parents=True)
    (d / "sub/at").write_bytes(b"x" * 8)
    (d / "sub/over").write_bytes(b"x" * 9)
    os.mkfifo(d / "sub/fifo")
    (d / "sub/dir").mkdir()
    out.append(("output allow: a regular file of exactly the bound is read", rb.read_data(d, "sub/at", 8) == b"x" * 8,
                ""))
    for name, rel in (("one byte past the bound", "sub/over"), ("a FIFO", "sub/fifo"), ("a directory", "sub/dir"),
                      ("a missing file", "sub/none"), ("a file under a missing directory", "none/at")):
        try:
            got = rb.read_data(d, rel, 8)
        except OSError as e:
            got = f"raised {e}"
        out.append((f"output deny: {name} is absent", got is None, repr(got)[:200]))
    return out


def rebuild_cases(fx: Fixture) -> list:
    out = []
    rel = fx.release("r", fx.base)
    package_differs = not subprocess.run(["git", "-C", fx.x, "diff", "--quiet", fx.base, fx.head, "--", "tools/package"],
                                         env=GIT_ENV).returncode == 0
    r = fx.rebuild(rel)
    out.append(("allow: release 2's shape (only tools/package differs from X) attests a match with CT pass",
                package_differs and attests(r, rel, fx.base, "match", "pass"), r["text"]))
    out.append(("allow: the fetch and then the build container ran, each created and inspected before it started; "
                "neither container nor the fresh volume is left",
                r["started"] == ["fetch", "build"] and r["left"] == []
                and [a[0] for a in r["log"] if a[0] in ("create", "inspect", "start")]
                == ["create", "inspect", "start", "inspect", "create", "inspect", "start", "inspect"],
                json.dumps(r["log"])[:2000]))
    out.append(("allow: the build saw --inputs (image.toml and the file it names)",
                (r["state"] / "build-saw").exists() and (r["state"] / "build-saw").read_text() == "image.toml tls.der",
                r["text"]))
    fetch, build = (" ".join(json.loads((r["state"] / "inspected" / f"{role}.json").read_text())["Config"]["Cmd"])
                    for role in ("fetch", "build"))
    host_channel = rb.toolchain(rb.Git(fx.x), "host/rust-toolchain.toml")
    out.append(("allow: the fetch covers the workspace, ct-harness and host manifests and the build-std targets (F82); "
                "the build runs make image, make host-launcher under X's host channel and make ct, records ct's "
                "status, and X's package --descriptor-only (F71)",
                all(s in fetch for s in ("--manifest-path /work/Cargo.toml \\\n    --target aarch64-sel4-microkit",
                                         "--manifest-path /work/tools/ct-harness/Cargo.toml", "-Zbuild-std=",
                                         f"RUSTUP_TOOLCHAIN={host_channel} cargo fetch --locked --manifest-path "
                                         "/work/host/Cargo.toml"))
                and host_channel != rb.toolchain(rb.Git(fx.x))
                and all(s in build for s in (" image build/u-boot-shipped/u-boot.bin",
                                             f"RUSTUP_TOOLCHAIN={host_channel} make host-launcher",
                                             " ct || status=$?",
                                             "> /work/build/ct.status", "python3 /x/tools/package --descriptor-only",
                                             "--board kozane_virt_aarch64_el1 --config release")), fetch + "\n" + build))
    rc, text = fx.verify(r["work"], "--manifest", rel / "manifest")
    out.append(("allow: rebuild verify accepts the match under the rebuilder's key and the manifest",
                rc == 0 and "a match with CT pass" in text, text))
    allow = r

    r = fx.rebuild(rel, ct="2")
    rc, text = fx.verify(r["work"])
    out.append(("ct: a seeded make ct failure is attested as ct=fail, and verify does not count it (T84)",
                attests(r, rel, fx.base, "match", "fail") and rc == 1 and "not a counted match" in text,
                r["text"] + text))
    r = fx.rebuild(rel, ct="none")
    out.append(("ct: no CT status from the build refuses (T100)",
                r["rc"] == 1 and "no CT result" in r["text"] and r["attestation"] is None, r["text"]))
    r = fx.rebuild(rel, ct="pass")
    out.append(("ct: a CT status that is not an exit status refuses (T100)",
                r["rc"] == 1 and "is not an exit status" in r["text"] and r["attestation"] is None, r["text"]))
    r = fx.rebuild(rel, ct="echo-probe")
    out.append(("ct deny: a CT status that is not an exit status is named by its length, its bytes not shown",
                r["rc"] == 1 and "the CT result (11 bytes) is not an exit status" in r["text"]
                and "echo-probe" not in r["text"] and r["attestation"] is None, r["text"]))
    r = fx.rebuild(rel, variant="link-ct")
    out.append(("ct deny: a ct.status that is a link to a status outside the output directory is no CT result",
                r["rc"] == 1 and "no CT result" in r["text"] and r["attestation"] is None, r["text"]))

    flipped = bytearray(fx.image)
    flipped[0x10] ^= 1
    tampered = fx.release("tampered", fx.base, image=bytes(flipped))
    r = fx.rebuild(tampered)
    rc, text = fx.verify(r["work"])
    out.append(("tamper: a reference manifest made for another image and signed with the test key attests "
                "mismatch:loader_img_sha256", attests(r, tampered, fx.base, "mismatch:loader_img_sha256", "pass")
                and rc == 1, r["text"] + text))

    other_launcher = fx.release("launcher", fx.base, launcher=LAUNCHER + b"# another build\n")
    r = fx.rebuild(other_launcher)
    out.append(("tamper: a release whose shipped kozane-vm is not the one its commit builds attests "
                "mismatch:kozane_vm_sha256", attests(r, other_launcher, fx.base, "mismatch:kozane_vm_sha256", "pass"),
                r["text"]))

    # The build container writes the output directory: a link there is not
    # the artifact, whatever it points at.
    r = fx.rebuild(rel, variant="link-loader")
    out.append(("output deny: a loader.img that is a link to the true image attests mismatch:loader_img_sha256",
                attests(r, rel, fx.base, "mismatch:loader_img_sha256", "pass"), r["text"]))
    r = fx.rebuild(rel, variant="link-desc")
    out.append(("output deny: a desc directory that is a link to the true descriptor's attests "
                "mismatch:boot_desc_sha256", attests(r, rel, fx.base, "mismatch:boot_desc_sha256", "pass"), r["text"]))
    out += read_data_cases(fx.d / "read-data")

    dirty = fx.x / "untracked.txt"
    dirty.write_text("x\n")
    r = fx.rebuild(rel)
    dirty.unlink()
    out.append(("deny: X with an untracked file", refused(r, "has uncommitted changes"), r["text"]))
    package = fx.x / "tools/package"
    kept = package.read_bytes()
    package.write_bytes(kept + b"# edited\n")
    r = fx.rebuild(rel)
    package.write_bytes(kept)
    out.append(("deny: X with a modified tracked file", refused(r, "has uncommitted changes"), r["text"]))

    other_docker = fx.release("dockerfile", fx.base, dev_image="dockerfile-sha256:" + "00" * 32)
    r = fx.rebuild(other_docker)
    out.append(("deny: a manifest whose dev_image is not X's Dockerfile", refused(r, "is not X's Dockerfile"), r["text"]))

    r = fx.rebuild(fx.release("loose", fx.loose))
    out.append(("deny: a commit reachable from neither X nor a listed tag (F53)", refused(r, "is not reachable"),
                r["text"]))
    listed = fx.release("listed", fx.s1)
    r = fx.rebuild(listed)
    out.append(("allow: an ancestor of a listed tag, not of X (6d2deba's shape, T60)",
                attests(r, listed, fx.s1, "match", "pass"), r["text"]))

    for member, commit in fx.identity.items():
        r = fx.rebuild(fx.release("id-" + member.replace("/", "-").lstrip("."), commit))
        out.append((f"deny: {member} differs between the release's commit and X (F85)",
                    refused(r, f"{IDENTITY_FILES[member]} differ between") , r["text"]))

    r = fx.rebuild(rel, variant="build-rw-source")
    out.append(("deny: a build container whose source mount is read-write is refused before anything starts (S43)",
                r["rc"] == 1 and "the build container's mount at /work is read-write" in r["text"]
                and r["started"] == ["fetch"] and r["attestation"] is None and r["left"] == [], r["text"]))
    r = fx.rebuild(rel, variant="fetch-rw-source")
    out.append(("deny: a fetch container whose source mount is read-write never starts (S50)",
                r["rc"] == 1 and "the fetch container's mount at /work is read-write" in r["text"]
                and r["started"] == [] and r["left"] == [], r["text"]))
    r = fx.rebuild(rel, variant="volume-exists")
    out.append(("deny: an existing cargo volume", refused(r, "already exists; every rebuild takes a fresh one"),
                r["text"]))
    r = fx.rebuild(rel, image="kozane-dev:latest")
    out.append(("deny: --image by tag", refused(r, "is not an image ID"), r["text"]))
    r = fx.rebuild(rel, image="sha256:" + "77" * 32)
    out.append(("deny: an image docker does not have", refused(r, "docker does not know image"), r["text"]))
    r = fx.rebuild(rel, seams=False)
    out.append(("deny: --x and --docker with the shipped release build", refused(r, "are test seams"), r["text"]))

    out += shape_cases(fx, allow)
    out += verify_cases(fx, allow, rel)
    return out, rel


def failed(r: dict, needle: str, started: list) -> bool:
    """Refused with `needle` once `started` had run: no attestation, and
    neither a container nor the volume left."""
    return (r["rc"] == 1 and needle in r["text"] and r["attestation"] is None and r["started"] == started
            and r["left"] == [] and not (r["work"] / "attestation.sig").exists())


def failure_cases(fx: Fixture, rel: pathlib.Path) -> list:
    """T6: a command or a container that fails is a refusal naming it,
    never read as success; each beside rebuild_cases' allow run of the
    same release."""
    out = []
    daemon = "Error response from daemon: SYNTHETIC"
    for variant, needle, started in (
            ("volume-create-fails", f" volume create failed (exit 1): {daemon}", []),
            ("create-fails", f" create --name failed (exit 1): {daemon}", []),
            ("inspect-fails", f" failed (exit 1): {daemon}: the daemon is gone", []),
            ("fetch-exit-1", "rebuild: the fetch container exited 1", ["fetch"]),
            ("build-exit-1", "rebuild: the build container exited 1", ["fetch", "build"])):
        r = fx.rebuild(rel, variant=variant)
        out.append((f"failure deny: docker {variant}: refused by name, no attestation, nothing left behind",
                    failed(r, needle, started), r["text"]))
    r = fx.rebuild(rel, variant="build-exit-1")
    wrote = sorted(p.name for p in (r["work"] / "out").iterdir()) if (r["work"] / "out").is_dir() else []
    out.append(("failure deny: a build container that wrote every output and then exited 1 attests nothing",
                failed(r, "the build container exited 1", ["fetch", "build"]) and "loader.img" in wrote
                and "ct.status" in wrote, f"{r['text']} {wrote}"))
    empty = fx.d / "not-a-repository"
    empty.mkdir()
    r = fx.rebuild(rel, x=empty)
    out.append(("failure deny: git failing in X (no repository there)",
                failed(r, f"rebuild: git -C {empty} failed (exit ", []), r["text"]))
    r = fx.rebuild(rel, openssl="sign-fails")
    out.append(("failure deny: openssl failing to sign: no attestation is left without its signature",
                failed(r, "rebuild: openssl pkeyutl -sign failed (exit 1): SYNTHETIC: the key cannot sign",
                       ["fetch", "build"]), r["text"]))
    r = fx.rebuild(rel, openssl="short-signature")
    out.append(("failure deny: an openssl that wrote no 64-byte signature",
                failed(r, "rebuild: openssl wrote no 64-byte Ed25519 signature", ["fetch", "build"]), r["text"]))

    # git archive: a failure after a whole archive, and one before any.
    gitdir = fx.d / "fake-git"
    gitdir.mkdir()
    (gitdir / "git").write_text(FAKE_GIT.format(cat=shutil.which("cat"), tar=gitdir / "archive.tar"))
    (gitdir / "git").chmod(0o755)
    must("git", "-C", fx.x, "archive", "--format=tar", "-o", gitdir / "archive.tar", "HEAD", "--", "tools/package",
         env=GIT_ENV)
    for name, path, rev, needle in (
            ("that fails after writing a whole archive", str(gitdir), "HEAD",
             "rebuild: git archive HEAD failed: fatal: SYNTHETIC: the pack is corrupt"),
            ("of a commit X does not have", None, "1" * 40, f"rebuild: git archive {'1' * 40}")):
        git = rb.Git(fx.x)
        git.env = dict(git.env, PATH=path or git.env["PATH"])
        dest = fx.d / f"archive-{rev[:4]}"
        try:
            git.archive(rev, dest)
            got = "archived"
        except rb.Refused as e:
            got = str(e)
        out.append((f"failure deny: a git archive {name}", got.startswith(needle), got))
    dest = fx.d / "archive-ok"
    rb.Git(fx.x).archive("HEAD", dest, "tools/package")
    out.append(("failure allow: git archive of X's HEAD gives the paths asked for",
                sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()) == ["tools/package"], ""))
    return out


def input_cases(fx: Fixture, rel: pathlib.Path) -> list:
    """T6: each input guard refuses before any container starts, beside
    rebuild_cases' allow run with the fixture's own inputs."""
    out = []

    def deny(name: str, needle: str, r: dict):
        out.append((f"input deny: {name}", refused(r, needle) and r["left"] == [], r["text"]))

    deny("a manifest of a dirty tree", "is not a commit id (a dirty release is not rebuilt)",
         fx.rebuild(fx.release("dirty", fx.base, named=fx.base + "-dirty")))
    deny("a manifest whose commit X's repository does not hold", f"commit {'1' * 40} is not in X's repository",
         fx.rebuild(fx.release("absent", fx.base, named="1" * 40)))
    bare = fx.d / "inputs-bare"
    bare.mkdir()
    (bare / "tls.der").write_bytes(b"\x30\x00")
    deny("--inputs without image.toml", f"--inputs {bare} holds no image.toml", fx.rebuild(rel, inputs=bare))
    linked = fx.d / "inputs-linked"
    shutil.copytree(fx.inputs, linked)
    (linked / "secret.pem").symlink_to(fx.rbkeys / "rebuilder.pem")
    r = fx.rebuild(rel, inputs=linked)
    deny("--inputs holding a link (to the rebuilder's key)", "--inputs holds secret.pem, which is not a regular file",
         r)
    out.append(("input deny: nothing the link names reached the build's inputs",
                not (r["work"] / "out/inputs/secret.pem").exists(), r["text"]))
    (linked / "secret.pem").unlink()
    (linked / "sub").mkdir()
    deny("--inputs holding a directory", "--inputs holds sub, which is not a regular file",
         fx.rebuild(rel, inputs=linked))
    there = fx.d / "work-there"
    there.mkdir()
    deny("--work that exists", f"--work {there} already exists", fx.rebuild(rel, work=there))
    r = fx.rebuild(rel, work=fx.x / "work")
    deny("--work inside X", f"--work {fx.x / 'work'} is inside X", r)
    out.append(("input deny: a refused --work inside X is not made", not (fx.x / "work").exists(), r["text"]))
    r = fx.rebuild(rel, work=fx.d / "work,1")
    deny("--work with a comma", "has a comma, which a docker --mount cannot carry", r)
    out.append(("input deny: a refused --work with a comma is not made", not (fx.d / "work,1").exists(), r["text"]))
    half = fx.d / "keys-half"
    half.mkdir()
    shutil.copyfile(fx.rbkeys / "rebuilder.pub", half / "rebuilder.pub")
    deny("--keys without the signing key", f"{half} has no rebuilder.pem; `rebuild init` makes it",
         fx.rebuild(rel, keys=half))

    # X's own files, each in a commit of its own on main; main is put back.
    def x_with(path: str, *texts) -> list:
        commits = []
        for text in texts:
            (fx.x / path).write_text(text)
            commits.append(fx.commit(f"{path} changed"))
        return commits
    try:
        channel = (fx.x / "host/rust-toolchain.toml").read_text()
        x_with("host/rust-toolchain.toml", channel.replace(rb.toolchain(rb.Git(fx.x), "host/rust-toolchain.toml"),
                                                          "not a channel"))
        deny("X's host toolchain channel is no channel name",
             "X's toolchain channel 'not a channel' (host/rust-toolchain.toml) is not a channel name", fx.rebuild(rel))
        x_with("host/rust-toolchain.toml", "[toolchain]\n")
        deny("X's host toolchain file names no channel", "X's host/rust-toolchain.toml names no channel",
             fx.rebuild(rel))
        fx.git("reset", "-q", "--hard", fx.head)
        makefile = (fx.x / "Makefile").read_text()
        for name, text in (("no", "X := 1\n"), ("two", makefile + "MICROKIT_BOARD := another_board\n")):
            unboarded, _ = x_with("Makefile", text, makefile)
            deny(f"a release whose Makefile names {name} MICROKIT_BOARD",
                 "the release's Makefile names no single MICROKIT_BOARD",
                 fx.rebuild(fx.release(f"board-{name}", unboarded)))
            fx.git("reset", "-q", "--hard", fx.head)
    finally:
        fx.git("reset", "-q", "--hard", fx.head)
    r = fx.rebuild(rel)
    out.append(("input allow: with X's main put back the release attests a match again",
                attests(r, rel, fx.base, "match", "pass"), r["text"]))
    return out


def shape_cases(fx: Fixture, allow: dict) -> list:
    """S69: each container's inspect output against its own allowed set."""
    volume = next(a[2] for a in allow["log"] if a[:2] == ["volume", "create"])
    channel = rb.toolchain(rb.Git(fx.x))
    want = {role: rb.shape(role, IMAGE, allow["work"], volume, channel) for role in ("fetch", "build")}
    seen = {role: json.loads((allow["state"] / "inspected" / f"{role}.json").read_text()) for role in want}
    key_mount = {"Type": "bind", "Source": "/home/owner/keys", "Destination": "/keys", "Mode": "", "RW": False,
                 "Propagation": "rprivate"}

    def changed(role, edit):
        obj = copy.deepcopy(seen[role])
        edit(obj)
        return rb.check_container(role, obj, want[role])

    def mount_at(obj, dst):
        return next(m for m in obj["Mounts"] if m["Destination"] == dst)

    cases = [
        ("fetch: the allowed shape (source read-only, the cargo volume, outside the tree, CARGO_HOME and "
         "RUSTUP_TOOLCHAIN)", None, rb.check_container("fetch", seen["fetch"], want["fetch"])),
        ("build: the allowed shape (source and X tools read-only, the output directory, the cargo volume, no network)",
         None, rb.check_container("build", seen["build"], want["build"])),
        ("fetch: a read-write source", "the fetch container's mount at /work is read-write",
         changed("fetch", lambda o: mount_at(o, "/work").update(RW=True))),
        ("build: a read-write source", "the build container's mount at /work is read-write",
         changed("build", lambda o: mount_at(o, "/work").update(RW=True))),
        ("build: a read-write X tools mount", "the build container's mount at /x is read-write",
         changed("build", lambda o: mount_at(o, "/x").update(RW=True))),
        ("fetch: a key mount", "mounts /home/owner/keys at /keys, outside its allowed set",
         changed("fetch", lambda o: o["Mounts"].append(key_mount))),
        ("build: a key mount", "mounts /home/owner/keys at /keys, outside its allowed set",
         changed("build", lambda o: o["Mounts"].append(key_mount))),
        ("fetch: the output directory mounted (not in its set)", "outside its allowed set",
         changed("fetch", lambda o: o["Mounts"].append(copy.deepcopy(mount_at(seen["build"], "/work/build"))))),
        ("build: X's tools mount missing", "lacks its mount at /x",
         changed("build", lambda o: o["Mounts"].remove(mount_at(o, "/x")))),
        ("build: the source from another directory", "is bind /elsewhere",
         changed("build", lambda o: mount_at(o, "/work").update(Source="/elsewhere"))),
        ("fetch: the working directory inside the tree", "working directory is '/work'",
         changed("fetch", lambda o: o["Config"].update(WorkingDir="/work"))),
        ("fetch: no CARGO_HOME", f"does not hold CARGO_HOME={rb.CARGO_HOME}",
         changed("fetch", lambda o: o["Config"].update(Env=[e for e in o["Config"]["Env"]
                                                            if not e.startswith("CARGO_HOME=")]))),
        ("fetch: another RUSTUP_TOOLCHAIN", f"does not hold RUSTUP_TOOLCHAIN={channel}",
         changed("fetch", lambda o: o["Config"]["Env"].append("RUSTUP_TOOLCHAIN=stable"))),
        ("build: a network", "network is 'bridge'",
         changed("build", lambda o: o["HostConfig"].update(NetworkMode="bridge"))),
        ("build: a -v bind", "has Binds",
         changed("build", lambda o: o["HostConfig"].update(Binds=["/home/owner/.ssh:/ssh:ro"]))),
        ("build: privileged", "is privileged", changed("build", lambda o: o["HostConfig"].update(Privileged=True))),
        ("fetch S10-3: capabilities kept", "drops capabilities None, not ['ALL']",
         changed("fetch", lambda o: o["HostConfig"].update(CapDrop=None))),
        ("build S10-3: one capability dropped, not all", "drops capabilities ['NET_RAW'], not ['ALL']",
         changed("build", lambda o: o["HostConfig"].update(CapDrop=["NET_RAW"]))),
        ("fetch S10-3: no no-new-privileges", "security options are None, not ['no-new-privileges']",
         changed("fetch", lambda o: o["HostConfig"].update(SecurityOpt=None))),
        ("build S10-3: another security option only", "security options are ['label=disable'], not",
         changed("build", lambda o: o["HostConfig"].update(SecurityOpt=["label=disable"]))),
        ("build S11-4: no-new-privileges beside an unconfined seccomp profile",
         "security options are ['no-new-privileges', 'seccomp=unconfined'], not",
         changed("build", lambda o: o["HostConfig"].update(SecurityOpt=["no-new-privileges", "seccomp=unconfined"]))),
        ("fetch S11-4: the host's PID namespace", "PidMode is 'host', not its own",
         changed("fetch", lambda o: o["HostConfig"].update(PidMode="host"))),
        ("build S11-4: the host's user namespace", "UsernsMode is 'host', not its own",
         changed("build", lambda o: o["HostConfig"].update(UsernsMode="host"))),
        ("build S11-4: the host's UTS namespace", "UTSMode is 'host', not its own",
         changed("build", lambda o: o["HostConfig"].update(UTSMode="host"))),
        ("fetch S11-4: another container's IPC namespace", "IpcMode is 'container:kozane-dev', not its own",
         changed("fetch", lambda o: o["HostConfig"].update(IpcMode="container:kozane-dev"))),
        ("build S11-4: the host's IPC namespace", "IpcMode is 'host', not its own",
         changed("build", lambda o: o["HostConfig"].update(IpcMode="host"))),
        ("build S11-4: a shareable IPC namespace (docker's older default)", None,
         changed("build", lambda o: o["HostConfig"].update(IpcMode="shareable"))),
        ("build: another image", "runs sha256:", changed("build", lambda o: o.update(Image="sha256:" + "00" * 32))),
    ]
    return [(f"inspect {name}", (problems == []) if needle is None else any(needle in p for p in problems),
             "\n".join(problems) or "accepted") for name, needle, problems in cases]


def argv_cases() -> list:
    """S10-3: each container is created without capabilities or a way
    to gain privileges, the inspect's own clauses pinned in shape_cases."""
    out = []
    for role, name in (("fetch", "create fetch S10-3: --cap-drop ALL and --security-opt no-new-privileges"),
                       ("build", "create build S10-3: --cap-drop ALL and --security-opt no-new-privileges")):
        argv = rb.create_argv("docker", f"kozane-rebuild-{role}-x", rb.shape(role, IMAGE, pathlib.Path("/w"), "v", "c"),
                              "true")
        flags = list(zip(argv, argv[1:]))
        out.append((name,
                    ("--cap-drop", "ALL") in flags and ("--security-opt", "no-new-privileges") in flags, repr(argv)))
    return out


def verify_cases(fx: Fixture, allow: dict, rel: pathlib.Path) -> list:
    out = []
    data = allow["attestation"]
    sig = (allow["work"] / "attestation.sig").read_bytes()
    bad = fx.d / "bad-sig"
    bad.mkdir()
    (bad / "attestation").write_bytes(data)
    (bad / "attestation.sig").write_bytes(bytes([sig[0] ^ 1]) + sig[1:])
    rc, text = fx.verify(bad)
    out.append(("verify deny: a signature with one byte changed", rc == 1
                and "the attestation signature does not verify under the rebuilder key" in text
                and "a match with CT pass" not in text, text))
    no_ct = resign(fx, fx.d / "no-ct", data.replace(b"ct=pass\n", b""))
    rc, text = fx.verify(no_ct)
    out.append(("verify deny: an attestation with no ct line, signed by the rebuilder (T100)",
                rc == 1 and "field lines" in text, text))
    rc, text = fx.verify(allow["work"], "--manifest", fx.d / "rel-tampered" / "manifest")
    out.append(("verify deny: --manifest of another release", rc == 1 and "the attestation names manifest" in text,
                text))
    # The rebuilder's own attestation of this manifest at another commit:
    # the manifest's sha256 is the one claimed, its commit is not.
    other = resign(fx, fx.d / "other-commit", data.replace(f"commit={fx.base}".encode(), f"commit={fx.head}".encode()))
    rc, text = fx.verify(other, "--manifest", rel / "manifest")
    out.append(("verify deny: --manifest whose commit is not the attestation's", fx.base != fx.head and rc == 1
                and f"the attestation's commit {fx.head} is not {rel / 'manifest'}'s" in text
                and "a match with CT pass" not in text, text))
    rc, text = fx.verify(other)
    out.append(("verify allow: without --manifest that attestation verifies under the rebuilder's key",
                rc == 0 and "a match with CT pass" in text, text))

    # --authentic (rebuild-ops): an authentic attestation of the manifest
    # that is not a counted match exits 3; anything not authentic stays 1.
    auth = ("--manifest", rel / "manifest", "--authentic")
    mismatch = resign(fx, fx.d / "auth-mismatch", data.replace(b"result=match\n", b"result=mismatch:loader_img_sha256\n"))
    ct_fail = resign(fx, fx.d / "auth-ct-fail", data.replace(b"ct=pass\n", b"ct=fail\n"))
    rc, text = fx.verify(mismatch, *auth)
    out.append(("verify --authentic: an authentic mismatch of the manifest exits 3",
                b"result=match\n" in data and rc == 3 and "not a counted match" in text, f"{rc} {text}"))
    rc, text = fx.verify(mismatch, "--manifest", rel / "manifest")
    out.append(("verify deny: without --authentic that mismatch still exits 1", rc == 1, f"{rc} {text}"))
    rc, text = fx.verify(ct_fail, *auth)
    out.append(("verify --authentic: an authentic match with ct=fail exits 3",
                b"ct=pass\n" in data and rc == 3 and "ct=fail" in text, f"{rc} {text}"))
    rc, text = fx.verify(allow["work"], *auth)
    out.append(("verify --authentic allow: the match with CT pass exits 0", rc == 0 and "a match with CT pass" in text,
                f"{rc} {text}"))
    rc, text = fx.verify(bad, *auth)
    out.append(("verify --authentic deny: a signature with one byte changed exits 1",
                rc == 1 and "does not verify" in text, f"{rc} {text}"))
    rc, text = fx.verify(other, *auth)
    out.append(("verify --authentic deny: an attestation of another commit than the manifest's exits 1",
                rc == 1 and "is not" in text, f"{rc} {text}"))
    rc, text = fx.verify(mismatch, "--authentic")
    out.append(("verify --authentic deny: without --manifest it refuses (exit 1)",
                rc == 1 and "--authentic needs --manifest" in text, f"{rc} {text}"))
    return out


def classification_cases(fx: Fixture) -> list:
    out = []
    ref = rb.parse_manifest((fx.d / "rel-r" / "manifest").read_bytes())
    keys = re.search(r"pub const KEYS: \[&str; \d+\] = \[(.*?)\];", (ROOT / "tools/release/src/manifest.rs").read_text(),
                     re.S)[1]
    manifest_keys = set(re.findall(r'"([a-z0-9_]+)"', keys))
    out.append(("classify: every manifest key tools/release knows is compared or excluded, and no other",
                set(rb.COMPARED) | set(rb.EXCLUDED) == manifest_keys and not set(rb.COMPARED) & set(rb.EXCLUDED),
                f"{sorted(manifest_keys ^ (set(rb.COMPARED) | set(rb.EXCLUDED)))}"))
    out.append(("match: the manifest's own fields as rebuilt", rb.first_mismatch(ref, dict(ref)) is None, ""))
    for key in sorted(ref):
        rebuilt = dict(ref, **{key: ref[key] + "0"})
        got = rb.first_mismatch(ref, rebuilt)
        if key in rb.COMPARED:
            out.append((f"mismatch: {key} alone differing is mismatch:{key}", got == key, f"got {got}"))
    excluded = dict(ref, **{k: ref[k] + "0" for k in rb.EXCLUDED})
    out.append(("match: the excluded fields differing", rb.first_mismatch(ref, excluded) is None, ""))
    absent = {k: v for k, v in ref.items() if k != "boot_desc_sha256"}
    got = rb.first_mismatch(absent, dict(absent))
    out.append(("mismatch: a field absent on both sides is not equal", got == "boot_desc_sha256", f"got {got}"))
    try:
        rb.first_mismatch(dict(ref, new_field="1"), dict(ref, new_field="1"))
        out.append(("deny: an unclassified field", False, "accepted"))
    except rb.Refused as e:
        out.append(("deny: an unclassified field", "new_field" in str(e), str(e)))
    return out


def init_cases(fx: Fixture) -> list:
    out = []
    kd = fx.rbkeys
    line = (kd / "rebuilder.pub").read_text()
    fp = rb.ssh_fingerprint(line)
    toml = (kd / "sigsum-submit.toml").read_text()
    out.append(("init: the signing key, its OpenSSH line and fingerprint, the submitter key and the config",
                line.startswith("ssh-ed25519 ") and f"rebuilder signing key {fp}" in fx.init_text
                and "rebuilder submitter key SHA256:" in fx.init_text and "TXT _sigsum_v1.example.org = " in fx.init_text
                and (kd / "sigsum-submitter").is_file() and f'key = "{kd / "sigsum-submitter"}"' in toml
                and oct(kd.stat().st_mode & 0o777) == "0o700"
                and oct((kd / "rebuilder.pem").stat().st_mode & 0o777) == "0o600", fx.init_text))
    rc, text = run(sys.executable, "-B", TOOL, "init", kd, "--domain", "example.org")
    out.append(("init deny: a key directory that is not empty", rc == 1 and "is not empty" in text, text))
    # Under a file of this tree: were the guard gone, nothing could be made
    # there, so no run leaves key material in the repository.
    inside = TOOL / "rebuilder-keys"
    rc, text = run(sys.executable, "-B", TOOL, "init", inside, "--domain", "example.org")
    out.append(("init deny: a key directory inside the repository", rc == 1
                and f"the key directory {inside} is inside the repository" in text and TOOL.is_file(), text))
    plain = fx.d / "keys-file"
    plain.write_text("SYNTHETIC\n")
    rc, text = run(sys.executable, "-B", TOOL, "init", plain, "--domain", "example.org")
    out.append(("init deny: a key directory that is a file", rc == 1 and f"the key directory {plain} is not a directory"
                in text and plain.read_text() == "SYNTHETIC\n", text))
    fresh = fx.d / "keys-no-public"
    rc, text = run(sys.executable, "-B", TOOL, "init", fresh, "--domain", "example.org",
                   env=dict(os.environ, FAKE_OPENSSL="no-public-key", PATH=f"{fx.bin}{os.pathsep}{os.environ['PATH']}"))
    out.append(("init deny: an openssl that wrote no Ed25519 public key leaves no key to publish", rc == 1
                and "rebuild: openssl wrote no Ed25519 public key" in text
                and f"{fresh} is incomplete; remove it and run init again" in text
                and not (fresh / "rebuilder.pub").exists(), text))
    return out


def descriptor_case(d: pathlib.Path, variant: str = None) -> list:
    """tools/package's build() and --descriptor-only over the same fake
    microkit (test_package's geometry): the same boot.desc, and the
    descriptor-only run with no secrets present runs no mksecrets and no
    policy tool. Returns the errors."""
    pkg = tp.pkg
    real_run, real_argv = pkg.subprocess.run, sys.argv
    calls = []
    (d / "slot.bin").write_bytes(bytes(SLOT))
    (d / "system.xml").write_text(tp.SYSTEM.replace("slot-placeholder.bin", str(d / "slot.bin")))
    (d / "placeholder.img").write_bytes(tp.BUILD_IMG)
    (d / "u-boot.bin").write_bytes(FIRMWARE)

    def arg(cmd, flag):
        return cmd[cmd.index(flag) + 1]

    def fake_run(cmd, check=False, **_):
        calls.append(cmd)
        if "mksecrets" in cmd and "audit-public" in cmd:
            pathlib.Path(arg(cmd, "--out")).write_text(tp.AUDIT_PUB)
        elif "mksecrets" in cmd:
            mr = {"key": "secrets", "pq": "pq_secrets", "tls": "tls_secrets", "audit": "audit_secrets"}[arg(cmd, "--kind")]
            pathlib.Path(arg(cmd, "--out")).write_bytes(tp.envelope(mr))
        elif cmd[:2] == ["policy", "node-digest"]:
            pathlib.Path(arg(cmd, "--out")).write_text(tp.NODE_DIGEST)
        elif cmd[0] != "cargo":
            img = bytearray(tp.BUILD_IMG)
            system = pkg.ET.fromstring(pathlib.Path(cmd[1]).read_text())
            for mr, at in (("secrets", tp.KEY_AT), ("pq_secrets", tp.PQ_AT), ("tls_secrets", tp.TLS_AT),
                           ("audit_secrets", tp.AUDIT_AT), ("policy_a", tp.SLOT_A_AT), ("policy_b", tp.SLOT_B_AT)):
                prefill = [m.get("prefill_path") for m in system.iter("memory_region") if m.get("name") == mr][0]
                data = pathlib.Path(prefill).read_bytes()
                img[at:at + len(data)] = data
            pathlib.Path(arg(cmd, "-o")).write_bytes(bytes(img))

    class A:
        system, image, firmware, policy, search_path, board, config, microkit, gateway_config, policy_bin = (
            str(d / "system.xml"), str(d / "placeholder.img"), str(d / "u-boot.bin"), "p", "s", "b", "c",
            "microkit", "gw/gateway.toml", "policy")

    pkg.subprocess.run = fake_run
    errors = []
    try:
        staging = d / "staging"
        staging.mkdir()
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            status = pkg.build(A, tp.BLOBS, tp.SRK, staging)
        if status != 0:
            return [f"package's build failed: {printed.getvalue()}"]
        calls.clear()
        argv = ["package", "--descriptor-only", "--out", str(d / "desc"), "--system", A.system, "--policy", "p",
                "--image", A.image, "--search-path", "s", "--board", "b", "--config", "c", "--microkit", "microkit"]
        if variant == "with-secrets":
            argv += ["--secrets", str(d / "secrets.bin")]
        sys.argv = argv
        with contextlib.redirect_stdout(io.StringIO()) as printed, contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                status = pkg.main()
            except SystemExit as e:
                status = f"exit {e.code}"
        if variant == "with-secrets":
            return [] if status == "exit 2" and "takes no secrets" in err.getvalue() and not calls \
                else [f"--descriptor-only with --secrets was not refused: {status} {err.getvalue()}"]
        if status != 0:
            return [f"--descriptor-only failed ({status}): {printed.getvalue()}{err.getvalue()}"]
        if sorted(p.name for p in (d / "desc").iterdir()) != ["boot.desc"]:
            errors.append(f"OUT holds {sorted(p.name for p in (d / 'desc').iterdir())}")
        if (d / "desc/boot.desc").read_bytes() != (staging / "boot.desc").read_bytes():
            errors.append("--descriptor-only's boot.desc is not package's")
        if any("mksecrets" in c or c[:1] == ["policy"] for c in calls):
            errors.append(f"--descriptor-only ran a secrets or policy tool: {calls}")
        if [c[0] for c in calls if c[0] != "cargo"] != ["microkit"]:
            errors.append(f"--descriptor-only ran microkit other than once: {calls}")
        return errors
    finally:
        pkg.subprocess.run, sys.argv = real_run, real_argv


def script_cases(d: pathlib.Path) -> list:
    """The containers' scripts against this tree, where the fixtures stub
    them (C8's rebuild stopped on each of these): the fetch script runs
    offline from outside the tree, every target the build script makes is
    one the Makefile has, and the timer scan precedes package's laws check,
    as in `make package`."""
    channel = tomllib.loads((ROOT / "host/rust-toolchain.toml").read_text())["toolchain"]["channel"]
    fetch = rb.FETCH_SCRIPT.format(src=ROOT, host_channel=channel).replace("fetch --locked", "fetch --locked --offline")
    rc, text = run("sh", "-c", fetch, cwd=d)
    out = [("script: the fetch script runs, offline, outside the tree", rc == 0, text[-2000:])]
    build = rb.BUILD_SCRIPT.format(build=ROOT / "build", x=ROOT, board="b", host_channel=channel)
    makes = []
    for line in build.splitlines():
        words = [w for w in line.split() if not w.startswith("RUSTUP_TOOLCHAIN=")]
        if words[:1] == ["make"]:
            makes.append([w for w in words[1:] if w not in ("||", "status=$?")])
    # -n still runs a recipe line naming $(MAKE) (U-Boot's); MAKE=true keeps it a no-op.
    rc, text = run("make", "-n", "-C", ROOT, "MAKE=true",
                   *[t for m in makes for t in m if not t.startswith("KOZANE_CONFIG=")])
    out.append(("script: every target the build script makes is the Makefile's", rc == 0 and len(makes) >= 3,
                f"{makes}: {text[-2000:]}"))
    # Root builds U-Boot here too (host-setup, the rehearsal): its tar must
    # not keep the tarball's owners and 0664 modes, which every tool root
    # runs from the tree refuses (C8's loopback).
    rc, text = run("make", "-n", "-B", "-C", ROOT, "MAKE=true", "build/u-boot-shipped/u-boot.bin")
    tars = [line for line in text.splitlines() if line.startswith("tar ")]
    out.append(("script: U-Boot's source unpacks with this host's owner and umask, root or not",
                rc == 0 and len(tars) == 1 and "--no-same-owner" in tars[0].split()
                and "--no-same-permissions" in tars[0].split(), text[-2000:]))
    scan, package = build.find("tools/timer-scan "), build.find("/tools/package --descriptor-only")
    out.append(("script: the timer scan writes laws' input before package --descriptor-only",
                0 <= scan < package and f"--out {ROOT / 'build'}/timer-scan.txt" in build, build))
    return out


def attestation_cases() -> list:
    """T9b-1: rebuild_attestation's every refusal, and a byte-exact round trip."""
    ra = rebuild_attestation
    good = {"manifest_sha256": "ab" * 32, "commit": "cd" * 20, "result": "match", "image": "sha256:" + "ef" * 32,
            "ct": "pass"}
    text = ("kozane-rebuild-v1\nmanifest_sha256=" + "ab" * 32 + "\ncommit=" + "cd" * 20
            + "\nresult=match\nimage=sha256:" + "ef" * 32 + "\nct=pass\n").encode()

    def refused(fn, arg) -> str:
        try:
            got = fn(arg)
        except ra.Malformed as e:
            return str(e)
        except Exception as e:  # noqa: BLE001  (a check removed: refused, but not as Malformed)
            return f"accepted: raised {type(e).__name__}: {e}"
        return f"accepted: {got!r}"

    def with_line(key: str, line: str) -> bytes:
        return b"".join(line.encode() + b"\n" if ln.startswith(key.encode() + b"=") else ln + b"\n"
                        for ln in text[:-1].split(b"\n"))

    # Padding inside the one free-form value, result's field name, cannot
    # reach 4096 bytes: the bound is met with a newline-free tail instead,
    # which the next check refuses on its own.
    pad = lambda n: text + b"x" * (n - len(text))  # noqa: E731
    lines = text.split(b"\n")
    out = []
    out.append(("attestation allow: render gives the canonical bytes and parse takes them back exactly",
                ra.render(good) == text and ra.parse(text) == good, repr(ra.render(good))))
    for name, data, needle in (
            ("4096 bytes pass the size bound to the line checks", pad(4096), "does not end in a newline"),
            ("4097 bytes are over the bound", pad(4097), "more than 4096 bytes"),
            ("non-ASCII", text.replace(b"match", "mätch".encode()), "not ASCII"),
            ("no trailing newline", text[:-1], "does not end in a newline"),
            ("another domain line", text.replace(b"kozane-rebuild-v1", b"kozane-rebuild-v2"), "does not begin with"),
            ("a field line missing", text.replace(b"ct=pass\n", b""), "has 4 field lines, not 5"),
            ("a field line added", text + b"extra=1\n", "has 6 field lines, not 5"),
            ("an unknown key", with_line("ct", "cx=pass"), "names 'cx' where ct belongs"),
            ("commit and result swapped", b"\n".join(lines[:2] + [lines[3], lines[2]] + lines[4:]),
             "names 'result' where commit belongs"),
            ("a key without =", with_line("ct", "ct"), "names 'ct' where ct belongs"),
            ("manifest_sha256 of 63 hex", with_line("manifest_sha256", "manifest_sha256=" + "a" * 63),
             "manifest_sha256="),
            ("manifest_sha256 in capitals", with_line("manifest_sha256", "manifest_sha256=" + "AB" * 32),
             "manifest_sha256="),
            ("commit of 41 hex", with_line("commit", "commit=" + "c" * 41), "commit="),
            ("image without sha256:", with_line("image", "image=" + "ef" * 32), "image="),
            ("result of another word", with_line("result", "result=matched"), "result="),
            ("result=mismatch: with no field", with_line("result", "result=mismatch:"), "result="),
            ("result=mismatch: with a 65-character field", with_line("result", "result=mismatch:" + "f" * 65),
             "result="),
            ("result=mismatch: with a capital", with_line("result", "result=mismatch:Kozane_vm"), "result="),
            ("ct missing its value", with_line("ct", "ct="), "ct=''"),
            ("ct of another word", with_line("ct", "ct=skip"), "ct=")):
        got = refused(ra.parse, data)
        out.append((f"attestation parse deny: {name}", needle in got and not got.startswith("accepted"), got))
    mismatch = {**good, "result": "mismatch:" + "f" * 64}
    got = refused(lambda f: ra.parse(ra.render(f)), mismatch)
    out.append(("attestation allow: result=mismatch: with a 64-character field", got == f"accepted: {mismatch!r}", got))
    got = refused(ra.parse, with_line("ct", "ct=fail"))
    out.append(("attestation allow: ct=fail parses", got == f"accepted: {({**good, 'ct': 'fail'})!r}", got))
    for name, fields, needle in (
            ("a field missing", {k: v for k, v in good.items() if k != "ct"}, "the attestation's fields are"),
            ("a field added", {**good, "extra": "1"}, "the attestation's fields are"),
            ("a value the parser refuses", {**good, "commit": "cd" * 21}, "commit="),
            ("a value with a newline", {**good, "ct": "pass\nct=pass"}, "field lines"),
            ("a value that is not a string", {**good, "manifest_sha256": 10 ** 63}, "does not parse back")):
        got = refused(ra.render, fields)
        out.append((f"attestation render deny: {name}", needle in got and not got.startswith("accepted"), got))
    return out


def main() -> int:
    os.umask(0o022)
    if not SEAMS_BIN.is_file():
        print(f"FAIL {SEAMS_BIN} is missing; run make release-seams")
        print("REBUILD-CASES 0")
        return 1
    bad, count, broken, shared = 0, 0, False, {}

    def descriptor_cases(d: pathlib.Path) -> list:
        out = []
        for name, variant in (("descriptor-only: package's boot.desc for the same build, no secrets present", None),
                              ("descriptor-only deny: a secret given with it", "with-secrets")):
            sub = d / f"desc-{variant}"
            sub.mkdir()
            errors = descriptor_case(sub, variant)
            out.append((name, errors == [], "\n".join(errors)))
        return out

    def rebuilds(fx: Fixture) -> list:
        out, shared["rel"] = rebuild_cases(fx)
        return out

    with tempfile.TemporaryDirectory(prefix="test-rebuild-") as tmp:
        d = pathlib.Path(tmp)
        groups = [("init_cases", lambda: init_cases(shared["fx"])), ("rebuild_cases", lambda: rebuilds(shared["fx"])),
                  ("failure_cases", lambda: failure_cases(shared["fx"], shared["rel"])),
                  ("input_cases", lambda: input_cases(shared["fx"], shared["rel"])),
                  ("classification_cases", lambda: classification_cases(shared["fx"])),
                  ("attestation_cases", attestation_cases), ("argv_cases", argv_cases),
                  ("descriptor_cases", lambda: descriptor_cases(d)),
                  ("script_cases", lambda: script_cases(d))]
        # A group that raises, or a fixture step that exits, is its own FAIL
        # line: the groups before and after it still report, and the count
        # line is withheld, so the manifest sees the cases that never ran.
        try:
            shared["fx"] = Fixture(d)
        except (Exception, SystemExit) as e:  # noqa: BLE001
            print(f"FAIL Fixture: {type(e).__name__}: {str(e).strip()[:2000]}")
            groups, broken = groups[-3:], True
        for name, fn in groups:
            try:
                results = fn()
            except (Exception, SystemExit) as e:  # noqa: BLE001
                print(f"FAIL {name}: {type(e).__name__}: {str(e).strip()[:2000]}")
                broken = True
                continue
            for case, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {case}" + ("" if ok else f"\n  {text.strip()[:3000]}"))
            count += len(results)
    if not broken:
        print(f"REBUILD-CASES {count}")
    return 1 if bad or broken else 0


if __name__ == "__main__":
    sys.exit(main())
