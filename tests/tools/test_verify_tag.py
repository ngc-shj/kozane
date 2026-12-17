"""tools/verify-tag (ops automation plan C13) and tools/oplock.py (N6) under
their test seam: a fixture repository of the files verify-tag loads, its
tags signed by an ssh-keygen test key (the owner's) and a second one (not
in allowed_signers), pushed to a local bare remote; the base and an
allowed_signers under the seam's --root, owned by the test's uid
(--trusted-uid); stand-ins for make (`make verified`'s last line, a
failure, or a hang the case SIGKILLs) and docker (volumes, users,
builders kept in files). No real docker build runs.

Cases: semver order; install; --latest over every newer tag in order (an
intermediate recorded with its release_seq, an unparsable name reported);
equal no-op, older refused; --commit kept; each definite refusal (a
garbage signature claiming the owner's key, a truncated signature block,
another key, a lightweight tag, a header naming another tag) skipped,
logged once and the owner's tag above verified; the pre-M11 list failing
blocks the next tag until the tag is deleted, leaving no <tag> and the old
record; the verifier's health (ssh-keygen missing, the signer file
unreadable, a signer line without `git` or `kozane-tags`, the object of
this checkout's own row and not a junk tag beside it) transient,
recording nothing, logged once per day; run from a newer checkout an
earlier run recorded (a repin's move), health passes, and from one with no
row, a row whose object is not the owner's or not at HEAD, or no readable
record, it stays transient; run from an rc's clone whose release, at the
same commit, was recorded later from another clone, health passes; a
checkout whose HEAD has only another tag's row, one outside the base (by
path or by <base>/<tag> linking out) or one with an untracked file stays
transient, ignored files pass; verified.env's values shaped as write_env
writes them; a blocking tag exits 3; the base root's on Linux and the owner's on macOS; resume
after the rename; --build, a build failing once (transient) and twice
(blocked), the installed tag's missing image built though a newer tag
blocks (in a new clone, not the checkout this host's tools ran from),
its build failing twice or the remote's tag moved blocking it alone and
not tried again, a killed --build whose next run removes only its own oid's
volumes and builder, a volume in use; the record writer; the clean
environment; the lock (a second refuses naming the holder; after exit and
after SIGKILL the next proceeds; verify-tag --build waits, exit 2, while held).

Usage: python3 -B tests/tools/test_verify_tag.py
Prints "VERIFY-TAG-CASES <n>" and exits non-zero on any mismatch.
"""

import base64
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TREE_FILES = (".gitignore", "tools/verify-tag", "tools/release.py", "tools/hostspec.py", "tools/measure.py", "tools/safecopy.py",
              "tools/oplock.py", "crates/layout/src/lib.rs", "crates/limits/src/lib.rs")
LIST = "docs/kozane-release-tags-pre-m11.txt"
PRINCIPAL = "github.com@jpng.jp"
UID = os.getuid()
OTHER_OID = "f" * 40
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid"}

MAKE_STUB = r'''#!/usr/bin/env python3
import pathlib, sys
w = pathlib.Path(__file__).resolve().parents[1]
oid = [a for a in sys.argv if a.startswith("oid=")][0][4:]
with open(w / "make.log", "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
mode = (w / "make.mode").read_text().strip() if (w / "make.mode").exists() else "ok"
if mode in ("fail", f"fail {oid}"):
    sys.exit(2)
vols = w / "docker/volumes"
if mode == "hang":
    vols.write_text(vols.read_text() + f"kozane-cargo-{oid}\n")
    (w / "docker/builders").write_text(f"kozane-d18-{oid}\n")
    with open(w / "started", "w") as f:
        f.write("started\n")
    import time
    time.sleep(3600)
vols.write_text(vols.read_text() + f"kozane-cargo-{oid}\nkozane-tools-{oid}\n")
print("docker: building")
print(f"KOZANE_IMAGE=sha256:{'ab' * 32} KOZANE_TAG_OID={oid}")
print("make: Leaving directory")
'''

DOCKER_STUB = r'''#!/usr/bin/env python3
import pathlib, sys
d = pathlib.Path(__file__).resolve().parents[1] / "docker"
a = sys.argv[1:]
with open(d.parent / "docker.log", "a") as f:
    f.write(" ".join(a) + "\n")
def lines(n):
    return [x for x in (d / n).read_text().split("\n") if x]
if a[:2] == ["volume", "ls"]:
    print("\n".join(lines("volumes")))
elif a[:2] == ["volume", "rm"]:
    (d / "volumes").write_text("".join(x + "\n" for x in lines("volumes") if x not in a[2:]))
elif a[:2] == ["ps", "-a"]:
    v = a[-1].split("=", 1)[1]
    print("\n".join(x.split()[0] for x in lines("inuse") if x.split()[1] == v))
elif a[:2] == ["buildx", "inspect"]:
    sys.exit(0 if a[2] in lines("builders") else 1)
elif a[:2] == ["buildx", "rm"]:
    (d / "builders").write_text("".join(x + "\n" for x in lines("builders") if x != a[2]))
else:
    sys.exit(9)
'''


def run(argv, cwd=None, input=None, env=None, check=True) -> subprocess.CompletedProcess:
    r = subprocess.run([str(x) for x in argv], cwd=cwd, input=input, capture_output=True,
                       env=GIT_ENV if env is None else env)
    if check and r.returncode != 0:
        raise RuntimeError(f"{argv}: {r.stderr.decode(errors='replace')}")
    return r


def load_vt():
    loader = importlib.machinery.SourceFileLoader("verify_tag", str(ROOT / "tools/verify-tag"))
    spec = importlib.util.spec_from_loader("verify_tag", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class World:
    """A remote with signed tags, a base holding the installed v0.1.0."""

    def __init__(self, top: pathlib.Path, name: str):
        self.d = top / name
        self.d.mkdir()
        for k in ("owner", "junk"):
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", k, "-f", self.d / k])
        self.root = self.d / "root"
        (self.root / "etc/kozane").mkdir(parents=True)
        self.signers = self.root / "etc/kozane/allowed_signers"
        self.write_signers('namespaces="git,kozane-tags"')
        self.src = self.d / "src"
        self.remote = self.d / "remote.git"
        run(["git", "init", "-q", "-b", "main", self.src])
        run(["git", "init", "-q", "--bare", self.remote])
        for rel in TREE_FILES:
            (self.src / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.src / rel)
        (self.src / "docs").mkdir()
        self.base = self.d / "base"
        self.base.mkdir()
        (self.d / "bin").mkdir()
        (self.d / "docker").mkdir()
        for n in ("volumes", "inuse", "builders"):
            (self.d / "docker" / n).write_text("")
        for n, text in (("make", MAKE_STUB), ("docker", DOCKER_STUB)):
            (self.d / "bin" / n).write_text(text)
            (self.d / "bin" / n).chmod(0o755)
        self.lock = self.d / "op.lock"
        self.commit(1)
        self.tag("v0.1.0")
        self.publish()
        self.installed = "v0.1.0"
        tree = self.base / "v0.1.0"
        run(["git", "clone", "-q", "--no-checkout", self.remote, tree])
        run(["git", "-C", tree, "checkout", "-q", "--detach", "v0.1.0^{commit}"])
        rc, out = self.vt("install", "--tag", "v0.1.0")
        if rc != 0:
            raise RuntimeError(f"install: {out}")

    def built(self):
        """The installed tag's image as an earlier --build kept it, so a
        case's builds are its newer tags' alone."""
        (self.base / f".image-{self.rows()[0][1]}").write_text(f"sha256:{'cd' * 32}\n")

    def made(self) -> str:
        """The make stand-in's log, "" when make never ran."""
        p = self.d / "make.log"
        return p.read_text() if p.exists() else ""

    def write_signers(self, opts: str):
        pub = (self.d / "owner.pub").read_text().split()
        self.signers.write_text(f"{PRINCIPAL} {opts} {pub[0]} {pub[1]}\n")
        self.signers.chmod(0o644)

    def git(self, *args, input=None) -> str:
        return run(["git", "-C", self.src, *args], input=input).stdout.decode().strip()

    def commit(self, seq: int, list_key: str = "owner"):
        (self.src / "crates/release-seq/src").mkdir(parents=True, exist_ok=True)
        (self.src / "crates/release-seq/src/lib.rs").write_text(f"pub const RELEASE_SEQ: u32 = {seq};\n")
        lst = self.src / LIST
        lst.write_text(f"v0.1.0\nseq {seq}\n")
        sig = self.src / f"{LIST}.sig"
        if sig.exists():
            sig.unlink()
        run(["ssh-keygen", "-q", "-Y", "sign", "-f", self.d / list_key, "-n", "kozane-tags", lst])
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"seq {seq}")
        return self.git("rev-parse", "HEAD")

    def tag(self, name: str, key: str = "owner", at: str = "HEAD"):
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={self.d / key}", "tag", "-s", "-m", name, name, at)
        return self.git("rev-parse", f"refs/tags/{name}")

    def forge(self, name: str, mangle):
        """The owner-signed tag object `name`, its text passed through
        `mangle`, stored again and pointed at by refs/tags/name."""
        self.tag(name)
        text = run(["git", "-C", self.src, "cat-file", "tag", f"refs/tags/{name}"]).stdout
        oid = run(["git", "-C", self.src, "mktag"], input=mangle(text)).stdout.decode().strip()
        self.git("update-ref", f"refs/tags/{name}", oid)
        return oid

    def publish(self):
        self.git("push", "-q", "--force", "--prune", str(self.remote), "refs/tags/*:refs/tags/*", "main")

    def vt(self, *args, frm: str = None, seams=None, env=None, popen=False):
        tree = self.base / (frm or self.installed)
        argv = [sys.executable, "-B", str(tree / "tools/verify-tag"), *args, "--base", str(self.base)]
        if "install" not in args:
            argv += ["--url", str(self.remote)]
        argv += ["--root", str(self.root)]
        for k, v in {"--trusted-uid": UID, "--path": "/usr/bin:/bin", "--make": self.d / "bin/make", "--docker": self.d / "bin/docker",
                     "--lock": self.lock, "--os": "linux", **(seams or {})}.items():
            if v is not None:
                argv += [k, str(v)]
        e = dict(os.environ) if env is None else env
        if popen:
            return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e,
                                    start_new_session=True)
        r = subprocess.run(argv, capture_output=True, text=True, env=e)
        return r.returncode, r.stdout + r.stderr

    def rows(self) -> list:
        p = self.base / "verified-tags"
        return [line.split() for line in p.read_text().splitlines()] if p.exists() else []

    def file(self, name: str) -> str:
        p = self.base / name
        return p.read_text() if p.exists() else ""

    def snapshot(self) -> dict:
        return {p.name: p.read_bytes() for p in self.base.iterdir() if p.is_file()} | \
            {p.name + "/": None for p in self.base.iterdir() if p.is_dir()}


def case_order(top) -> list:
    vt = load_vt()
    return [("order: v0.4.0-rc.3 is below v0.4.0", vt.order("v0.4.0-rc.3") < vt.order("v0.4.0"), ""),
            ("order: rc.10 is above rc.9 (a number, not text)", vt.order("v0.4.0-rc.10") > vt.order("v0.4.0-rc.9"), ""),
            ("order: v0.10.0 is above v0.9.0", vt.order("v0.10.0") > vt.order("v0.9.0"), ""),
            ("order: a name that does not parse has no order",
             [vt.order(n) for n in ("v1.0", "v1.0.0-beta.1", "v01.0.0", "1.0.0", "v1.0.0-rc.1/x")] == [None] * 5, "")]


def case_install(top) -> list:
    w = World(top, "install")
    out = []
    row = w.rows()
    out.append(("allow: install records its own tag's row and verified.env",
                len(row) == 1 and row[0][0] == "v0.1.0" and row[0][3] == "1"
                and w.file("verified.env").startswith("TAG=v0.1.0\n"), str(row)))
    other = w.base / "elsewhere"
    run(["git", "clone", "-q", "--no-checkout", w.remote, other])
    run(["git", "-C", other, "checkout", "-q", "--detach", "v0.1.0^{commit}"])
    rc, text = w.vt("install", "--tag", "v0.1.0", frm="elsewhere")
    out.append(("deny: install from a checkout that is not <base>/<tag>", rc == 1 and "install runs from" in text, text))
    shutil.rmtree(other)
    (w.base / "v0.1.0/stray").write_text("x")
    rc, text = w.vt("install", "--tag", "v0.1.0")
    out.append(("deny: install from a checkout that is not clean", rc == 1 and "is not clean" in text, text))
    return out


def case_latest(top) -> list:
    w = World(top, "latest")
    out = []
    w.commit(2)
    w.tag("v0.2.0-rc.1")
    c3 = w.commit(3)
    w.tag("v0.2.0")
    w.tag("release-x")
    w.publish()
    rc, text = w.vt("--latest")
    rows = w.rows()
    out.append(("allow: --latest verifies every newer tag in semver order, the intermediate recorded",
                rc == 0 and [r[0] for r in rows] == ["v0.1.0", "v0.2.0-rc.1", "v0.2.0"], text))
    out.append(("allow: each row's release_seq is release.py's release_seq() of its verified tree",
                [r[3] for r in rows] == ["1", "2", "3"] and rows[-1][2] == c3, str(rows)))
    out.append(("allow: an unparsable tag name is skipped and reported", "skipped 'release-x'" in text, text))
    env = w.file("verified.env")
    out.append(("allow: verified.env names the newest verified tag",
                env == f"TAG=v0.2.0\nKOZANE_TAG_OID={rows[-1][1]}\nCOMMIT={c3}\nRELEASE_SEQ=3\n", env))
    out.append(("allow: each verified tag is a renamed checkout and no .new- is left",
                (w.base / "v0.2.0/.git").is_dir() and (w.base / "v0.2.0-rc.1/.git").is_dir()
                and not any(p.name.startswith(".new-") for p in w.base.iterdir()), ""))
    before = w.snapshot()
    rc, text = w.vt("--latest")
    out.append(("allow: a second run changes nothing", rc == 0 and w.snapshot() == before
                and "nothing newer than v0.2.0" in text, text))
    rc, text = w.vt("--tag", "v0.2.0")
    out.append(("allow: --tag equal to the last verified is a no-op", rc == 0 and w.snapshot() == before, text))
    rc, text = w.vt("--tag", "v0.2.0-rc.1")
    out.append(("deny: --tag older than the last verified is refused",
                rc == 1 and "older than the last verified" in text and w.snapshot() == before, text))
    return out


def case_tag_commit(top) -> list:
    w = World(top, "commit")
    out = []
    c2 = w.commit(2)
    w.tag("v0.2.0")
    w.commit(3)
    w.tag("v0.3.0")
    w.publish()
    rc, text = w.vt("--tag", "v0.2.0", "--commit", "a" * 40)
    out.append(("deny: --tag with another reviewed --commit is refused, nothing recorded",
                rc == 1 and "not the reviewed" in text and len(w.rows()) == 1, text))
    rc, text = w.vt("--tag", "v0.2.0", "--commit", c2)
    out.append(("allow: --tag with its reviewed --commit verifies it and stops there",
                rc == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.2.0"], text))
    return out


def flip_sig(text: bytes) -> bytes:
    """The SSHSIG armour's last signature byte changed: the blob still
    claims the owner's key."""
    head, _, rest = text.partition(b"-----BEGIN SSH SIGNATURE-----\n")
    body, _, tail = rest.partition(b"-----END SSH SIGNATURE-----")
    blob = bytearray(base64.b64decode(b"".join(body.split())))
    blob[-1] ^= 0xFF
    b64 = base64.b64encode(bytes(blob))
    lines = b"".join(b64[i:i + 70] + b"\n" for i in range(0, len(b64), 70))
    return head + b"-----BEGIN SSH SIGNATURE-----\n" + lines + b"-----END SSH SIGNATURE-----" + tail


def truncate_sig(text: bytes) -> bytes:
    head, _, rest = text.partition(b"-----BEGIN SSH SIGNATURE-----\n")
    return head + b"-----BEGIN SSH SIGNATURE-----\n" + rest.split(b"\n")[0] + b"\n"


def case_definite(top) -> list:
    out = []
    for label, make in (
            ("deny: a garbage signature whose blob claims the owner's key is skipped, logged once as refused, and the owner's tag above it verified",
             lambda w: w.forge("v0.2.0", flip_sig)),
            ("deny: a truncated signature block is skipped, logged once as refused, and the owner's tag above it verified",
             lambda w: w.forge("v0.2.0", truncate_sig)),
            ("deny: a tag signed by a key not in allowed_signers is skipped, logged once as refused, and the owner's tag above it verified",
             lambda w: w.tag("v0.2.0", key="junk")),
            ("deny: a lightweight tag is skipped, logged once as refused, and the owner's tag above it verified",
             lambda w: w.git("tag", "v0.2.0")),
            ("deny: a tag object whose header names another tag is skipped, logged once as refused, and the owner's tag above it verified",
             lambda w: (
                w.tag("v0.1.9"), w.git("update-ref", "refs/tags/v0.2.0", w.git("rev-parse", "refs/tags/v0.1.9")),
                w.git("tag", "-d", "v0.1.9")))):
        w = World(top, f"definite-{len(out)}")
        w.commit(2)
        make(w)
        w.commit(3)
        w.tag("v0.3.0")
        w.publish()
        rc, text = w.vt("--latest")
        log = w.file("verify-tag.log")
        out.append((label,
                    rc == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.3.0"] and not (w.base / "v0.2.0").exists()
                    and log.count(" refused v0.2.0 ") == 1 and "refused" in text, text + log))
        if len(out) == 1:
            # A refused tag above the last verified stays a candidate.
            w.commit(4)
            w.forge("v0.4.0", flip_sig)
            w.publish()
            w.vt("--latest")
            log = w.file("verify-tag.log")
            rc, text = w.vt("--latest")
            out.append(("allow: a refused tag's log entry is not written again on the next run",
                        rc == 0 and log.count(" refused v0.4.0 ") == 1 and w.file("verify-tag.log") == log
                        and "was refused before; skipped" in text, w.file("verify-tag.log") + text))
    return out


def case_blocking(top) -> list:
    w = World(top, "blocking")
    out = []
    w.commit(2, list_key="junk")
    w.tag("v0.2.0")
    w.commit(3)
    w.tag("v0.3.0")
    w.publish()
    before = w.snapshot()
    rc, text = w.vt("--latest")
    after = {k: v for k, v in w.snapshot().items() if k != "verify-tag.log"}
    out.append(("deny: an owner-signed tag whose pre-M11 list signature fails blocks the next tag",
                rc == 3 and "blocked" in text and [r[0] for r in w.rows()] == ["v0.1.0"], text))
    out.append(("deny: a failing check leaves no <tag>, no .new- clone and the old record",
                after == before and not (w.base / "v0.2.0").exists() and not (w.base / ".new-v0.2.0").exists(),
                str(sorted(after))))
    rc, text = w.vt("--latest")
    out.append(("deny: a blocking tag still blocks on the next run", rc == 3 and len(w.rows()) == 1, text))
    w.git("tag", "-d", "v0.2.0")
    w.publish()
    rc, text = w.vt("--latest")
    out.append(("allow: once the blocking tag is deleted from the remote the next verifies",
                rc == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.3.0"], text))
    return out


def case_health(top) -> list:
    out = []
    w = World(top, "health")
    w.commit(2)
    w.tag("v0.2.0")
    w.publish()
    before = w.snapshot()

    def transient(label, seams=None):
        rc, text = w.vt("--latest", seams=seams)
        snap = {k: v for k, v in w.snapshot().items() if k != "verify-tag.log"}
        out.append((label, rc == 2 and "transient" in text and snap == {k: v for k, v in before.items()
                                                                        if k != "verify-tag.log"}, text))

    nokeygen = w.d / "nokeygen"
    nokeygen.mkdir()
    (nokeygen / "git").symlink_to("/usr/bin/git")
    transient("deny: a missing ssh-keygen stops the run, recording nothing", {"--path": nokeygen})
    w.signers.chmod(0o000)
    transient("deny: an unreadable signer file stops the run, recording nothing")
    w.signers.chmod(0o666)
    transient("deny: a signer file others can write stops the run, recording nothing")
    w.signers.chmod(0o644)
    w.write_signers('namespaces="kozane-tags"')
    transient("deny: a signer line missing git stops the run at the check and records nothing")
    log = w.file("verify-tag.log")
    out.append(("deny: transient failures write one verify-tag.log line per day",
                log.count(" transient ") == 1, log))
    transient("deny: a signer line missing git stops the run on the next day too", {"--now": 2_000_000_000})
    out.append(("deny: a transient failure on a new day writes a second line",
                w.file("verify-tag.log").count(" transient ") == 2, w.file("verify-tag.log")))
    w.write_signers('namespaces="git"')
    transient("deny: a broken known-good check (no kozane-tags) stops the run")
    w.write_signers('namespaces="git,kozane-tags"')
    rc, text = w.vt("--latest")
    out.append(("allow: after the signer line is fixed the tag verifies (not refused as older)",
                rc == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.2.0"]
                and " refused " not in w.file("verify-tag.log"), text))
    # The row's object is the one checked, never one chosen by ref order.
    w2 = World(top, "health-junk")
    tree = w2.base / "v0.1.0"
    run(["git", "-C", tree, "-c", "gpg.format=ssh", "-c", f"user.signingkey={w2.d / 'junk'}",
         "tag", "-s", "-m", "junk", "v9.9.9", "HEAD"])
    w2.commit(2)
    w2.tag("v0.2.0")
    w2.publish()
    rc, text = w2.vt("--latest")
    out.append(("allow: a junk tag beside the recorded one at HEAD is not the one checked",
                rc == 0 and [r[0] for r in w2.rows()] == ["v0.1.0", "v0.2.0"], text))
    w3 = World(top, "health-from")
    run(["git", "-C", w3.base / "v0.1.0", "-c", "gpg.format=ssh", "-c", f"user.signingkey={w3.d / 'junk'}",
         "tag", "-s", "-m", "junk", "v9.9.9", "HEAD"])
    junk = run(["git", "-C", w3.base / "v0.1.0", "rev-parse", "refs/tags/v9.9.9"]).stdout.decode().strip()
    rows = w3.file("verified-tags")
    c1 = w3.rows()[0][2]
    (w3.base / "verified-tags").write_text(f"v0.1.0 {junk} {c1} 1\n")
    w3.commit(2)
    w3.tag("v0.2.0")
    w3.publish()
    rc, text = w3.vt("--latest")
    out.append(("deny: a verified-tags row at HEAD naming a tag object not signed under git stops the run",
                rc == 2 and "not signed by the owner's key" in text and len(w3.rows()) == 1
                and not (w3.base / "v0.2.0").exists(), text))
    (w3.base / "verified-tags").write_text(rows + "v0.1.0 zz\n")
    rc, text = w3.vt("--latest")
    out.append(("deny: a malformed verified-tags stops the run at the check",
                rc == 2 and "verified-tags" in text and not (w3.base / "v0.2.0").exists(), text))
    return out


def case_moved(top) -> list:
    """A repin moves the units to the newest verified checkout: verify-tag
    run from it checks itself against the row an earlier run recorded."""
    out = []
    w = World(top, "moved")
    w.commit(2)
    w.tag("v0.2.0")
    w.commit(3)
    w.tag("v0.3.0")
    w.publish()
    rc, text = w.vt("--latest")
    ok = rc == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.2.0", "v0.3.0"]
    rc, text = w.vt("--latest", frm="v0.3.0")
    out.append(("allow: verify-tag run from a checkout an earlier --latest recorded passes its health",
                ok and rc == 0 and "nothing newer than v0.3.0" in text, text))
    w.commit(4)
    w.tag("v0.4.0")
    w.publish()
    rc, text = w.vt("--latest", frm="v0.2.0")
    out.append(("allow: verify-tag run from an older recorded checkout checks its own row, not the newest",
                rc == 0 and [r[0] for r in w.rows()][-1] == "v0.4.0", text))

    w2 = World(top, "moved-unrecorded")
    w2.commit(2)
    w2.tag("v0.2.0")
    w2.publish()
    run(["git", "clone", "-q", "--no-checkout", w2.remote, w2.base / "unrecorded"])
    run(["git", "-C", w2.base / "unrecorded", "checkout", "-q", "--detach", "v0.2.0^{commit}"])
    rc, text = w2.vt("--latest", frm="unrecorded")
    out.append(("deny: verify-tag run from a checkout with no verified-tags row stays transient, recording nothing",
                rc == 2 and "has no row" in text and len(w2.rows()) == 1 and not (w2.base / "v0.2.0").exists(), text))

    # A row naming this HEAD whose tag object is the owner's but at another commit.
    w3 = World(top, "moved-elsewhere")
    w3.commit(2)
    w3.tag("v0.2.0")
    w3.publish()
    # An owner-signed object naming v0.1.0 at the next commit, never published.
    w3.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={w3.d / 'owner'}", "tag", "-s", "-f", "-m", "v0.1.0",
           "v0.1.0", "HEAD")
    run(["git", "-C", w3.base / "v0.1.0", "fetch", "-q", w3.src, "refs/tags/v0.1.0:refs/elsewhere/v0.1.0"])
    other = run(["git", "-C", w3.base / "v0.1.0", "rev-parse", "refs/elsewhere/v0.1.0"]).stdout.decode().strip()
    c1 = w3.rows()[0][2]
    (w3.base / "verified-tags").write_text(f"v0.1.0 {other} {c1} 1\n")
    rc, text = w3.vt("--latest")
    out.append(("deny: a row at HEAD whose tag object is another commit's stays transient, recording nothing",
                rc == 2 and "not this checkout's HEAD" in text and len(w3.rows()) == 1
                and not (w3.base / "v0.2.0").exists(), text))
    return out


def case_own_row(top) -> list:
    """Health binds this checkout, <base>/<tag>, to its own row: an rc and
    its release share a commit, each in its own clone, and the rc's older
    clone lacks the release's tag object (func F16)."""
    out = []
    w = World(top, "own-rc")
    w.commit(2)
    w.tag("v0.2.0-rc.1")
    w.publish()
    rc1, text1 = w.vt("--latest")
    final = w.tag("v0.2.0")
    w.publish()
    rc2, text2 = w.vt("--latest")
    w.commit(3)
    w.tag("v0.3.0")
    w.publish()
    lacks = run(["git", "-C", w.base / "v0.2.0-rc.1", "cat-file", "-e", final], check=False).returncode != 0
    rc, text = w.vt("--latest", frm="v0.2.0-rc.1")
    out.append(("allow: run from an rc's checkout whose release, at the same commit, was recorded later from "
                "another clone, health checks the rc's own row",
                rc1 == 0 and rc2 == 0 and lacks and rc == 0
                and [r[0] for r in w.rows()] == ["v0.1.0", "v0.2.0-rc.1", "v0.2.0", "v0.3.0"],
                text1 + text2 + text))

    w2 = World(top, "own-other")
    c2 = w2.commit(2)
    w2.tag("v0.2.0")
    w2.publish()
    rc1, text1 = w2.vt("--latest")
    w2.commit(3)
    w2.tag("v0.3.0")
    w2.publish()
    run(["git", "clone", "-q", "--no-checkout", w2.remote, w2.base / "v0.2.0-rc.1"])
    run(["git", "-C", w2.base / "v0.2.0-rc.1", "checkout", "-q", "--detach", c2])
    rc, text = w2.vt("--latest", frm="v0.2.0-rc.1")
    out.append(("deny: a checkout with no row of its own beside another tag's row at its HEAD stays transient",
                rc1 == 0 and rc == 2 and "has no row" in text and not (w2.base / "v0.3.0").exists(), text1 + text))
    outside = w2.d / "elsewhere/v0.2.0"
    run(["git", "clone", "-q", "--no-checkout", w2.remote, outside])
    run(["git", "-C", outside, "checkout", "-q", "--detach", c2])
    rc, text = w2.vt("--latest", frm="../elsewhere/v0.2.0")
    out.append(("deny: a clone outside the base at a verified commit, named for its tag, stays transient",
                rc == 2 and "is not one under" in text and not (w2.base / "v0.3.0").exists(), text))
    (w2.base / "v0.2.0").rename(w2.d / "linked")
    (w2.base / "v0.2.0").symlink_to(w2.d / "linked")
    rc, text = w2.vt("--latest", frm="../linked")
    out.append(("deny: a checkout outside the base that <base>/<tag> links to stays transient",
                rc == 2 and "is not one under" in text and not (w2.base / "v0.3.0").exists(), text))
    (w2.base / "v0.2.0").unlink()
    (w2.d / "linked").rename(w2.base / "v0.2.0")
    (w2.base / "v0.2.0/stray").write_text("x\n")
    rc, text = w2.vt("--latest", frm="v0.2.0")
    out.append(("deny: a checkout with an untracked file stays transient",
                rc == 2 and "is not clean" in text and not (w2.base / "v0.3.0").exists(), text))
    (w2.base / "v0.2.0/stray").unlink()
    (w2.base / "v0.2.0/tools/__pycache__").mkdir()
    (w2.base / "v0.2.0/tools/__pycache__/x.pyc").write_bytes(b"")
    rc, text = w2.vt("--latest", frm="v0.2.0")
    out.append(("allow: ignored files in the checkout (the units' __pycache__) pass its health",
                rc == 0 and (w2.base / "v0.3.0").is_dir(), text))
    return out


def case_env(top) -> list:
    """verified.env's values have write_env's shapes, else ValueError."""
    vt = load_vt()
    out = []
    base = top / "env-shape"
    base.mkdir()
    row = ("v0.4.0-rc.3", "1" * 40, "2" * 40, 3)
    vt.write_env(base, row, None)
    plain = vt.read_env(base)
    vt.write_env(base, row, f"sha256:{'ab' * 32}")
    built = vt.read_env(base)
    out.append(("allow: read_env reads what write_env writes, with and without KOZANE_IMAGE",
                plain == {"TAG": "v0.4.0-rc.3", "KOZANE_TAG_OID": "1" * 40, "COMMIT": "2" * 40, "RELEASE_SEQ": "3"}
                and built == {**plain, "KOZANE_IMAGE": f"sha256:{'ab' * 32}"}, f"{plain} {built}"))
    good = {"TAG": "v0.4.0", "KOZANE_TAG_OID": "1" * 40, "COMMIT": "2" * 40, "RELEASE_SEQ": "3",
            "KOZANE_IMAGE": f"sha256:{'ab' * 32}"}
    for label, key, value in (("TAG a path, not a tag name", "TAG", "v0.4.0/../x"),
                              ("KOZANE_TAG_OID not 40 hex", "KOZANE_TAG_OID", "1" * 39 + "g"),
                              ("COMMIT not 40 hex", "COMMIT", "2" * 41),
                              ("RELEASE_SEQ not a row's digits", "RELEASE_SEQ", "03"),
                              ("KOZANE_IMAGE not sha256:<64 hex>", "KOZANE_IMAGE", "alpine:latest")):
        (base / "verified.env").write_text("".join(f"{k}={value if k == key else v}\n" for k, v in good.items()))
        try:
            vt.read_env(base)
            ok, why = False, "read"
        except ValueError as e:
            ok, why = key in str(e), str(e)
        out.append((f"deny: read_env refuses {label}", ok, why))
    return out


def case_base(top) -> list:
    out = []
    w = World(top, "base")
    w.commit(2)
    w.tag("v0.2.0")
    w.publish()
    rc, text = w.vt("--latest", seams={"--trusted-uid": UID + 1})
    out.append(("deny: Linux: a base not root's (the trusted uid) stops the run",
                rc == 2 and "is not a directory of root's" in text and len(w.rows()) == 1, text))
    w.base.chmod(0o775)
    rc, text = w.vt("--latest")
    out.append(("deny: Linux: a base others can write stops the run", rc == 2 and "only it can write" in text, text))
    w.base.chmod(0o755)
    rc, text = w.vt("--latest", seams={"--os": "macos", "--owner-uid": UID + 1})
    out.append(("deny: macOS: a base not the owner's stops the run",
                rc == 2 and "of the owner's" in text and len(w.rows()) == 1, text))
    rc, text = w.vt("--latest", seams={"--os": "macos", "--owner-uid": UID})
    out.append(("allow: macOS: the owner's base", rc == 0 and len(w.rows()) == 2, text))
    return out


def case_resume(top) -> list:
    out = []
    w = World(top, "resume")
    w.commit(2)
    oid = w.tag("v0.2.0")
    w.publish()
    # A run killed after the rename, before the record.
    run(["git", "clone", "-q", "--no-checkout", w.remote, w.base / "v0.2.0"])
    run(["git", "-C", w.base / "v0.2.0", "checkout", "-q", "--detach", "v0.2.0^{commit}"])
    (w.base / ".new-v0.3.0").mkdir()
    rc, text = w.vt("--latest")
    out.append(("allow: a checkout renamed by a killed run is checked again and recorded",
                rc == 0 and w.rows()[-1][:2] == ["v0.2.0", oid], text))
    w2 = World(top, "resume-dirty")
    w2.commit(2)
    w2.tag("v0.2.0")
    w2.publish()
    run(["git", "clone", "-q", "--no-checkout", w2.remote, w2.base / "v0.2.0"])
    run(["git", "-C", w2.base / "v0.2.0", "checkout", "-q", "--detach", "v0.2.0^{commit}"])
    (w2.base / "v0.2.0/planted").write_text("x")
    rc, text = w2.vt("--latest")
    out.append(("deny: a renamed checkout that is not clean blocks, not recorded",
                rc == 3 and "is not clean" in text and len(w2.rows()) == 1, text))
    w3 = World(top, "resume-new")
    w3.commit(2)
    w3.tag("v0.2.0")
    w3.publish()
    (w3.base / ".new-v0.2.0").mkdir()
    (w3.base / ".new-v0.2.0/debris").write_text("x")
    rc, text = w3.vt("--latest")
    out.append(("allow: a .new-<tag> a killed run left is removed and the tag cloned again",
                rc == 0 and len(w3.rows()) == 2 and not (w3.base / "v0.2.0/debris").exists(), text))
    return out


def killing_path(w: World, tool: str, test: str) -> pathlib.Path:
    """A --path whose `tool` SIGKILLs itself when `test` (sh, over "$@";
    ssh-keygen's stdin is in $t) holds, else runs the real one."""
    d = w.d / f"kill-{tool}"
    d.mkdir()
    other = "git" if tool == "ssh-keygen" else "ssh-keygen"
    real = shutil.which(tool, path="/usr/bin:/bin")
    # Only ssh-keygen is given stdin (the signed bytes); git's is left alone.
    stdin = 't=$(/usr/bin/mktemp -p .)\n/bin/cat > "$t"\n' if tool == "ssh-keygen" else ""
    replay = 'exec 0<"$t"\n/bin/rm -f "$t"\n' if tool == "ssh-keygen" else ""
    (d / tool).write_text(f'#!/bin/sh\n{stdin}if {test}; then /bin/rm -f "$t"; kill -9 $$; fi\n{replay}exec {real} "$@"\n')
    (d / tool).chmod(0o755)
    (d / other).symlink_to(shutil.which(other, path="/usr/bin:/bin"))
    return d


def case_signal(top) -> list:
    """A verifier ended by a signal examined nothing: transient, never a
    refused or blocked line, and the next run verifies."""
    out = []
    for label, tool, test, seq in (
            ("deny: ssh-keygen killed checking a tag's signature is transient, never logged refused",
             "ssh-keygen", "/bin/grep -qx 'tag v0.2.0' \"$t\"", 2),
            ("deny: ssh-keygen killed checking a tag's pre-M11 list is transient, never logged blocked",
             "ssh-keygen", "/bin/grep -qx 'seq 2' \"$t\"", 2),
            ("deny: git killed in a checkout's status check is transient, never logged blocked",
             "git", 'case " $* " in *" status "*) true;; *) false;; esac', 2)):
        w = World(top, f"signal-{len(out)}")
        w.commit(seq)
        w.tag("v0.2.0")
        w.publish()
        rc, text = w.vt("--latest", seams={"--path": killing_path(w, tool, test)})
        log = w.file("verify-tag.log")
        killed = rc == 2 and "ended by signal 9" in text and len(w.rows()) == 1 \
            and " refused " not in log and " blocked " not in log
        rc2, text2 = w.vt("--latest")
        out.append((label, killed and rc2 == 0 and [r[0] for r in w.rows()] == ["v0.1.0", "v0.2.0"],
                    f"{rc} {text}\n{log}\n{rc2} {text2}"))
    return out


def case_clean_env(top) -> list:
    w = World(top, "env")
    w.commit(2)
    w.tag("v0.2.0")
    w.publish()
    env = dict(os.environ, GIT_DIR=str(w.d / "nowhere"), GIT_WORK_TREE=str(w.d / "nowhere"),
               GIT_CONFIG_PARAMETERS="'url.file:///nonexistent.insteadOf'='" + str(w.remote) + "'")
    rc, text = w.vt("--latest", env=env)
    return [("allow: the caller's git variables reach no git step (D18's one environment)",
             rc == 0 and len(w.rows()) == 2, text)]


def case_build(top) -> list:
    out = []
    w = World(top, "build")
    w.built()
    w.commit(2)
    oid = w.tag("v0.2.0")
    w.publish()
    rc, text = w.vt("--latest", "--build")
    mlog = (w.d / "make.log").read_text()
    env = w.file("verified.env")
    out.append(("allow: --build runs make verified with the tag object in the new clone, before the rename",
                rc == 0 and mlog == f"-C {w.base}/.new-v0.2.0/docker verified oid={oid}\n", mlog + text))
    out.append(("allow: --build records KOZANE_IMAGE in verified.env",
                env.endswith(f"RELEASE_SEQ=2\nKOZANE_IMAGE=sha256:{'ab' * 32}\n"), env))
    rc, text = w.vt("--latest", "--build")
    out.append(("allow: a built tag is not built again", rc == 0 and (w.d / "make.log").read_text() == mlog, text))

    w2 = World(top, "build-fail")
    w2.built()
    w2.commit(2)
    oid2 = w2.tag("v0.2.0")
    w2.publish()
    (w2.d / "make.mode").write_text("fail")
    rc, text = w2.vt("--latest", "--build")
    out.append(("deny: make verified failing once is transient: no <tag>, no row",
                rc == 2 and not (w2.base / "v0.2.0").exists() and len(w2.rows()) == 1, text))
    rc, text = w2.vt("--latest", "--build")
    out.append(("deny: make verified failing the second time blocks the tag",
                rc == 3 and "a second time" in text and len(w2.rows()) == 1
                and f" blocked v0.2.0 {oid2} " in w2.file("verify-tag.log"), text))

    w3 = World(top, "build-kill")
    w3.built()
    w3.commit(2)
    oid3 = w3.tag("v0.2.0")
    w3.publish()
    (w3.d / "docker/volumes").write_text(f"kozane-cargo-{OTHER_OID}\nkozane-tools-{OTHER_OID}\n")
    (w3.d / "make.mode").write_text("hang")
    p = w3.vt("--latest", "--build", popen=True)
    started = False
    try:
        for _ in range(600):
            if (w3.d / "started").exists():
                started = True
                break
            try:
                p.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                pass
    finally:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    (w3.d / "make.mode").write_text("ok")
    (w3.d / "docker.log").write_text("")
    rc, text = w3.vt("--latest", "--build")
    dlog = (w3.d / "docker.log").read_text()
    out.append(("allow: after a killed --build the next run removes this oid's volume and builder and builds again",
                started and rc == 0 and f"volume rm kozane-cargo-{oid3}\n" in dlog
                and f"buildx rm kozane-d18-{oid3}\n" in dlog and len(w3.rows()) == 2, dlog + text))
    out.append(("deny: a killed --build's cleanup removes no other oid's volume",
                OTHER_OID not in dlog.replace(f"ps -a -q --filter volume=kozane-cargo-{OTHER_OID}", "")
                and f"kozane-cargo-{OTHER_OID}" in (w3.d / "docker/volumes").read_text(), dlog))

    # The installed tag has no image; a newer tag blocks (func F21).
    w5 = World(top, "build-installed")
    oid1 = w5.rows()[0][1]
    w5.commit(2, list_key="junk")
    w5.tag("v0.2.0")
    w5.publish()
    # The units' python has run from the installed checkout.
    (w5.base / "v0.1.0/tools/__pycache__").mkdir()
    (w5.base / "v0.1.0/tools/__pycache__/x.pyc").write_bytes(b"")
    rc, text = w5.vt("--latest", "--build")
    env = w5.file("verified.env")
    out.append(("allow: --build builds the installed tag's missing image, in a new clone, though a newer tag blocks",
                rc == 3 and f"-C {w5.base}/.build-v0.1.0/docker verified oid={oid1}\n" in w5.made()
                and not (w5.base / ".build-v0.1.0").exists()
                and env.startswith("TAG=v0.1.0\n") and f"KOZANE_IMAGE=sha256:{'ab' * 32}\n" in env, text))

    w6 = World(top, "build-installed-blocked")
    oid1 = w6.rows()[0][1]
    w6.commit(2)
    w6.tag("v0.2.0")
    w6.publish()
    (w6.d / "make.mode").write_text(f"fail {oid1}")
    (w6.base / f".build-failed-{oid1}").write_text("earlier\n")
    rc, text = w6.vt("--latest", "--build")
    env = w6.file("verified.env")
    out.append(("deny: the installed tag's image failing twice blocks it alone, logged; the newer tag goes on",
                rc == 3 and f" blocked v0.1.0 {oid1} " in w6.file("verify-tag.log")
                and [r[0] for r in w6.rows()] == ["v0.1.0", "v0.2.0"] and env.startswith("TAG=v0.2.0\n"), text))

    w7 = World(top, "build-installed-once")
    oid1 = w7.rows()[0][1]
    (w7.d / "make.mode").write_text("fail")
    (w7.base / f".build-failed-{oid1}").write_text("earlier\n")
    rc1, text1 = w7.vt("--latest", "--build")
    rc, text = w7.vt("--latest", "--build")
    out.append(("deny: the installed tag's blocked image is not built again nor logged again",
                rc1 == 3 and rc == 3 and w7.made().count(oid1) == 1
                and w7.file("verify-tag.log").count(" blocked v0.1.0 ") == 1, text1 + text))

    w8 = World(top, "build-installed-moved")
    w8.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={w8.d / 'owner'}", "tag", "-s", "-f", "-m", "again",
           "v0.1.0", "HEAD")
    w8.publish()
    rc, text = w8.vt("--latest", "--build")
    out.append(("deny: the installed tag's image is not built when the remote's tag is no longer the recorded one",
                rc == 3 and " blocked v0.1.0 " in w8.file("verify-tag.log") and "KOZANE_IMAGE" not in w8.file("verified.env")
                and not (w8.d / "make.log").exists(), text))

    w4 = World(top, "build-inuse")
    w4.built()
    w4.commit(2)
    oid4 = w4.tag("v0.2.0")
    w4.publish()
    (w4.d / "docker/volumes").write_text(f"kozane-cargo-{oid4}\n")
    (w4.d / "docker/inuse").write_text(f"c0ffee kozane-cargo-{oid4}\n")
    rc, text = w4.vt("--latest", "--build")
    out.append(("deny: a leftover volume in use is not removed and the run stops",
                rc == 2 and "in use" in text and "volume rm" not in (w4.d / "docker.log").read_text(), text))
    return out


def case_record(top) -> list:
    vt = load_vt()
    base = top / "record"
    base.mkdir()
    out = []
    a, c = "1" * 40, "2" * 40
    wrote = vt.record_tag(base, "v0.4.0", a, c, 3)
    again = vt.record_tag(base, "v0.4.0", a, c, 3)
    out.append(("allow: record_tag appends a row once and read_rows reads it back",
                wrote and not again and vt.read_rows(base) == [("v0.4.0", a, c, 3)], ""))
    try:
        vt.record_tag(base, "v0.4.0", a, c, 4)
        ok = False
    except ValueError:
        ok = True
    out.append(("deny: record_tag refuses another row for a recorded tag", ok, ""))
    try:
        vt.record_tag(base, "v0.4.0/../x", a, c, 4)
        ok = False
    except ValueError:
        ok = True
    out.append(("deny: record_tag refuses a tag name that does not parse", ok, ""))
    (base / "verified-tags").write_text("v0.4.0 zz\n")
    try:
        vt.read_rows(base)
        ok = False
    except ValueError:
        ok = True
    out.append(("deny: read_rows refuses a malformed row", ok, ""))
    return out


HOLDER = """
import sys
sys.path.insert(0, {tools!r})
import oplock
with oplock.held({lock!r}, {name!r}):
    print("held", flush=True)
    sys.stdin.read()
"""

TAKER = """
import sys
sys.path.insert(0, {tools!r})
import oplock
try:
    with oplock.held({lock!r}, "second"):
        print("proceeds")
except oplock.Busy as e:
    print(f"refused: {{e}}")
"""

PRIVATE = """
import os, pathlib, sys
sys.path.insert(0, {tools!r})
import oplock
oplock.LINUX_DIR = {d!r}
lock = pathlib.Path(oplock.LINUX_DIR) / "docker.lock"
try:
    with oplock.held(lock, "first"):
        st = os.lstat(oplock.LINUX_DIR)
        print(f"held {{st.st_mode & 0o7777:04o}}")
        try:
            with oplock.held(lock, "second"):
                print("second proceeds")
        except oplock.Busy as e:
            print(f"second refused: {{e}}")
except oplock.Busy as e:
    print(f"refused: {{e}}")
"""


def case_lock(top) -> list:
    out = []
    lock = str(top / "n6.lock")
    tools = str(ROOT / "tools")

    def holder():
        p = subprocess.Popen([sys.executable, "-B", "-c", HOLDER.format(tools=tools, lock=lock, name="holder-one")],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        return p, p.stdout.readline()

    def take() -> str:
        return run([sys.executable, "-B", "-c", TAKER.format(tools=tools, lock=lock)], env=dict(os.environ)).stdout.decode()

    p, line = holder()
    got = take()
    out.append(("deny: N6 a second run after the holder signals refuses and names the holder",
                line == "held\n" and got.startswith("refused:") and "holder-one" in got, got))
    p.stdin.close()
    p.wait()
    got = take()
    out.append(("allow: N6 after the holder exits the next run proceeds", got == "proceeds\n", got))
    p, line = holder()
    os.kill(p.pid, signal.SIGKILL)
    p.wait()
    got = take()
    out.append(("allow: N6 after the holder is killed with SIGKILL the next run proceeds",
                line == "held\n" and got == "proceeds\n", got))
    w = World(top, "lock")
    w.commit(2)
    w.tag("v0.2.0")
    w.publish()
    p = subprocess.Popen([sys.executable, "-B", "-c", HOLDER.format(tools=tools, lock=str(w.lock), name="keyhost-ops")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    rc, text = w.vt("--latest", "--build")
    p.stdin.close()
    p.wait()
    out.append(("deny: N6 verify-tag --build waits (transient) while another docker job holds the lock, naming it",
                line == "held\n" and rc == 2 and "transient" in text and "keyhost-ops" in text and len(w.rows()) == 1
                and not (w.d / "make.log").exists(), text))
    # Linux: the lock's directory (oplock.LINUX_DIR, /run/kozane) is the
    # caller's alone: made 0700 when absent; a link or one open to others
    # is refused, never shared (sec F2).
    def private(d: pathlib.Path) -> str:
        return run([sys.executable, "-B", "-c", PRIVATE.format(tools=tools, d=str(d))],
                   env=dict(os.environ)).stdout.decode()

    got = private(top / "run-kozane")
    out.append(("allow: N6 the Linux lock's directory is made 0700; a second taker is refused naming the first",
                got.startswith("held 0700\nsecond refused:") and "first" in got.split("\n")[1], got))
    real = top / "run-real"
    real.mkdir(mode=0o700)
    (top / "run-link").symlink_to(real)
    got = private(top / "run-link")
    out.append(("deny: N6 a Linux lock directory that is a link is refused", got.startswith("refused:")
                and "a link is not followed" in got and not (real / "docker.lock").exists(), got))
    shared = top / "run-shared"
    shared.mkdir()
    shared.chmod(0o755)
    got = private(shared)
    out.append(("deny: N6 a Linux lock directory others can read is refused",
                got.startswith("refused:") and "mode 0755" in got and not (shared / "docker.lock").exists(), got))
    return out


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    with tempfile.TemporaryDirectory(prefix="vt-") as d:
        top = pathlib.Path(d)
        for case in (case_order, case_install, case_latest, case_tag_commit, case_definite, case_blocking,
                     case_health, case_moved, case_own_row, case_env, case_base, case_resume, case_signal, case_clean_env, case_build, case_record, case_lock):
            try:
                got = case(top)
            except (Exception, SystemExit) as e:  # a fixture that breaks is that function's failing line
                got = [(f"{case.__name__}: {type(e).__name__}: {e}", False, "")]
                broken = True
            for name, ok, text in got:
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"),
                      flush=True)
            results += got
    bad = sum(not ok for _, ok, _ in results)
    if not broken:
        print(f"VERIFY-TAG-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
