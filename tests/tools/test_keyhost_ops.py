"""tools/keyhost-ops (ops automation plan C10) in-process, against the real
exchange: its client's ssh is a stand-in that runs tools/exchange serve
(the peer named by the key file) over a spool under a fixture root, so the
ACL, the tar rules and put-equal are the exchange's own. keyhost-docker is a
stand-in (FakeDocker) that states its contract: release writes --out/release;
log-release logs one leaf and writes the hand-off with the proof attached;
render writes the draft; sign stages draft.bin and diff.sha256, and with
--diff-sha256 signs the next ledger entry; log-bundle logs one leaf,
attaches the proof to the ledger and writes its --out; finish-from-ledger
writes the --out from the attached proof and logs nothing. Faults make a
step stop part way (a killed run). The owner's FIDO key is an ssh-keygen
test key (the seam is the key path); allowed_signers names it. The
monitor's status key is another test key, pinned by fingerprint. The
hand-off check is keyhost's real handed_on over a fixture KEYDIR.

Cases: release (all steps; a second run changes nothing; a killed release
and a killed log-release resumed with a new --out; the package's commit;
a key file in the put directory; no KOZANE_IMAGE; X's package released
while verified.env names Y, each from its own row's checkout, image and
oid, a row's missing image or checkout refused with no other tag's taken,
a pkg-public at an unverified commit skipped, named; the high-water mark:
the owner's, moved on a put, an offer at or below it or above
verified.env's tag never run, absent, empty or malformed refused, never
seeded; an offer at the mark's tag put again from its logged hand-off
when the put marker is missing, never below the mark; of two rows
at a commit the newer, an .image-<oid> link or directory refused; run_docker
itself through a keyhost-docker stand-in in each checkout); release --existing
(verify passes and puts, with --release-seq passed on; verify fails; a
--release-seq that is no number; another release-pub; the docker argv
mounts no KEYDIR path; --existing and --release-seq each refused alone); floor (all steps and bundle.sig over the statement;
the statement beside the typed digest; two fleets, none; a pending draft
equal to a fresh render restarts, a differing one refuses; a sign done is
not signed again; a log killed after the proof was attached finishes from
the ledger and logs nothing; bundle.sig present skips the touch, a bad one
refuses; a second run changes nothing; another --min-release while one is
under way; a typed digest that is not one; a signed version nobody logged);
sign-status (signs; a wrong monitor key, an altered status, an ID that is
not its time; each time bound at its instant and one second inside; not
accepted, not matched; the release the gateway accepted while a newer tag
is recorded; two commits at the accepted release_seq, each judged: a
mismatch refuses, a `no` beside a match is printed and needs the status's
sha256 typed; tails listed need it typed; ssh-keygen killed
or absent checking the monitor's signature is a wait; done skips);
ssh_keygen (the configured one signs and verifies; absent, PATH's resolved
to an absolute path; a relative one refused); main (preflight first, the
lock for release and floor only, each refused while it is held).

Usage: python3 -B tests/tools/test_keyhost_ops.py
Prints "KEYHOST-OPS-CASES <n>" and exits non-zero on any mismatch.
"""

import base64
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import oplock  # noqa: E402
import xfer  # noqa: E402


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


M = load("keyhost-ops")
VT = M.verify_tag
TAG, OID, COMMIT, SEQ = "v0.4.0-rc.3", "a" * 40, "c" * 40, 3
IMAGE = "sha256:" + "ab" * 32
IMAGE_Y = "sha256:" + "cd" * 32
PRINCIPAL = "github.com@jpng.jp"
T0 = 1_800_000_000
GATEWAY = "gw1"

# The stand-in ssh: the peer is the key file's name, the request the last
# argument; tools/exchange serve answers it over the fixture spool.
SSH = r'''#!/usr/bin/env python3
import os, pathlib, sys
a = sys.argv[1:]
peer = pathlib.Path(a[a.index("-i") + 1]).name
os.execve(sys.executable, [sys.executable, "-B", "{exchange}", "serve", peer, "--root", "{root}", "--trusted-uid", "0"],
          {{**os.environ, "SSH_ORIGINAL_COMMAND": a[-1]}})
'''


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def keygen(path: pathlib.Path) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", path.name, "-f", str(path)], check=True)
    return " ".join(pathlib.Path(f"{path}.pub").read_text().split()[:2])


def tree(files: dict, d: pathlib.Path) -> pathlib.Path:
    for name, data in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return d


class FakeDocker:
    """tools/keyhost-docker's contract (and `docker run` for --existing)."""

    def __init__(self, w):
        self.w, self.log, self.fail, self.leaves, self.diff = w, [], set(), 0, None
        self.verify_fails, self.leak = False, False
        # (command, checkout, KOZANE_IMAGE, KOZANE_TAG_OID) of each
        # keyhost-docker run: the pair it runs from.
        self.pairs = []

    def __call__(self, argv, capture=False):
        argv = [str(x) for x in argv]
        self.log.append(argv)
        if argv[0] != "docker":
            ops = self.w.ops
            self.pairs.append((argv[1], str(pathlib.Path(argv[0]).parents[1]), ops.pinned_image, ops.tag_oid))
        if argv[0] == "docker":
            if self.verify_fails:
                raise M.Refused("keyhost-ops: docker run exited 1")
            return b""
        cmd, args = argv[1], argv[3:]

        def opt(flag):
            return pathlib.Path(args[args.index(flag) + 1])

        def stop():
            raise M.Refused(f"keyhost-ops: keyhost-docker {cmd} exited 1 (fault)")
        if cmd == "release":
            out, commit = opt("--out"), (opt("--pkg") / "commit").read_text().strip()
            files = {"manifest": f"commit={commit}\nrelease_seq=3\n", "manifest.sig": "sig", "published.img": "img",
                     "boot.desc": "desc", "u-boot.bin": "fw", "kozane-vm": "vm"}
            if "release" in self.fail:
                tree({"release/manifest": files["manifest"]}, out)
                stop()
            tree({f"release/{k}": v for k, v in files.items()}, out)
        elif cmd == "log-release":
            rel, out = opt("--release"), opt("--out")
            self.leaves += 1
            if "log-release" in self.fail:
                tree({"checked": "x"}, out)
                stop()
            shutil.copytree(rel, out / "release")
            (out / "release/manifest.sigsum-proof").write_text(f"proof {self.leaves}\n")
            shutil.copytree(self.w.kd / "public/release-pub", out / "release-pub")
            tree({"release.proof": f"proof {self.leaves}\n", "ack.sig": "ack", "ack.allowed-signers": "owner"}, out)
            if self.leak:
                shutil.copyfile(self.w.kd / "sigsum-submitter", out / "release/manifest.sig")
        elif cmd == "release-pub-sums":
            print("sums")
        elif cmd == "render":
            out = opt("--out")
            out.write_text(f"draft min_release={opt('--min-release')} fleet={sha(opt('--fleet').read_bytes())} "
                           f"after={self.w.height()}\n")
        elif cmd == "sign" and "--draft" in args:
            work = opt("--work")
            if (work / "draft.bin").exists() and "--restart" not in args:
                stop()
            shutil.copyfile(opt("--draft"), work / "draft.bin")
            self.diff = sha(b"diff " + (work / "draft.bin").read_bytes())
            (work / "diff.sha256").write_text(self.diff + "\n")
            print(f"diff_sha256={self.diff}")
        elif cmd == "sign":
            work, typed = opt("--work"), args[args.index("--diff-sha256") + 1]
            if not (work / "draft.bin").exists() or (work / "diff.sha256").read_text() != typed + "\n":
                stop()
            h = self.w.height()
            shutil.copyfile(work / "draft.bin", work / f"ledger/entries/{h + 1:010}.bin")
            (work / "draft.bin").unlink()
            (work / "diff.sha256").unlink()
        elif cmd in ("log-bundle", "finish-from-ledger"):
            ledger, v, out = opt("--ledger"), int(args[args.index("--version") + 1]), opt("--out")
            proof = ledger / f"proofs/{v:010}.proof"
            if (cmd == "log-bundle") == proof.exists():
                stop()
            if cmd == "log-bundle":
                if "log-bundle:before" in self.fail:
                    tree({"checked": "x"}, out)
                    stop()
                self.leaves += 1
                proof.write_text(f"proof v{v} leaf {self.leaves}\n")
                if "log-bundle:attached" in self.fail:
                    tree({"checked": "x"}, out)
                    stop()
            tree({f"v{v}.message": f"message v{v}\n", f"v{v}.proof": proof.read_text(), f"v{v}.slot": "slot"}, out)
            shutil.copytree(self.w.kd / "public/keys-pub", out / "keys-pub")
            shutil.copytree(ledger, out / "ledger")
        else:
            raise AssertionError(f"the stand-in has no {cmd}")
        return b""

    def cmds(self) -> list:
        return [a[1] if a[0] != "docker" else "docker" for a in self.log]


class World:
    def __init__(self, top: pathlib.Path, name: str, env: bool = True, mark: str = "-"):
        self.d = d = top / name
        d.mkdir()
        self.kd = tree({"sigsum-submit.toml": f'key = "{d}/keys/sigsum-submitter"\ndomain = "example.org"\n',
                        "sigsum-submitter": os.urandom(64), "sigsum-submitter.pub": "ssh-ed25519 AAAA sub",
                        "release-keys/ed25519.key": os.urandom(48), "ack": os.urandom(64),
                        "public/fleet-id": "ab" * 16 + "\n", "public/roster.sha256": "11" * 32 + "\n",
                        "public/keys-pub/policy.pub": os.urandom(32),
                        **{f"public/release-pub/{n}": os.urandom(40) for n in
                           ("ed25519.pub", "ml-dsa-65.pub", "sigsum-submitter.pub")}}, d / "keys")
        self.work = tree({"peers.toml": "min_release = 0\n", "ledger/entries/0000000000.bin": "v0",
                          "ledger/proofs/0000000000.proof": "p0"}, d / "work")
        if mark is not None:
            # The owner's one write (deploy.md 14.7): what was released by hand.
            tree({"release/high-water": f"tag={mark}\n"}, self.work)
        self.base = d / "verified"
        self.base.mkdir()
        if env:
            VT.record_tag(self.base, TAG, OID, COMMIT, SEQ)
            VT.write_env(self.base, (TAG, OID, COMMIT, SEQ), IMAGE)
            (self.base / TAG).mkdir()
        xroot = d / "xroot"
        self.spool = xroot / "var/lib/kozane-exchange"
        self.spool.mkdir(parents=True)
        ssh = d / "ssh"
        ssh.write_text(SSH.format(exchange=ROOT / "tools/exchange", root=xroot))
        ssh.chmod(0o755)
        (d / "z1mn").write_text("key\n")
        (d / "known_hosts").write_text("")
        self.owner_pub = keygen(d / "owner")
        self.monitor_pub = keygen(d / "monitor")
        self.signers = d / "allowed_signers"
        self.signers.write_text(f'{PRINCIPAL} namespaces="kozane-bundle,kozane-evidence" {self.owner_pub}\n')
        self.conf = {"keydir": self.kd, "work": self.work, "verified": self.base, "exchange_host": "192.0.2.1",
                     "exchange_known_hosts": d / "known_hosts", "exchange_key": d / "z1mn", "owner_key": d / "owner",
                     "gateway": GATEWAY, "status_key": M.H.ssh_fingerprint(
                         base64.b64decode(self.monitor_pub.split()[1])), "ssh_keygen": shutil.which("ssh-keygen")}
        self.docker, self.now, self.typed, self.signed, self.puts = FakeDocker(self), T0, None, 0, 0
        if env:
            self.ops = self.make_ops()

    def make_ops(self):
        client = xfer.client("192.0.2.1", "kozane-xchg", self.d / "known_hosts", self.d / "z1mn",
                             ssh=str(self.d / "ssh"), wait=0)
        ops = M.Ops(self.conf, VT.read_env(self.base), client, signers=self.signers, now=lambda: self.now,
                    ask=self.ask, docker=self.docker)
        sign = ops.owner_sign

        def counted(*a):
            self.signed += 1
            return sign(*a)
        ops.owner_sign = counted
        put = client.put

        def put_counted(*a):
            self.puts += 1
            return put(*a)
        client.put = put_counted
        return ops

    def ask(self, prompt):
        if self.typed == "kill":
            raise M.Refused("keyhost-ops: killed at the prompt (fault)")
        # Nothing set and no floor digest: the owner presses return.
        return self.typed if self.typed is not None else self.docker.diff or ""

    def height(self) -> int:
        return len(os.listdir(self.work / "ledger/entries")) - 1

    def seed(self, kind: str, ident: str, files: dict):
        src = tree(files, pathlib.Path(tempfile.mkdtemp(dir=self.d)))
        with xfer.Spool(self.spool) as s, xfer.pack(src) as stream:
            xfer.put(s, kind, ident, stream)

    def seed_pkg(self, commit_text: str = COMMIT + "\n", ident: str = COMMIT):
        self.seed("pkg-public", ident, {"commit": commit_text, "pkg.img": "pkg"})

    def newer(self, tag: str = "v0.4.0", oid: str = "b" * 40, commit: str = "f" * 40, seq: int = SEQ + 1,
              image: str = IMAGE_Y):
        """Tag Y verified after TAG and built: its row, its checkout, and
        verified.env naming it; TAG's image kept in .image-<OID>."""
        VT.record_tag(self.base, tag, oid, commit, seq)
        VT.write_env(self.base, (tag, oid, commit, seq), image)
        (self.base / tag).mkdir()
        (self.base / f".image-{OID}").write_text(IMAGE + "\n")
        self.ops = self.make_ops()

    def seed_fleet(self, text: str = "fleet\n") -> str:
        self.seed("fleet", sha(text.encode()), {"fleet.toml": text})
        return sha(text.encode())

    def status(self, when: int, ident=None, release_seq=SEQ, match="yes", key="monitor", alter=False, tails=None,
               commit=COMMIT, extra=None) -> bytes:
        export = {"time": when, "gateways": {GATEWAY: {"floor": 2, "last_accepted": {
            "boot": 1, "seq": 9, "version": 4, "slot": "A", "release_seq": release_seq},
            **({"unverified_tail": tails} if tails else {})}},
            "releases": {"ee" * 32: {"manifest_sha256": "dd" * 32, "commit": commit, "time": when, "match": match},
                         **(extra or {})}}
        data = json.dumps(export, sort_keys=True).encode()
        f = pathlib.Path(tempfile.mkdtemp(dir=self.d)) / "status.json"
        f.write_bytes(data)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.d / key), "-n", "kozane-monitor-status",
                        str(f)], check=True, capture_output=True)
        if alter:
            f.write_bytes(data.replace(b'"match": "yes"', b'"match": "yes" '))
        self.seed("status", str(ident if ident is not None else when),
                  {"status.json": f.read_bytes(), "status.json.monitor-sig": pathlib.Path(f"{f}.sig").read_bytes()})
        return f.read_bytes()

    def spooled(self, kind: str) -> list:
        d = self.spool / kind
        return sorted(os.listdir(d)) if d.is_dir() else []

    def spool_digest(self) -> str:
        return "".join(f"{k}/{i}={xfer.tree_digest(self.spool / k / i)}\n"
                       for k in xfer.KINDS for i in self.spooled(k))

    def verifies(self, data: bytes, sig: pathlib.Path, ns: str) -> bool:
        return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(self.signers), "-I", PRINCIPAL, "-n", ns,
                               "-s", str(sig)], input=data, capture_output=True).returncode == 0


def released(fn) -> tuple:
    """(None when fn() completes, else the refusal's text, or what escaped;
    its stderr)."""
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            got = attempt(fn)
    except Exception as e:  # escaped uncaught: the case's failure, not the group's
        got = f"escaped: {e!r}"
    return got, err.getvalue()


def captured(fn, *a) -> tuple:
    """(None when fn(*a) completes, else the refusal's text; its stdout)."""
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            fn(*a)
    except (M.Refused, xfer.Refused, M.keyhost.Refused) as e:
        return str(e), out.getvalue()
    return None, out.getvalue()


def attempt(fn, *a):
    return captured(fn, *a)[0]


# ---------------------------------------------------------------- release

def case_release(top) -> list:
    out = []
    w = World(top, "rel")
    w.seed_pkg()
    err = attempt(w.ops.release)
    logged = w.work / f"release/{COMMIT}/logged.1"
    rid = sha((logged / "release/manifest").read_bytes()) if logged.is_dir() else None
    out.append(("allow: release gets pkg-public, makes, logs and puts release/<manifest sha256>",
                err is None and w.spooled("release") == [rid] and w.docker.cmds() == ["release", "log-release",
                                                                                       "release-pub-sums"]
                and xfer.tree_digest(w.spool / "release" / rid) == xfer.tree_digest(logged), f"{err} {w.docker.log}"))
    before, calls, leaves = w.spool_digest(), len(w.docker.log), w.docker.leaves
    err, said = released(w.ops.release)
    out.append(("allow: a second release run (release/<commit>/put) runs nothing and leaves the spool as it was",
                err is None and w.docker.cmds()[calls:] == [] and w.spool_digest() == before
                and w.docker.leaves == leaves and (w.work / f"release/{COMMIT}/put").is_file(),
                f"{err} {w.docker.cmds()}"))
    # The high-water mark alone would skip it too, but loudly: what is put is skipped quietly.
    out.append(("allow: a second release run names nothing on stderr", said == "", said))

    w = World(top, "rel-kill-make")
    w.seed_pkg()
    w.docker.fail = {"release"}
    first = attempt(w.ops.release)
    w.docker.fail = set()
    err = attempt(w.ops.release)
    made = [a[a.index("--out") + 1] for a in w.docker.log if a[1] == "release"]
    out.append(("resume: a killed keyhost release is made again into a new --out, then logged and put",
                first is not None and err is None and [pathlib.Path(m).name for m in made] == ["made.1", "made.2"]
                and len(w.spooled("release")) == 1, f"{first} {err} {made}"))

    w = World(top, "rel-kill-log")
    w.seed_pkg()
    w.docker.fail = {"log-release"}
    first = attempt(w.ops.release)
    w.docker.fail = set()
    err = attempt(w.ops.release)
    outs = [pathlib.Path(a[a.index("--out") + 1]).name for a in w.docker.log if a[1] == "log-release"]
    out.append(("resume: a log-release killed in a phase logs again into a new --out (one extra leaf) and puts",
                first is not None and err is None and outs == ["logged.1", "logged.2"] and w.docker.leaves == 2
                and w.docker.cmds().count("release") == 1 and len(w.spooled("release")) == 1, f"{first} {err} {outs}"))

    w = World(top, "rel-commit")
    w.seed_pkg("d" * 40 + "\n")
    err = attempt(w.ops.release)
    out.append(("deny: a pkg-public whose commit file is not the verified commit is refused before keyhost runs",
                err is not None and "not the verified" in err and w.docker.log == [], err))

    w = World(top, "rel-leak")
    w.seed_pkg()
    w.docker.leak = True
    err = attempt(w.ops.release)
    out.append(("deny: a key file copied into the put directory refuses the put",
                err is not None and "hand-off" in err and w.spooled("release") == [], err))

    w = World(top, "rel-noimage", env=False)
    VT.record_tag(w.base, TAG, OID, COMMIT, SEQ)
    VT.write_env(w.base, (TAG, OID, COMMIT, SEQ), None)
    w.ops = w.make_ops()
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("deny: release without KOZANE_IMAGE in verify-tag's record refuses",
                err is not None and "KOZANE_IMAGE" in err and w.docker.log == [], err))
    return out + release_rows_cases(top)


def release_rows_cases(top) -> list:
    """Func F14: each pkg-public at a verified commit, not yet put, released
    from its own row's checkout, image and oid, never another tag's."""
    out = []
    y = "f" * 40
    w = World(top, "rel-x-under-y")
    w.newer()
    w.seed_pkg()
    err = attempt(w.ops.release)
    pairs = {p[1:] for p in w.docker.pairs}
    out.append(("allow F14: X's pkg-public is released while verified.env names Y, from X's checkout, image and oid",
                err is None and len(w.spooled("release")) == 1 and w.docker.cmds() == ["release", "log-release",
                                                                                         "release-pub-sums"]
                and pairs == {(str(w.base / TAG), IMAGE, OID)}, f"{err} {w.docker.pairs}"))

    w = World(top, "rel-x-and-y")
    w.newer()
    w.seed_pkg()
    w.seed_pkg(y + "\n", ident=y)
    err = attempt(w.ops.release)
    made = [p[1:] for p in w.docker.pairs if p[0] == "release"]
    out.append(("allow F14: X's and Y's pkg-public each released from its own row's pair, X first",
                err is None and len(w.spooled("release")) == 2
                and made == [(str(w.base / TAG), IMAGE, OID), (str(w.base / "v0.4.0"), IMAGE_Y, "b" * 40)],
                f"{err} {w.docker.pairs}"))

    w = World(top, "rel-x-noimage")
    w.newer()
    (w.base / f".image-{OID}").unlink()
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("deny F14: X's row without its image refuses, naming X; Y's image is not taken",
                err is not None and f"is {TAG}'s" in err and w.docker.log == [] and w.spooled("release") == [], err))

    w = World(top, "rel-x-nocheckout")
    w.newer()
    (w.base / TAG).rmdir()
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("deny F14: X's row without its checkout refuses, naming X; Y's checkout is not taken",
                err is not None and f"is {TAG}'s" in err and w.docker.log == [] and w.spooled("release") == [], err))

    # Sec S3-2: an unverified offer holds back no other.
    w = World(top, "rel-unverified")
    w.seed_pkg()
    w.seed_pkg("9" * 40 + "\n", ident="9" * 40)
    err, said = released(w.ops.release)
    made = [a for a in w.docker.log if a[1] == "release"]
    out.append(("allow S3-2: a pkg-public at a commit no verified-tags row holds is skipped, named on stderr; "
                "the verified one is released",
                err is None and f"pkg-public/{'9' * 40} is at a commit no row" in said and len(made) == 1
                and f"release/{COMMIT}/pkg" in made[0][made[0].index("--pkg") + 1]
                and len(w.spooled("release")) == 1, f"{err} {said}"))
    return out + high_water_cases(top) + pair_cases(top) + run_docker_cases(top)


def mark_text(w) -> str:
    p = w.work / "release/high-water"
    return p.read_text() if p.exists() else "absent"


def high_water_cases(top) -> list:
    """Sec S3-1: the session account offers pkg-public; an offer at or
    below the key host's high-water mark (the newest tag released and put
    here; written once by the owner, never seeded) is never released, its
    checkout and image never started."""
    out = []
    y = "f" * 40
    w = World(top, "hw-first")
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("allow S3-1: under the owner's mark '-', a run releases verified.env's tag's package and moves the "
                "mark to it",
                err is None and len(w.spooled("release")) == 1 and mark_text(w) == f"tag={TAG}\n",
                f"{err} {mark_text(w)}"))

    w = World(top, "hw-older")
    w.newer()
    w.seed_pkg(y + "\n", ident=y)
    first = attempt(w.ops.release)
    calls, puts = len(w.docker.log), w.puts
    w.seed_pkg()
    err, said = released(w.ops.release)
    out.append(("deny S3-1: an older verified commit offered after a newer release was put: nothing made, logged or "
                "put, its checkout never run; named on stderr",
                first is None and err is None and mark_text(w) == "tag=v0.4.0\n" and len(w.docker.log) == calls
                and w.puts == puts and f"pkg-public/{COMMIT} is {TAG}'s, at or below" in said
                and not (w.work / f"release/{COMMIT}").exists(), f"{first} {err} {said} {w.docker.pairs}"))

    # Func F30: Y recorded before the first run while X waits.
    w = World(top, "hw-under-y")
    w.newer()
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("allow F30: under the owner's mark '-' with verified.env at Y, X's package (none of X logged) is "
                "released and the mark moves to X",
                err is None and len(w.spooled("release")) == 1 and mark_text(w) == f"tag={TAG}\n",
                f"{err} {mark_text(w)}"))

    w = World(top, "hw-absent", mark=None)
    w.newer()
    w.seed_pkg()
    err, _ = released(w.ops.release)
    out.append(("deny F30: no mark: refused, naming it, never seeded; nothing made, logged or put",
                err is not None and "high-water is absent" in err and w.docker.log == [] and w.puts == 0
                and mark_text(w) == "absent", f"{err} {mark_text(w)}"))

    w = World(top, "hw-empty", mark=None)
    (w.work / "release").mkdir()
    (w.work / "release/high-water").write_text("")
    w.seed_pkg()
    err, _ = released(w.ops.release)
    out.append(("deny S4-4: an empty high-water mark refuses, never reseeded; nothing made, logged or put",
                err is not None and "high-water" in err and w.docker.log == [] and w.puts == 0
                and mark_text(w) == "", f"{err} {mark_text(w)!r}"))

    # S4-4(a): the owner's mark names X, released by hand before the tool.
    w = World(top, "hw-tie", mark=TAG)
    w.newer()
    w.seed_pkg()
    err, said = released(w.ops.release)
    out.append(("deny F30: an offer at the mark's own tag with no logged release here (released by hand) is not "
                "released again; named on stderr",
                err is None and mark_text(w) == f"tag={TAG}\n" and w.docker.log == [] and w.puts == 0
                and f"pkg-public/{COMMIT} is {TAG}'s, at or below" in said, f"{err} {said}"))

    w = World(top, "hw-ahead")
    VT.record_tag(w.base, "v0.5.0", "9" * 40, "8" * 40, SEQ + 2)
    w.seed_pkg("8" * 40 + "\n", ident="8" * 40)
    err, said = released(w.ops.release)
    out.append(("deny S3-1: a row newer than verified.env's tag is not released until verify-tag records it",
                err is None and w.docker.log == [] and w.spooled("release") == []
                and f"pkg-public/{'8' * 40} is v0.5.0's, newer than verified.env's {TAG}" in said, f"{err} {said}"))

    w = World(top, "hw-bad", mark="latest")
    w.seed_pkg()
    err, _ = released(w.ops.release)
    out.append(("deny S3-1: a high-water mark that names no tag refuses before anything runs",
                err is not None and "is not vX.Y.Z" in err and w.docker.log == [], err))
    return out + stopped_cases(top)


def stopped_cases(top) -> list:
    """Func F31: a run stopped between the mark's move and the put marker."""
    out = []
    w = World(top, "hw-stopped")
    w.seed_pkg()
    first = attempt(w.ops.release)
    (w.work / f"release/{COMMIT}/put").unlink(missing_ok=True)
    calls, puts, spool = len(w.docker.log), w.puts, w.spool_digest()
    err, said = captured(w.ops.release)
    out.append(("allow F31: an offer at the mark's tag whose logged release has no put marker is put again (the "
                "exchange keeps it) and marked, nothing signed or logged; said on stdout",
                first is None and err is None and w.puts == puts + 1 and len(w.docker.log) == calls
                and w.spool_digest() == spool and (w.work / f"release/{COMMIT}/put").is_file()
                and f"pkg-public/{COMMIT} is {TAG}'s, the high-water mark's" in said, f"{first} {err} {said}"))

    w = World(top, "hw-stopped-noproof")
    w.seed_pkg()
    first = attempt(w.ops.release)
    (w.work / f"release/{COMMIT}/put").unlink(missing_ok=True)
    (w.work / f"release/{COMMIT}/logged.1/release/manifest.sigsum-proof").unlink(missing_ok=True)
    calls, puts = len(w.docker.log), w.puts
    err, said = released(w.ops.release)
    out.append(("deny F31: a logged attempt without its proof at the mark's tag is not put; named on stderr",
                first is None and err is None and w.puts == puts and len(w.docker.log) == calls
                and not (w.work / f"release/{COMMIT}/put").exists()
                and f"pkg-public/{COMMIT} is {TAG}'s, at or below" in said, f"{first} {err} {said}"))

    y = "f" * 40
    w = World(top, "hw-stopped-below")
    w.newer()
    w.seed_pkg()
    w.seed_pkg(y + "\n", ident=y)
    first = attempt(w.ops.release)
    (w.work / f"release/{COMMIT}/put").unlink(missing_ok=True)
    calls, puts = len(w.docker.log), w.puts
    err, said = released(w.ops.release)
    out.append(("deny F31: below the mark, a logged release without its put marker is not put again; named on stderr",
                first is None and err is None and mark_text(w) == "tag=v0.4.0\n" and w.puts == puts
                and len(w.docker.log) == calls and f"pkg-public/{COMMIT} is {TAG}'s, at or below" in said,
                f"{first} {err} {said}"))
    return out


def pair_cases(top) -> list:
    """Testing T3-3: pair_for's siblings of rebuild-ops' x_for cases."""
    out = []
    w = World(top, "pair-tie")
    w.newer()
    VT.record_tag(w.base, "v0.4.0-rc.4", "d" * 40, COMMIT, SEQ)
    (w.base / f".image-{'d' * 40}").write_text("sha256:" + "ef" * 32 + "\n")
    (w.base / "v0.4.0-rc.4").mkdir()
    w.seed_pkg()
    err = attempt(w.ops.release)
    out.append(("allow T3-3: of two rows at the package's commit, the newer one's checkout, image and oid",
                err is None and {p[1:] for p in w.docker.pairs}
                == {(str(w.base / "v0.4.0-rc.4"), "sha256:" + "ef" * 32, "d" * 40)}, f"{err} {w.docker.pairs}"))
    for kind in ("a link", "a directory"):
        w = World(top, f"pair-image-{kind[2:]}")
        w.newer()
        (w.base / f".image-{OID}").unlink()
        if kind == "a link":
            (w.d / "image").write_text(IMAGE + "\n")
            (w.base / f".image-{OID}").symlink_to(w.d / "image")
        else:
            (w.base / f".image-{OID}").mkdir()
        w.seed_pkg()
        err, _ = released(w.ops.release)
        out.append((f"deny T3-3: X's .image-<oid> as {kind} refuses, naming it; nothing run",
                    err is not None and f".image-{OID}" in err and "escaped" not in err and w.docker.log == []
                    and w.spooled("release") == [], err))
    return out


# A keyhost-docker stand-in placed in a checkout: it logs where it runs
# from and the pair run_docker hands it, then keeps FakeDocker's contract.
KEYHOST_DOCKER = r'''#!/usr/bin/env python3
import os, pathlib, shutil, sys
a = sys.argv[1:]
cmd, kd = a[0], pathlib.Path(a[1])
with open("{log}", "a") as f:
    f.write(f"{{cmd}} {{os.path.dirname(os.path.dirname(os.path.abspath(__file__)))}} "
            f"{{os.environ.get('KOZANE_IMAGE')}} {{os.environ.get('KOZANE_TAG_OID')}}\n")
def opt(flag):
    return pathlib.Path(a[a.index(flag) + 1])
def put(d, files):
    for n, v in files.items():
        (d / n).parent.mkdir(parents=True, exist_ok=True)
        (d / n).write_text(v)
if cmd == "release":
    commit = (opt("--pkg") / "commit").read_text().strip()
    put(opt("--out") / "release", {{"manifest": f"commit={{commit}}\nrelease_seq=3\n", "manifest.sig": "sig",
                                   "published.img": "img", "boot.desc": "desc", "u-boot.bin": "fw",
                                   "kozane-vm": "vm"}})
elif cmd == "log-release":
    out = opt("--out")
    shutil.copytree(opt("--release"), out / "release")
    put(out, {{"release/manifest.sigsum-proof": "proof\n", "release.proof": "proof\n", "ack.sig": "ack",
              "ack.allowed-signers": "owner"}})
    shutil.copytree(kd / "public/release-pub", out / "release-pub")
'''


def run_docker_cases(top) -> list:
    """Testing T3-1: run_docker itself (no FakeDocker) hands each
    keyhost-docker run its row's KOZANE_IMAGE and KOZANE_TAG_OID."""
    out = []
    w = World(top, "rel-run-docker")
    w.newer()
    log = w.d / "keyhost-docker.log"
    for tag in (TAG, "v0.4.0"):
        f = w.base / tag / "tools/keyhost-docker"
        f.parent.mkdir()
        f.write_text(KEYHOST_DOCKER.format(log=log))
        f.chmod(0o755)
    w.ops.docker = w.ops.run_docker
    w.seed_pkg()
    err = attempt(w.ops.release)
    got = log.read_text().splitlines() if log.exists() else []
    out.append(("allow T3-1: X released under Y through run_docker: each keyhost-docker run from X's checkout with "
                "X's KOZANE_IMAGE and KOZANE_TAG_OID",
                err is None and len(w.spooled("release")) == 1
                and got == [f"{c} {w.base / TAG} {IMAGE} {OID}" for c in ("release", "log-release", "release-pub-sums")],
                f"{err} {got}"))
    return out


def hand_off(w) -> pathlib.Path:
    """A logged release hand-off, as log-release writes it."""
    d = w.d / "existing"
    tree({"release/manifest": f"commit={'e' * 40}\nrelease_seq=2\n", "release/manifest.sig": "s",
          "release/manifest.sigsum-proof": "p", "release.proof": "p", "ack.sig": "a", "ack.allowed-signers": "o"}, d)
    shutil.copytree(w.kd / "public/release-pub", d / "release-pub")
    return d


def case_existing(top) -> list:
    out = []
    w = World(top, "ex")
    d = hand_off(w)
    err = attempt(w.ops.release_existing, d, "2")
    rid = sha((d / "release/manifest").read_bytes())
    verify = [a for a in w.docker.log if a[0] == "docker"]
    out.append(("allow: release --existing puts a hand-off release.py verify passes",
                err is None and w.spooled("release") == [rid] and len(verify) == 1
                and verify[0][-8:] == ["/work/tools/release.py", "verify", "--pub", "/release/release-pub",
                                       "--release", "/release/release", "--release-seq", "2"], f"{err} {verify}"))
    out.append(("allow: release --existing's docker argv mounts no KEYDIR path",
                verify != [] and not any(str(w.kd) in x for x in verify[0])
                and "--network" in verify[0] and verify[0][verify[0].index("--network") + 1] == "none", verify))

    w = World(top, "ex-fail")
    d = hand_off(w)
    w.docker.verify_fails = True
    err = attempt(w.ops.release_existing, d, "2")
    out.append(("deny: release --existing refuses when release.py verify fails, nothing put",
                err is not None and w.spooled("release") == [], err))

    w = World(top, "ex-seq")
    d = hand_off(w)
    err = attempt(w.ops.release_existing, d, "02")
    out.append(("deny: release --existing refuses a --release-seq that is not a release number",
                err is not None and "not a release number" in err and w.docker.log == [], err))

    w = World(top, "ex-pub")
    d = hand_off(w)
    (d / "release-pub/ed25519.pub").write_bytes(b"another key")
    err = attempt(w.ops.release_existing, d, "2")
    out.append(("deny: release --existing refuses a release-pub that is not KEYDIR's public one",
                err is not None and "release-pub" in err and w.docker.log == [], err))
    return out


# ---------------------------------------------------------------- floor

def case_floor(top) -> list:
    out = []
    w = World(top, "floor")
    fid = w.seed_fleet()
    err, shown = captured(w.ops.floor, "3")
    bundle = w.work / "bundle/v1.1"
    statement = f"kozane-bundle v1 fleet={'ab' * 16} version=1 message={sha(b'message v1' + bytes([10]))}\n".encode()
    out.append(("allow: floor renders, signs the typed digest, logs, signs bundle.sig and puts bundle/<version>",
                err is None and w.docker.cmds() == ["render", "sign", "sign", "log-bundle"]
                and w.spooled("bundle") == ["1"] and w.verifies(statement, bundle / "bundle.sig", "kozane-bundle")
                and xfer.tree_digest(w.spool / "bundle/1") == xfer.tree_digest(bundle), f"{err} {w.docker.log}"))
    render = [a for a in w.docker.log if a[1] == "render"]
    out.append(("allow: floor renders with --min-release N and the one fleet's fleet.toml",
                render != [] and render[0][render[0].index("--min-release") + 1] == "3"
                and render[0][render[0].index("--fleet") + 1] == str(w.work / f"fleet/{fid}/fleet.toml"), render))
    out.append(("allow: floor prints the statement beside the typed digest before the touch",
                statement.decode().strip() in shown and f"approved: {w.docker.diff}" in shown, shown))
    before, calls, signed, puts = w.spool_digest(), len(w.docker.log), w.signed, w.puts
    err = attempt(w.ops.floor, "3")
    out.append(("allow: a second floor run changes nothing",
                err is None and len(w.docker.log) == calls and w.spool_digest() == before and w.signed == signed
                and w.puts == puts, err))
    err = attempt(w.ops.floor, "4")
    out.append(("allow: a floor to another N after the last one was put starts version 2",
                err is None and w.spooled("bundle") == ["1", "2"], err))

    w = World(top, "floor-two")
    w.seed_fleet("one\n")
    w.seed_fleet("two\n")
    err = attempt(w.ops.floor, "3")
    out.append(("deny: floor with more than one fleet/* refuses, naming them",
                err is not None and sha(b"one\n") in err and sha(b"two\n") in err and w.docker.log == [], err))
    w = World(top, "floor-none")
    err = attempt(w.ops.floor, "3")
    out.append(("deny: floor with no fleet/* refuses", err is not None and "0 fleet IDs" in err, err))

    w = World(top, "floor-pending")
    w.seed_fleet()
    w.typed = "kill"
    first = attempt(w.ops.floor, "3")
    w.typed = None
    err = attempt(w.ops.floor, "3")
    signs = [a for a in w.docker.log if a[1] == "sign" and "--draft" in a]
    out.append(("resume: a pending draft equal to a fresh render restarts (sign --draft --restart)",
                first is not None and err is None and len(signs) == 2 and "--restart" in signs[1]
                and w.spooled("bundle") == ["1"], f"{first} {err} {signs}"))

    w = World(top, "floor-pending-differs")
    w.seed_fleet()
    w.typed = "kill"
    attempt(w.ops.floor, "3")
    (w.work / "draft.bin").write_text("another draft\n")
    w.typed = None
    calls = len(w.docker.log)
    err = attempt(w.ops.floor, "3")
    out.append(("deny: a pending draft that differs from a fresh render refuses; nothing restarted",
                err is not None and "differs" in err and w.docker.cmds()[calls:] == ["render"], err))

    w = World(top, "floor-signed")
    w.seed_fleet()
    w.docker.fail = {"log-bundle:before"}
    first = attempt(w.ops.floor, "3")
    w.docker.fail = set()
    calls = len(w.docker.log)
    err = attempt(w.ops.floor, "3")
    out.append(("resume: a signed version (ledger past the last logged) skips render and sign, logs and puts",
                first is not None and err is None and w.docker.cmds()[calls:] == ["log-bundle"]
                and w.spooled("bundle") == ["1"], f"{first} {err} {w.docker.cmds()}"))

    w = World(top, "floor-attached")
    w.seed_fleet()
    w.docker.fail = {"log-bundle:attached"}
    first = attempt(w.ops.floor, "3")
    w.docker.fail = set()
    leaves, calls = w.docker.leaves, len(w.docker.log)
    err = attempt(w.ops.floor, "3")
    finish = [a for a in w.docker.log[calls:] if a[1] == "finish-from-ledger"]
    out.append(("resume: proof in the ledger, --out incomplete: finish-from-ledger into a new --out, no leaf logged",
                first is not None and err is None and w.docker.cmds()[calls:] == ["finish-from-ledger"]
                and w.docker.leaves == leaves and finish[0][finish[0].index("--out") + 1].endswith("v1.2")
                and w.spooled("bundle") == ["1"], f"{first} {err} {w.docker.cmds()}"))

    w = World(top, "floor-sig")
    w.seed_fleet()
    w.ops.client.put = lambda *a: (_ for _ in ()).throw(xfer.Refused("xfer: dropped (fault)"))
    first = attempt(w.ops.floor, "3")
    w.ops = w.make_ops()
    signed = w.signed
    err = attempt(w.ops.floor, "3")
    out.append(("resume: bundle.sig present and verifying is not signed again; the put follows",
                first is not None and err is None and w.signed == signed and w.spooled("bundle") == ["1"],
                f"{first} {err}"))

    w = World(top, "floor-badsig")
    w.seed_fleet()
    w.ops.client.put = lambda *a: (_ for _ in ()).throw(xfer.Refused("xfer: dropped (fault)"))
    attempt(w.ops.floor, "3")
    w.ops = w.make_ops()
    (w.work / "bundle/v1.1/bundle.sig").write_bytes((w.work / "bundle/v1.1/bundle.sig").read_bytes()[:-60] + b"\n")
    err = attempt(w.ops.floor, "3")
    out.append(("deny: a bundle.sig that does not verify over the statement refuses, nothing put",
                err is not None and "does not verify" in err and w.spooled("bundle") == [], err))

    w = World(top, "floor-sig-killed")
    w.seed_fleet()
    w.ops.client.put = lambda *a: (_ for _ in ()).throw(xfer.Refused("xfer: dropped (fault)"))
    attempt(w.ops.floor, "3")
    killing = w.d / "keygen-killed"
    killing.write_text(f'#!/bin/sh\n[ "$1 $2" = "-Y verify" ] && kill -9 $$\nexec {shutil.which("ssh-keygen")} "$@"\n')
    killing.chmod(0o755)
    real, w.conf["ssh_keygen"] = w.conf["ssh_keygen"], str(killing)
    w.ops = w.make_ops()
    sig = (w.work / "bundle/v1.1/bundle.sig").read_bytes()
    err = attempt(w.ops.floor, "3")
    kept = w.spooled("bundle") == [] and (w.work / "bundle/v1.1/bundle.sig").read_bytes() == sig
    w.conf["ssh_keygen"] = real
    w.ops = w.make_ops()
    again = attempt(w.ops.floor, "3")
    out.append(("deny: ssh-keygen killed checking bundle.sig is a wait (try again), never 'remove it'",
                err is not None and "try again" in err and "remove it" not in err and kept and again is None and w.spooled("bundle") == ["1"], f"{err} {again}"))

    w = World(top, "floor-other-n")
    w.seed_fleet()
    w.typed = "kill"
    attempt(w.ops.floor, "3")
    err = attempt(w.ops.floor, "4")
    out.append(("deny: floor to another N while one is under way refuses, naming it",
                err is not None and "floor --min-release 3" in err, err))

    w = World(top, "floor-typed")
    w.seed_fleet()
    w.typed = "not a digest"
    err = attempt(w.ops.floor, "3")
    out.append(("deny: a typed digest that is not 64 hex approves nothing",
                err is not None and "approved" in err and w.docker.cmds() == ["render", "sign"], err))

    w = World(top, "floor-unlogged")
    w.seed_fleet()
    (w.work / "ledger/entries/0000000001.bin").write_text("v1")
    err = attempt(w.ops.floor, "3")
    out.append(("deny: a signed version this tool did not sign and nobody logged refuses",
                err is not None and "not logged" in err and w.docker.log == [], err))
    return out


# ---------------------------------------------------------------- sign-status

def case_sign_status(top) -> list:
    out = []
    w = World(top, "st")
    w.status(T0 - 100)
    err, shown = captured(w.ops.sign_status)
    put = w.spool / f"status-sig/{T0 - 100}"
    out.append(("allow: a fresh monitor-signed status is signed under kozane-evidence and put as status-sig/<time>",
                err is None and w.spooled("status-sig") == [str(T0 - 100)]
                and sorted(os.listdir(put)) == ["status.json", "status.json.sig"]
                and w.verifies((put / "status.json").read_bytes(), put / "status.json.sig", "kozane-evidence"), err))
    out.append(("allow: sign-status prints the gateway, time, sha256, release_seq, match and last accepted version",
                f"gateway {GATEWAY} time {T0 - 100} sha256 " in shown
                and "release_seq 3 match yes last accepted version 4" in shown, shown))
    out.append(("allow: sign-status prints that the status lists no unverified-tail to clear",
                "clears the monitor's unverified-tail (restarts): none" in shown, shown))
    out.append(("allow F25: sign-status prints that no release at the accepted release_seq is unmatched",
                f"releases at release_seq {SEQ} with no counted rebuild match: none\n" in shown, shown))
    signed, puts = w.signed, w.puts
    err = attempt(w.ops.sign_status)
    out.append(("allow: a status already signed and put is skipped",
                err is None and w.signed == signed and w.puts == puts, err))

    def one(name, when, now=T0, last=None, **kw):
        w = World(top, name)
        w.now = now
        if last is not None:
            (w.work / "status-signed").write_text(f"time={last}\n")
        w.status(when, **kw)
        return w, attempt(w.ops.sign_status)

    w = World(top, "st-tails")
    w.typed = sha(w.status(T0 - 100, tails=[f"{GATEWAY}:{'ab' * 16}:7:0"]))
    err, shown = captured(w.ops.sign_status)
    line = f"clears the monitor's unverified-tail (restarts): {GATEWAY}:{'ab' * 16}:7:0\n"
    out.append(("allow: sign-status prints the unverified-tail keys the signature clears, before the touch",
                err is None and line in shown and shown.index(line) < shown.index("touch the key"), shown))

    w, err = one("st-key", T0 - 100, key="owner")
    out.append(("deny: a status signed by another key than the pinned monitor key",
                err is not None and "not the pinned" in err and w.spooled("status-sig") == [], err))
    w, err = one("st-alter", T0 - 100, alter=True)
    out.append(("deny: a status altered after the monitor signed it",
                err is not None and "does not verify" in err and w.spooled("status-sig") == [], err))
    w, err = one("st-id", T0 - 100, ident=T0 - 99)
    out.append(("deny: a status whose ID is not its signed time", err is not None and "not at its ID" in err, err))
    w, err = one("st-last-eq", T0 - 100, last=T0 - 100)
    out.append(("deny: a status time equal to the last signed", err is not None and "not newer" in err, err))
    w, err = one("st-last-in", T0 - 100, last=T0 - 101)
    out.append(("allow: a status one second after the last signed", err is None, err))
    w, err = one("st-old-eq", T0 - 2 * 3600)
    out.append(("deny: a status time at now minus two tick periods", err is not None and "two tick" in err, err))
    w, err = one("st-old-in", T0 - 2 * 3600 + 1)
    out.append(("allow: a status time one second inside two tick periods", err is None, err))
    w, err = one("st-future-eq", T0 + 300)
    out.append(("deny: a status time at now + 5 min", err is not None and "ahead" in err, err))
    w, err = one("st-future-in", T0 + 299)
    out.append(("allow: a status time one second short of now + 5 min", err is None, err))
    w, err = one("st-seq", T0 - 100, release_seq=SEQ - 1)
    out.append(("deny: a status before the gateway accepted the verified release_seq",
                err is not None and "accepted" in err and w.spooled("status-sig") == [], err))
    w = World(top, "st-match")
    w.typed = sha(w.status(T0 - 100, match="no"))
    err = attempt(w.ops.sign_status)
    out.append(("deny: a status before the verified commit's match is counted, even with its sha256 typed",
                err is not None and "no rebuild match" in err and w.spooled("status-sig") == [], err))

    # Security F4: one touch clears every listed tail on every gateway.
    w = World(top, "st-tails-typed")
    data = w.status(T0 - 100, tails=[f"{GATEWAY}:{'ab' * 16}:7:0"])
    w.typed = sha(data + b" ")
    err = attempt(w.ops.sign_status)
    out.append(("deny: tails listed and a typed value that is not the status's sha256: nothing signed or put",
                err is not None and "nothing signed" in err and w.signed == 0 and w.spooled("status-sig") == [], err))

    # Func F4: Y (release_seq 4) recorded while the gateway runs X (3).
    def newer(name, **kw):
        w = World(top, name)
        VT.record_tag(w.base, "v0.4.0", "b" * 40, "f" * 40, SEQ + 1)
        VT.write_env(w.base, ("v0.4.0", "b" * 40, "f" * 40, SEQ + 1), IMAGE)
        w.ops = w.make_ops()
        w.status(T0 - 100, **kw)
        return w, attempt(w.ops.sign_status)
    w, err = newer("st-newer")
    out.append(("allow: a newer tag recorded: the status of the release the gateway accepted (an older verified "
                "row's) is signed", err is None and w.spooled("status-sig") == [str(T0 - 100)], err))
    w, err = newer("st-newer-unmatched", match="no")
    out.append(("deny: a newer tag recorded: the accepted release's commit without a counted match",
                err is not None and "no rebuild match for commit " + COMMIT in err and w.spooled("status-sig") == [],
                err))
    # Sec S2-3: an rc and its release at one release_seq; the export
    # does not name which the gateway accepted.
    rc_commit = "e" * 40

    def two(name, match):
        w = World(top, name)
        VT.record_tag(w.base, "v0.4.0-rc.4", "d" * 40, rc_commit, SEQ)
        w.ops = w.make_ops()
        return w, w.status(T0 - 100, extra={"aa" * 32: {"manifest_sha256": "bb" * 32, "commit": rc_commit,
                                                        "time": T0, "match": match}})
    w, _ = two("st-two-yes", "yes")
    err, shown = captured(w.ops.sign_status)
    out.append(("allow S2-3: two commits at the accepted release_seq, each matched: signed, both printed",
                err is None and w.spooled("status-sig") == [str(T0 - 100)]
                and f"rebuild match yes for commit {COMMIT}, {rc_commit}" in shown, f"{err} {shown}"))
    w, _ = two("st-two-mismatch", "mismatch")
    err = attempt(w.ops.sign_status)
    out.append(("deny S2-3: a standing mismatch for one release at the accepted release_seq refuses beside a match",
                err is not None and f"standing rebuild mismatch for commit {rc_commit}" in err
                and w.spooled("status-sig") == [] and w.signed == 0, err))
    # Func F25: an rc abandoned at the accepted release_seq stays `no`.
    w, data = two("st-two-no", "no")
    w.typed = sha(data)
    err, shown = captured(w.ops.sign_status)
    line = f"releases at release_seq {SEQ} with no counted rebuild match: {'aa' * 32} (commit {rc_commit})\n"
    out.append(("allow F25: an unmatched release beside a match at the accepted release_seq is printed, and signed "
                "once the status's sha256 is typed",
                err is None and w.spooled("status-sig") == [str(T0 - 100)] and line in shown
                and shown.index(line) < shown.index("touch the key")
                and f"rebuild match yes for commit {COMMIT}\n" in shown, f"{err} {shown}"))
    w, data = two("st-two-no-typed", "no")
    w.typed = sha(data + b" ")
    err = attempt(w.ops.sign_status)
    out.append(("deny F25: an unmatched release and a typed value that is not the status's sha256: nothing signed",
                err is not None and "nothing signed" in err and w.signed == 0 and w.spooled("status-sig") == [], err))
    w, data = two("st-two-odd", "maybe")
    w.typed = sha(data)
    err = attempt(w.ops.sign_status)
    out.append(("deny F25: a match that is not yes, no or mismatch is no monitor status export: nothing signed",
                err is not None and "not yes, no or mismatch" in err and w.signed == 0, err))
    w, data = two("st-two-mismatch-typed", "mismatch")
    w.typed = sha(data)
    err = attempt(w.ops.sign_status)
    out.append(("deny F25: a mismatch at the accepted release_seq refuses even with the status's sha256 typed",
                err is not None and "standing rebuild mismatch" in err and w.signed == 0, err))
    w, err = newer("st-newer-norow", release_seq=SEQ + 2)
    out.append(("deny: an accepted release_seq no verified-tags row holds",
                err is not None and "does not show a verified release accepted" in err
                and w.spooled("status-sig") == [], err))

    # Testing T5: the monitor's signature checked by an ssh-keygen that
    # cannot give a verdict is a wait, never "not the monitor's".
    for label, script, needle in (
            ("killed", f'#!/bin/sh\n[ "$1 $2" = "-Y verify" ] && kill -9 $$\nexec {shutil.which("ssh-keygen")} "$@"\n',
             "ended by signal 9"),
            ("absent", None, "try again")):
        w = World(top, f"st-monitor-{label}")
        fake = w.d / "keygen-fake"
        if script:
            fake.write_text(script)
            fake.chmod(0o755)
        w.conf["ssh_keygen"] = str(fake)
        w.ops = w.make_ops()
        w.status(T0 - 100)
        try:
            err = attempt(w.ops.sign_status)
        except OSError as e:  # escaped uncaught: the case's failure, not the group's
            err = f"escaped: {e!r}"
        out.append((f"deny: ssh-keygen {label} checking the monitor's signature is a wait: nothing signed or put",
                    err is not None and needle in err and "not the monitor's" not in err and w.signed == 0
                    and w.spooled("status-sig") == [], err))
    return out


# ---------------------------------------------------------------- ssh_keygen

def case_ssh_keygen(top) -> list:
    out = []
    w = World(top, "keygen", env=False)
    log = w.d / "keygen.log"
    fake = w.d / "keygen"
    fake.write_text(f'#!/bin/sh\necho "$*" >> {log}\nexec {shutil.which("ssh-keygen")} "$@"\n')
    fake.chmod(0o755)
    VT.record_tag(w.base, TAG, OID, COMMIT, SEQ)
    VT.write_env(w.base, (TAG, OID, COMMIT, SEQ), IMAGE)
    w.conf["ssh_keygen"] = str(fake)
    w.ops = w.make_ops()
    w.status(T0 - 100)
    err = attempt(w.ops.sign_status)
    runs = log.read_text().splitlines() if log.exists() else []
    out.append(("allow: the config's ssh_keygen makes the owner's signature",
                err is None and any(r.startswith(f"-Y sign -f {w.d}/owner ") for r in runs), f"{err} {runs}"))
    out.append(("allow: the config's ssh_keygen verifies the monitor's and the owner's signatures",
                err is None and [r.split()[:2] + r.split()[5:6] for r in runs if r.startswith("-Y verify")]
                == [["-Y", "verify", "kozane-monitor"], ["-Y", "verify", PRINCIPAL]], f"{err} {runs}"))

    conf = w.d / "keyhost.conf"
    base = "".join(f"{k}={w.conf[k]}\n" for k in M.CONF_KEYS)

    def read(extra=""):
        conf.write_text(base + extra)
        try:
            return M.read_conf(conf)["ssh_keygen"], None
        except M.Refused as e:
            return None, str(e)
    got, err = read()
    out.append(("allow: no ssh_keygen resolves ssh-keygen on PATH to its absolute path",
                got == shutil.which("ssh-keygen") and got.startswith("/"), f"{got} {err}"))
    got, err = read("ssh_keygen=ssh-keygen\n")
    out.append(("allow: ssh_keygen=ssh-keygen resolves on PATH", got == shutil.which("ssh-keygen"), f"{got} {err}"))
    got, err = read(f"ssh_keygen={fake}\n")
    out.append(("allow: an absolute ssh_keygen is kept", got == str(fake), f"{got} {err}"))
    for label, value in (("deny: a relative ssh_keygen with a directory is refused", "bin/ssh-keygen"),
                         ("deny: a relative ssh_keygen in the working directory is refused", "./ssh-keygen")):
        got, err = read(f"ssh_keygen={value}\n")
        out.append((label, err is not None and "neither an absolute path" in err, f"{got} {err}"))
    saved = os.environ.get("PATH")
    os.environ["PATH"] = str(w.d / "empty")
    try:
        got, err = read()
    finally:
        os.environ["PATH"] = saved
    out.append(("deny: no ssh_keygen and no ssh-keygen on PATH is refused",
                err is not None and "no ssh-keygen" in err, f"{got} {err}"))
    # Each the other side of one signature: keyhost-ops signs the bundle
    # sigsum-monitor verifies and verifies the status monitorhost signs.
    monitor, monitorhost = load("sigsum-monitor"), load("monitorhost")
    out.append(("pin: keyhost-ops' BUNDLE_NS is sigsum-monitor's BUNDLE_NAMESPACE",
                M.BUNDLE_NS == monitor.BUNDLE_NAMESPACE, f"{M.BUNDLE_NS} {monitor.BUNDLE_NAMESPACE}"))
    out.append(("pin: keyhost-ops' MONITOR_NS is monitorhost's STATUS_NAMESPACE",
                M.MONITOR_NS == monitorhost.STATUS_NAMESPACE, f"{M.MONITOR_NS} {monitorhost.STATUS_NAMESPACE}"))
    return out


# ---------------------------------------------------------------- main

PREFLIGHT = "#!/usr/bin/env python3\nimport sys\nprint('preflight stand-in', sys.argv[1:])\nsys.exit({rc})\n"


def case_main(top) -> list:
    out = []
    w = World(top, "main", env=False)
    conf = w.d / "keyhost.conf"
    conf.write_text("".join(f"{k}={w.conf[k]}\n" for k in M.CONF_KEYS))
    fake = top / "main-root"
    (fake / "tools").mkdir(parents=True)
    lock = w.d / "lock"
    saved = M.ROOT

    def run(rc, args=("sign-status",)):
        (fake / "tools/preflight").write_text(PREFLIGHT.format(rc=rc))
        err = io.StringIO()
        M.ROOT = fake
        try:
            with contextlib.redirect_stderr(err):
                code = M.main(["--config", str(conf), "--lock", str(lock), *args])
        finally:
            M.ROOT = saved
        return code, err.getvalue()
    code, err = run(1)
    out.append(("deny: keyhost-ops main stops when preflight keyhost fails, before the config or the lock",
                code == 1 and "preflight keyhost" in err and not lock.exists(), err))
    code, err = run(0)
    out.append(("allow: keyhost-ops main goes past preflight and the free lock to the run (no verified.env here)",
                code == 1 and "names no TAG" in err, err))
    with oplock.held(lock, "another docker job"):
        code, err = run(0, ["floor", "--min-release", "3"])
        code2, err2 = run(0)
        code3, err3 = run(0, ["release"])
    out.append(("deny: keyhost-ops main refuses while another job holds the lock, naming it",
                code == 1 and "another docker job" in err, err))
    out.append(("deny T2-6: keyhost-ops release refuses while another job holds the lock, naming it",
                code3 == 1 and "another docker job" in err3, err3))
    out.append(("allow: keyhost-ops sign-status runs no docker and goes on while another job holds the lock",
                code2 == 1 and "names no TAG" in err2, err2))
    for label, args in (("deny: keyhost-ops release --existing without --release-seq refuses",
                         ["release", "--existing", str(w.d)]),
                        ("deny: keyhost-ops release --release-seq without --existing refuses",
                         ["release", "--release-seq", "2"])):
        code, err = run(0, args)
        out.append((label, code == 1 and "go together" in err, err))
    code, err = run(0, ["release", "--existing", str(w.d), "--release-seq", "2"])
    out.append(("allow: keyhost-ops release --existing with --release-seq goes on to the run",
                code == 1 and "names no TAG" in err, err))
    return out


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    with tempfile.TemporaryDirectory(prefix="kho-") as d:
        top = pathlib.Path(d)
        for case in (case_release, case_existing, case_floor, case_sign_status, case_ssh_keygen, case_main):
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
        print(f"KEYHOST-OPS-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
