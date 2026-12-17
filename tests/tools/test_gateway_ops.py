"""tools/gateway-ops (M11 ops automation plan C11) under its test seam: a
host tree under --root owned by the test's uid (--trusted-uid); verify-tag's
record naming a throwaway git tree as the verified checkout, which holds
stand-ins for tools/host-setup, tools/nodehost-docker and tools/nodehost
(each logs its argv and keeps the state the real one would: the build
record, the package, the install and its marker, the slot); a stand-in
runuser that logs the account and runs the command; a stand-in ssh that
runs the real tools/exchange serve gx10-node over a spool under --root; and
a status export signed by a throwaway ssh-keygen key the root's
allowed_signers names. Every stand-in's output is SYNTHETIC; the real
host-setup, nodehost and exchange are their suites' and the rehearsal's (R).

Cases: prepare's state order (each of the four directories' states, the
removal guard's deny), the current inputs saved before the set-aside (and
a failing save refusing before it), the build and checkout done-markers,
the checkout's HEAD, the accounts, a clean second run changing nothing, a
run killed after `package` finishing its puts; upgrade's candidates (none,
one, two), release-keys, its done-marker (a kill after the media, a kill
before the restart, a restarted install a no-op) and the envelope copy's
link refusal; retire's and fence's newest status by signed time and their
status-seen done-markers; retire's upgrade evidence (host-setup upgrade's
marker naming the boot running before its restart, or none; a status
showing another boot retires, that boot or no boot waits); upgrade with
no status-sig at all, host-setup upgrade's argv its real contract (the
stand-in refuses any other flag); upgrade and retire judged at the
package root's `prepared` names, never NODEDIR's pkg-public at another
commit (upgrade refuses, retire waits for prepare), while a newer tag is
recorded (each stand-in logs the tree it ran from); prepared written
before the build, a prepare killed in package leaving it; a set-aside
with no prepared recovering through prepare; retire only on the whole
set-aside (a half set-aside waits, a pkg-public.old left alone is
removed); prepare waiting while another commit's package is set aside;
the fleet put from root's fleet.toml; verify-tag's base checked;
preflight first and the lock.

Usage: python3 tests/tools/test_gateway_ops.py
Prints "GATEWAY-OPS-CASES <n>" and exits non-zero on any mismatch.
"""

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import hostspec as H  # noqa: E402
import oplock  # noqa: E402


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


VT = load("verify-tag")
NH = load("nodehost")

UID = os.getuid()
TAG, OID = "v0.4.0-rc.3", "0e" * 20
N = "1" * 40
OTHER = "2" * 40
IMAGE = "sha256:" + "5e" * 32
# The release the status exports name for the package's commit: the
# manifest sha256 host-setup upgrade names its marker by.
MANIFEST = "ef" * 32
# The boot running before the upgrade's restart (the stand-in's console),
# and the upgraded one.
BEFORE_BOOT, AFTER_BOOT = "a1" * 16, "b2" * 16
GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
GIT_ID = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]

HEAD = r'''#!/usr/bin/env python3
import hashlib, json, os, pathlib, shutil, sys
conf = json.load(open(__CONF__))
root = pathlib.Path(conf["root"])
def log(*words):
    with open(conf["log"], "a") as f:
        f.write(json.dumps([*words]) + "\n")
def flag(name):
    return sys.argv[sys.argv.index(name) + 1]
# The tree each stand-in ran from (testing T2-5), apart from the call log.
with open(conf["log"] + ".trees", "a") as f:
    f.write(json.dumps([pathlib.Path(sys.argv[0]).name, str(pathlib.Path(sys.argv[0]).resolve().parents[1])]) + "\n")
'''

# runuser -u NAME -- CMD...: the account logged, the command run.
RUNUSER = HEAD + r'''
a = sys.argv[1:]
assert a[0] == "-u" and a[2] == "--", a
log("runuser", a[1], *a[3:])
os.execvp(a[3], a[3:])
'''

PREFLIGHT = HEAD + r'''
log("preflight", *sys.argv[1:])
sys.exit(conf.get("preflight", 0))
'''

# ssh ... -- HOST REQUEST: the real forced command over the spool.
SSH = HEAD + r'''
import subprocess
log("ssh", sys.argv[-1])
r = subprocess.run([sys.executable, "-B", conf["exchange"], "serve", "gx10-node", "--root", str(root),
                    "--trusted-uid", str(os.getuid())], env={**os.environ, "SSH_ORIGINAL_COMMAND": sys.argv[-1]})
sys.exit(r.returncode)
'''

# host-setup's stand-in: build records the commit and image in its own
# tree; upgrade takes exactly the real one's arguments (any other is
# argparse's exit 2; case_upgrade_argv parses them with the real parser),
# installs launcher, media, envelopes, notes the console's boot and held
# boots (conf "console_boot", "console_held", with --status-boot unless it
# is the console's boot or none) with --status-before unless a note is
# there (the real one keeps it), restarts, and replaces the
# marker with the note, in the real one's text (a kill knob stops it after
# the media or before the restart); write-slot writes the slot the export
# did not last accept and status-seen.
HOST_SETUP = HEAD + r'''
cmd = sys.argv[1]
if cmd == "upgrade" and (len(sys.argv) != 13 or sys.argv[3::2] != ["--package", "--expect-release-pub-sha256",
                                                                   "--status-before", "--status-boot",
                                                                   "--expect-commit"]):
    sys.exit(f"host-setup: error: unrecognized arguments in {sys.argv[1:]}")
log("host-setup", *sys.argv[1:])
if cmd in conf.get("fail", {}):
    sys.exit(1)
tree = pathlib.Path(__file__).resolve().parents[1]
node = root / "var/lib/kozane/node"
if cmd == "build":
    (tree / "build/host-setup").mkdir(parents=True, exist_ok=True)
    (tree / "build/host-setup/image").write_text(flag("--image") + "\n")
    (tree / "build/host-setup/commit").write_text(flag("--expect-commit") + "\n")
elif cmd == "upgrade":
    rel, pkg = pathlib.Path(sys.argv[2]) / "release", pathlib.Path(flag("--package"))
    shutil.copyfile(pathlib.Path(flag("--expect-release-pub-sha256")), conf["sums_seen"])
    shutil.copyfile(rel / "kozane-vm", root / "usr/local/sbin/kozane-vm")
    for m in ("u-boot.bin", "published.img", "boot.desc"):
        shutil.copyfile(rel / m, node / m)
    if conf.get("kill") == "media":
        sys.exit(137)
    for e in ("secrets.env", "pq_secrets.env", "tls_secrets.env", "audit_secrets.env"):
        shutil.copyfile(pkg / e, node / e)
    digest = hashlib.sha256((rel / "manifest").read_bytes()).hexdigest()
    note = root / f"var/lib/kozane/upgrading-{digest}"
    if not note.exists():
        held = {b for b in conf.get("console_held", "none").split(",") if b != "none"}
        held |= {flag("--status-boot")} - {"none", conf.get("console_boot", "none")}
        note.write_text(f"manifest_sha256={digest}\nbefore_boot={conf.get('console_boot', 'none')}\n"
                        f"held_boots={','.join(sorted(held)) or 'none'}\nstatus_before={flag('--status-before')}\n")
    if conf.get("kill") == "restart":
        sys.exit(137)
    log("restart")
    note.rename(root / f"var/lib/kozane/upgraded-{digest}")
elif cmd == "write-slot":
    export = json.loads(pathlib.Path(flag("--status")).read_text())
    last = export["gateways"]["gw1"]["last_accepted"]
    target = "slot-b.bin" if last["slot"] == "A" else "slot-a.bin"
    shutil.copyfile(sys.argv[2], node / target)
    (root / "var/lib/kozane/status-seen").write_text(f"time={export['time']}\n")
    log("restart")
'''

# nodehost-docker's stand-in: package makes pkg (a kill knob stops it
# there) and then pkg-public at the tree's commit, rewriting image.toml as
# the real one does; rebuild-inputs copies image.toml to --out.
NODEHOST_DOCKER = HEAD + r'''
cmd, nd = sys.argv[1], pathlib.Path(sys.argv[2])
log("nodehost-docker", cmd, os.getcwd(), os.environ.get("KOZANE_IMAGE"))
if cmd in conf.get("fail", {}):
    sys.exit(1)
if cmd == "package":
    if (nd / "pkg").exists() or (nd / "pkg-public").exists():
        sys.exit("nodehost: exists; nothing is overwritten")
    for f in ("--keys-pub", "--pin-file", "--provisioned"):
        if not os.path.exists(flag(f)):
            sys.exit(f"nodehost: {f} {flag(f)} is missing")
    (nd / "node/image.toml").write_text(f"# image.toml of {conf['commit']}\n")
    (nd / "pkg").mkdir()
    for e in ("secrets.env", "pq_secrets.env", "tls_secrets.env", "audit_secrets.env"):
        (nd / "pkg" / e).write_text(f"SYNTHETIC {e} of {conf['commit']}\n")
    if conf.get("kill") == "package":
        sys.exit(137)
    (nd / "pkg-public").mkdir()
    for f in conf["public"]:
        (nd / "pkg-public" / f).write_text(f"SYNTHETIC {f} of {conf['commit']}\n")
    (nd / "pkg-public/commit").write_text(conf["commit"] + "\n")
elif cmd == "rebuild-inputs":
    out = pathlib.Path(flag("--out"))
    out.mkdir()
    shutil.copyfile(nd / "node/image.toml", out / "image.toml")
'''

# nodehost's stand-in (retire-package, on the host): the .old pair removed,
# status-seen written with the export's time.
NODEHOST = HEAD + r'''
nd = pathlib.Path(sys.argv[2])
log("nodehost", *sys.argv[1:])
if sys.argv[1] in conf.get("fail", {}):
    sys.exit(1)
export = json.loads(pathlib.Path(flag("--status")).read_text())
for d in ("pkg.old", "pkg-public.old"):
    shutil.rmtree(nd / d, ignore_errors=True)
(nd / "status-seen").write_text(f"time={export['time']}\n")
'''


def package_dirs(nd: pathlib.Path, commit: str, pkg="pkg", pub="pkg-public"):
    (nd / pkg).mkdir()
    for e in H.ENVELOPES:
        (nd / pkg / e).write_text(f"SYNTHETIC {e} of {commit}\n")
    (nd / pub).mkdir()
    for f in NH.PACKAGE_PUBLIC:
        (nd / pub / f).write_text(f"SYNTHETIC {f} of {commit}\n")
    (nd / pub / "commit").write_text(commit + "\n")


class World:
    def __init__(self, base: pathlib.Path, name: str):
        self.base = base / name
        self.root, self.bin, self.nodedir, self.work = (self.base / n for n in ("root", "bin", "node", "work"))
        self.log, self.conf = self.base / "calls.log", self.base / "fake.json"
        self.lock = self.base / "docker.lock"
        for d in ("etc/kozane/gateway-ops/keys-pub", "etc/kozane/release-keys", "var/lib/kozane/node",
                  "var/lib/kozane-exchange", "opt/kozane", "usr/local/sbin"):
            (self.root / d).mkdir(parents=True)
        self.bin.mkdir()
        self.settings = {"root": str(self.root), "log": str(self.log), "exchange": str(ROOT / "tools/exchange"),
                         "sums_seen": str(self.base / "sums.seen"), "public": list(NH.PACKAGE_PUBLIC),
                         "console_boot": BEFORE_BOOT}
        for name_, text in (("runuser", RUNUSER), ("preflight", PREFLIGHT), ("ssh", SSH)):
            self.stub(self.bin / name_, text)
        self.make_verified()
        self.save()
        self.make_node()
        self.make_root()

    def stub(self, path: pathlib.Path, text: str):
        path.write_text(text.replace("__CONF__", repr(str(self.conf))))
        path.chmod(0o755)

    def save(self):
        self.conf.write_text(json.dumps(self.settings))

    def set(self, **kw):
        self.settings.update(kw)
        self.save()

    def git(self, tree: pathlib.Path, *args) -> str:
        return subprocess.run(["git", "-C", str(tree), *args], check=True, env=GIT_ENV, capture_output=True,
                              text=True).stdout.strip()

    def make_verified(self):
        """verify-tag's checkout of TAG, with the stand-ins, and its record."""
        self.verified = self.root / "opt/kozane" / TAG
        (self.verified / "tools").mkdir(parents=True)
        for rel, text in (("tools/host-setup", HOST_SETUP), ("tools/nodehost-docker", NODEHOST_DOCKER),
                          ("tools/nodehost", NODEHOST)):
            self.stub(self.verified / rel, text)
        (self.verified / ".gitignore").write_text("build/\n")
        self.git(self.verified, "init", "-q")
        self.git(self.verified, "add", "-A")
        self.git(self.verified, *GIT_ID, "commit", "-q", "-m", "tree")
        self.commit = self.git(self.verified, "rev-parse", "HEAD")
        self.settings["commit"] = self.commit
        VT.record_tag(self.root / "opt/kozane", TAG, OID, self.commit, 3)
        VT.write_env(self.root / "opt/kozane", (TAG, OID, self.commit, 3), IMAGE)

    def add_tag(self, tag: str, seq: int) -> str:
        """A tag verified after TAG: its checkout (the stand-ins and a file
        of its own), its verified-tags row, verified.env naming it."""
        tree = self.root / "opt/kozane" / tag
        (tree / "tools").mkdir(parents=True)
        for rel, text in (("tools/host-setup", HOST_SETUP), ("tools/nodehost-docker", NODEHOST_DOCKER),
                          ("tools/nodehost", NODEHOST)):
            self.stub(tree / rel, text)
        (tree / ".gitignore").write_text("build/\n")
        (tree / "TAG").write_text(tag + "\n")
        self.git(tree, "init", "-q")
        self.git(tree, "add", "-A")
        self.git(tree, *GIT_ID, "commit", "-q", "-m", tag)
        commit = self.git(tree, "rev-parse", "HEAD")
        VT.record_tag(self.root / "opt/kozane", tag, "0f" * 20, commit, seq)
        VT.write_env(self.root / "opt/kozane", (tag, "0f" * 20, commit, seq), IMAGE)
        return commit

    def mark_upgraded(self, mtime: float, digest: str = MANIFEST, boot: str = BEFORE_BOOT, held: str = "none",
                      status: str = "none") -> pathlib.Path:
        """host-setup upgrade's marker for the release `digest`, modified at
        `mtime`, naming the boot running before its restart (or none), the
        other boots held and status_before."""
        m = self.root / f"var/lib/kozane/upgraded-{digest}"
        m.write_text(f"manifest_sha256={digest}\nbefore_boot={boot}\nheld_boots={held}\nstatus_before={status}\n")
        os.utime(m, (mtime, mtime))
        return m

    def make_node(self):
        """NODEDIR running N's package, the session's work directory, and
        root's records of the first deployment."""
        (self.nodedir / "node").mkdir(parents=True)
        (self.nodedir / "node/image.toml").write_text(f"# image.toml of {N}\n")
        (self.nodedir / "fleet").mkdir()
        self.fleet = 'fleet_id = "' + "ab" * 16 + '"\n\n[[node]]\nname = "gw1"\n'
        (self.nodedir / "fleet/fleet.toml").write_text(self.fleet)
        package_dirs(self.nodedir, N)
        pkg = self.work / "package"
        (pkg / "keys-pub").mkdir(parents=True)
        (pkg / "provisioned").mkdir()
        (pkg / "roster.sha256").write_text("7e" * 32 + "\n")

    def make_root(self):
        r = self.root / "etc/kozane"
        (r / "gateway-ops/fleet.toml").write_text(self.fleet)
        (r / "gateway-ops/roster.sha256").write_text("7e" * 32 + "\n")
        (r / "gateway-ops/keys-pub/ed25519.pub").write_text("SYNTHETIC\n")
        for n in H.RELEASE_KEY_FILES:
            (r / "release-keys" / n).write_text(f"SYNTHETIC {n}\n")
        (r / "firmware.pin").write_text("release_seq=2\n")
        conf = {"nodedir": self.nodedir, "work": self.work, "keys_pub": r / "gateway-ops/keys-pub",
                "fleet": r / "gateway-ops/fleet.toml", "pin": r / "gateway-ops/roster.sha256",
                "xchg_host": "127.0.0.1", "xchg_port": "22", "xchg_known_hosts": self.base / "known_hosts",
                "xchg_key": self.base / "id"}
        (r / "gateway-ops.conf").write_text("".join(f"{k}={v}\n" for k, v in conf.items()))
        (r / "gateway-ops.conf").chmod(0o600)
        self.key = self.base / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "SYNTHETIC", "-f", str(self.key)],
                       check=True)
        pub = (self.base / "owner.pub").read_text().split()
        (r / "allowed_signers").write_text(f'{H.EVIDENCE_PRINCIPAL} namespaces="{H.EVIDENCE_NAMESPACE}" {pub[0]} '
                                           f'{pub[1]}\n')
        for n in ("var/lib/kozane/node/slot-a.bin", "var/lib/kozane/node/slot-b.bin"):
            (self.root / n).write_bytes(b"SYNTHETIC slot v1\n")

    # ------------------------------------------------------------ running it

    def run(self, cmd: str, *, seam: bool = True, wrap: str = None) -> tuple:
        for f in (self.log, pathlib.Path(str(self.log) + ".trees")):
            f.unlink(missing_ok=True)
        args = [cmd, "--root", str(self.root), "--trusted-uid", str(UID), "--runuser", str(self.bin / "runuser"),
                "--ssh", str(self.bin / "ssh"), "--preflight", str(self.bin / "preflight"), "--lock", str(self.lock)]
        r = subprocess.run([sys.executable, "-B", *(["-c", wrap] if wrap else []), str(ROOT / "tools/gateway-ops"),
                            *(args if seam else [cmd])], capture_output=True, text=True, timeout=300)
        return r.returncode, r.stdout + r.stderr

    def calls(self) -> list:
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def ran(self, tool: str, sub: str = None) -> list:
        """The stand-in `tool`'s calls (by subcommand)."""
        return [c for c in self.calls() if c[0] == tool and (sub is None or c[1] == sub)]

    # ------------------------------------------------------------ the spool and NODEDIR

    def spool(self, kind: str, ident: str = None) -> pathlib.Path:
        top = self.root / "var/lib/kozane-exchange" / kind
        return top if ident is None else top / ident

    def put_release(self, seq: int, commit: str, tag: str = "") -> str:
        tmp = self.base / f"release-{seq}-{commit[:4]}{tag}"
        rel = tmp / "release"
        rel.mkdir(parents=True)
        (rel / "kozane-vm").write_text(f"SYNTHETIC kozane-vm {seq}{tag}\n")
        for m in H.MEDIA:
            (rel / m).write_text(f"SYNTHETIC {m} {seq}{tag}\n")
        sha = hashlib.sha256((rel / "kozane-vm").read_bytes()).hexdigest()
        (rel / "manifest").write_text(f"commit={commit}\nkozane_vm_sha256={sha}\nrelease_seq={seq}\n")
        (tmp / "release-pub").mkdir()
        for n in H.RELEASE_KEY_FILES:
            (tmp / "release-pub" / n).write_text(f"SYNTHETIC {n}\n")
        ident = hashlib.sha256((rel / "manifest").read_bytes()).hexdigest()
        self.spool("release").mkdir(parents=True, exist_ok=True)
        shutil.copytree(tmp, self.spool("release", ident))
        return ident

    def put_status(self, when: int, version: int = 1, slot: str = "A", ident: str = None, signed: bool = True,
                   seq: int = 3, match: str = "yes", commit: str = None, manifest: str = MANIFEST,
                   boot: str = AFTER_BOOT) -> str:
        """status-sig/<when>: gw1's last acceptance, and (`match` not None)
        a release of manifest sha256 `manifest` of `commit` (the record's)
        with that rebuild match."""
        d = self.spool("status-sig", ident or str(when))
        d.mkdir(parents=True)
        releases = {} if match is None else {"cc" * 32: {"manifest_sha256": manifest, "commit": commit or self.commit,
                                                         "match": match}}
        export = {"time": when, "releases": releases, "gateways": {"gw1": {"last_accepted": {
            "boot": boot, "version": version, "slot": slot, "release_seq": seq}}}}
        (d / "status.json").write_text(json.dumps(export))
        key = self.key if signed else self.base / "other"
        if not signed and not key.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", H.EVIDENCE_NAMESPACE,
                        str(d / "status.json")], check=True, capture_output=True)
        return str(when)

    def put_bundle(self, version: int):
        d = self.spool("bundle", str(version))
        d.mkdir(parents=True)
        (d / f"v{version}.slot").write_bytes(f"SYNTHETIC slot v{version}\n".encode())

    def trees(self, tool: str) -> list:
        """The trees the stand-in `tool` ran from, in order."""
        path = pathlib.Path(str(self.log) + ".trees")
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return [t for name, t in rows if name == tool]

    def prepared_record(self) -> pathlib.Path:
        return self.root / "var/lib/kozane/prepared"

    def node_state(self) -> tuple:
        return tuple(os.path.lexists(self.nodedir / n) for n in ("pkg", "pkg-public", "pkg.old", "pkg-public.old"))


def text_of(path: pathlib.Path):
    """A file's text, or None when it cannot be read: a case judges it."""
    try:
        return path.read_text()
    except OSError:
        return None


def bytes_of(path: pathlib.Path):
    try:
        return path.read_bytes()
    except OSError:
        return None


def first(calls: list, match) -> int:
    """The index of the first call `match` accepts; len(calls) when none."""
    return next((i for i, c in enumerate(calls) if match(c)), len(calls))


def snapshot(*tops: pathlib.Path) -> dict:
    out = {}
    for top in tops:
        if not os.path.lexists(top):
            out[str(top)] = None
            continue
        for p in [top, *sorted(top.rglob("*"))]:
            st = p.lstat()
            out[str(p)] = (st.st_mode, None if p.is_dir() or p.is_symlink() else p.read_bytes())
    return out


def watched(w: World) -> dict:
    return snapshot(w.nodedir, w.root / "var/lib", w.root / "usr", w.verified / "build", w.work)


def prepared(w: World) -> World:
    rc, text = w.run("prepare")
    if rc != 0:
        raise AssertionError(f"prepare failed:\n{text}")
    return w


# ---------------------------------------------------------------- prepare


def case_prepare(base) -> list:
    out = []
    w = World(base, "prepare")
    rc, text = w.run("prepare")
    calls = w.calls()
    out.append(("prepare allow: N's package set aside, X built in the record's image and packaged",
                rc == 0 and w.node_state() == (True, True, True, True)
                and text_of(w.nodedir / "pkg-public/commit") == w.commit + "\n"
                and text_of(w.nodedir / "pkg-public.old/commit") == N + "\n"
                and w.ran("host-setup", "build") == [["host-setup", "build", "--pin-file",
                                                      str(w.root / "etc/kozane/gateway-ops/roster.sha256"),
                                                      "--image", IMAGE, "--expect-commit", w.commit]], text))
    out.append(("prepare allow: the current package's inputs saved (its image.toml) before the set-aside",
                rc == 0 and text_of(w.spool("inputs", N) / "image.toml") == f"# image.toml of {N}\n"
                and first(calls, lambda c: c == ["nodehost-docker", "rebuild-inputs", str(w.work / "package"), IMAGE])
                < first(calls, lambda c: c[:3] == ["runuser", w.owner(), "mv"] and c[-1] == str(w.nodedir / "pkg.old")),
                text))
    out.append(("prepare allow: inputs, pkg-public and fleet of X put in the exchange",
                rc == 0 and text_of(w.spool("inputs", w.commit) / "image.toml") == f"# image.toml of {w.commit}\n"
                and text_of(w.spool("pkg-public", w.commit) / "commit") == w.commit + "\n"
                and text_of(w.spool("fleet", hashlib.sha256(w.fleet.encode()).hexdigest()) / "fleet.toml")
                == w.fleet,
                text))
    out.append(("prepare allow: every nodehost step and put ran as NODEDIR's owner, host-setup as root",
                rc == 0 and all(c[0] in ("runuser", "nodehost-docker", "ssh", "host-setup", "preflight") for c in calls)
                and sum(1 for c in calls if c[0] == "runuser" and "tools/nodehost-docker" in " ".join(c)) == 3
                and sum(1 for c in calls if c[0] == "runuser" and "_put" in c) == 4
                and all(c[1] == w.owner() for c in calls if c[0] == "runuser")
                and not any(c[0] == "runuser" and "tools/host-setup" in " ".join(c) for c in calls), text))
    out.append(("prepare allow: preflight gateway runs first", calls[:1] == [["preflight", "gateway"]], text))
    before = watched(w)
    rc, text = w.run("prepare")
    out.append(("prepare allow: a clean second run changes nothing and builds, packages and saves nothing",
                rc == 0 and watched(w) == before and not w.ran("host-setup") and not w.ran("nodehost-docker"), text))
    return out


def case_prepare_save_fails(base) -> list:
    w = World(base, "save-fails")
    w.set(fail={"rebuild-inputs": 1})
    before = watched(w)
    rc, text = w.run("prepare")
    return [("prepare deny: a failing save of the current inputs refuses before the set-aside",
             rc == 1 and "rebuild-inputs exited 1" in text and w.node_state() == (True, True, False, False)
             and not w.ran("host-setup") and not w.ran("nodehost-docker", "package")
             and snapshot(w.nodedir) == {k: v for k, v in before.items() if k.startswith(str(w.nodedir))}, text)]


def case_prepare_states(base) -> list:
    out = []
    # (i) killed after package: the package is done, the puts are finished.
    w = World(base, "state-i")
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    os.rename(w.nodedir / "pkg-public", w.nodedir / "pkg-public.old")
    package_dirs(w.nodedir, w.commit)
    (w.nodedir / "node/image.toml").write_text(f"# image.toml of {w.commit}\n")
    rc, text = w.run("prepare")
    out.append(("prepare state (i): .old pair and pkg-public complete at X: no package, the three puts made",
                rc == 0 and not w.ran("nodehost-docker", "package") and len(w.ran("ssh")) == 3
                and w.spool("inputs", w.commit).is_dir() and w.spool("pkg-public", w.commit).is_dir()
                and w.spool("fleet").is_dir() and not w.spool("inputs", N).exists(), text))

    # (ii) set aside, no package yet.
    w = World(base, "state-ii-none")
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    os.rename(w.nodedir / "pkg-public", w.nodedir / "pkg-public.old")
    rc, text = w.run("prepare")
    out.append(("prepare state (ii): .old pair and no package: packaged at X",
                rc == 0 and len(w.ran("nodehost-docker", "package")) == 1
                and text_of(w.nodedir / "pkg-public/commit") == w.commit + "\n", text))

    # (ii) the set-aside killed between its two moves.
    w = World(base, "state-ii-half")
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    rc, text = w.run("prepare")
    out.append(("prepare state (ii): pkg.old with N's pkg-public: N's inputs saved, the second move finished, packaged",
                rc == 0 and text_of(w.nodedir / "pkg-public.old/commit") == N + "\n"
                and text_of(w.spool("inputs", N) / "image.toml") == f"# image.toml of {N}\n"
                and text_of(w.nodedir / "pkg-public/commit") == w.commit + "\n", text))

    # (ii) a partial package (killed inside package): removed, packaged again.
    w = World(base, "state-ii-partial")
    w.set(kill="package")
    rc1, _ = w.run("prepare")
    w.set(kill=None)
    partial = w.node_state()
    rc, text = w.run("prepare")
    out.append(("prepare state (ii): a partial package beside a complete .old is removed and packaged again",
                rc1 == 1 and partial == (True, False, True, True) and rc == 0
                and len(w.ran("nodehost-docker", "package")) == 1
                and text_of(w.nodedir / "pkg-public/commit") == w.commit + "\n", text))

    # The removal guard: .old incomplete, nothing removed.
    w = World(base, "state-guard")
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    os.rename(w.nodedir / "pkg-public", w.nodedir / "pkg-public.old")
    (w.nodedir / "pkg-public.old/commit").unlink()
    (w.nodedir / "pkg").mkdir()
    (w.nodedir / "pkg/secrets.env").write_text("SYNTHETIC partial\n")
    before = snapshot(w.nodedir)
    rc, text = w.run("prepare")
    out.append(("prepare deny: a partial package beside an incomplete pkg-public.old: nothing removed",
                rc == 1 and "nothing was removed" in text and snapshot(w.nodedir) == before
                and not w.ran("nodehost-docker", "package"), text))

    # (iii) another commit's package beside the .old pair.
    w = World(base, "state-iii")
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    os.rename(w.nodedir / "pkg-public", w.nodedir / "pkg-public.old")
    package_dirs(w.nodedir, OTHER)
    before = snapshot(w.nodedir)
    rc, text = w.run("prepare")
    out.append(("prepare state (iii) F19: .old pair and pkg-public complete at another commit: waiting, exit 0, "
                "naming retire", rc == 0 and "prepare: waiting" in text and "gateway-ops retire" in text
                and snapshot(w.nodedir) == before
                and not w.ran("host-setup") and not w.ran("nodehost-docker"), text))
    # F33: prepared naming that other commit (its release under way)
    # waits; naming a third one, it is no package prepare made: refused,
    # the three commits named.
    third = "3" * 40
    for name, commit in (("other", OTHER), ("third", third)):
        w = World(base, f"state-iii-{name}")
        os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
        os.rename(w.nodedir / "pkg-public", w.nodedir / "pkg-public.old")
        package_dirs(w.nodedir, OTHER)
        w.prepared_record().write_text(f"tag=v0.3.9\noid={'0d' * 20}\ncommit={commit}\n")
        w.prepared_record().chmod(0o600)
        before = snapshot(w.nodedir)
        rc, text = w.run("prepare")
        if name == "other":
            out.append(("prepare state (iii) F33: prepared naming pkg-public's commit: waiting, exit 0",
                        rc == 0 and "prepare: waiting" in text and snapshot(w.nodedir) == before
                        and not w.ran("host-setup"), text))
        else:
            out.append(("prepare deny F33: pkg-public at a commit neither prepared nor the record names: refused, "
                        "naming the three, nothing moved",
                        rc == 1 and all(c in text for c in (OTHER, third, w.commit)) and snapshot(w.nodedir) == before
                        and not w.ran("host-setup") and not w.ran("nodehost-docker"), text))

    w = World(base, "state-none")
    shutil.rmtree(w.nodedir / "pkg")
    shutil.rmtree(w.nodedir / "pkg-public")
    rc, text = w.run("prepare")
    out.append(("prepare deny: no package and nothing set aside is refused",
                rc == 1 and "no complete package to set aside" in text and not w.ran("nodehost-docker"), text))
    return out


def case_prepare_markers(base) -> list:
    out = []
    w = prepared(World(base, "markers"))
    (w.verified / "build/host-setup/image").write_text("sha256:" + "00" * 32 + "\n")
    rc, text = w.run("prepare")
    out.append(("prepare build: a build record of another image builds again",
                rc == 0 and len(w.ran("host-setup", "build")) == 1
                and text_of(w.verified / "build/host-setup/image") == IMAGE + "\n", text))
    rc, text = w.run("prepare")
    out.append(("prepare build: the record's commit and image built: skipped",
                rc == 0 and not w.ran("host-setup", "build") and "build: done" in text, text))

    w = World(base, "no-image")
    VT.write_env(w.root / "opt/kozane", (TAG, OID, w.commit, 3), None)
    rc, text = w.run("prepare")
    out.append(("prepare deny: a record without KOZANE_IMAGE is refused",
                rc == 1 and "carries no KOZANE_IMAGE" in text and not w.ran("runuser"), text))
    return out


def case_checkout(base) -> list:
    out = []
    w = World(base, "checkout")
    rc, text = w.run("prepare")
    clone = w.work / "checkout" / w.commit
    out.append(("checkout allow: the session checkout's HEAD is the record's commit",
                rc == 0 and w.git(clone, "rev-parse", "HEAD") == w.commit, text))

    w = World(base, "head-moved")
    (w.verified / "README").write_text("moved\n")
    w.git(w.verified, "add", "-A")
    w.git(w.verified, *GIT_ID, "commit", "-q", "-m", "moved")
    rc, text = w.run("prepare")
    out.append(("checkout deny: a verified checkout whose HEAD moved off the record's commit is refused",
                rc == 1 and "not the verified tag" in text and not (w.work / "checkout" / w.commit).exists()
                and not w.ran("nodehost-docker") and w.node_state() == (True, True, False, False), text))

    w = prepared(World(base, "clone-moved"))
    clone = w.work / "checkout" / w.commit
    (clone / "README").write_text("moved\n")
    w.git(clone, "add", "-A")
    w.git(clone, *GIT_ID, "commit", "-q", "-m", "moved")
    rc, text = w.run("prepare")
    out.append(("checkout deny: an existing session checkout whose HEAD moved is refused",
                rc == 1 and "remove it to clone again" in text and not w.ran("host-setup"), text))
    return out


def case_clone_argv(base) -> list:
    w = World(base, "clone-argv")
    rc, text = w.run("prepare")
    clones = [c for c in w.calls() if c[0] == "runuser" and "clone" in c]
    return [("checkout allow: the clone runs as the owner with safe.directory=<verified> and --no-local",
             rc == 0 and len(clones) == 1 and clones[0][1] == w.owner() and clones[0][2] == "/usr/bin/git"
             and f"safe.directory={w.verified}" in clones[0] and "--no-local" in clones[0], text)]


def case_guards(base) -> list:
    out = []
    w = World(base, "preflight")
    w.set(preflight=1)
    before = watched(w)
    rc, text = w.run("prepare")
    out.append(("preflight deny: a failing preflight stops prepare before anything",
                rc == 1 and "preflight gateway exited 1" in text and w.calls() == [["preflight", "gateway"]]
                and watched(w) == before, text))
    w = World(base, "lock")
    held = subprocess.Popen([sys.executable, "-c", "import sys, oplock, time\n"
                             "with oplock.held(sys.argv[1], 'verify-tag --build SYNTHETIC'):\n"
                             "    print('held', flush=True); sys.stdin.read()", str(w.lock)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            env={**os.environ, "PYTHONPATH": str(ROOT / "tools")})
    try:
        held.stdout.readline()
        rc, text = w.run("prepare")
    finally:
        held.stdin.close()
        held.wait()
    out.append(("lock deny: a second docker job is refused, naming the holder",
                rc == 1 and "held by verify-tag --build SYNTHETIC" in text and not w.ran("runuser"), text))
    rc, text = w.run("prepare")
    out.append(("lock allow: after the holder exits, prepare runs", rc == 0, text))
    w = World(base, "as-root")
    rc, text = w.run("prepare", wrap="import os, runpy, sys\nos.geteuid = lambda: 0\nsys.argv = sys.argv[1:]\n"
                     "runpy.run_path(sys.argv[0], run_name='__main__')\n")
    out.append(("seam deny: the test seam as root is refused", rc == 1 and "refused as root" in text, text))
    return out


# ---------------------------------------------------------------- upgrade


def upgrade_world(base, name: str) -> tuple:
    """X prepared and its release in the spool; no status-sig (upgrade
    reads none)."""
    w = prepared(World(base, name))
    return w, w.put_release(3, w.commit)


def installed(w: World, ident: str) -> bool:
    rel = w.spool("release", ident) / "release"
    node = w.root / "var/lib/kozane/node"
    return (bytes_of(w.root / "usr/local/sbin/kozane-vm") == bytes_of(rel / "kozane-vm")
            and all(bytes_of(node / m) == bytes_of(rel / m) for m in H.MEDIA)
            and all(bytes_of(node / e) == bytes_of(w.nodedir / "pkg" / e) for e in H.ENVELOPES)
            and (w.root / f"var/lib/kozane/upgraded-{ident}").is_file())


def case_upgrade(base) -> list:
    out = []
    w, ident = upgrade_world(base, "up-one")
    rc, text = w.run("upgrade")
    sums = "".join(f"{hashlib.sha256((w.root / 'etc/kozane/release-keys' / n).read_bytes()).hexdigest()}  {n}\n"
                   for n in H.RELEASE_KEY_FILES)
    out.append(("upgrade allow: the one candidate installed, restarted, its marker written",
                rc == 0 and installed(w, ident) and len(w.ran("host-setup", "upgrade")) == 1
                and w.ran("restart") and w.ran("host-setup", "upgrade")[0][-2:] == ["--expect-commit", w.commit], text))
    out.append(("upgrade allow: --expect-release-pub-sha256 is release-keys' sums",
                rc == 0 and text_of(pathlib.Path(w.settings["sums_seen"])) == sums, text))
    call = (w.ran("host-setup", "upgrade") or [[]])[0]
    out.append(("upgrade allow F22: host-setup upgrade HANDOFF --package --expect-release-pub-sha256 "
                "--status-before --status-boot --expect-commit, nothing else; prepared unchanged",
                rc == 0 and len(call) == 13 and call[3::2] == ["--package", "--expect-release-pub-sha256",
                                                               "--status-before", "--status-boot", "--expect-commit"]
                and pathlib.Path(call[4]).name == "pkg" and pathlib.Path(call[6]).name == "release-pub.sha256"
                and call[12] == w.commit
                and text_of(w.prepared_record()) == f"tag={TAG}\noid={OID}\ncommit={w.commit}\n", text))
    before = watched(w)
    rc, text = w.run("upgrade")
    out.append(("upgrade allow: a restarted install is a no-op", rc == 0 and not w.ran("host-setup")
                and watched(w) == before and "nothing to do" in text, text))

    w = prepared(World(base, "up-nostatus"))
    ident = w.put_release(3, w.commit)
    rc, text = w.run("upgrade")
    call = (w.ran("host-setup", "upgrade") or [[]])[0]
    out.append(("upgrade allow F22: no status-sig in the exchange (the first automated upgrade): installed with "
                "--status-before none",
                rc == 0 and not w.spool("status-sig").exists() and installed(w, ident)
                and call[7:11] == ["--status-before", "none", "--status-boot", "none"], text))

    w = prepared(World(base, "up-status-before"))
    ident = w.put_release(3, w.commit)
    w.put_status(1000)
    w.put_status(2000)
    rc, text = w.run("upgrade")
    call = (w.ran("host-setup", "upgrade") or [[]])[0]
    out.append(("upgrade allow round 4: --status-before is the newest status-sig's signed time",
                rc == 0 and installed(w, ident) and call[7:9] == ["--status-before", "2000"], text))
    out.append(("upgrade allow F35: --status-boot is the boot the newest status-sig last accepted",
                rc == 0 and installed(w, ident) and call[9:11] == ["--status-boot", AFTER_BOOT], text))
    w = prepared(World(base, "up-status-noboot"))
    ident = w.put_release(3, w.commit)
    w.put_status(2000, boot=None)
    rc, text = w.run("upgrade")
    call = (w.ran("host-setup", "upgrade") or [[]])[0]
    out.append(("upgrade allow F35: the newest status-sig naming no boot: --status-boot none",
                rc == 0 and installed(w, ident) and call[7:11] == ["--status-before", "2000", "--status-boot", "none"],
                text))
    w = prepared(World(base, "up-status-unsigned"))
    ident = w.put_release(3, w.commit)
    w.put_status(1000)
    w.put_status(2000, signed=False)
    rc, text = w.run("upgrade")
    out.append(("upgrade deny round 4: the newest status-sig not the owner's: refused, host-setup not run",
                rc == 1 and "is not signed by" in text and not w.ran("host-setup"), text))

    w = prepared(World(base, "up-none"))
    w.put_release(3, OTHER)
    w.put_release(1, w.commit)
    rc, text = w.run("upgrade")
    out.append(("upgrade allow: no candidate (another commit, a seq below the pin): nothing to do",
                rc == 0 and "nothing to do" in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-two")
    other = w.put_release(3, w.commit, tag="b")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: two candidates are refused, naming both",
                rc == 1 and ident in text and other in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-keys")
    shutil.rmtree(w.root / "etc/kozane/release-keys")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: no /etc/kozane/release-keys is refused",
                rc == 1 and "release-keys is absent" in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-sha")
    (w.spool("release", ident) / "release/manifest").write_text(f"commit={w.commit}\nrelease_seq=3\n")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: a release whose manifest is not its ID is refused",
                rc == 1 and "has another sha256" in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-link")
    env = w.nodedir / "pkg/secrets.env"
    env.unlink()
    env.symlink_to(w.nodedir / "pkg/tls_secrets.env")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: an envelope in NODEDIR/pkg that is a link is refused (copy_in)",
                rc == 1 and "secrets.env" in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-pkg-link")
    (w.nodedir / "pkg").rename(w.nodedir / "elsewhere")
    (w.nodedir / "pkg").symlink_to(w.nodedir / "elsewhere")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: NODEDIR/pkg a link to a directory holding the envelopes is refused",
                rc == 1 and "pkg/" in text and not w.ran("host-setup"), text))

    w, ident = upgrade_world(base, "up-spool-link")
    rel = w.spool("release", ident)
    (rel / "release").rename(rel / "elsewhere")
    (rel / "release").symlink_to(rel / "elsewhere")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny: a release's directory in the spool that is a link is refused",
                rc == 1 and "release/manifest" in text and not w.ran("host-setup"), text))
    return out


def parsed_by_host_setup(argv: list):
    """`argv` through the real host-setup's own parser (its parse_args
    captured, nothing run); None when the parser refuses it."""
    import argparse
    HS = load("host-setup")
    got = {}
    real = argparse.ArgumentParser.parse_args

    def capture(self, args=None, namespace=None):
        got["a"] = real(self, args, namespace)
        raise SystemExit(0)
    argparse.ArgumentParser.parse_args = capture
    try:
        with open(os.devnull, "w") as null, contextlib.redirect_stderr(null):
            HS.main([str(x) for x in argv])
    except SystemExit:
        pass
    finally:
        argparse.ArgumentParser.parse_args = real
    return got.get("a")


def case_upgrade_argv(base) -> list:
    """Testing T4-2: the host-setup upgrade argv gateway-ops passed (the
    stand-in's log) is one the real host-setup's parser takes, with these
    values, and its flags are the rehearsal's leg 1 argv's (but --prefix)."""
    w = prepared(World(base, "up-argv"))
    w.put_release(3, w.commit)
    w.put_status(2000)
    rc, text = w.run("upgrade")
    call = (w.ran("host-setup", "upgrade") or [[None]])[0][1:]
    a = parsed_by_host_setup(call) if call else None
    RD = load("rehearse-deploy")
    leg1 = RD.upgrade_argv(pathlib.Path("/h"), pathlib.Path("/n"), pathlib.Path("/s"), "1", BEFORE_BOOT, "/srv/p",
                           w.commit)
    flags = lambda argv: sorted(str(x) for x in argv if str(x).startswith("--"))
    return [("upgrade allow T4-2: gateway-ops' host-setup upgrade argv is taken by host-setup's own parser: the "
             "hand-off, --package, --expect-release-pub-sha256, --status-before the newest status's time, "
             "--status-boot its boot, --expect-commit",
             rc == 0 and a is not None and a.cmd == "upgrade" and pathlib.Path(a.handoff).is_absolute()
             and pathlib.Path(a.package).name == "pkg" and a.status_before == "2000" and a.status_boot == AFTER_BOOT
             and a.prefix == ""
             and a.expect_commit == w.commit, repr((call, a))),
            ("upgrade allow T4-2: rehearse-deploy's leg 1 upgrade argv has gateway-ops' flags and --prefix",
             bool(call) and flags(leg1) == sorted(flags(call) + ["--prefix"]), repr((flags(leg1), flags(call))))]


def case_upgrade_kills(base) -> list:
    out = []

    def resumed(kill: str) -> tuple:
        w, ident = upgrade_world(base, f"up-kill-{kill}")
        w.set(kill=kill)
        rc1, _ = w.run("upgrade")
        killed = (rc1 == 1 and not w.ran("restart")
                  and not (w.root / f"var/lib/kozane/upgraded-{ident}").exists())
        w.set(kill=None)
        rc, text = w.run("upgrade")
        return (killed and rc == 0 and installed(w, ident) and len(w.ran("host-setup", "upgrade")) == 1
                and bool(w.ran("restart"))), text
    out.append(("upgrade resume: a kill after the media: upgrade runs again, restarts, writes the marker",
                *resumed("media")))
    out.append(("upgrade resume: a kill before the restart: upgrade runs again, restarts, writes the marker",
                *resumed("restart")))
    w, ident = upgrade_world(base, "up-marker-only")
    rc, _ = w.run("upgrade")
    (w.root / "var/lib/kozane/node/published.img").write_text("SYNTHETIC drift\n")
    rc, text = w.run("upgrade")
    out.append(("upgrade resume: a marker without the media equal installs again",
                rc == 0 and len(w.ran("host-setup", "upgrade")) == 1 and installed(w, ident), text))
    return out


# ---------------------------------------------------------------- retire, fence


def retire_world(base, name: str) -> World:
    w = prepared(World(base, name))
    w.mark_upgraded(500)
    w.put_status(1000, version=1)
    w.put_status(2000, version=1)
    return w


def case_retire(base) -> list:
    out = []
    w = retire_world(base, "retire")
    rc, text = w.run("retire")
    calls = w.ran("nodehost", "retire-package")
    out.append(("retire allow: retire-package as the owner on the newest status-sig by signed time",
                rc == 0 and len(calls) == 1 and w.node_state() == (True, True, False, False)
                and text_of(w.nodedir / "status-seen") == "time=2000\n"
                and any(c[0] == "runuser" and c[1] == w.owner() and "retire-package" in c for c in w.calls()), text))
    before = watched(w)
    rc, text = w.run("retire")
    out.append(("retire allow: a rerun with nothing set aside is a no-op",
                rc == 0 and not w.ran("nodehost") and watched(w) == before and "nothing to do" in text, text))
    w.put_status(3000, version=1)
    before = watched(w)
    rc, text = w.run("retire")
    out.append(("retire allow (timer): nothing set aside and a newer status-sig: nothing to do, exit 0",
                rc == 0 and "nothing to do" in text and not w.ran("nodehost") and watched(w) == before, text))

    w = prepared(World(base, "retire-none"))
    before = watched(w)
    rc, text = w.run("retire")
    out.append(("retire wait (timer): a package set aside and no status-sig yet: waiting, exit 0, kept",
                rc == 0 and "waiting: the exchange holds no status-sig" in text and not w.ran("nodehost")
                and watched(w) == before, text))
    for label, kw, needle in (
            ("retire wait (timer): the newest status-sig shows another release_seq accepted: waiting, kept",
             {"seq": 2}, "shows release_seq 2 accepted, not 3"),
            ("retire wait (timer): the newest status-sig counts no rebuild match for the package: waiting, kept",
             {"match": "no"}, "counts no rebuild match")):
        w = prepared(World(base, f"retire-wait-{len(out)}"))
        w.put_status(2000, **kw)
        rc, text = w.run("retire")
        out.append((label, rc == 0 and needle in text and not w.ran("nodehost")
                    and w.node_state() == (True, True, True, True), text))
    w = prepared(World(base, "retire-mismatch"))
    w.put_status(2000, match="mismatch")
    w.set(fail=["retire-package"])
    rc, text = w.run("retire")
    out.append(("retire deny: a standing rebuild mismatch is no wait: retire-package runs and refuses",
                rc == 1 and len(w.ran("nodehost", "retire-package")) == 1
                and w.node_state() == (True, True, True, True), text))

    w = retire_world(base, "retire-id")
    w.put_status(1500, ident="9000")
    rc, text = w.run("retire")
    out.append(("retire deny: a status-sig whose ID is not its signed time is refused",
                rc == 1 and "status-sig/9000 holds an export of time 1500" in text and not w.ran("nodehost"), text))

    w = retire_world(base, "retire-sig")
    w.put_status(3000, signed=False)
    rc, text = w.run("retire")
    out.append(("retire deny: a status-sig not signed by the owner's key is refused",
                rc == 1 and "is not signed by" in text and not w.ran("nodehost")
                and w.node_state() == (True, True, True, True), text))

    w = prepared(World(base, "retire-none-marker"))
    w.put_status(2000)
    rc, text = w.run("retire")
    out.append(("retire wait (timer) F3: no upgrade marker for the package's release: waiting, exit 0, kept",
                rc == 0 and f"waiting: no upgrade to {w.commit} is recorded" in text and not w.ran("nodehost")
                and w.node_state() == (True, True, True, True), text))
    for label, mark, status, needle in (
            ("the status still showing the boot running before the upgrade", AFTER_BOOT, AFTER_BOOT,
             f"shows boot {AFTER_BOOT} last accepted, the boot running before"),
            ("F27: the status naming no boot for the last acceptance", BEFORE_BOOT, None, "names no boot"),
            ("F27: the status naming a boot that is not 32 hex digits", BEFORE_BOOT, "B2" * 16, "names no boot"),
            ("F27: no boot, the marker's before_boot none", "none", None, "names no boot")):
        w = prepared(World(base, f"retire-before-{len(out)}"))
        w.mark_upgraded(100, boot=mark)
        w.put_status(2000, boot=status)
        rc, text = w.run("retire")
        out.append((f"retire wait (timer): {label}: waiting, exit 0, kept",
                    rc == 0 and needle in text and not w.ran("nodehost")
                    and w.node_state() == (True, True, True, True), text))
    # Round 4 (a), (b): a status not signed after status_before (a tie
    # waits), or naming a boot the console held, waits; one signed after
    # it naming another boot retires.
    for label, kw, status, needle in (
            ("a status signed at status_before (a tie)", {"status": "2000"}, {},
             "is not later than 2000, the newest signed status"),
            ("a status signed before status_before", {"status": "2001"}, {}, "is not later than 2001"),
            ("a status naming a boot the console held", {"held": f"{'c3' * 16},{AFTER_BOOT}"}, {},
             f"shows boot {AFTER_BOOT} last accepted, a boot gx10's console held")):
        w = prepared(World(base, f"retire-r4-{len(out)}"))
        w.mark_upgraded(100, **kw)
        w.put_status(2000, **status)
        rc, text = w.run("retire")
        out.append((f"retire wait (timer) round 4: {label}: waiting, exit 0, kept",
                    rc == 0 and needle in text and not w.ran("nodehost")
                    and w.node_state() == (True, True, True, True), text))
    w = prepared(World(base, "retire-r4-allow"))
    w.mark_upgraded(100, held="c3" * 16, status="1999")
    w.put_status(2000)
    rc, text = w.run("retire")
    out.append(("retire allow round 4: a status signed after status_before naming a boot neither before_boot nor "
                "held retires", rc == 0 and len(w.ran("nodehost", "retire-package")) == 1
                and w.node_state() == (True, True, False, False), text))
    w = prepared(World(base, "retire-before-none"))
    w.mark_upgraded(100, boot="none")
    w.put_status(2000, boot=BEFORE_BOOT)
    rc, text = w.run("retire")
    out.append(("retire allow: the marker's before_boot none (no checkpoint in the console): any boot named retires",
                rc == 0 and len(w.ran("nodehost", "retire-package")) == 1
                and w.node_state() == (True, True, False, False), text))
    w = prepared(World(base, "retire-marker-old"))
    m = w.root / f"var/lib/kozane/upgraded-{MANIFEST}"
    m.write_text(f"manifest_sha256={MANIFEST}\nboot={BEFORE_BOOT}\nstatus_time=500\n")
    w.put_status(2000)
    rc, text = w.run("retire")
    out.append(("retire deny: a marker in round 2's grammar (boot=, status_time=) is refused, not counted absent",
                rc == 1 and "is not host-setup upgrade's" in text and not w.ran("nodehost")
                and w.node_state() == (True, True, True, True), text))
    w = prepared(World(base, "retire-marker-mode"))
    w.mark_upgraded(500).chmod(0o664)
    w.put_status(2000)
    rc, text = w.run("retire")
    out.append(("retire deny F3: an upgrade marker others can write is refused, not counted absent",
                rc == 1 and "is not host-setup upgrade's" in text and not w.ran("nodehost")
                and w.node_state() == (True, True, True, True), text))

    w = retire_world(base, "retire-link")
    (w.base / "seen-elsewhere").write_text("time=2000\n")
    (w.nodedir / "status-seen").symlink_to(w.base / "seen-elsewhere")
    shutil.rmtree(w.nodedir / "pkg.old")
    shutil.rmtree(w.nodedir / "pkg-public.old")
    rc, text = w.run("retire")
    out.append(("retire deny: NODEDIR/status-seen a link is refused (copy_in)",
                rc == 1 and "status-seen" in text and not w.ran("nodehost"), text))
    return out


def case_upgrade_then_retire(base) -> list:
    """F3's allow end to end: prepare, upgrade (the stand-in's marker names
    the console's boot), then retire on a status of that boot (waits) and
    of another (retires)."""
    w = prepared(World(base, "up-retire"))
    ident = w.put_release(3, w.commit)
    # Round 4 F29: a status signed before the upgrade, of a boot older than
    # the console's (a fence restart between), waits for a later one.
    w.put_status(300, boot="d4" * 16, manifest=ident)
    rc0, text0 = w.run("upgrade")
    rc1, text1 = w.run("retire")
    older = rc0 == 0 and rc1 == 0 and "is not later than 300" in text1 and not w.ran("nodehost")
    w.put_status(400, boot=BEFORE_BOOT, manifest=ident)
    rc2, text2 = w.run("retire")
    waited = rc2 == 0 and "the boot running before" in text2 and not w.ran("nodehost")
    w.put_status(401, manifest=ident)
    rc, text = w.run("retire")
    out = [("retire allow: upgrade; a status signed before it, then one still showing the console's boot before "
            "it, wait; one showing another boot retires N's package",
            older and waited and rc == 0 and len(w.ran("nodehost", "retire-package")) == 1
            and w.node_state() == (True, True, False, False), text0 + text1 + text2 + text)]
    # Round 5 F35: the newest signed status's boot, gone from the console
    # (its generation shipped), is held: a later status still showing it
    # (exported before the upgrade, signed after) waits.
    w = prepared(World(base, "up-retire-f35"))
    ident = w.put_release(3, w.commit)
    shipped = "e5" * 16
    w.put_status(300, boot=shipped, manifest=ident)
    rc0, text0 = w.run("upgrade")
    w.put_status(400, boot=shipped, manifest=ident)
    rc1, text1 = w.run("retire")
    waited = rc0 == 0 and rc1 == 0 and f"shows boot {shipped} last accepted, a boot" in text1 and not w.ran("nodehost")
    w.put_status(401, manifest=ident)
    rc, text = w.run("retire")
    out.append(("retire wait F35: a status showing the boot the newest signed status showed at the upgrade (held "
                "though the console no longer holds it) waits; one showing another boot retires",
                waited and rc == 0 and len(w.ran("nodehost", "retire-package")) == 1, text0 + text1 + text))
    return out


def case_newer_tag(base) -> list:
    """Func F4: tag Y (a new release_seq) recorded while X's package is
    prepared and not yet retired: upgrade and retire judge X's package (its
    verified-tags row), so the release goes on instead of deadlocking."""
    out = []
    w = prepared(World(base, "newer-up"))
    x = w.commit
    ident = w.put_release(3, x)
    w.add_tag("v0.4.0", 4)
    rc, text = w.run("upgrade")
    calls = w.ran("host-setup", "upgrade")
    out.append(("upgrade allow F4: a newer tag recorded: X's release is installed from X's checkout",
                rc == 0 and installed(w, ident) and len(calls) == 1 and calls[0][-2:] == ["--expect-commit", x]
                and w.trees("host-setup") == [str(w.verified)], text))

    w = prepared(World(base, "newer-retire"))
    x = w.commit
    w.mark_upgraded(500)
    y = w.add_tag("v0.4.0", 4)
    w.put_status(2000, seq=3, commit=x)
    rc, text = w.run("retire")
    retired = (rc == 0 and w.node_state() == (True, True, False, False)
               and w.trees("nodehost") == [str(w.work / "checkout" / x)])
    w.set(commit=y)
    rc2, text2 = w.run("prepare")
    out.append(("retire allow F4: X upgraded and accepted with Y recorded: N's package retired, then prepare(Y) "
                "proceeds", retired and rc2 == 0 and text_of(w.nodedir / "pkg-public/commit") == y + "\n"
                and text_of(w.nodedir / "pkg-public.old/commit") == x + "\n", text + text2))

    for seq, label in ((2, "N's"), (4, "Y's (the record's)")):
        w = prepared(World(base, f"newer-wait-{seq}"))
        x = w.commit
        w.mark_upgraded(500)
        w.add_tag("v0.4.0", 4)
        w.put_status(2000, seq=seq, commit=x)
        rc, text = w.run("retire")
        out.append((f"retire wait F4: a newer tag recorded, the status at {label} release_seq: X's package's seq 3 "
                    "is the one judged; waiting, kept",
                    rc == 0 and f"shows release_seq {seq} accepted, not 3" in text and not w.ran("nodehost")
                    and w.node_state() == (True, True, True, True), text))
    return out


def case_prepared_record(base) -> list:
    """Sec S2-1: upgrade and retire take the package from root's record of
    what prepare made, never from NODEDIR (the session account's)."""
    out = []
    w = prepared(World(base, "rec-written"))
    out.append(("prepare allow S2-1: prepared names the record's tag, oid and commit, root's",
                text_of(w.prepared_record()) == f"tag={TAG}\noid={OID}\ncommit={w.commit}\n", ""))

    # An rc and its release at one release_seq: the session account points
    # pkg-public at the other verified tag's commit.
    w, ident = upgrade_world(base, "rec-rewritten")
    other = w.add_tag("v0.4.0", 3)
    w.put_release(3, other)
    for f in [*NH.PACKAGE_PUBLIC, "commit"]:
        (w.nodedir / "pkg-public" / f).write_text(f"SYNTHETIC {f} of {other}\n" if f != "commit" else other + "\n")
    rc, text = w.run("upgrade")
    out.append(("upgrade deny S2-1: pkg-public rewritten to another verified commit at the same release_seq: "
                "refused, host-setup not run",
                rc == 1 and f"pkg-public is at {other}, not {w.commit}" in text and not w.ran("host-setup"), text))
    w.mark_upgraded(100)
    w.put_status(2000, commit=other)
    rc, text = w.run("retire")
    out.append(("retire wait S2-1/F23: pkg-public rewritten to another verified commit: waiting, exit 0, nothing "
                "retired", rc == 0 and f"waiting: pkg-public is at {other}, not {w.commit}" in text
                and not w.ran("nodehost") and w.node_state() == (True, True, True, True), text))


    for name, fault, needle in (
            ("absent", lambda p: p.unlink(), "No such file"),
            ("others can write it", lambda p: p.chmod(0o664), "only root can write"),
            ("malformed", lambda p: p.write_text("tag=x\n"), "prepare's record")):
        w, ident = upgrade_world(base, f"rec-{len(out)}")
        if w.prepared_record().exists():  # (a prepare that wrote none is judged below as it is)
            fault(w.prepared_record())
        rc, text = w.run("upgrade")
        out.append((f"upgrade deny S2-1: prepared {name}: refused, no fallback to NODEDIR, host-setup not run",
                    rc == 1 and needle in text and not w.ran("host-setup") and not installed(w, ident), text))
    w = prepared(World(base, "rec-retire-mode"))
    w.mark_upgraded(100)
    w.put_status(2000)
    w.prepared_record().chmod(0o664)
    rc, text = w.run("retire")
    out.append(("retire deny S2-1: prepared others can write: refused, not waited on, nothing retired",
                rc == 1 and "only root can write" in text and not w.ran("nodehost")
                and w.node_state() == (True, True, True, True), text))
    return out


def case_prepared_early(base) -> list:
    """Func F23: prepared is written once prepare's target is decided, so a
    run stopped before its puts leaves retire waiting, never refusing; a
    set-aside with no prepared (none was ever written) recovers through
    prepare."""
    out = []
    w = World(base, "early-kill")
    w.set(kill="package")
    rc, text = w.run("prepare")
    out.append(("prepare allow F23: killed in package, prepared already names X",
                rc == 1 and not (w.nodedir / "pkg-public").exists()
                and text_of(w.prepared_record()) == f"tag={TAG}\noid={OID}\ncommit={w.commit}\n", text))
    w = prepared(World(base, "early-wait"))
    w.add_tag("v0.4.0", 4)
    rc, text = w.run("prepare")
    out.append(("prepare wait F23: waiting on X's set-aside with Y recorded leaves prepared naming X",
                rc == 0 and "waiting" in text
                and text_of(w.prepared_record()) == f"tag={TAG}\noid={OID}\ncommit={w.commit}\n", text))
    w = prepared(World(base, "early-none"))
    w.prepared_record().unlink()
    w.mark_upgraded(100)
    w.put_status(2000)
    rc1, text1 = w.run("retire")
    waited = (rc1 == 0 and "is absent; `gateway-ops prepare` records it" in text1 and not w.ran("nodehost")
              and w.node_state() == (True, True, True, True))
    rc2, text2 = w.run("prepare")
    rc, text = w.run("retire")
    out.append(("retire wait F23: the .old pair, pkg-public complete at X, no prepared: waiting, exit 0; prepare "
                "records X; retire then retires",
                waited and rc2 == 0 and text_of(w.prepared_record()) == f"tag={TAG}\noid={OID}\ncommit={w.commit}\n"
                and rc == 0 and len(w.ran("nodehost", "retire-package")) == 1
                and w.node_state() == (True, True, False, False), text1 + text2 + text))
    w = prepared(World(base, "early-none-up"))
    w.prepared_record().unlink()
    ident = w.put_release(3, w.commit)
    rc, text = w.run("upgrade")
    out.append(("upgrade deny F23: no prepared beside pkg-public at X: refused, host-setup not run",
                rc == 1 and "prepare's record" in text and not w.ran("host-setup") and not installed(w, ident), text))
    return out


def case_retire_states(base) -> list:
    """Func F15: retire acts only on the whole prepared state."""
    out = []
    w = World(base, "half-aside")
    w.mark_upgraded(100)
    os.rename(w.nodedir / "pkg", w.nodedir / "pkg.old")
    w.put_status(2000, commit=N)
    before = snapshot(w.nodedir)
    rc, text = w.run("retire")
    out.append(("retire wait F15: pkg.old alone with N's pkg-public (a half set-aside): waiting, exit 0, nothing "
                "removed", rc == 0 and "prepare` finishes it" in text and not w.ran("nodehost")
                and snapshot(w.nodedir) == before, text))
    rc, text = w.run("prepare")
    out.append(("prepare allow F15: the half set-aside is finished and X packaged",
                rc == 0 and w.node_state() == (True, True, True, True)
                and text_of(w.nodedir / "pkg-public.old/commit") == N + "\n", text))

    w = prepared(World(base, "half-retired"))
    shutil.rmtree(w.nodedir / "pkg.old")
    rc, text = w.run("retire")
    out.append(("retire allow F15: pkg-public.old alone (a retire stopped after pkg.old) is removed as the owner",
                rc == 0 and w.node_state() == (True, True, False, False) and not w.ran("nodehost")
                and any(c[:3] == ["runuser", w.owner(), "rm"] for c in w.calls()), text))

    w = retire_world(base, "old-incomplete")
    (w.nodedir / "pkg-public.old/commit").unlink()
    before = snapshot(w.nodedir)
    rc, text = w.run("retire")
    out.append(("retire deny F15: a pkg-public.old that is no complete package: refused, nothing removed",
                rc == 1 and "pkg-public.old is not a complete package" in text and not w.ran("nodehost")
                and snapshot(w.nodedir) == before, text))
    return out


def case_fleet_and_base(base) -> list:
    out = []
    w = World(base, "fleet-differs")
    (w.nodedir / "fleet/fleet.toml").write_text(w.fleet + "# SYNTHETIC drift\n")
    rc, text = w.run("prepare")
    out.append(("prepare deny F6: NODEDIR's fleet.toml differs from root's: refused, no fleet put",
                rc == 1 and "is not" in text and "root's record of the fleet" in text and not w.spool("fleet").exists(),
                text))
    w = World(base, "fleet-root")
    (w.nodedir / "fleet/stray.toml").write_text("SYNTHETIC stray\n")
    rc, text = w.run("prepare")
    put = w.spool("fleet", hashlib.sha256(w.fleet.encode()).hexdigest())
    out.append(("prepare allow F6: the fleet put is root's fleet.toml alone, nothing else of NODEDIR/fleet",
                rc == 0 and put.is_dir() and sorted(os.listdir(put)) == ["fleet.toml"], text))
    w = World(base, "base-mode")
    (w.root / "opt/kozane").chmod(0o775)
    before = watched(w)
    rc, text = w.run("retire")
    out.append(("record deny: a verify-tag base others can write is refused before verified.env is read",
                rc == 1 and "opt/kozane is not a directory of root's" in text and not w.ran("runuser")
                and watched(w) == before, text))
    return out


def case_fence(base) -> list:
    out = []
    w = prepared(World(base, "fence"))
    w.put_status(1000, version=0, slot="B")
    w.put_status(2000, version=1, slot="A")
    w.put_bundle(1)
    w.put_bundle(2)
    rc, text = w.run("fence")
    conf = w.root / "etc/kozane/gateway-ops"
    calls = w.ran("host-setup", "write-slot")
    out.append(("fence allow: the newest status-sig's next version written into the slot it did not last accept",
                rc == 0 and len(calls) == 1 and calls[0][2] == str(pathlib.Path(calls[0][2]).parent / "v2.slot")
                and bytes_of(w.root / "var/lib/kozane/node/slot-b.bin") == b"SYNTHETIC slot v2\n"
                and text_of(w.root / "var/lib/kozane/status-seen") == "time=2000\n", text))
    out.append(("fence allow: write-slot takes the config's fleet, keys-pub and pin",
                rc == 0 and len(calls) == 1 and calls[0][3:] == [
                    "--status", calls[0][4], "--fleet", str(conf / "fleet.toml"), "--keys-pub", str(conf / "keys-pub"),
                    "--expect-pin", str(conf / "roster.sha256"), "--expect-commit", w.commit], text))
    before = watched(w)
    rc, text = w.run("fence")
    out.append(("fence allow: a rerun with the slot written and status-seen at that time is a no-op",
                rc == 0 and not w.ran("host-setup") and watched(w) == before, text))

    w = prepared(World(base, "fence-none"))
    w.put_status(2000, version=1, slot="A")
    w.put_bundle(1)
    rc, text = w.run("fence")
    out.append(("fence deny: no bundle above the last accepted is refused",
                rc == 1 and "no bundle/2" in text and not w.ran("host-setup"), text))

    w = prepared(World(base, "fence-seen"))
    w.put_status(2000, version=1, slot="A")
    w.put_bundle(2)
    (w.root / "var/lib/kozane/node/slot-b.bin").write_bytes(b"SYNTHETIC slot v2\n")
    rc, text = w.run("fence")
    out.append(("fence resume: the slot written but status-seen at another time runs write-slot again",
                rc == 0 and len(w.ran("host-setup", "write-slot")) == 1, text))
    return out


def owner(self) -> str:
    import pwd
    return pwd.getpwuid(UID).pw_name


World.owner = owner


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    with tempfile.TemporaryDirectory(prefix="gateway-ops-") as d:
        base = pathlib.Path(d)
        for case in (case_prepare, case_prepare_save_fails, case_prepare_states, case_prepare_markers, case_checkout,
                     case_clone_argv, case_guards, case_upgrade, case_upgrade_argv, case_upgrade_kills, case_retire,
                     case_upgrade_then_retire, case_newer_tag, case_prepared_record, case_prepared_early,
                     case_retire_states,
                     case_fleet_and_base, case_fence):
            try:
                got = case(base)
            except (Exception, SystemExit) as e:  # a fixture that breaks is that group's failing line
                got = [(f"{case.__name__}: {type(e).__name__}: {e}", False, traceback.format_exc())]
                broken = True
            for name, good, text in got:
                print(f"{'ok  ' if good else 'FAIL'} {name}" + ("" if good else f"\n  {str(text).strip()[:3000]}"),
                      flush=True)
            results += got
    bad = sum(not good for _, good, _ in results)
    if not broken:
        print(f"GATEWAY-OPS-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
