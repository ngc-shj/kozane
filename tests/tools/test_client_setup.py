"""tools/client-setup (M10 deploy plan C7) under its test seam: a throwaway
tree holding client-setup, handoff.py, hostspec.py, safecopy.py, the units
of client/dist and stand-ins for the shipped kzc and kzc-psk; a client host
tree under --root owned by the test's uid (--trusted-uid); and a fake host
on PATH (groupadd, useradd, systemctl, modprobe, setcap) that logs every
call and keeps the users and the units' enabled and active states.

Everything the fake host prints is SYNTHETIC; the real run is the owner's
on the WSL2 client host (deploy plan VE34, P3, C8).

Cases: --dry-run of every subcommand on a populated root leaves it byte-
and mtime-identical and runs no changing command; install, export and
configure each never write over an existing file; export through handoff
(a leaked wg.sk refused); export's DIR opened once and written only
through that descriptor (a link, another file, another uid's directory
refused; a link planted, or DIR swapped, right after the open, in
process); configure's modes and its client.conf checks; clean's checks and
teardown's confirm and path guards; the seam refused as root (euid 0
simulated in the interpreter).

Usage: python3 tests/tools/test_client_setup.py
Prints "CLIENT-SETUP-CASES <n>" and exits non-zero on any mismatch.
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
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
UNITS = ("kozane-psk.service", "kozane-net.service")
RP_PUB_LEN = 524_160
CONF = ("# SYNTHETIC, shaped like mksecrets client-conf's output.\ninterface = kz0\naddress = 10.1.0.2/32\n"
        "wg_listen_port = 51830\nwg_endpoint = 192.168.20.20:51820\nrp_listen_port = 51831\n"
        "rp_endpoint = 192.168.20.20:51819\ngw_wg_pub = " + base64.b64encode(bytes(range(32))).decode() + "\n"
        "gw_rp_pub_path = /etc/kozane/gw-rp.pub\nallowed_ips = 10.98.0.0/24\n")

FAKE = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
conf = json.load(open(__CONF__))
root = pathlib.Path(conf["root"])
name = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
with open(conf["log"], "a") as f:
    f.write(" ".join([name, *argv]) + "\n")
spath = pathlib.Path(conf["state"])
state = json.loads(spath.read_text()) if spath.exists() else {"enabled": [], "active": []}
if name == "groupadd":
    with open(root / "etc/group", "a") as f:
        f.write(f"{argv[-1]}:x:4300:\n")
elif name == "useradd":
    with open(root / "etc/passwd", "a") as f:
        f.write(f"{argv[-1]}:x:4301:4300::/nonexistent:/usr/sbin/nologin\n")
elif name == "systemctl":
    if argv[0] == "is-enabled":
        print("enabled" if argv[1] in state["enabled"] else "disabled")
        sys.exit(0 if argv[1] in state["enabled"] else 1)
    if argv[0] == "is-active":
        print("active" if argv[1] in state["active"] else "inactive")
        sys.exit(0 if argv[1] in state["active"] else 3)
    if argv[:2] == ["enable", "--now"]:
        for u in argv[2:]:
            state["enabled"].append(u)
            state["active"].append(u)
    if argv[:2] == ["disable", "--now"]:
        state["enabled"] = [u for u in state["enabled"] if u not in argv[2:]]
        state["active"] = [u for u in state["active"] if u not in argv[2:]]
    spath.write_text(json.dumps(state))
'''

SHIPPED = """#!/bin/sh
echo "$(basename "$0") $*" >> __LOG__
[ "$1" = --build-info ] && echo "SEAMS=${CS_SEAMS:-0}"
exit 0
"""

READ_ONLY = ("systemctl is-enabled ", "systemctl is-active ", "kzc --build-info", "kzc-psk --build-info")


def snapshot(d: pathlib.Path) -> dict:
    """Every entry under `d`: its mode, mtime and (for a file) content."""
    out = {}
    for p in sorted([d, *d.rglob("*")]):
        st = p.lstat()
        out[str(p.relative_to(d))] = (st.st_mode, st.st_mtime_ns,
                                      hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink()
                                      else None)
    return out


class World:
    def __init__(self, base: pathlib.Path):
        self.base = base
        self.tree, self.root, self.bin = base / "tree", base / "root", base / "bin"
        self.conf, self.log, self.state = base / "fake.json", base / "calls.log", base / "state.json"
        self.conf.write_text(json.dumps({"root": str(self.root), "log": str(self.log), "state": str(self.state)}))
        t = self.tree
        for rel in ("tools/client-setup", "tools/handoff.py", "tools/hostspec.py", "tools/safecopy.py",
                    *(f"client/dist/{u}" for u in UNITS)):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, t / rel)
        ship = t / "build/client/target-ship/release"
        ship.mkdir(parents=True)
        for b in ("kzc", "kzc-psk"):
            (ship / b).write_text(SHIPPED.replace("__LOG__", str(self.log)))
            (ship / b).chmod(0o755)
        # As a root-owned copy would be: no group or other write (D11).
        for q in [t, *t.rglob("*")]:
            q.chmod(q.lstat().st_mode & 0o7755)
        self.bin.mkdir()
        (self.bin / "fakehost").write_text(FAKE.replace("__CONF__", repr(str(self.conf))))
        (self.bin / "fakehost").chmod(0o755)
        for name in ("groupadd", "useradd", "systemctl", "modprobe", "setcap", "docker"):
            os.symlink("fakehost", self.bin / name)
        self.reset()

    def reset(self):
        """An empty client host: /etc/passwd and /etc/group without the
        client's users, the directories a distribution has."""
        shutil.rmtree(self.root, ignore_errors=True)
        self.state.unlink(missing_ok=True)
        for d in ("etc/systemd/system", "usr/bin", "var/lib", "run", "tmp"):
            (self.root / d).mkdir(parents=True)
        (self.root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
        (self.root / "etc/group").write_text("root:x:0:\n")

    def keys(self, rp_pub: bytes = None):
        """kzc keygen's four files (SYNTHETIC bytes)."""
        psk, net = self.root / "var/lib/kozane-psk", self.root / "var/lib/kozane-net"
        for d in (psk, net):
            d.mkdir(mode=0o700)
        self.wg_sk = hashlib.sha256(b"wg.sk").digest()
        (psk / "wg.sk").write_bytes(self.wg_sk)
        (psk / "wg.pub").write_bytes(hashlib.sha256(b"wg.pub").digest())
        (net / "rp.sk").write_bytes(hashlib.sha512(b"rp.sk").digest() * 200)
        (net / "rp.pub").write_bytes(rp_pub or (hashlib.sha512(b"rp.pub").digest() * (RP_PUB_LEN // 64 + 1))[:RP_PUB_LEN])

    def handoff_dir(self, name: str, conf: str = CONF, extra: bool = False) -> pathlib.Path:
        d = self.base / name
        d.mkdir()
        (d / "client.conf").write_text(conf)
        (d / "gateway.rp.pk").write_bytes(bytes([7]) * RP_PUB_LEN)
        if extra:
            (d / "notes").write_text("x\n")
        return d

    def run(self, *args, **env) -> tuple:
        self.log.write_text("")
        e = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", **env)
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/client-setup"), *map(str, args),
                            "--root", str(self.root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True, env=e)
        return r.returncode, r.stdout + r.stderr, self.log.read_text().splitlines()

    def installed(self):
        rc, text, _ = self.run("install")
        assert rc == 0, text

    def configured(self):
        self.installed()
        self.keys()
        rc, text, _ = self.run("configure", self.handoff_dir(f"h-{len(list(self.base.iterdir()))}"))
        assert rc == 0, text

    def manifest(self, name: str, prefix: str, paths=(), units=()) -> pathlib.Path:
        m = self.base / name
        m.write_text("".join([f"prefix {prefix}\n", *(f"path {p}\n" for p in paths), *(f"unit {u}\n" for u in units)]))
        return m

    def enabled(self) -> list:
        return json.loads(self.state.read_text())["enabled"] if self.state.exists() else []


def build_cases(w: World) -> list:
    """`make client` in the dev image with what its netns test needs; the
    shipped binaries checked after it (the fake docker builds nothing: the
    tree's stand-ins are the build)."""
    out = []
    w.reset()
    rc, text, calls = w.run("build")
    docker = next((c for c in calls if c.startswith("docker ")), "")
    out.append(("allow: build runs make client as root on the image's toolchain, with the dev seccomp and tun",
                rc == 0 and docker.startswith("docker run --rm --user 0:0 --network host --env RUSTUP_HOME=/home/dev/.rustup "
                                              "--env CARGO_HOME=/home/dev/.cargo --env RUSTUP_AUTO_INSTALL=0 "
                                              "--env HOME=/home/dev "
                                              f"--security-opt seccomp={w.tree}/docker/seccomp-userns.json --device /dev/net/tun ")
                and docker.endswith("kozane-dev:latest make -s -C /work client")
                and "kzc --build-info" in calls and "kzc-psk --build-info" in calls, text + repr(calls)))
    rc, text, calls = w.run("build", CS_SEAMS="1")
    out.append(("deny: build whose binaries report SEAMS=1", rc == 1 and "not the shipped build (SEAMS=0)" in text, text))
    src = w.tree / "crates/wg-core/src"
    src.mkdir(parents=True)
    (src / "lib.rs").write_text("// SYNTHETIC\n")
    (src / "lib.rs").chmod(0o664)
    rc, text, calls = w.run("build")
    out.append(("deny: build over a group-writable source it compiles as root",
                rc == 1 and "a non-root user can write" in text and "crates/wg-core/src/lib.rs" in text
                and not any(c.startswith("docker") for c in calls), text))
    shutil.rmtree(w.tree / "crates")
    rc, text, calls = w.run("build", "--dry-run")
    out.append(("dry-run: build prints the docker run and runs nothing",
                rc == 0 and "dry-run: would run: docker run" in text and not any(c.startswith("docker") for c in calls),
                text + repr(calls)))
    return out


def install_cases(w: World) -> list:
    out = []
    w.reset()
    rc, text, calls = w.run("install")
    r = w.root
    ok = rc == 0 and all((r / "usr/bin" / b).read_bytes() == (w.tree / "build/client/target-ship/release" / b).read_bytes()
                         and (r / "usr/bin" / b).stat().st_mode & 0o7777 == 0o755 for b in ("kzc", "kzc-psk")) \
        and all((r / "etc/systemd/system" / u).read_bytes() == (ROOT / "client/dist" / u).read_bytes() for u in UNITS) \
        and (r / "etc/modules-load.d/kozane-wireguard.conf").read_text() == "wireguard\n" \
        and re.search(r"^kozane-net:", (r / "etc/group").read_text(), re.M) is not None \
        and {line.split(":")[0] for line in (r / "etc/passwd").read_text().splitlines()} >= {"kozane-net", "kozane-psk"} \
        and "modprobe wireguard" in calls and "systemctl daemon-reload" in calls \
        and not any(c.startswith("setcap") for c in calls)
    out.append(("allow: install makes the users, installs kzc, kzc-psk and the units, loads wireguard, no setcap",
                ok, text + repr(calls)))
    before = snapshot(r)
    rc, text, calls = w.run("install")
    out.append(("allow: install again changes nothing", rc == 0 and snapshot(r) == before
                and not any(c.startswith(("useradd", "groupadd", "systemctl daemon-reload")) for c in calls),
                text + repr(calls)))

    w.reset()
    (w.root / "usr/bin/kzc").write_bytes(b"#!/bin/sh\n# another kzc\n")
    (w.root / "usr/bin/kzc").chmod(0o755)
    rc, text, _ = w.run("install")
    out.append(("deny: install over another /usr/bin/kzc", rc == 1 and "/usr/bin/kzc exists and differs" in text
                and (w.root / "usr/bin/kzc").read_bytes() == b"#!/bin/sh\n# another kzc\n", text))
    w.reset()
    before = snapshot(w.root)
    rc, text, calls = w.run("install", CS_SEAMS="1")
    out.append(("deny: install of a kzc built with the test seams", rc == 1 and "not the shipped build" in text
                and snapshot(w.root) == before and all(c.startswith(READ_ONLY) for c in calls), text))
    return out


def dry_run_cases(w: World) -> list:
    """Each subcommand with --dry-run on a populated root where it would
    change something."""
    out = []
    w.reset()
    w.installed()
    w.keys()
    (w.root / "usr/bin/kzc").unlink()
    (w.root / "tmp/kozane-rehearsal").mkdir()
    w.state.write_text(json.dumps({"enabled": [UNITS[0]], "active": [UNITS[0]]}))
    h = w.handoff_dir("h-dry")
    m = w.manifest("m-dry", "/tmp/kozane-rehearsal", ["/var/lib/kozane-psk", "/var/lib/kozane-net"], UNITS)
    for args in (("install",), ("export", w.base / "export-dry"), ("configure", h),
                 ("teardown-rehearsal", m, "--confirm", "/tmp/kozane-rehearsal"), ("clean", m)):
        before, state = snapshot(w.root), w.state.read_text()
        rc, text, calls = w.run(*args, "--dry-run")
        changing = [c for c in calls if not c.startswith(READ_ONLY)]
        expect_rc = 1 if args[0] == "clean" else 0
        ok = rc == expect_rc and snapshot(w.root) == before and w.state.read_text() == state and not changing \
            and not (w.base / "export-dry").exists() and (args[0] == "clean" or "dry-run: would" in text)
        out.append((f"allow: {args[0]} --dry-run writes nothing and runs no changing command", ok,
                    text + repr(changing)))
    return out


def export_cases(w: World) -> list:
    out = []
    w.reset()
    w.installed()
    rc, text, _ = w.run("export", w.base / "e-nokeys")
    out.append(("deny: export before kzc keygen", rc == 1 and "run kzc keygen first" in text
                and not (w.base / "e-nokeys").exists(), text))
    w.keys()
    o = w.base / "e1"
    rc, text, _ = w.run("export", o)
    rp_pub = (w.root / "var/lib/kozane-net/rp.pub").read_bytes()
    wg_pub = (w.root / "var/lib/kozane-psk/wg.pub").read_bytes()
    ok = rc == 0 and sorted(p.name for p in o.iterdir()) == ["entry.txt", "rp.pub"] and (o / "rp.pub").read_bytes() == rp_pub
    if ok:
        entry = (o / "entry.txt").read_text()
        # keyhost peers' own patterns for the entry.
        wg = re.search(r'^wg_pub = "([A-Za-z0-9+/]{43}=)"$', entry, re.M)
        digest = re.search(r"^# rp_digest = ([0-9a-f]{64})$", entry, re.M)
        ok = wg is not None and base64.b64decode(wg[1]) == wg_pub and digest is not None \
            and digest[1] == hashlib.blake2s(rp_pub).hexdigest()
    out.append(("allow: export hands on keygen's entry and rp.pub", ok, text))

    before = snapshot(o)
    rc, text, _ = w.run("export", o)
    out.append(("deny: export into a non-empty DIR", rc == 1 and "nothing is overwritten" in text
                and snapshot(o) == before, text))
    rc, text, _ = w.run("export", w.root / "var/lib/kozane-net/out")
    out.append(("deny: export into a key directory", rc == 1 and "inside the key directory" in text
                and not (w.root / "var/lib/kozane-net/out").exists(), text))

    # rp.pub carrying wg.sk: a key leaked into a handed-on file.
    shutil.rmtree(w.root / "var/lib/kozane-psk")
    shutil.rmtree(w.root / "var/lib/kozane-net")
    w.keys(rp_pub=(bytes(1000) + hashlib.sha256(b"wg.sk").digest()).ljust(RP_PUB_LEN, b"\1"))
    rc, text, _ = w.run("export", w.base / "e-leak")
    out.append(("deny: export of an rp.pub holding wg.sk", rc == 1 and "holds a secret's bytes" in text
                and "do not hand" in text, text))

    k = w.root / "var/lib/kozane-psk/wg.sk"
    k.unlink()
    os.symlink("/etc/passwd", k)
    rc, text, _ = w.run("export", w.base / "e-link")
    out.append(("deny: export with wg.sk a link", rc == 1 and "wg.sk" in text and not (w.base / "e-link").exists(), text))
    leftovers = list((w.root / "run").iterdir())
    out.append(("allow: export leaves no copy of a key on /run", leftovers == [], repr(leftovers)))
    return out


def load_client_setup(w: World):
    """The tree's client-setup as a module, for the cases that act between
    its open of DIR and its writes."""
    loader = importlib.machinery.SourceFileLoader("client_setup_under_test", str(w.tree / "tools/client-setup"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def export_dir_cases(w: World) -> list:
    """S3: DIR is opened once (O_DIRECTORY, O_NOFOLLOW) and must be new
    (root makes it) or empty and the invoking user's; each file is created
    new through that descriptor, never by path."""
    out = []
    w.reset()
    w.installed()
    w.keys()

    target = w.base / "x-target"
    target.mkdir()
    link = w.base / "x-link"
    link.symlink_to(target)
    rc, text, _ = w.run("export", link)
    out.append(("deny: export to a DIR that is a link", rc == 1 and "never a link" in text
                and not any(target.iterdir()), text))

    other = w.base / "x-other"
    other.mkdir()
    (other / "notes").write_text("x\n")
    rc, text, _ = w.run("export", other)
    out.append(("deny: export into a DIR holding another file", rc == 1 and "not a new or empty directory" in text
                and sorted(p.name for p in other.iterdir()) == ["notes"], text))

    empty = w.base / "x-empty-mine"
    empty.mkdir()
    rc, text, _ = w.run("export", empty, SUDO_UID=str(os.getuid()))
    out.append(("allow: export into an empty DIR of the invoking user's", rc == 0
                and sorted(p.name for p in empty.iterdir()) == ["entry.txt", "rp.pub"]
                and all(p.stat().st_mode & 0o7777 == 0o644 for p in empty.iterdir()), text))
    empty = w.base / "x-empty-theirs"
    empty.mkdir()
    rc, text, _ = w.run("export", empty, SUDO_UID=str(os.getuid() + 1))
    out.append(("deny: export into an empty DIR another uid owns", rc == 1 and "not the invoking user's" in text
                and not any(empty.iterdir()), text))

    cs = load_client_setup(w)
    a = type("A", (), {"root": str(w.root), "trusted_uid": os.getuid(), "dry_run": False})()
    real_open = cs.open_out

    def export_racing(name: str, act) -> tuple:
        """export with `act(out)` run right after DIR is opened."""
        def racing(host, out):
            dfd = real_open(host, out)
            act(out)
            return dfd
        cs.open_out = racing
        a.dir = str(w.base / name)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cs.cmd_export(cs.Host(a), a)
            return ""
        except cs.Refused as e:
            return str(e)
        finally:
            cs.open_out = real_open

    victim = w.base / "x-victim"
    victim.write_text("SYNTHETIC victim\n")
    got = export_racing("x-planted", lambda out: (out / "entry.txt").symlink_to(victim))
    out.append(("deny: export with a link planted in DIR after its open", "DIR/entry.txt" in got
                and victim.read_text() == "SYNTHETIC victim\n", got))

    decoy = w.base / "x-decoy"
    decoy.mkdir()

    def swap(out: pathlib.Path):
        out.rename(w.base / "x-swapped-away")
        out.symlink_to(decoy)
    got = export_racing("x-swapped", swap)
    away = w.base / "x-swapped-away"
    out.append(("allow: export into DIR swapped for a link after its open writes only the opened directory",
                got == "" and not any(decoy.iterdir())
                and sorted(p.name for p in away.iterdir()) == ["entry.txt", "rp.pub"], got))
    return out


def seam_root_cases(w: World) -> list:
    """S10: the seam is the tests'; as root it is refused. euid 0 is
    simulated in the interpreter, so nothing runs as root."""
    out = []
    w.reset()
    m = w.manifest("m-seam", "/tmp/kozane-rehearsal")
    as_root = ("import os, runpy, sys; os.geteuid = lambda: 0; sys.argv = sys.argv[1:]; "
               "runpy.run_path(sys.argv[0], run_name='__main__')")
    tool = str(w.tree / "tools/client-setup")
    r = subprocess.run([sys.executable, "-B", "-c", as_root, tool, "clean", str(m), "--root", str(w.root),
                        "--trusted-uid", str(os.getuid())], capture_output=True, text=True)
    out.append(("deny: client-setup with the seam as root", r.returncode == 1 and "test seam; refused as root" in r.stderr,
                r.stdout + r.stderr))
    r = subprocess.run([sys.executable, "-B", "-c", as_root, tool, "clean", str(m), "--dry-run"],
                       capture_output=True, text=True)
    out.append(("allow: as root without the seam, the seam guard passes (the tree check refuses next)",
                r.returncode == 1 and "refusing to run from a tree" in r.stderr and "test seam" not in r.stderr,
                r.stdout + r.stderr))
    return out


def configure_cases(w: World) -> list:
    out = []
    w.reset()
    w.installed()
    rc, text, calls = w.run("configure", w.handoff_dir("h-nokeys"))
    out.append(("deny: configure before kzc keygen", rc == 1 and "run kzc keygen first" in text
                and not (w.root / "etc/kozane").exists() and not any(c.startswith("systemctl enable") for c in calls),
                text))
    w.keys()
    rc, text, calls = w.run("configure", w.handoff_dir("h1"))
    e = w.root / "etc/kozane"
    ok = rc == 0 and (e / "client.conf").read_text() == CONF and (e / "gw-rp.pub").read_bytes() == bytes([7]) * RP_PUB_LEN
    ok = ok and all(p.stat().st_mode & 0o7777 == mode and p.stat().st_uid == os.getuid()
                    for p, mode in ((e, 0o755), (e / "client.conf", 0o644), (e / "gw-rp.pub", 0o644)))
    ok = ok and f"systemctl enable --now {' '.join(UNITS)}" in calls and sorted(w.enabled()) == sorted(UNITS)
    out.append(("allow: configure installs client.conf and gw-rp.pub root's 0644 and enables both units", ok,
                text + repr(calls)))
    before = snapshot(e)
    rc, text, _ = w.run("configure", w.handoff_dir("h2"))
    out.append(("allow: configure again with the same files changes nothing", rc == 0 and snapshot(e) == before, text))

    rc, text, calls = w.run("configure", w.handoff_dir("h3", CONF.replace("51830", "51840")))
    out.append(("deny: configure over another client.conf", rc == 1 and "client.conf exists and differs" in text
                and snapshot(e) == before and not any(c.startswith("systemctl enable") for c in calls), text))

    w.reset()
    w.installed()
    w.keys()
    for name, h, needle in (
            ("a client.conf naming another gateway key path",
             w.handoff_dir("h4", CONF.replace("/etc/kozane/gw-rp.pub", "/tmp/gw.pub")), "not /etc/kozane/gw-rp.pub"),
            ("a client.conf with an unknown key", w.handoff_dir("h5", CONF + "dns = 1.1.1.1\n"), "holds"),
            ("a handed-on directory with another file", w.handoff_dir("h6", extra=True), "not exactly client.conf")):
        rc, text, calls = w.run("configure", h)
        out.append((f"deny: configure with {name}", rc == 1 and needle in text and not (w.root / "etc/kozane").exists()
                    and not any(c.startswith("systemctl enable") for c in calls), text))
    w.reset()
    w.installed()
    w.keys()
    (w.root / "etc/kozane").mkdir(mode=0o775)
    (w.root / "etc/kozane").chmod(0o775)
    rc, text, _ = w.run("configure", w.handoff_dir("h7"))
    out.append(("deny: configure into a group-writable /etc/kozane", rc == 1 and "only root can write" in text
                and not (w.root / "etc/kozane/client.conf").exists(), text))
    return out


def clean_teardown_cases(w: World) -> list:
    out = []
    w.reset()
    w.installed()
    m = w.manifest("m1", "/tmp/kozane-rehearsal", ["/var/lib/kozane-psk", "/var/lib/kozane-net", "/etc/kozane/client.conf",
                                                   "/etc/kozane/gw-rp.pub"], UNITS)
    rc, text, _ = w.run("clean", m)
    n = len(text.splitlines()) - 1
    out.append(("allow: clean on a host without the rehearsal", rc == 0 and f"checks={n}" in text and "FAIL" not in text,
                text))

    w.configured()
    (w.root / "tmp/kozane-rehearsal").mkdir()
    rc, text, _ = w.run("clean", m)
    out.append(("deny: clean with the rehearsal's keys, client.conf and enabled units left", rc == 1
                and "FAIL absent /etc/kozane/client.conf" in text and "FAIL absent /var/lib/kozane-psk" in text
                and f"FAIL unit {UNITS[0]} not enabled" in text, text))

    before, enabled = snapshot(w.root), w.enabled()
    rc, text, _ = w.run("teardown-rehearsal", m, "--confirm", "/tmp/other")
    out.append(("deny: teardown with --confirm not the manifest's prefix", rc == 1 and "--confirm says" in text
                and snapshot(w.root) == before and w.enabled() == enabled, text))
    for name, mm, needle in (
            ("a path outside the prefix that is no client state",
             w.manifest("m2", "/tmp/kozane-rehearsal", ["/etc/passwd"]), "neither under"),
            ("a system prefix", w.manifest("m3", "/etc/kozane-rehearsal"), "touches the system path"),
            ("the root prefix", w.manifest("m4", "/"), "two levels deep"),
            ("a prefix not a rehearsal directory", w.manifest("m5", "/home/kozane"), "must start with kozane-rehearsal"),
            ("a unit neither the client's nor the rehearsal's",
             w.manifest("m6", "/tmp/kozane-rehearsal", units=["sshd.service"]), "names the unit sshd.service")):
        prefix = mm.read_text().split("\n", 1)[0].split(" ", 1)[1]
        rc, text, calls = w.run("teardown-rehearsal", mm, "--confirm", prefix)
        out.append((f"deny: teardown of a manifest with {name}", rc == 1 and needle in text
                    and snapshot(w.root) == before and not any(c.startswith("systemctl disable") for c in calls),
                    text))

    # S1: the manifest is root's alone, never a link (the trusted uid is the
    # test's, so root's own /etc/passwd is "another user's").
    loose = w.manifest("m7", "/tmp/kozane-rehearsal")
    loose.chmod(0o664)
    link = w.base / "m8"
    link.symlink_to(m)
    for name, mm, needle in (("another user owns", pathlib.Path("/etc/passwd"), "is owned by uid 0, not root's"),
                             ("group-writable", loose, "has mode 0664"),
                             ("that is a link", link, "Too many levels of symbolic links")):
        for cmd in (["clean", mm], ["teardown-rehearsal", mm, "--confirm", "/tmp/kozane-rehearsal"]):
            rc, text, calls = w.run(*cmd)
            out.append((f"deny: {cmd[0]} of a manifest {name}", rc == 1 and needle in text
                        and snapshot(w.root) == before and calls == [], text))

    # A link on the way to an item is refused, never followed.
    outside = w.base / "outside"
    outside.mkdir(exist_ok=True)
    (outside / "keep").write_text("kept\n")
    # Present again even when a broken teardown above removed it, so this
    # case still reports by name.
    (w.root / "tmp/kozane-rehearsal").mkdir(exist_ok=True)
    (w.root / "tmp/kozane-rehearsal/sub").symlink_to(outside)
    mm = w.manifest("m9", "/tmp/kozane-rehearsal", ["/tmp/kozane-rehearsal/sub/keep"])
    rc, text, _ = w.run("teardown-rehearsal", mm, "--confirm", "/tmp/kozane-rehearsal")
    out.append(("deny: teardown through a link on the way to an item", rc == 1 and "never follows one" in text
                and (outside / "keep").exists(), text))
    (w.root / "tmp/kozane-rehearsal/sub").unlink(missing_ok=True)
    (w.root / "tmp/kozane-rehearsal").mkdir(exist_ok=True)
    before = snapshot(w.root)

    rc, text, calls = w.run("teardown-rehearsal", m, "--confirm", "/tmp/kozane-rehearsal")
    gone = not any(os.path.lexists(w.root / p) for p in ("tmp/kozane-rehearsal", "var/lib/kozane-psk",
                                                         "var/lib/kozane-net", "etc/kozane/client.conf",
                                                         "etc/kozane/gw-rp.pub"))
    rc2, text2, _ = w.run("clean", m)
    out.append(("allow: teardown removes the rehearsal and clean then passes", rc == 0 and gone and w.enabled() == []
                and (w.root / "usr/bin/kzc").exists() and rc2 == 0, text + text2))

    (w.root / "opt/kozane-rehearsal-c").mkdir(parents=True)
    mm = w.manifest("m10", "/opt/kozane-rehearsal-c", units=["kozane-rehearsal-swtpm.service"])
    rc, text, calls = w.run("teardown-rehearsal", mm, "--confirm", "/opt/kozane-rehearsal-c")
    out.append(("allow: teardown of a kozane-rehearsal-*.service unit", rc == 0
                and "systemctl disable --now kozane-rehearsal-swtpm.service" in calls
                and not (w.root / "opt/kozane-rehearsal-c").exists(), text + repr(calls)))
    return out


def tree_cases(w: World) -> list:
    """D11 for client-setup: root runs code from the checkout, so a tree a
    non-root user can write is refused before anything runs."""
    out = []
    w.reset()
    rc, text, calls = w.run("install", "--dry-run")
    out.append(("allow: a tree only root (here, the trusted uid) can write", rc == 0, text))
    # A link's mode is 0777 and means nothing; U-Boot's source under build/
    # holds links (C8's loopback).
    link = w.tree / "build/client/link"
    link.symlink_to("target-ship")
    rc, text, calls = w.run("install", "--dry-run")
    link.unlink()
    out.append(("allow: a link in the tree, whatever its own mode", rc == 0, text))
    # Root follows a link: where it leads is checked too (round 5 S2), hop
    # by hop, and a linked directory only inside a checked top (round 6 N2).
    # Modes are set, not left to the caller's umask (TQ6-6).
    outside = w.base / "link-target-outside"
    outside.write_text("planted\n")
    outside.chmod(0o666)
    loose = w.tree / "loose"
    loose.mkdir(mode=0o755)
    loose.chmod(0o755)
    (loose / "f").write_text("planted\n")
    (loose / "f").chmod(0o664)
    hop = w.base / "hop"
    hop.symlink_to(loose / "f")
    inner = w.tree / "build/client/inner"
    inner.mkdir(mode=0o755)
    inner.chmod(0o755)
    (w.tree / "build/client/hop").symlink_to(loose / "f")
    for name, target, needle in (
            ("a link to a file outside the tree", outside, f"{link} is a link to {outside}, outside {w.tree}"),
            ("a link to the tree's parent", w.base, f"{link} is a link to {w.base}, outside {w.tree}"),
            ("a link to a group-writable file in the tree, outside the checked tops", loose / "f",
             f"{link} leads to {loose / 'f'} has mode 0664"),
            ("a link through a link outside the tree back into it", hop, f"{link} is a link to {hop}, outside {w.tree}"),
            ("a link to a directory in the tree, outside the checked tops", loose,
             f"{link} is a link to the directory {loose}, outside every checked top"),
            ("a link to the tree itself", w.tree, f"{link} is a link to the directory {w.tree}, outside every checked top")):
        link.symlink_to(target)
        rc, text, calls = w.run("install", "--dry-run")
        link.unlink()
        out.append((f"deny: {name}", rc == 1 and needle in text and calls == [], text))
    # The walk's other clauses (TQ7-1): a relative `..` out of the tree, a
    # hop in a directory others can write, and a `..` back out of one (S4).
    wide = w.tree / "wide"
    (wide / "x").mkdir(parents=True)
    wide.chmod(0o777)
    (wide / "x").chmod(0o755)
    (wide / "hop").symlink_to(w.tree / "build/client/target-ship/release/kzc")
    for name, target, needle in (
            ("a relative link out of the tree", "../../../link-target-outside",
             f"{link} is a link to {outside}, outside {w.tree}"),
            ("a link through a hop in a directory others can write", wide / "hop", f"{link} leads to {wide} has mode 0777"),
            ("a link whose .. leaves a directory others can write", "../../wide/x/../../build/client/target-ship/release/kzc",
             f"{link} leads to {wide} has mode 0777")):
        link.symlink_to(target)
        rc, text, calls = w.run("install", "--dry-run")
        link.unlink()
        out.append((f"deny: {name}", rc == 1 and needle in text and calls == [], text))
    shutil.rmtree(wide)
    (loose / "f").chmod(0o644)
    for name, target in (("a link to a file in the tree, outside the checked tops", loose / "f"),
                         ("a link through a link in a checked top", w.tree / "build/client/hop"),
                         ("a link to a directory in a checked top", inner),
                         ("a link to a checked top itself", w.tree / "build/client")):
        link.symlink_to(target)
        rc, text, calls = w.run("install", "--dry-run")
        link.unlink()
        out.append((f"allow: {name}", rc == 0, text))
    (w.tree / "build/client/hop").unlink()
    inner.rmdir()
    hop.unlink()
    shutil.rmtree(loose)
    outside.unlink()
    # A link above the tree is judged against /, not the tree (round 5),
    # with where it leads (TQ6-5). The seam's root is not /, so its sticky
    # /tmp is admitted as root too.
    sys.path.insert(0, str(ROOT / "tools"))
    import hostspec as H
    real = w.base / "above-real"
    (real / "t").mkdir(parents=True)
    real.chmod(0o755)
    (real / "t").chmod(0o755)
    (w.base / "above").symlink_to(real)
    seam = H.Seam(str(w.base), trusted_uid=os.getuid())

    def above() -> str:
        try:
            H.check_tree(w.base / "above/t", [], [], seam, "fixture")
        except H.TreeError as e:
            return str(e)
        return ""
    why = above()
    out.append(("allow: a tree reached through a link above it", why == "", why))
    real.chmod(0o777)
    why = above()
    real.chmod(0o755)
    out.append(("deny: a tree reached through a link above it to a directory others can write",
                f"{w.base}/above leads to {real} has mode 0777" in why, why))
    (w.base / "above").unlink()
    shutil.rmtree(real)

    def bounded(walk) -> str:
        """walk's answer; one that never ends (a cycle without the hop cap)
        is a line, not a hang."""
        box = []
        t = threading.Thread(target=lambda: box.append(walk() or ""), daemon=True)
        t.start()
        t.join(30)
        return box[0] if box else "still walking after 30 s"

    # The hop cap, its tie and the owner of a hop (TQ7-1), asked of the walk
    # itself.
    chain = w.tree / "build/client/chain"
    chain.mkdir(mode=0o755)
    chain.chmod(0o755)
    (chain / "f").write_text("x\n")
    (chain / "f").chmod(0o644)
    (chain / "c1").symlink_to("c2")
    (chain / "c2").symlink_to("c1")
    for n in (40, 41):
        for i in range(n):
            (chain / f"{n}-{i}").symlink_to(f"{n}-{i + 1}")
        (chain / f"{n}-{n}").symlink_to("f")
    (chain / "own").symlink_to("f")
    (chain / "via").symlink_to("own")
    if os.getuid() == 0:
        os.lchown(chain / "own", 4242, -1)
        other = seam
    else:
        other = H.Seam(str(w.base), trusted_uid=os.getuid() + 1)
    uid = (chain / "own").lstat().st_uid

    def walk(start: pathlib.Path, s=seam) -> str:
        return bounded(lambda: H.link_problem(start, s, False, w.tree, [w.tree / "build/client"]))
    why = walk(chain / "c1")
    out.append(("deny: a cycle of links", why == f"{chain / 'c1'} leads through more than 40 links", why))
    why = walk(chain / "40-0")
    out.append(("allow: a chain of exactly 40 links", why == "", why))
    why = walk(chain / "41-0")
    out.append(("deny: a chain of 41 links", why == f"{chain / '41-0'} leads through more than 40 links", why))
    why = walk(chain / "via", other)
    out.append(("deny: a link through a hop another uid owns",
                why == f"{chain / 'via'} leads through {chain / 'own'}, owned by uid {uid}", why))
    shutil.rmtree(chain)
    # A top's directories inside the tree are checked as `files`' are
    # (round 7 S3), and a link among them leads only into a checked top.
    r = w.base / "tops"
    for d in (r, r / "a", r / "a/top", r / "b", r / "b/top"):
        d.mkdir()
        d.chmod(0o755)
    (r / "c").symlink_to(r / "b")

    def tops_problem(top: pathlib.Path) -> str:
        try:
            H.check_tree(r, [top], [], seam, "fixture")
        except H.TreeError as e:
            return str(e)
        return ""
    why = tops_problem(r / "a/top")
    out.append(("allow: a checked top under directories only root can write", why == "", why))
    (r / "a").chmod(0o777)
    why = tops_problem(r / "a/top")
    (r / "a").chmod(0o755)
    out.append(("deny: a checked top under a directory others can write", f"{r / 'a'} has mode 0777" in why, why))
    why = tops_problem(r / "c/top")
    out.append(("deny: a checked top reached through a link to a directory outside every top",
                f"{r / 'c'} is a link to the directory {r / 'b'}, outside every checked top" in why, why))
    shutil.rmtree(r)
    for rel in ("tools/client-setup", "client/dist", "build/client/target-ship/release/kzc"):
        q = w.tree / rel
        mode = q.lstat().st_mode
        q.chmod(mode | 0o020)
        rc, text, calls = w.run("install", "--dry-run")
        q.chmod(mode)
        out.append((f"deny: {rel} group-writable", rc == 1 and "a non-root user can write" in text
                    and f"{q} has mode" in text and calls == [], text))
    return out


def main() -> int:
    results = []
    # client-setup refuses files others could write, so the fixtures' files
    # are made under a root shell's umask, not the caller's (under 002 the
    # teardown cases failed on their own manifests; review 8).
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="client-setup-") as d:
        w = World(pathlib.Path(d))
        for cases in (tree_cases, build_cases, install_cases, dry_run_cases, export_cases, export_dir_cases, seam_root_cases,
                      configure_cases, clean_teardown_cases):
            results += cases(w)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"CLIENT-SETUP-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
