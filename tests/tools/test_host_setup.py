"""tools/host-setup (M10 deploy plan C2) under its test seam: a throwaway
git tree holding host-setup with stand-ins for tools/provision,
tools/release.py and the built policy tool; a host tree under --root owned
by the test's uid (--trusted-uid); and a fake host on PATH (one script under
every command's name) that keeps the state a real host would: units,
masks, mounts, the swtpm unit's InvocationID, the moved address.

Everything the fake host prints is SYNTHETIC, shaped like gx10's outputs;
the real run is the owner's (deploy plan VE31, T16).

Cases: dry-run on a populated root leaves it byte- and mtime-identical and
calls no changing command; a run on an empty root ends with `host-check
install` all ok; re-runs over the key, the state and the pin leave them
byte-identical; the tree's guards (a user-writable path, --expect-commit);
teardown's confirm; provision's cleanup, stop-on-failure and InvocationID;
D8's wipe; install-release's verify-before-install and kozane-vm's sha256
before it runs; QEMU from the Dockerfile's pin.

Usage: python3 tests/tools/test_host_setup.py
Prints "HOST-SETUP-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import test_host_check as THC  # noqa: E402

UPLINK, CPUSET, HOST_ADDR = THC.UPLINK, THC.CPUSET, THC.HOST_ADDR
PIN = "7e" * 32
PAYLOAD = b"SYNTHETIC qemu-9.0.0.tar.xz\n"
DELETE_KEYS = (b"-----BEGIN PRIVATE KEY-----\nSYNTHETICONE\n-----END PRIVATE KEY-----\n"
               b"-----BEGIN PRIVATE KEY-----\nSYNTHETICTWO\n-----END PRIVATE KEY-----\n")
GATEWAY_TOML = """[gateway]
inside_ip = "10.99.0.1"
inside_prefix = "10.99.0.0/24"
backend = { ip = "10.99.0.2", port = 8080 }

[[neighbors]]
ip = "10.99.0.2"
mac = "02:00:00:00:99:02"
"""

# The fake host: one script, dispatched on the name it runs as.
FAKE = r'''#!/usr/bin/env python3
import json, os, pathlib, secrets, shutil, subprocess, sys
CONF = __CONF__
conf = json.load(open(CONF))
root = pathlib.Path(conf["root"])
name = os.path.basename(sys.argv[0])
argv = sys.argv[1:]
with open(conf["log"], "a") as f:
    f.write(" ".join([name, *argv]).replace(conf["root"], "$ROOT").replace(conf["base"], "$BASE") + "\n")
spath = pathlib.Path(conf["state"])
state = json.loads(spath.read_text()) if spath.exists() else {}
def save():
    spath.write_text(json.dumps(state))
def P(fixed):
    return root / fixed.lstrip("/")
fail = conf.get("fail", {}).get(name)
if fail is not None:
    sys.stderr.write(f"{name}: failing as told\n")
    sys.exit(fail)
UNITS = P("/etc/systemd/system")
def unit_prop(unit, prop):
    path = UNITS / unit
    for p in [path, *sorted((UNITS / (unit + ".d")).glob("*.conf"))] if (UNITS / (unit + ".d")).is_dir() or path.exists() else []:
        if p.exists():
            for line in p.read_text().splitlines():
                if line.startswith(prop + "="):
                    return line.split("=", 1)[1]
    return None
def addr(dev, addrs):
    return json.dumps([{"ifname": dev, "addr_info": [{"family": "inet", "local": a.split("/")[0],
                        "prefixlen": int(a.split("/")[1]), "scope": "global"} for a in addrs]}])
moved = state.get("moved", False)
if name == "dpkg-query":
    print("\n".join(f"{p} ii " for p in argv[2:]))
elif name == "useradd":
    uid = os.getuid() if argv[-1] == "kozane-swtpm" else 4243
    gid = os.getgid() if argv[-1] == "kozane-swtpm" else 4243
    with open(P("/etc/passwd"), "a") as f:
        f.write(f"{argv[-1]}:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n")
elif name == "netplan":
    state["moved"] = True
    save()
elif name == "swapoff":
    P("/proc/swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n")
elif name == "systemctl":
    units = state.setdefault("units", {})
    if argv[0] == "show":
        prop, unit = argv[2], argv[4]
        u = units.get(unit, {})
        if prop == "LoadState":
            print(u.get("LoadState") or ("loaded" if (UNITS / unit).exists() or unit.endswith((".slice", ".scope", ".target"))
                                         else "not-found"))
        elif prop in ("ActiveState", "InvocationID"):
            print(u.get(prop, "inactive" if prop == "ActiveState" else ""))
        elif prop in ("AllowedCPUs", "CPUAffinity", "LimitCORE", "LimitMEMLOCK"):
            v = unit_prop(unit, prop)
            print(v if v is not None else {"LimitCORE": "infinity", "LimitMEMLOCK": "8388608"}.get(prop, ""))
    elif argv[0] == "mask":
        units.setdefault(argv[1], {})["LoadState"] = "masked"
    elif argv[0] == "stop":
        units.setdefault(argv[1], {}).update(ActiveState="inactive", InvocationID="")
    elif argv[:2] == ["enable", "--now"] and argv[2] == "var-log-kozane.mount":
        state["logfs"] = True
    elif argv[0] == "--version":
        print("systemd 255 (255.4-1ubuntu8.6)")
    save()
elif name == "findmnt":
    if not state.get("logfs"):
        sys.exit(1)
    if "-J" in argv:
        print(json.dumps({"filesystems": [{"target": "/var/log/kozane", "size": 4227842048}]}))
    else:
        print("/var/log/kozane /dev/loop0 ext4 rw")
elif name == "fallocate":
    pathlib.Path(argv[-1]).write_bytes(b"")
elif name == "chmod":
    os.chmod(argv[-1], int(argv[0], 8))
elif name == "curl":
    pathlib.Path(argv[argv.index("-o") + 1]).write_bytes(bytes.fromhex(conf["payload"]))
elif name == "tar":
    src = pathlib.Path(argv[argv.index("-C") + 1]) / "qemu-9.0.0"
    src.mkdir()
    shutil.copyfile(sys.argv[0], src / "configure")
    os.chmod(src / "configure", 0o755)
elif name == "configure":
    state["prefix"] = next(a for a in argv if a.startswith("--prefix="))[9:]
    save()
elif name == "make":
    if argv == ["install"]:
        b = pathlib.Path(state["prefix"]) / "bin"
        b.mkdir(parents=True)
        shutil.copyfile(sys.argv[0], b / "qemu-system-aarch64")
        os.chmod(b / "qemu-system-aarch64", 0o755)
elif name == "qemu-system-aarch64":
    print("QEMU emulator version 9.0.0" if argv == ["--version"] else "Supported machines are:\nvirt-9.0   QEMU 9.0 ARM Virtual Machine")
elif name == "swtpm":
    print("TPM emulator version 0.7.3, Copyright (c) 2014-2021 IBM Corp." if argv == ["--version"]
          else '{ "type": "swtpm", "features": [ "tpm-2.0", "cmdarg-key-fd" ], "version": "0.7.3" }')
elif name == "ip":
    if argv[:3] == ["-j", "addr", "show"]:
        dev = argv[-1]
        print(addr(dev, [conf["host_addr"]] if (dev == "br-kozane-out" and moved) or (dev == conf["uplink"] and not moved) else []))
    elif argv[:4] == ["-j", "link", "show", "master"]:
        print(json.dumps([{"ifname": conf["uplink"]}] if moved else []))
    elif "route" in argv:
        print("[]")
elif name == "openssl":
    sys.exit(0 if b"CERTIFICATE" in pathlib.Path(argv[-1]).read_bytes() else 1)
elif name == "pgrep":
    sys.exit(1)
elif name in ("unshare", "setpriv"):
    sys.exit(subprocess.run(argv[argv.index("--") + 1:], close_fds=False).returncode)
elif name == "mount":
    state.setdefault("mounts", []).append(argv[-1].replace(conf["root"], "$ROOT"))
    save()
elif name == "umount":
    target = pathlib.Path(argv[-1])
    state.setdefault("umounts", []).append([argv[-1].replace(conf["root"], "$ROOT"), sorted(os.listdir(target))])
    save()
    for p in target.iterdir():
        shutil.rmtree(p) if p.is_dir() else p.unlink()
elif name == "swtpm_setup":
    assert "--overwrite" not in argv
    key = os.read(int(argv[argv.index("--keyfile-fd") + 1]), 100)
    assert len(key) == 65, key
    st = pathlib.Path(argv[argv.index("--tpmstate") + 1])
    (st / "tpm2-00.permall").write_bytes(b"SYNTHETIC state " + secrets.token_bytes(8))
    (st / ".lock").write_bytes(b"")
    ca = pathlib.Path(argv[argv.index("--config") + 1]).parent
    cert = b"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n"
    (ca / "swtpm-localca-rootca-cert.pem").write_bytes(cert)
    (ca / "issuercert.pem").write_bytes(cert)
    (ca / "signkey.pem").write_bytes(b"-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC\n")
elif name == "systemd-run":
    unit = next(a for a in argv if a.startswith("--unit="))[7:]
    if conf.get("swtpm_dies"):
        sys.exit(0)
    state.setdefault("units", {})[unit] = {"ActiveState": "active", "InvocationID": secrets.token_hex(16),
                                           "argv": argv}
    pathlib.Path(argv[-2], "tpm.sock").write_bytes(b"")
    save()
elif name == "kozane-vm":
    if argv == ["--build-info"]:
        print("SEAMS=0\nVM_ARGS_SHA256=" + "ab" * 32)
    elif argv[0] == "pin-firmware":
        rel = pathlib.Path(argv[1])
        import hashlib
        d = {n: hashlib.sha256((rel / n).read_bytes()).hexdigest() for n in ("boot.desc", "u-boot.bin", "published.img")}
        pin = P("/etc/kozane/firmware.pin")
        text = (f"boot_desc_sha256={d['boot.desc']}\nfirmware_sha256={d['u-boot.bin']}\n"
                f"loader_img_sha256={d['published.img']}\nrelease_seq=1\n")
        if not pin.exists() or pin.read_text() != text:
            tmp = pin.with_name(".pin.new")
            tmp.write_text(text)
            os.chmod(tmp, 0o600)
            os.rename(tmp, pin)
        print("kozane-vm: pinned release_seq=1")
'''

# tools/provision's stand-in: logs, fails on HS_PROVISION_FAIL=<step>,
# writes what each step writes.
PROVISION = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
argv = sys.argv[1:]
step = argv[0] if argv[0] in ("record", "nv") else "clear"
conf = json.load(open(__CONF__))
with open(conf["log"], "a") as f:
    f.write("provision " + " ".join(argv).replace(conf["root"], "$ROOT").replace(conf["base"], "$BASE") + "\n")
def arg(flag, n=1):
    i = argv.index(flag)
    return argv[i + 1:i + 1 + n] if n > 1 else argv[i + 1]
if "--delete-keys" in argv:
    keys = arg("--delete-keys", 2)
    with open(conf["log"], "a") as f:
        f.write("provision saw delete keys " + str([pathlib.Path(k).read_bytes().count(b"PRIVATE KEY") for k in keys]) + "\n")
if os.environ.get("HS_PROVISION_FAIL") == step:
    print("provision: failing as told")
    sys.exit(1)
if step == "clear":
    pathlib.Path(arg("--out")).write_bytes(b"SYNTHETIC srk")
elif step == "record":
    pathlib.Path(arg("--out")).write_text("body_sha256=00\nfleet_id=cd\nnode=gw1\nreset_at_provision=0\nsrk_name=00\nv0=0\n")
else:
    pathlib.Path(arg("--slot-a")).write_bytes(b"SYNTHETIC slot")
    print("nv_ctr_name=000b11\nnv_base_name=000b22\nreset_at_provision=0\nprovision: NV state at version 0")
'''

RELEASE_PY = r'''#!/usr/bin/env python3
import json, os, sys
conf = json.load(open(__CONF__))
with open(conf["log"], "a") as f:
    f.write("release.py " + " ".join(sys.argv[1:]).replace(conf["root"], "$ROOT").replace(conf["base"], "$BASE") + "\n")
sys.exit(1 if os.environ.get("HS_VERIFY_FAIL") else 0)
'''

POLICY = f'''#!/bin/sh
case "$1" in
--build-info) echo SEAMS=0 ;;
--genesis-pin) echo {PIN} ;;
*) exit 2 ;;
esac
'''

# A call is read-only when it starts with one of these (deploy plan C2:
# --dry-run runs no changing command).
READ_ONLY = ("dpkg-query ", "ip -j addr show", "ip -j link show", "ip -4 -j route show", "ip -6 -j route show",
             "systemctl show ", "systemctl --version", "findmnt ", "qemu-system-aarch64 --version",
             "qemu-system-aarch64 -machine help", "swtpm --version", "swtpm socket --print-capabilities",
             "openssl x509 ", "pgrep ", "release.py verify ", "kozane-vm --build-info")


class World:
    def __init__(self, base: pathlib.Path, populated_root: bool = True):
        self.base = base
        self.tree, self.root, self.bin = base / "tree", base / "root", base / "bin"
        self.conf, self.log = base / "fake.json", base / "calls.log"
        self.settings = {"root": str(self.root), "base": str(base), "log": str(self.log), "state": str(base / "state.json"),
                         "payload": PAYLOAD.hex(), "uplink": UPLINK, "host_addr": HOST_ADDR}
        self.save()
        fake = FAKE.replace("__CONF__", repr(str(self.conf)))
        self.bin.mkdir()
        (self.bin / "fakehost").write_text(fake)
        (self.bin / "fakehost").chmod(0o755)
        for name in ("dpkg-query", "apt-get", "useradd", "netplan", "swapoff", "systemctl", "findmnt", "fallocate",
                     "chmod", "mkfs.ext4", "curl", "tar", "make", "ip", "openssl", "pgrep", "unshare", "setpriv",
                     "mount", "umount", "swtpm_setup", "systemd-run", "docker"):
            os.symlink("fakehost", self.bin / name)
        self.make_tree()
        self.make_root()
        self.gateway_toml = base / "gateway.toml"
        self.gateway_toml.write_text(GATEWAY_TOML)
        self.pin_file = base / "roster.sha256"
        self.pin_file.write_text(PIN + "\n")
        self.nodedir = base / "node"
        self.make_nodedir()
        self.handoff, self.package = base / "handoff", base / "pkg"
        self.make_release()

    def save(self):
        self.conf.write_text(json.dumps(self.settings))

    def make_tree(self):
        t = self.tree
        for rel in ("tools/host-setup", "tools/host-check", "tools/hostspec.py", "tools/pin.py", "tools/safecopy.py", "tools/measure.py",
                    "crates/limits/src/lib.rs"):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, t / rel)
        conf = repr(str(self.conf))
        for rel, text in (("tools/provision", PROVISION), ("tools/release.py", RELEASE_PY)):
            (t / rel).write_text(text.replace("__CONF__", conf))
            (t / rel).chmod(0o755)
        # The real Dockerfile, its QEMU sha256 swapped for the stand-in
        # tarball's (SYNTHETIC).
        docker = (ROOT / "docker/Dockerfile").read_text()
        docker = re.sub(r"^ARG QEMU_SHA256=[0-9a-f]{64}$", f"ARG QEMU_SHA256={hashlib.sha256(PAYLOAD).hexdigest()}",
                        docker, flags=re.M)
        (t / "docker").mkdir()
        (t / "docker/Dockerfile").write_text(docker)
        (t / ".gitignore").write_text("build/\n__pycache__/\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        for cmd in (["init", "-q"], ["add", "-A"],
                    ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "tree"]):
            subprocess.run(["git", "-C", str(t), *cmd], check=True, env=env, capture_output=True)
        self.commit = subprocess.run(["git", "-C", str(t), "rev-parse", "HEAD"], check=True, env=env, capture_output=True,
                                     text=True).stdout.strip()
        policy = t / "build/policy/target/release/policy"
        policy.parent.mkdir(parents=True)
        policy.write_text(POLICY)
        policy.chmod(0o755)
        (t / "build/host-setup").mkdir()
        (t / "build/host-setup/commit").write_text(self.commit + "\n")
        for p in [t, *t.rglob("*")]:
            if not p.is_symlink():
                p.chmod(p.stat().st_mode & ~0o022)

    def make_root(self):
        """What a fresh Ubuntu host has before host-setup: the kernel's
        files, the distribution's users and swtpm, swap and KSM on."""
        w = THC.World.__new__(THC.World)
        w.root = self.root
        self.root.mkdir(mode=0o755)
        for d in ("/etc", "/etc/netplan", "/proc", "/sys", "/dev", "/usr", "/usr/bin", "/usr/local", "/opt", "/var",
                  "/var/lib", "/var/log", "/run"):
            THC.World.dir(w, d)
        os.symlink("/dev/null", self.root / "dev/kvm")
        for fixed, text in (("/proc/sys/kernel/osrelease", "6.17.0-1031-nvidia\n"),
                            ("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8388604 0 -2\n"),
                            ("/sys/devices/system/cpu/smt/control", "notsupported\n"),
                            ("/sys/devices/system/cpu/online", f"{THC.ONLINE}\n"),
                            ("/sys/kernel/mm/ksm/run", "1\n"),
                            ("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"),
                            ("/etc/group", "root:x:0:\nkvm:x:994:\n"),
                            ("/etc/netplan/50-cloud-init.yaml", "network:\n  version: 2\n  wifis: {}\n")):
            THC.World.file(w, fixed, text)
        shutil.copyfile(self.bin / "fakehost", self.root / "usr/bin/swtpm")
        (self.root / "usr/bin/swtpm").chmod(0o755)

    def make_nodedir(self):
        n = self.nodedir
        (n / "ledger").mkdir(parents=True)
        (n / "ledger/v0").write_text("SYNTHETIC ledger\n")
        (n / "keys-pub").mkdir()
        (n / "keys-pub/ed25519.pub").write_text("SYNTHETIC\n")
        for name in ("gw1.record.sig1", "gw1.record.sig2", "delete-1.pub.pem", "delete-2.pub.pem"):
            (n / name).write_text(f"SYNTHETIC {name}\n")

    def make_release(self):
        rel = self.handoff / "release"
        rel.mkdir(parents=True)
        for name in H.MEDIA:
            (rel / name).write_text(f"SYNTHETIC {name}\n")
        shutil.copyfile(self.bin / "fakehost", rel / "kozane-vm")
        (rel / "kozane-vm").chmod(0o755)
        sha = hashlib.sha256((rel / "kozane-vm").read_bytes()).hexdigest()
        (rel / "manifest").write_text(f"commit={self.commit}\nkozane_vm_sha256={sha}\nrelease_seq=1\n")
        pub = self.handoff / "release-pub"
        pub.mkdir()
        for name in H.RELEASE_KEY_FILES:
            (pub / name).write_text(f"SYNTHETIC {name}\n")
        self.package.mkdir()
        for name in H.ENVELOPES:
            (self.package / name).write_text(f"SYNTHETIC {name}\n")

    def env(self, **extra) -> dict:
        return {**{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "HS_"))},
                "PATH": f"{self.bin}:{os.environ['PATH']}", **extra}

    def setup(self, *args, stdin: bytes = None, commit: str = None, **env) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/host-setup"), *map(str, args),
                            "--expect-commit", commit or self.commit, "--root", str(self.root),
                            "--trusted-uid", str(os.getuid())], input=stdin, capture_output=True, env=self.env(**env))
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")

    def check(self, phase: str, *args) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/host-check"), phase, *map(str, args),
                            "--root", str(self.root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True, env=self.env())
        return r.returncode, r.stdout + r.stderr

    def calls(self) -> list:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def state(self) -> dict:
        p = self.base / "state.json"
        return json.loads(p.read_text()) if p.exists() else {}

    def system(self) -> tuple:
        return self.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", self.gateway_toml)

    def provision(self, step: str, *extra, **env) -> tuple:
        node = () if step == "clear" else ("--node", "gw1")
        return self.setup("provision", step, self.nodedir, "--expect-pin", self.pin_file, *node, *extra, **env)

    def install_release(self, **env) -> tuple:
        return self.setup("install-release", self.handoff, "--package", self.package, **env)

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")


def full(w: World, release: bool = True) -> list:
    """The whole sequence on an empty root; (step, exit, output) each."""
    steps = []
    for name, fn in (("install-system", w.system), ("install-node", lambda: w.setup("install-node")),
                     ("manufacture-tpm", lambda: w.setup("manufacture-tpm")),
                     ("provision clear", lambda: w.provision("clear")), ("provision record", lambda: w.provision("record")),
                     ("provision nv", lambda: w.provision("nv")),
                     *([("install-release", w.install_release)] if release else [])):
        rc, out = fn()
        steps.append((name, rc, out))
        if rc:
            break
    return steps


def snapshot(*tops: pathlib.Path) -> dict:
    out = {}
    for top in tops:
        for p in [top, *top.rglob("*")]:
            if ".git" in p.relative_to(top).parts or "__pycache__" in p.parts:
                continue
            st = os.lstat(p)
            data = p.read_bytes() if p.is_file() and not p.is_symlink() else os.readlink(p) if p.is_symlink() else None
            out[str(p)] = (st.st_mode, st.st_mtime_ns, data)
    return out


def changing(calls: list) -> list:
    return [c for c in calls if not c.startswith(READ_ONLY)]


def fresh(base: pathlib.Path, name: str) -> World:
    d = base / name
    d.mkdir()
    return World(d)


def populated(base: pathlib.Path, name: str) -> tuple:
    w = fresh(base, name)
    steps = full(w)
    return w, steps


# ---------------------------------------------------------------- cases


def case_empty_root(base) -> list:
    w = fresh(base, "empty")
    steps = full(w)
    ran = all(rc == 0 for _, rc, _ in steps) and len(steps) == 7
    out = [("run: the whole sequence on an empty root", ran, "\n".join(f"{n} {rc}\n{o}" for n, rc, o in steps))]
    rc, text = w.check("install")
    out.append(("run: then host-check install is all ok", rc == 0 and "FAIL" not in text, text))
    st = w.state()
    out.append(("run: the CA lived on a noswap tmpfs and left with it",
                any(m.endswith("/run/kozane-ek-ca") for m in st.get("mounts", []))
                and not w.p("/run/kozane-ek-ca").exists() and not w.p("/var/lib/swtpm-localca").exists()
                and "mount -t tmpfs -o noswap,mode=0700" in "\n".join(w.calls()), json.dumps(st)))
    unit = st.get("units", {}).get("kozane-provision-swtpm.service", {})
    out.append(("run: provisioning's swtpm ran as a transient unit with RuntimeMaxSec, then stopped",
                "--property=RuntimeMaxSec=1800" in unit.get("argv", []) and unit.get("ActiveState") == "inactive"
                and not w.p("/run/kozane-swtpm").exists() and not w.p("/run/kozane-provision/invocation").exists()
                and sorted(os.listdir(w.p(H.SWTPM_STATE))) == [H.PERMALL], json.dumps(unit)))
    outdir = w.p(H.PROVISIONED)
    names = sorted(os.listdir(outdir))
    modes = {n: oct((outdir / n).stat().st_mode & 0o777) for n in names}
    out.append(("run: provision's outputs are new 0644 files in the root-owned output dir",
                names == ["gw1.record", "nv-names", "slot-a.bin", "srk.pub"] and set(modes.values()) == {"0o644"},
                f"{names} {modes}"))
    copied = [c for c in w.calls() if c.startswith("provision ") and "$BASE/node" in c]
    out.append(("run: provision reads copies, never NODEDIR in place", not copied and any(
        c.startswith("provision record") for c in w.calls()), "\n".join(copied)))
    steps = [c for c in w.calls() if c.startswith(("provision record", "provision nv"))]
    out.append(("run: record and nv hand tools/provision the expected pin", len(steps) == 2 and all(
        "--expect-pin" in c for c in steps), "\n".join(steps)))
    rc, text = w.check("start", "--release", w.handoff / "release", "--expect-release-keys", w.handoff / "release-pub")
    out.append(("run: install-release ends with host-check start all ok", rc == 0 and "FAIL" not in text, text))
    netplan = w.p(H.NETPLAN).read_text() if w.p(H.NETPLAN).exists() else ""
    out.append(("run: the uplink's address moved onto br-kozane-out and was recorded",
                f'addresses: ["{HOST_ADDR}"]' in netplan and "netplan try --timeout 120" in w.calls()
                and w.p(H.HOST_CONF).read_text() == f"cpuset={CPUSET}\noutside_host_address={HOST_ADDR}\nuplink={UPLINK}\n",
                netplan))
    backend = w.p("/etc/systemd/system/kozane-backend.service").read_text()
    netns = w.p("/etc/systemd/system/kozane-backend-netns.service").read_text()
    out.append(("run: the backend: netns on br-kozane-in alone, values from gateway.toml, confined server",
                all(x in backend for x in ("DynamicUser=yes", "ProtectSystem=strict", "NoNewPrivileges=yes",
                                           "InaccessiblePaths=/etc/kozane /var/lib/kozane", "10.99.0.2 8080"))
                and "master br-kozane-in" in netns and "br-kozane-out" not in netns
                and "address 02:00:00:00:99:02" in netns and "10.99.0.2/24" in netns and "default via 10.99.0.1" in netns,
                backend + netns))
    return out


def case_dry_run(base) -> list:
    w, steps = populated(base, "dry")
    out = []
    if any(rc for _, rc, _ in steps):
        return [("dry-run: the populated root", False, "\n".join(o for _, _, o in steps))]
    manifest = w.base / "rehearsal.manifest"
    manifest.write_text("prefix /srv/kozane-rehearsal\nunit kozane-vm-rehearsal.service\n")
    (w.root / "srv/kozane-rehearsal").mkdir(parents=True)
    before = snapshot(w.root, w.tree)
    w.log.unlink()
    runs = [w.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", w.gateway_toml, "--dry-run"),
            w.setup("install-node", "--prefix", "/srv/kozane-r2", "--dry-run"),
            w.setup("provision", "clear", w.nodedir, "--expect-pin", w.pin_file, "--dry-run"),
            w.setup("install-release", w.handoff, "--package", w.package, "--dry-run"),
            w.setup("teardown-rehearsal", manifest, "--confirm", "/srv/kozane-rehearsal", "--dry-run")]
    text = "\n".join(o for _, o in runs)
    out.append(("dry-run: each subcommand exits 0 on a populated root", all(rc == 0 for rc, _ in runs), text))
    after = snapshot(w.root, w.tree)
    diff = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    out.append(("dry-run: the root and the tree are byte- and mtime-identical", diff == [], "\n".join(diff[:20])))
    bad = changing(w.calls())
    out.append(("dry-run: no changing command ran (read-only ones did)", bad == [] and any(
        c.startswith("release.py verify") for c in w.calls()), "\n".join(bad)))
    out.append(("dry-run: the changes are listed", all(n in text for n in (
        "dry-run: would make /srv/kozane-r2/etc/kozane", "dry-run: would run provision clear",
        "dry-run: would run /usr/local/sbin/kozane-vm pin-firmware", "dry-run: would remove /srv/kozane-rehearsal",
        "dry-run: would run: systemctl stop kozane-vm-rehearsal.service")), text))
    # An empty root: the QEMU build and every system change listed, none run.
    e = fresh(base, "dry-empty")
    snap = snapshot(e.root)
    rc, text = e.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET,
                       "--gateway-toml", e.gateway_toml, "--dry-run")
    out.append(("dry-run: on an empty root it lists the QEMU build and the changes, and runs none",
                rc == 0 and changing(e.calls()) == [] and snapshot(e.root) == snap
                and "dry-run: would build QEMU 9.0.0 (https://download.qemu.org/qemu-9.0.0.tar.xz" in text
                and "dry-run: would run: useradd" in text and "dry-run: would run: netplan try" in text
                and "dry-run: would run: swapoff -a" in text and "dry-run: would write /etc/netplan/60-kozane.yaml" in text,
                text + "\n".join(changing(e.calls()))))
    return out


def case_reruns(base) -> list:
    w, steps = populated(base, "rerun")
    if any(rc for _, rc, _ in steps):
        return [("re-run: the populated root", False, "\n".join(o for _, _, o in steps))]
    kept = (H.SWTPM_KEY, f"{H.SWTPM_STATE}/{H.PERMALL}", H.PIN, H.EK_ROOT, H.VM_CONF, H.HOST_CONF)
    before = {f: w.p(f).read_bytes() for f in kept}
    w.log.unlink()
    out = []
    rc, text = w.system()
    out.append(("re-run: install-system is a no-op (QEMU at 9.0.0 kept, nothing changed)",
                rc == 0 and "QEMU 9.0.0 is at /opt/kozane-qemu" in text and changing(w.calls()) == [],
                text + "\n".join(changing(w.calls()))))
    rc, text = w.setup("install-node")
    out.append(("re-run: install-node refuses by name", rc == 1 and "install-node ran here before" in text, text))
    rc, text = w.setup("manufacture-tpm")
    out.append(("re-run: manufacture-tpm refuses a present state", rc == 1 and "holds a TPM state" in text, text))
    rc, text = w.install_release()
    out.append(("re-run: install-release re-pins through pin-firmware and keeps the slots",
                rc == 0 and "kept the existing /var/lib/kozane/node/slot-b.bin" in text, text))
    after = {f: w.p(f).read_bytes() for f in kept}
    out.append(("re-run: swtpm.key, the state, the pin, ek-root, vm.conf and host.conf are byte-identical",
                before == after, str([f for f in kept if before[f] != after[f]])))
    return out


def case_tree_guards(base) -> list:
    out = []
    w = fresh(base, "guards")
    args = ("install-node", "--prefix", "/srv/kozane-g", "--dry-run")
    w.p(H.HOST_CONF).parent.mkdir(parents=True, exist_ok=True)
    w.p(H.HOST_CONF).write_text(f"cpuset={CPUSET}\noutside_host_address=none\nuplink={UPLINK}\n")
    w.p("/etc/passwd").write_text(w.p("/etc/passwd").read_text() + f"{H.SWTPM_USER}:x:{os.getuid()}:{os.getgid()}::/:/sbin/nologin\n")
    rc, text = w.setup(*args)
    out.append(("guard allow: a root-owned tree at the commit", rc == 0 and f"host-setup: commit {w.commit}" in text, text))
    for name, path, mode in (("tools/ world-writable", w.tree / "tools", 0o777),
                             (".git/config group-writable", w.tree / ".git/config", 0o664),
                             ("a built binary writable", w.tree / "build/policy/target/release/policy", 0o777)):
        old = path.stat().st_mode & 0o7777
        path.chmod(mode)
        rc, text = w.setup(*args)
        path.chmod(old)
        out.append((f"guard deny: {name}", rc == 1 and "a non-root user can write" in text and str(path) in text, text))
    rc, text = w.setup(*args, commit="0" * 40)
    out.append(("guard deny: another commit", rc == 1 and "not --expect-commit 0000" in text, text))
    (w.tree / "tools/hostspec.py").write_text((w.tree / "tools/hostspec.py").read_text() + "# drift\n")
    rc, text = w.setup(*args)
    out.append(("guard deny: a dirty tree", rc == 1 and "is not clean" in text and "tools/hostspec.py" in text, text))
    return out


def case_teardown(base) -> list:
    out = []
    w = fresh(base, "teardown")
    m = w.base / "m"
    for name, text, confirm, needle in (
            ("confirm mismatch", "prefix /srv/kozane-rehearsal\n", "/srv/other", "--confirm says /srv/other"),
            ("prefix /", "prefix /\n", "/", "touches the production path /"),
            ("a production prefix", "prefix /etc/kozane\n", "/etc/kozane", "touches the production path /etc/kozane"),
            ("a production path listed", "prefix /srv/kozane-rehearsal\npath /var/lib/kozane/node/slot-a.bin\n",
             "/srv/kozane-rehearsal", "touches the production path /var/lib/kozane")):
        m.write_text(text)
        (w.root / "srv/kozane-rehearsal").mkdir(parents=True, exist_ok=True)
        rc, got = w.setup("teardown-rehearsal", m, "--confirm", confirm)
        out.append((f"teardown deny: {name}", rc == 1 and needle in got and (w.root / "srv/kozane-rehearsal").exists(), got))
    (w.root / "srv/kozane-rehearsal/etc").mkdir(parents=True, exist_ok=True)
    (w.root / "run/kozane-rehearsal.sock").write_text("")
    m.write_text("prefix /srv/kozane-rehearsal\npath /run/kozane-rehearsal.sock\nunit kozane-vm-rehearsal.service\n")
    rc, got = w.setup("teardown-rehearsal", m, "--confirm", "/srv/kozane-rehearsal")
    rc2, check = w.check("clean", "--manifest", m)
    out.append(("teardown allow: every item and the prefix gone, the unit stopped; host-check clean ok",
                rc == 0 and not (w.root / "srv/kozane-rehearsal").exists() and not (w.root / "run/kozane-rehearsal.sock").exists()
                and "systemctl stop kozane-vm-rehearsal.service" in w.calls() and rc2 == 0, got + check))
    return out


def case_provision(base) -> list:
    out = []
    w, steps = populated(base, "prov")
    if any(rc for _, rc, _ in steps):
        return [("provision: the populated root", False, "\n".join(o for _, _, o in steps))]

    def clean() -> bool:
        st = w.state().get("units", {}).get("kozane-provision-swtpm.service", {})
        return (st.get("ActiveState") == "inactive" and not w.p("/run/kozane-swtpm").exists()
                and not w.p("/run/kozane-provision/invocation").exists()
                and sorted(os.listdir(w.p(H.SWTPM_STATE))) == [H.PERMALL])

    rc, text = w.provision("clear")
    rc2, text2 = w.provision("record", HS_PROVISION_FAIL="record")
    out.append(("provision: a failing record stops swtpm and cleans up", rc == 0 and rc2 == 1 and clean(), text + text2))
    rc, text = w.provision("nv")
    out.append(("provision: after a failure nv refuses; the run restarts at clear",
                rc == 1 and "start again at clear" in text, text))
    w.settings["swtpm_dies"] = True
    w.save()
    rc, text = w.provision("clear")
    w.settings.pop("swtpm_dies")
    w.save()
    out.append(("provision: a swtpm that never comes up stops the run, cleaned up",
                rc == 1 and "swtpm did not come up" in text and clean(), text))
    rc, text = w.provision("clear")
    st = json.loads((w.base / "state.json").read_text())
    st["units"]["kozane-provision-swtpm.service"]["InvocationID"] = "f" * 32
    (w.base / "state.json").write_text(json.dumps(st))
    rc2, text2 = w.provision("record")
    out.append(("provision: record refuses another swtpm invocation (N14f)",
                rc == 0 and rc2 == 1 and "is not the one running" in text2 and clean(), text + text2))
    st = json.loads((w.base / "state.json").read_text())
    st["units"]["kozane-provision-swtpm.service"] = {"ActiveState": "active", "InvocationID": "e" * 32}
    (w.base / "state.json").write_text(json.dumps(st))
    w.log.unlink()
    rc, text = w.provision("clear")
    out.append(("provision: clear refuses while a stale swtpm runs, and leaves it",
                rc == 1 and "still runs from an earlier provisioning" in text
                and not any(c.startswith("systemctl stop") or c.startswith("systemd-run") for c in w.calls()), text))
    w.setup("provision", "clear", w.nodedir, "--expect-pin", w.pin_file)  # refused again; stop it as the owner would
    st = json.loads((w.base / "state.json").read_text())
    st["units"]["kozane-provision-swtpm.service"] = {"ActiveState": "inactive"}
    (w.base / "state.json").write_text(json.dumps(st))
    other = w.base / "other-pin"
    other.write_text("00" * 32 + "\n")
    rc, text = w.setup("provision", "clear", w.nodedir, "--expect-pin", other)
    out.append(("provision: a policy build pinned to another roster refuses", rc == 1 and "pins 7e7e" in text, text))
    link = w.nodedir / "keys-pub-link"
    (w.nodedir / "keys-pub").rename(link)
    os.symlink(link, w.nodedir / "keys-pub")
    rc, text = w.provision("clear")
    rc2, text2 = w.provision("record")
    os.unlink(w.nodedir / "keys-pub")
    link.rename(w.nodedir / "keys-pub")
    out.append(("provision: a link in NODEDIR is refused, never followed",
                rc == 0 and rc2 == 1 and "keys-pub: Too many levels of symbolic links" in text2 and clean(), text + text2))
    rc, text = w.provision("clear", "--record-keys", w.nodedir / "ledger/v0", "--record-keys-sha256", "0" * 64)
    out.append(("provision: --record-keys inside NODEDIR is refused", rc == 1 and "inside the node directory" in text, text))
    return out


def case_delete_keys(base) -> list:
    out = []
    w, steps = populated(base, "d8")
    if any(rc for _, rc, _ in steps):
        return [("D8: the populated root", False, "\n".join(o for _, _, o in steps))]
    for name, fail in (("on failure", "nv"), ("on success", None)):
        w.log.unlink(missing_ok=True)
        w.provision("clear")
        w.provision("record")
        env = {"HS_PROVISION_FAIL": fail} if fail else {}
        rc, text = w.setup("provision", "nv", w.nodedir, "--expect-pin", w.pin_file, "--node", "gw1",
                           "--delete-keys-stdin", stdin=DELETE_KEYS, **env)
        st = w.state()
        um = [u for u in st.get("umounts", []) if u[0].endswith("/run/kozane-delete-keys")]
        ok = (rc == (1 if fail else 0) and "provision saw delete keys [2, 2]" in w.calls()
              and um and um[-1][1] == [] and not w.p("/run/kozane-delete-keys").exists()
              and "mount -t tmpfs -o noswap,mode=0700,size=1m tmpfs $ROOT/run/kozane-delete-keys" in w.calls())
        out.append((f"D8: the delete keys are wiped before their tmpfs is unmounted, {name}", ok,
                    text + json.dumps(um)))
    w.provision("clear")
    w.provision("record")
    w.p("/proc/swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8 0 -2\n")
    rc, text = w.setup("provision", "nv", w.nodedir, "--expect-pin", w.pin_file, "--node", "gw1",
                       "--delete-keys-stdin", stdin=DELETE_KEYS)
    out.append(("D8: refused with swap on", rc == 1 and "while swap is on" in text, text))
    rc, text = w.setup("manufacture-tpm", "--prefix", "/srv/kozane-m")
    out.append(("D3: manufacture-tpm refused with swap on", rc == 1 and "while swap is on" in text, text))
    return out


def case_install_release(base) -> list:
    out = []
    for name, mutate, env, needle in (
            ("verify fails", None, {"HS_VERIFY_FAIL": "1"}, "release.py verify exited 1"),
            ("kozane-vm is not the signed one", "sha", {}, "its manifest says")):
        w = fresh(base, f"rel-{name.split()[0]}")
        steps = full(w, release=False)
        if any(rc for _, rc, _ in steps):
            out.append((f"install-release: {name}: the root", False, "\n".join(o for _, _, o in steps)))
            continue
        if mutate == "sha":
            (w.handoff / "release/manifest").write_text(f"kozane_vm_sha256={'1' * 64}\n")
        w.log.unlink()
        rc, text = w.install_release(**env)
        nothing = not any(w.p(f).exists() for f in (H.LAUNCHER, H.PIN, H.RELEASE_KEYS, f"{H.NODE}/published.img",
                                                     f"{H.NODE}/slot-a.bin"))
        ran = [c for c in w.calls() if c.startswith("kozane-vm")]
        out.append((f"install-release: {name}: refused, nothing installed, kozane-vm never run",
                    rc == 1 and needle in text and nothing and ran == [], text + "\n".join(ran)))
    w = fresh(base, "rel-keys")
    steps = full(w)
    pub = w.handoff / "release-pub/ml-dsa-65.pub"
    pub.write_text("SYNTHETIC rotated\n")
    pin = w.p(H.PIN).read_bytes()
    rc, text = w.install_release()
    out.append(("install-release: release-keys that differ refuse (a rotation is its own step)",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "a key rotation is its own step" in text
                and w.p(H.PIN).read_bytes() == pin, text))
    return out


def case_qemu(base) -> list:
    out = []
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("host_setup", str(ROOT / "tools/host-setup"))
    spec = importlib.util.spec_from_loader("host_setup", loader)
    hs = importlib.util.module_from_spec(spec)
    loader.exec_module(hs)
    q = hs.dockerfile_qemu()
    out.append(("qemu: the real Dockerfile's pin is read (one source)",
                q["version"] == "9.0.0" and q["sha256"] == "32708ac66c30d8c892633ea968c771c1c76d597d70ddead21a0d22ccf386da69"
                and q["flags"] == ["--target-list=aarch64-softmmu", "--enable-slirp", "--disable-docs", "--disable-werror"]
                and "libslirp-dev" in q["packages"] and "ninja-build" in q["packages"], json.dumps(q)))
    w = fresh(base, "qemu-sha")
    w.settings["payload"] = (PAYLOAD + b"tampered").hex()
    w.save()
    rc, text = w.system()
    out.append(("qemu: a tarball off the pinned sha256 is refused, nothing installed",
                rc == 1 and "docker/Dockerfile pins" in text and not w.p(H.QEMU_PREFIX).exists()
                and not any(c.startswith(("make", "./configure", "configure")) for c in w.calls()), text))
    w = fresh(base, "qemu-old")
    w.p("/opt/kozane-qemu/bin").mkdir(parents=True)
    shutil.copyfile(w.bin / "fakehost", w.p("/opt/kozane-qemu/bin/qemu-system-aarch64.real"))
    (w.p("/opt/kozane-qemu/bin/qemu-system-aarch64")).write_text("#!/bin/sh\necho 'QEMU emulator version 8.2.2'\n")
    w.p("/opt/kozane-qemu/bin/qemu-system-aarch64").chmod(0o755)
    rc, text = w.system()
    out.append(("qemu: another version at the prefix is never built over",
                rc == 1 and "holds QEMU 8.2.2, not 9.0.0" in text and not any(c.startswith("curl") for c in w.calls()), text))
    return out


def case_text(base) -> list:
    """The unit host.md shows is the one install-node writes; and the
    patterns the plan forbids in host-setup are absent."""
    text = (ROOT / "tools/host-setup").read_text()
    md = (ROOT / "docs/operations/host.md").read_text()
    m = re.search(r"```\n(\[Unit\]\n.*?)```", md, re.S)
    unit = text.split('VM_UNIT = """', 1)[1].split('"""', 1)[0].replace("{cpuset}", "<cpuset from /etc/kozane/host.conf>")
    out = [("text: host.md's unit is install-node's", m is not None and m.group(1) == unit, unit)]
    bad = [p for p in ("--overwrite", "/var/lib/swtpm-localca", "SEAMS=1", "--policy-bin", "--release-bin",
                       "KOZANE_SIGSUM_SUBMIT", "sigsum-testlog") if p in text]
    bad += [line for line in text.splitlines() if "swtpm.key" in line and re.search(r"\b(chmod|chown|cp)\b", line)]
    out.append(("text: no forbidden pattern in host-setup", bad == [], "\n".join(bad)))
    return out


def case_one_mksecrets(base) -> list:
    """The mksecrets provision runs as root is the one host-setup builds and
    checks for root-only writability, and nodehost's (hostspec's one path)."""
    import importlib.machinery
    import importlib.util

    def load(name):
        loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        return module.MKSECRETS_BIN

    paths = {name: load(name) for name in ("host-setup", "provision", "nodehost")}
    text = (ROOT / "tools/host-setup").read_text()
    build = text.split("def cmd_build(", 1)[1].split("\ndef ", 1)[0]
    return [("one mksecrets: provision, nodehost and host-setup name the same binary",
             len(set(paths.values())) == 1, repr(paths)),
            ("one mksecrets: host-setup build makes it with make mksecrets-tool",
             "mksecrets-tool" in build and "cargo build" not in build, build)]


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory(prefix="host-setup-") as d:
        base = pathlib.Path(d)
        for case in (case_empty_root, case_dry_run, case_reruns, case_tree_guards, case_teardown, case_provision,
                     case_delete_keys, case_install_release, case_qemu, case_text, case_one_mksecrets):
            results += case(base)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:3000]}"))
    print(f"HOST-SETUP-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
