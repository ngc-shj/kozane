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
before it runs; QEMU from the Dockerfile's pin. Code review round 1:
teardown on rehearse-deploy's own manifest and its membership, manifest and
walk denials (S1, T8); the pin's floor and pin-firmware before the launcher
(S4); the release-pub sha256 list (S5); the sources in the tree check (S6);
the pin file's name (S7); the unmount when the wipe raises (S8); handoff
over each output (S9); the seam refused as root (S10); provision's inputs
from their own flags (F2). M11 plan C8 (the loopback): install-ship under
a rehearsal prefix past the gate, the rehearsal launcher's rotation
threshold, and teardown's unit files and rehearsal accounts.

Usage: python3 tests/tools/test_host_setup.py
Prints "HOST-SETUP-CASES <n>" and exits non-zero on any mismatch.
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
import stat
import subprocess
import sys
import tempfile
import threading
import traceback
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import gate_fixture as GF  # noqa: E402
import test_host_check as THC  # noqa: E402

UPLINK, CPUSET, HOST_ADDR = THC.UPLINK, THC.CPUSET, THC.HOST_ADDR
PIN = "7e" * 32
PAYLOAD = b"SYNTHETIC qemu-9.0.0.tar.xz\n"
# Bodies long enough to hold handoff's 16-byte windows (S9's deny).
DELETE_BODIES = (b"SYNTHETIC delete key one 0123456789A", b"SYNTHETIC delete key two 0123456789A")
DELETE_KEYS = b"".join(b"-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(body) + b"\n-----END PRIVATE KEY-----\n"
                       for body in DELETE_BODIES)
# Runs a tool with os.geteuid() answering 0: the seam refused as root (S10).
AS_ROOT = ("import os, runpy, sys\nos.geteuid = lambda: 0\nsys.argv = sys.argv[1:]\n"
           "runpy.run_path(sys.argv[0], run_name='__main__')\n")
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
                        "prefixlen": int(a.split("/")[1]), "scope": "link" if a.startswith(("169.254.", "fe80:")) else "global"}
                       for a in addrs]}])
moved = state.get("moved", False)
if name == "dpkg-query":
    print("\n".join(f"{p} ii " for p in argv[2:]))
elif name == "useradd":
    uid = os.getuid() if argv[-1] in ("kozane-swtpm", "kozane-xchg") else 4243
    gid = os.getgid() if argv[-1] in ("kozane-swtpm", "kozane-xchg") else 4243
    home = argv[argv.index("--home-dir") + 1] if "--home-dir" in argv else "/nonexistent"
    shell = argv[argv.index("--shell") + 1] if "--shell" in argv else "/usr/sbin/nologin"
    with open(P("/etc/passwd"), "a") as f:
        f.write(f"{argv[-1]}:x:{uid}:{gid}::{home}:{shell}\n")
elif name in ("userdel", "groupdel"):
    # Exit 6, as shadow's: the account does not exist.
    db = P("/etc/passwd" if name == "userdel" else "/etc/group")
    lines = db.read_text().splitlines(keepends=True)
    kept = [line for line in lines if line.split(":")[0] != argv[-1]]
    if kept == lines:
        sys.stderr.write(f"{name}: '{argv[-1]}' does not exist\n")
        sys.exit(6)
    db.write_text("".join(kept))
elif name == "netplan":
    # apply moves the uplink when kozane's file is there, and moves it back
    # when it is gone; generate changes nothing. "stuck": apply moves nothing.
    if argv[:1] == ["apply"] and not conf.get("stuck"):
        state["moved"] = P("/etc/netplan/60-kozane.yaml").exists()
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
        elif prop in ("ActiveState", "InvocationID", "UnitFileState"):
            print(u.get(prop, "inactive" if prop == "ActiveState" else ""))
        elif prop in ("AllowedCPUs", "CPUAffinity", "LimitCORE", "LimitMEMLOCK", "Slice"):
            v = unit_prop(unit, prop)
            print(v if v is not None else {"LimitCORE": "infinity", "LimitMEMLOCK": "8388608"}.get(prop, ""))
    elif argv[0] == "mask":
        units.setdefault(argv[1], {})["LoadState"] = "masked"
    elif argv[0] == "restart":
        for unit in argv[1:]:
            units.setdefault(unit, {})["ActiveState"] = "active"
    elif argv[0] == "stop":
        units.setdefault(argv[1], {}).update(ActiveState="inactive", InvocationID="")
    elif argv[:2] == ["enable", "--now"] and argv[2] == "var-log-kozane.mount":
        state["logfs"] = True
    elif argv[:2] == ["enable", "--now"] and argv[2] == "var-lib-kozane\\x2dexchange.mount":
        state["xchgfs"] = not conf.get("xchg_mount_fails")
    elif argv[:2] == ["enable", "--now"]:
        units.setdefault(argv[2], {}).update(UnitFileState="enabled", ActiveState="active")
    elif argv[0] == "--version":
        print("systemd 255 (255.4-1ubuntu8.6)")
    save()
elif name == "findmnt" and argv[-1].endswith("/var/lib/kozane-exchange"):
    sys.exit(0 if state.get("xchgfs") else 1)
elif name == "sshd":
    sys.exit(conf.get("sshd", 0))
elif name == "findmnt":
    # conf "logfs_unmounted": host-check's view (-J) kept, upgrade's own
    # `findmnt -n --mountpoint` says the capture is not mounted (S4-2).
    if not state.get("logfs") or (conf.get("logfs_unmounted") and "-n" in argv):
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
        # "linklocal": the bridges as NetworkManager left them on gx10.
        ll = {"br-kozane-out": ["fe80::508b:9fff:fe18:8e09/64"], "br-kozane-in": ["169.254.21.206/16"]}
        # "stale": the uplink keeps the old renderer's fe80:: until a flush.
        stale = (["fe80::a378:221d:3c16:fa84/64"] if conf.get("stale") and dev == conf["uplink"]
                 and not state.get("flushed") else [])
        print(addr(dev, ([conf["host_addr"]] if (dev == "br-kozane-out" and moved)
                         or (dev == conf["uplink"] and not moved and not conf.get("bare")) else [])
                   + (ll.get(dev, []) if moved and conf.get("linklocal") else []) + stale))
    elif argv[:2] == ["addr", "flush"]:
        state["flushed"] = not conf.get("sticky")
        save()
    elif argv[:4] == ["-j", "link", "show", "master"]:
        if argv[4] == "br-kozane-in":
            up = state.get("units", {}).get("kozane-backend-netns.service", {}).get("ActiveState") == "active"
            print(json.dumps([{"ifname": "kb-host"}] if up else []))
        else:
            print(json.dumps([{"ifname": conf["uplink"]}] if moved else []))
    elif "route" in argv:
        print("[]")
elif name == "ssh-keygen":
    import base64
    key = pathlib.Path(argv[argv.index("-f") + 1])
    key.write_text("SYNTHETIC ship key\n")
    os.chmod(key, 0o600)
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + secrets.token_bytes(32)
    key.with_name(key.name + ".pub").write_text(f"ssh-ed25519 {base64.b64encode(blob).decode()} {argv[argv.index('-C') + 1]}\n")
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
    if "swtpm" in unit:
        pathlib.Path(argv[-2], "tpm.sock").write_bytes(b"")
    save()
elif name == "kozane-vm":
    if argv == ["--build-info"]:
        print("SEAMS=0\nVM_ARGS_SHA256=" + "ab" * 32)
    elif argv[0] == "pin-firmware":
        rel = pathlib.Path(argv[1])
        import hashlib
        if os.environ.get("HS_PIN_FAIL"):
            sys.stderr.write("kozane-vm: the release does not verify (as told)\n")
            sys.exit(1)
        if not all((P("/etc/kozane/release-keys") / n).is_file()
                   for n in ("ed25519.pub", "ml-dsa-65.pub", "sigsum-submitter.pub")):
            sys.stderr.write("kozane-vm: no release-keys\n")
            sys.exit(1)
        seq = int(next(l for l in (rel / "manifest").read_text().splitlines() if l.startswith("release_seq="))[12:])
        d = {n: hashlib.sha256((rel / n).read_bytes()).hexdigest() for n in ("boot.desc", "u-boot.bin", "published.img")}
        pin = P("/etc/kozane/firmware.pin")
        if pin.exists():
            cur = int(next(l for l in pin.read_text().splitlines() if l.startswith("release_seq="))[12:])
            if seq < cur:
                sys.stderr.write(f"kozane-vm: release_seq {seq} is below the pinned {cur}\n")
                sys.exit(1)
        text = (f"boot_desc_sha256={d['boot.desc']}\nfirmware_sha256={d['u-boot.bin']}\n"
                f"loader_img_sha256={d['published.img']}\nrelease_seq={seq}\n")
        if not pin.exists() or pin.read_text() != text:
            tmp = pin.with_name(".pin.new")
            tmp.write_text(text)
            os.chmod(tmp, 0o600)
            os.rename(tmp, pin)
        print(f"kozane-vm: pinned release_seq={seq}")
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
if "--delete-keys" in argv and os.environ.get("HS_PROVISION_PLANT_DIR"):
    # A directory among the keys: host-setup's wipe raises on it.
    (pathlib.Path(arg("--delete-keys", 2)[0]).parent / "planted").mkdir()
# A secret leaked into an output (S9): swtpm.key's bytes, or a delete
# key's decoded body.
leak = b""
if os.environ.get("HS_PROVISION_LEAK") == "swtpm":
    leak = bytes.fromhex(pathlib.Path(conf["root"], "etc/kozane/swtpm.key").read_text().strip())
elif os.environ.get("HS_PROVISION_LEAK") == "delete" and "--delete-keys" in argv:
    import base64
    leak = base64.b64decode(pathlib.Path(arg("--delete-keys", 2)[1]).read_bytes().split(b"\n")[1])
if step == "clear":
    pathlib.Path(arg("--out")).write_bytes(b"SYNTHETIC srk" + leak)
elif step == "record":
    pathlib.Path(arg("--out")).write_text("body_sha256=00\nfleet_id=cd\nnode=gw1\nreset_at_provision=0\nsrk_name=00\nv0=0\n")
else:
    pathlib.Path(arg("--slot-a")).write_bytes(b"SYNTHETIC slot" + leak)
    print("nv_ctr_name=000b11\nnv_base_name=000b22\nreset_at_provision=0\nprovision: NV state at version 0")
'''

# Run as a script; imported (verify-tag's `import release`, repin's reader)
# it does nothing.
RELEASE_PY = r'''#!/usr/bin/env python3
import json, os, sys
if __name__ == "__main__":
    conf = json.load(open(__CONF__))
    with open(conf["log"], "a") as f:
        f.write("release.py " + " ".join(sys.argv[1:]).replace(conf["root"], "$ROOT").replace(conf["base"], "$BASE")
                + "\n")
    sys.exit(1 if os.environ.get("HS_VERIFY_FAIL")
             or (os.environ.get("HS_VERIFY_ENVELOPE_FAIL") and "--envelope" in sys.argv) else 0)
'''

# The policy tool: `verify --slot F` over a SYNTHETIC slot file
# (`version=`, `prev=`, `body=` lines; `refused` anywhere refuses), printing
# what the real tool prints (M11 plan F69). A `reject` line in --fleet's
# file, or a `reject` file in --keys-pub's directory, refuses too; with
# HS_POLICY_LOG each verify's flags are logged, paths by their basename.
POLICY_TOOL = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
if a == ["--build-info"]:
    print(__SEAMS__)
elif a == ["--genesis-pin"]:
    print(__PIN__)
elif a[:1] == ["verify"] and "--slot" in a:
    if os.environ.get("HS_POLICY_LOG"):
        with open(os.environ["HS_POLICY_LOG"], "a") as f:
            f.write(" ".join(os.path.basename(x) for x in a) + "\n")
    text = open(a[a.index("--slot") + 1]).read()
    if "refused" in text:
        sys.exit("policy: verify: the slot is refused (as told)")
    if "--fleet" in a and "reject" in open(a[a.index("--fleet") + 1]).read().splitlines():
        sys.exit("policy: verify: the fleet's node rejects the slot (as told)")
    if os.path.exists(os.path.join(a[a.index("--keys-pub") + 1], "reject")):
        sys.exit("policy: verify: the slot's signatures do not verify under --keys-pub (as told)")
    f = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    print(f"policy: both signatures verify; version={f['version']} min_release=0 peer_count=1")
    print("policy: the Sigsum proof verifies; log=0 size=1 root=00")
    print(f"policy: prev_sha256={f['prev']} body_sha256={f['body']}")
else:
    sys.exit(2)
'''
POLICY = POLICY_TOOL.replace("__SEAMS__", repr("SEAMS=0")).replace("__PIN__", repr(PIN))
POLICY_SEAMS = POLICY_TOOL.replace("__SEAMS__", repr("SEAMS=1")).replace("__PIN__", repr("00" * 32))
RELEASE_TOOL = "#!/bin/sh\n[ \"$1\" = --build-info ] && echo __SEAMS__\n"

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
                     "mount", "umount", "swtpm_setup", "systemd-run", "docker", "apparmor_parser", "ssh-keygen",
                     "userdel", "groupdel", "sshd"):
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
                    "tools/handoff.py", "crates/limits/src/lib.rs", "tools/capture-ship", "tools/xfer.py", "tools/exchange",
                    "crates/layout/src/lib.rs", "tools/verify-tag", "tools/oplock.py"):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, t / rel)
        # Stand-ins for the other sources host-setup checks (S6), as a
        # fresh clone has them.
        for rel in ("third_party/README", "host/Cargo.toml", "client/Cargo.toml", "Makefile", "Cargo.toml", "Cargo.lock",
                    "rust-toolchain.toml", ".cargo/config.toml"):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_text(f"SYNTHETIC {rel}\n")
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
        # What a later build reuses from the target tree (round 2 N4).
        (policy.parent / "deps").mkdir()
        (policy.parent / "deps/libpolicy-SYNTHETIC.rlib").write_text("SYNTHETIC\n")
        # The shipped release tool, and `make host-seams`' three seams
        # builds (M11 plan F97), each a stand-in reporting its build.
        for rel, text in (("build/release/target/release/release", RELEASE_TOOL.replace("__SEAMS__", "SEAMS=0")),
                          ("build/host-seams/target/release/kozane-vm", GF.launcher().decode()),
                          ("build/host-seams/target/release/release", RELEASE_TOOL.replace("__SEAMS__", "SEAMS=1")),
                          ("build/host-seams/target/release/policy", POLICY_SEAMS)):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_text(text)
            (t / rel).chmod(0o755)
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
        for d in ("/etc", "/etc/netplan", "/etc/apparmor.d", "/etc/apparmor.d/local", "/proc", "/sys", "/dev", "/usr", "/usr/bin", "/usr/local", "/opt", "/var",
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
                            ("/etc/netplan/50-cloud-init.yaml", "network:\n  version: 2\n  wifis: {}\n"),
                            (H.SWTPM_APPARMOR_PROFILE, "profile swtpm /usr/bin/swtpm {\n  #include <local/usr.bin.swtpm>\n}\n"),
                            (H.SWTPM_APPARMOR_LOCAL, "")):
            THC.World.file(w, fixed, text)
        shutil.copyfile(self.bin / "fakehost", self.root / "usr/bin/swtpm")
        (self.root / "usr/bin/swtpm").chmod(0o755)

    def make_nodedir(self):
        """NODEDIR, and the handed-on inputs where rehearse-deploy keeps
        them (h/v0: log-bundle's out; h/sigs-1: record-sign's; h/record-keys:
        record-keys')."""
        self.nodedir.mkdir()
        h = self.base / "h"
        self.bundle, self.sigs, self.record_keys = h / "v0", h / "sigs-1", h / "record-keys/record-keys"
        (self.bundle / "ledger").mkdir(parents=True)
        (self.bundle / "ledger/v0").write_text("SYNTHETIC ledger\n")
        (self.bundle / "keys-pub").mkdir()
        (self.bundle / "keys-pub/ed25519.pub").write_text("SYNTHETIC\n")
        self.sigs.mkdir()
        for name in ("gw1.record.sig1", "gw1.record.sig2"):
            (self.sigs / name).write_text(f"SYNTHETIC {name}\n")
        self.record_keys.parent.mkdir()
        self.record_keys.write_text(f"{'cd' * 16} {'ab' * 32}\n")
        for name in ("delete-1.pub.pem", "delete-2.pub.pem"):
            (self.record_keys.parent / name).write_text(f"SYNTHETIC {name}\n")

    def inputs(self, step: str) -> list:
        """provision's input flags for `step`."""
        if step == "clear":
            return []
        out = ["--bundle", self.bundle]
        if step == "nv":
            out += ["--record-sigs", self.sigs, "--record-keys", self.record_keys,
                    "--record-keys-sha256", hashlib.sha256(self.record_keys.read_bytes()).hexdigest()]
        return out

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
        # The key host's `sha256sum` of release-pub, carried apart (S5).
        self.pub_sums = self.base / "release-pub.sha256"
        self.pub_sums.write_text("".join(f"{hashlib.sha256((pub / n).read_bytes()).hexdigest()}  {n}\n"
                                         for n in H.RELEASE_KEY_FILES))
        self.package.mkdir()
        for name in H.ENVELOPES:
            (self.package / name).write_text(f"SYNTHETIC {name}\n")

    def env(self, **extra) -> dict:
        return {**{k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "HS_"))},
                "PATH": f"{self.bin}:{os.environ['PATH']}", **extra}

    def setup(self, *args, stdin: bytes = None, commit: str = None, timeout: float = None, tree: pathlib.Path = None,
              wrap: str = None, **env) -> tuple:
        """host-setup's exit and output; past `timeout`, 124 and a note (a
        read that blocks is a finding, not a hung suite). `tree`: run from
        another checkout; `wrap`: python source that runs the tool itself."""
        try:
            r = subprocess.run([sys.executable, "-B", *(["-c", wrap] if wrap else []),
                                str((tree or self.tree) / "tools/host-setup"), *map(str, args),
                                "--expect-commit", commit or self.commit, "--root", str(self.root),
                                "--trusted-uid", str(os.getuid())], input=stdin, capture_output=True,
                               env=self.env(**env), timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, f"host-setup did not finish within {timeout} s"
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
        return self.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", self.gateway_toml,
                          "--outside-host-address", HOST_ADDR)

    def provision(self, step: str, *extra, stdin: bytes = None, inputs: list = None, **env) -> tuple:
        node = () if step == "clear" else ("--node", "gw1")
        return self.setup("provision", step, self.nodedir, "--expect-pin", self.pin_file, *node,
                          *(self.inputs(step) if inputs is None else inputs), *extra, stdin=stdin, **env)

    def install_release(self, *extra, sums: bool = True, **env) -> tuple:
        return self.setup("install-release", self.handoff, "--package", self.package,
                          *(["--expect-release-pub-sha256", self.pub_sums] if sums else []), *extra, **env)

    def as_root(self, tool: str, *args) -> tuple:
        """`tool` under the seam with geteuid() answering 0 (S10)."""
        r = subprocess.run([sys.executable, "-B", "-c", AS_ROOT, str(self.tree / "tools" / tool), *map(str, args),
                            "--root", str(self.root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True, env=self.env())
        return r.returncode, r.stdout + r.stderr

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


_RD = []


def rehearse_deploy():
    """tools/rehearse-deploy as a module: its Manifest and unit names are
    what teardown-rehearsal and host-check clean receive (T8)."""
    if not _RD:
        loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(ROOT / "tools/rehearse-deploy"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        _RD.append(module)
    return _RD[0]


_HS = []


def host_setup():
    """tools/host-setup as a module, as rehearse-deploy loads it."""
    if not _HS:
        loader = importlib.machinery.SourceFileLoader("host_setup", str(ROOT / "tools/host-setup"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        _HS.append(module)
    return _HS[0]


def rehearsal_manifest(w: World, path: pathlib.Path, prefix: str = "/srv/kozane-rehearsal") -> pathlib.Path:
    """The manifest a gx10 rehearsal leaves: the prefix, its build in the
    tree (rehearse-deploy's REHEARSAL_BUILD there) and both transient units."""
    rd = rehearse_deploy()
    m = rd.Manifest.create(path, prefix)
    m.add("path", str(w.tree / "build/rehearsal"))
    m.add("unit", rd.SWTPM_UNIT)
    m.add("unit", rd.VM_UNIT)
    return path


def populated(base: pathlib.Path, name: str) -> tuple:
    w = fresh(base, name)
    steps = full(w)
    return w, steps


# ---------------------------------------------------------------- cases


def case_empty_root(base) -> list:
    w = fresh(base, "empty")
    steps = sequence = full(w)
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
    copied = [c for c in w.calls() if c.startswith("provision ") and "$BASE/" in c]
    out.append(("run: provision reads copies, never NODEDIR or the handed-on inputs in place", not copied and any(
        c.startswith("provision record") for c in w.calls()), "\n".join(copied)))
    steps = [c for c in w.calls() if c.startswith(("provision record", "provision nv"))]
    out.append(("run: record and nv hand tools/provision the expected pin", len(steps) == 2 and all(
        "--expect-pin" in c for c in steps), "\n".join(steps)))
    rc, text = w.check("start", "--release", w.handoff / "release", "--expect-release-keys-sha256", w.pub_sums)
    out.append(("run: install-release ends with host-check start all ok", rc == 0 and "FAIL" not in text, text))
    printed = "\n".join(o for n, _, o in sequence if n == "install-release")
    want = [f"host-setup: release-pub {n} sha256 {hashlib.sha256((w.handoff / 'release-pub' / n).read_bytes()).hexdigest()}"
            for n in H.RELEASE_KEY_FILES]
    out.append(("run: install-release prints each installed release-pub sha256 (S5)",
                all(line in printed.splitlines() for line in want), printed))
    netplan = w.p(H.NETPLAN).read_text() if w.p(H.NETPLAN).exists() else ""
    out.append(("run: the uplink's address moved onto br-kozane-out and was recorded",
                f'addresses: ["{HOST_ADDR}"]' in netplan and "netplan generate" in w.calls() and "netplan apply" in w.calls()
                and w.p(H.HOST_CONF).read_text() == f"cpuset={CPUSET}\noutside_host_address={HOST_ADDR}\nuplink={UPLINK}\n",
                netplan))
    out.append(("run: the uplink and both bridges rendered by networkd, which is enabled",
                netplan.count("      renderer: networkd\n") == 3
                and "systemctl enable systemd-networkd.service" in w.calls(), netplan))
    out.append(("run: kozane's rules in swtpm's AppArmor site include, the profile reloaded",
                w.p(H.SWTPM_APPARMOR_LOCAL).read_text() == H.SWTPM_APPARMOR_TEXT
                and f"apparmor_parser -r {H.SWTPM_APPARMOR_PROFILE}" in w.calls(),
                "\n".join(w.calls())))
    backend = w.p("/etc/systemd/system/kozane-backend.service").read_text()
    netns = w.p("/etc/systemd/system/kozane-backend-netns.service").read_text()
    out.append(("run: the backend: netns on br-kozane-in alone, values from gateway.toml, confined server",
                all(x in backend for x in ("DynamicUser=yes", "ProtectSystem=strict", "NoNewPrivileges=yes",
                                           "InaccessiblePaths=-/etc/kozane -/var/lib/kozane", "10.99.0.2 8080"))
                and "master br-kozane-in" in netns and "br-kozane-out" not in netns
                and "address 02:00:00:00:99:02" in netns and "10.99.0.2/24" in netns and "default via 10.99.0.1" in netns,
                backend + netns))
    dev = "sys-subsystem-net-devices-br\\x2dkozane\\x2din.device"
    out.append(("run: the backend's netns follows the inside bridge's device, the server follows the netns",
                f"BindsTo={dev}\n" in netns and f"WantedBy=multi-user.target {dev}\n" in netns
                and "ExecStartPre=-/usr/sbin/ip link del kb-host\n" in netns
                and "BindsTo=kozane-backend-netns.service\n" in backend
                and "WantedBy=multi-user.target kozane-backend-netns.service\n" in backend, netns + backend))
    return out


def case_dry_run(base) -> list:
    w, steps = populated(base, "dry")
    out = []
    if any(rc for _, rc, _ in steps):
        return [("dry-run: the populated root", False, "\n".join(o for _, _, o in steps))]
    manifest = rehearsal_manifest(w, w.base / "rehearsal.manifest")
    (w.root / "srv/kozane-rehearsal").mkdir(parents=True)
    before = snapshot(w.root, w.tree)
    w.log.unlink()
    runs = [w.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", w.gateway_toml,
                    "--outside-host-address", HOST_ADDR, "--dry-run"),
            w.setup("install-node", "--prefix", "/srv/kozane-r2", "--dry-run"),
            w.setup("provision", "clear", w.nodedir, "--expect-pin", w.pin_file, "--dry-run"),
            w.install_release("--dry-run"),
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
        "dry-run: would run the release's kozane-vm pin-firmware", "dry-run: would remove /srv/kozane-rehearsal",
        "dry-run: would run: systemctl stop kozane-rehearsal-vm.service")), text))
    # An empty root: the QEMU build and every system change listed, none run.
    e = fresh(base, "dry-empty")
    snap = snapshot(e.root)
    rc, text = e.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET,
                       "--gateway-toml", e.gateway_toml, "--outside-host-address", HOST_ADDR, "--dry-run")
    out.append(("dry-run: on an empty root it lists the QEMU build and the changes, and runs none",
                rc == 0 and changing(e.calls()) == [] and snapshot(e.root) == snap
                and "dry-run: would build QEMU 9.0.0 (https://download.qemu.org/qemu-9.0.0.tar.xz" in text
                and "dry-run: would run: useradd" in text and "dry-run: would run: netplan apply" in text
                and "dry-run: would run: swapoff -a" in text and "dry-run: would write /etc/netplan/60-kozane.yaml" in text,
                text + "\n".join(changing(e.calls()))))
    return out


def case_netplan(base) -> list:
    """`netplan try` cannot revert bridge parameters, so install-system
    applies and reads back; a failure leaves neither kozane's netplan file
    nor host.conf, applies the rest again and puts the address back."""
    out = []
    for name, setting, needle in (("apply leaves the uplink where it was", ("stuck", True),
                                   "after netplan apply br-kozane-out holds []"),
                                  ("netplan fails", ("fail", {"netplan": 1}), "netplan generate")):
        w = fresh(base, f"netplan-{setting[0]}")
        w.settings[setting[0]] = setting[1]
        w.save()
        rc, text = w.system()
        applies = [c for c in w.calls() if c.startswith("netplan apply")]
        ok = (rc == 1 and needle in text and not w.p(H.NETPLAN).exists() and not w.p(H.HOST_CONF).exists()
              and (len(applies) == 2 if setting[0] == "stuck" else True)
              and f"ip addr replace {HOST_ADDR} dev {UPLINK}" in w.calls())
        out.append((f"install-system deny: {name}; kozane's netplan file removed, no host.conf, "
                    "the address put back on the uplink", ok, text + "\n".join(w.calls())))
    # The address is the operator's: a bare uplink (an earlier failed run)
    # takes it, an uplink holding another refuses before anything changes.
    w = fresh(base, "netplan-bare")
    w.settings["bare"] = True
    w.save()
    rc, text = w.system()
    out.append(("install-system allow: a bare uplink; --outside-host-address moves onto the bridge and is recorded",
                rc == 0 and f'addresses: ["{HOST_ADDR}"]' in w.p(H.NETPLAN).read_text()
                and f"outside_host_address={HOST_ADDR}" in w.p(H.HOST_CONF).read_text(), text))
    w = fresh(base, "netplan-linklocal")
    w.settings["linklocal"] = True
    w.save()
    rc, text = w.system()
    out.append(("install-system deny: a bridge keeps a link-local address; the address put back on the uplink",
                rc == 1 and f"br-kozane-in and {UPLINK} ['169.254.21.206/16']" in text and not w.p(H.HOST_CONF).exists()
                and f"ip addr replace {HOST_ADDR} dev {UPLINK}" in w.calls(), text))
    w = fresh(base, "netplan-stale")
    w.settings["stale"] = True
    w.save()
    rc, text = w.system()
    out.append(("install-system allow: the old renderer's fe80:: on the uplink is flushed",
                rc == 0 and f"ip addr flush dev {UPLINK} scope link" in w.calls(), text))
    w = fresh(base, "netplan-sticky")
    w.settings.update(stale=True, sticky=True)
    w.save()
    rc, text = w.system()
    out.append(("install-system deny: the uplink keeps a link-local address after the flush",
                rc == 1 and f"{UPLINK} ['fe80::a378:221d:3c16:fa84/64']" in text and not w.p(H.HOST_CONF).exists(), text))
    w = fresh(base, "apparmor-other")
    w.p(H.SWTPM_APPARMOR_LOCAL).write_text("/srv/libvirt/** rw,\n")
    rc, text = w.system()
    out.append(("install-system deny: swtpm's AppArmor site include holds other rules; left as it was",
                rc == 1 and "holds other rules" in text
                and w.p(H.SWTPM_APPARMOR_LOCAL).read_text() == "/srv/libvirt/** rw,\n"
                and not any(c.startswith("apparmor_parser") for c in w.calls()), text))
    w = fresh(base, "netplan-other")
    rc, text = w.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", w.gateway_toml,
                       "--outside-host-address", "192.0.2.99/24")
    out.append(("install-system deny: the uplink holds another address than --outside-host-address",
                rc == 1 and f"holds ['{HOST_ADDR}'], --outside-host-address says ['192.0.2.99/24']" in text
                and not w.p(H.NETPLAN).exists() and not any(c.startswith("netplan") for c in w.calls()), text))
    w = fresh(base, "netplan-none")
    rc, text = w.setup("install-system", "--uplink", UPLINK, "--cpuset", CPUSET, "--gateway-toml", w.gateway_toml,
                       "--outside-host-address", "none")
    out.append(("install-system deny: the uplink holds an address, --outside-host-address none",
                rc == 1 and "--outside-host-address says none" in text and not w.p(H.NETPLAN).exists(), text))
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
    # gx10's unit, from before kozane.slice: a re-run converges it.
    unit = w.p(f"{H.UNIT_DIR}/{H.UNIT}")
    unit.write_text(unit.read_text().replace(f"Slice={H.VM_SLICE}\n", ""))
    rc, text = w.system()
    out.append(("re-run: install-system puts an older unit into kozane.slice, which holds only the VM's cores",
                rc == 0 and f"Slice={H.VM_SLICE}\nCPUAffinity={CPUSET}\n" in unit.read_text()
                and w.p(f"{H.UNIT_DIR}/{H.VM_SLICE}").read_text().endswith(f"[Slice]\nAllowedCPUs={CPUSET}\n"),
                text + unit.read_text()))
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
                             ("a built binary writable", w.tree / "build/policy/target/release/policy", 0o777),
                             ("a seams build writable (M11 T118)", w.tree / "build/host-seams/target/release/kozane-vm",
                              0o777),
                             ("a crate source group-writable (S6)", w.tree / "crates/limits/src/lib.rs", 0o664),
                             ("Cargo.lock group-writable (S6)", w.tree / "Cargo.lock", 0o664),
                             (".cargo/config.toml group-writable (round 2 N4)", w.tree / ".cargo/config.toml", 0o664),
                             ("a cargo dep in a target tree group-writable (round 2 N4)",
                              w.tree / "build/policy/target/release/deps/libpolicy-SYNTHETIC.rlib", 0o664)):
        old = path.stat().st_mode & 0o7777
        path.chmod(mode)
        rc, text = w.setup(*args)
        path.chmod(old)
        out.append((f"guard deny: {name}", rc == 1 and "a non-root user can write" in text and str(path) in text, text))
    rc, text = w.as_root("host-setup", *args, "--expect-commit", w.commit)
    out.append(("guard deny: the test seam as root (S10)", rc == 1 and "test seam; refused as root" in text, text))
    # S7: the pin file's name rides in the container's environment.
    w.log.unlink(missing_ok=True)
    rc, text = w.setup("build", "--pin-file", w.pin_file, "--dry-run")
    out.append(("guard allow: build passes the pin file through the environment, not a command line (S7)",
                rc == 0 and f"--env GENESIS_PIN_FILE=/pin/{w.pin_file.name} kozane-dev:latest make -s -C /work "
                "policy-tool release-tool mksecrets-tool" in text and "sh -c" not in text, text))
    out.append(("guard allow: build runs as root on the image's toolchain and fetches none",
                rc == 0 and "--user 0:0 --network host --env RUSTUP_HOME=/home/dev/.rustup --env CARGO_HOME=/home/dev/.cargo "
                "--env RUSTUP_AUTO_INSTALL=0 " in text, text))
    odd = w.base / "roster$(id).sha256"
    odd.write_text(PIN + "\n")
    rc, text = w.setup("build", "--pin-file", odd, "--dry-run")
    out.append(("guard deny: build with a pin file named outside [A-Za-z0-9._-] (S7)",
                rc == 1 and "the file's name must be" in text and "docker" not in text, text))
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
    stamp = w.tree / "build/host-setup/commit"
    for name, text, confirm, needle in (
            ("confirm mismatch", "prefix /srv/kozane-rehearsal\n", "/srv/other", "--confirm says /srv/other"),
            ("prefix /", "prefix /\n", "/", "touches the production path /"),
            ("a production prefix", "prefix /etc/kozane\n", "/etc/kozane", "touches the production path /etc/kozane"),
            ("a production path listed", "prefix /srv/kozane-rehearsal\npath /var/lib/kozane/node/slot-a.bin\n",
             "/srv/kozane-rehearsal", "touches the production path /var/lib/kozane"),
            # R2-N1: rehearse-deploy's prefix rule, as client-setup applies it.
            ("a prefix no rehearsal makes", "prefix /home/alice\n", "/home/alice",
             "its last component must start with kozane-rehearsal")):
        m.write_text(text)
        m.chmod(0o644)
        (w.root / "srv/kozane-rehearsal").mkdir(parents=True, exist_ok=True)
        rc, got = w.setup("teardown-rehearsal", m, "--confirm", confirm)
        out.append((f"teardown deny: {name}", rc == 1 and needle in got and (w.root / "srv/kozane-rehearsal").exists()
                    and stamp.exists(), got))

    # S1, T8: rehearse-deploy's own manifest (its Manifest class, its unit
    # names: transient units, no unit file) tears down; host-check clean ok.
    prefix = w.root / "srv/kozane-rehearsal"
    (prefix / "run/kozane-swtpm").mkdir(parents=True, exist_ok=True)
    (prefix / "var/lib/kozane/swtpm").mkdir(parents=True)
    (prefix / "var/lib/kozane/swtpm" / H.PERMALL).write_bytes(b"SYNTHETIC state")
    (w.tree / "build/rehearsal/policy-seams").mkdir(parents=True)
    (w.tree / "build/rehearsal/policy-seams/policy").write_text("SYNTHETIC\n")
    m = rehearsal_manifest(w, w.base / "m-ok")
    w.log.unlink(missing_ok=True)
    rc, got = w.setup("teardown-rehearsal", m, "--confirm", "/srv/kozane-rehearsal")
    rc2, check = w.check("clean", "--manifest", m)
    rd = rehearse_deploy()
    out.append(("teardown allow: rehearse-deploy's manifest: the prefix and build/rehearsal gone, both units "
                "stopped; host-check clean ok",
                rc == 0 and not prefix.exists() and not (w.tree / "build/rehearsal").exists()
                and f"systemctl stop {rd.SWTPM_UNIT}" in w.calls() and f"systemctl stop {rd.VM_UNIT}" in w.calls()
                and rc2 == 0 and "FAIL" not in check, got + check))
    rc3, prod = w.setup("provision", "clear", w.nodedir, "--expect-pin", w.pin_file)
    out.append(("teardown allow RD-1: build/host-setup/commit removed, so production refuses until `host-setup build`",
                rc == 0 and not stamp.exists() and rc3 == 1 and f"{stamp} is missing; run `host-setup build`" in prod,
                got + prod))
    stamp.write_text(w.commit + "\n")

    # Each deny: nothing stopped or removed; what the item names is intact.
    def staged(name: str, *, add=(), raw: str = "") -> pathlib.Path:
        (prefix / "etc").mkdir(parents=True, exist_ok=True)
        mf = rehearsal_manifest(w, w.base / f"m-{name}")
        for kind, value in add:
            rd.Manifest(mf).add(kind, value)
        if raw:
            with open(mf, "a") as f:
                f.write(raw)
        w.log.unlink(missing_ok=True)
        return mf

    def refused(mf, needle: str, *keep: pathlib.Path) -> tuple:
        rc, got = w.setup("teardown-rehearsal", mf, "--confirm", "/srv/kozane-rehearsal")
        ok = (rc == 1 and needle in got and prefix.exists() and all(k.exists() for k in (*keep, stamp))
              and not any(c.startswith("systemctl stop") for c in w.calls()))
        return ok, got

    for path, keep in (("/var/lib/kozane-node", "/var/lib/kozane-node/state"), ("/root/.ssh", "/root/.ssh/authorized_keys")):
        w.p(keep).parent.mkdir(parents=True, exist_ok=True)
        w.p(keep).write_text("SYNTHETIC\n")
        ok, got = refused(staged(path.strip("/").replace("/", "-"), add=[("path", path)]),
                          f"names {path}, outside the prefix", w.p(keep))
        out.append((f"teardown deny: a path outside the prefix ({path})", ok, got))
    for unit in ("kozane-vm.service", "ssh.service"):
        ok, got = refused(staged(unit, raw=f"unit {unit}\n"), f"names the unit {unit}, not a kozane-rehearsal-")
        out.append((f"teardown deny: a unit that is not the rehearsal's ({unit})", ok, got))
    # Root's file under the seam is "another user's": the trusted uid is
    # the test's.
    ok, got = refused(pathlib.Path("/etc/passwd"), "is owned by uid 0, not root's")
    out.append(("teardown deny: a manifest another user owns", ok, got))
    mf = staged("mode")
    mf.chmod(0o664)
    ok, got = refused(mf, "has mode 0664")
    out.append(("teardown deny: a group-writable manifest", ok, got))
    link = w.base / "m-link"
    link.symlink_to(staged("target"))
    ok, got = refused(link, "Too many levels of symbolic links")
    out.append(("teardown deny: a manifest that is a link", ok, got))
    victim = w.base / "victim"
    (victim / "lib").mkdir(parents=True)
    (victim / "lib/keep").write_text("SYNTHETIC\n")
    mf = staged("walk", add=[("path", "/srv/kozane-rehearsal/var/lib")])
    (prefix / "var").symlink_to(victim)
    rc, got = w.setup("teardown-rehearsal", mf, "--confirm", "/srv/kozane-rehearsal")
    out.append(("teardown deny: a link on the way to an item is never followed",
                rc == 1 and "is a link or not a directory" in got and (victim / "lib/keep").exists(), got))
    return out


LOOPBACK_UNIT = "kozane-rehearsal-capture-ship.service"
LOOPBACK_USERS = ("kozane-rehearsal-hop", "kozane-rehearsal-inbox")
LOOPBACK_GROUP = "kozane-rehearsal-inbox"


def case_teardown_loopback(base) -> list:
    """M11 plan C8: what the loopback adds to a manifest: a unit's file in
    the runtime directory, and its accounts."""
    out = []
    unit_file = f"{H.RUNTIME_UNIT_DIR}/{LOOPBACK_UNIT}"

    def world(name: str, *, accounts=LOOPBACK_USERS, raw: str = "") -> tuple:
        """A rehearsal with the loopback's unit file and accounts beside
        another unit's file and the host's own accounts."""
        w = fresh(base, name)
        (w.root / "srv/kozane-rehearsal/etc").mkdir(parents=True)
        GF.put(w.root, unit_file, b"SYNTHETIC unit\n")
        GF.put(w.root, f"{H.RUNTIME_UNIT_DIR}/ssh.service", b"SYNTHETIC unit\n")
        with open(w.p("/etc/passwd"), "a") as f:
            f.write("".join(f"{u}:x:{4300 + i}:{4300 + i}::/nonexistent:/usr/sbin/nologin\n"
                            for i, u in enumerate(accounts)))
        with open(w.p("/etc/group"), "a") as f:
            f.write(f"{LOOPBACK_GROUP}:x:4301:\n")
        m = rehearsal_manifest(w, w.base / "m")
        with open(m, "a") as f:
            f.write(raw or f"unit {LOOPBACK_UNIT}\n" + "".join(f"user {u}\n" for u in LOOPBACK_USERS)
                    + f"group {LOOPBACK_GROUP}\n")
        return w, m

    def names(w: World, db: str) -> list:
        return [line.split(":")[0] for line in w.p(db).read_text().splitlines()]

    def teardown(w: World, m, *extra) -> tuple:
        return w.setup("teardown-rehearsal", m, "--confirm", "/srv/kozane-rehearsal", *extra)

    w, m = world("td-loopback")
    # C15's runtime drop-in for a manifest unit, and one for another unit.
    GF.put(w.root, f"{unit_file}.d/c15.conf", b"SYNTHETIC drop-in\n")
    GF.put(w.root, f"{H.RUNTIME_UNIT_DIR}/ssh.service.d/c15.conf", b"SYNTHETIC drop-in\n")
    rc, got = teardown(w, m)
    calls = w.calls()
    out.append(("teardown allow: a manifest unit's file in the runtime directory is removed, another unit's kept",
                rc == 0 and not w.p(unit_file).exists() and w.p(f"{H.RUNTIME_UNIT_DIR}/ssh.service").exists()
                and not (w.root / "srv/kozane-rehearsal").exists(), got))
    out.append(("teardown allow: a manifest unit's runtime drop-in directory is removed, another unit's kept",
                rc == 0 and not os.path.lexists(w.p(f"{unit_file}.d"))
                and w.p(f"{H.RUNTIME_UNIT_DIR}/ssh.service.d/c15.conf").exists(), got))
    deleted = [c for c in calls if c.startswith(("userdel", "groupdel"))]
    out.append(("teardown allow: the manifest's users, then its groups, are deleted once the units stopped; no other "
                "account",
                rc == 0 and deleted == [*(f"userdel {u}" for u in LOOPBACK_USERS), f"groupdel {LOOPBACK_GROUP}"]
                and max(i for i, c in enumerate(calls) if c.startswith("systemctl stop")) < calls.index(deleted[0])
                and names(w, "/etc/passwd") == ["root"] and names(w, "/etc/group") == ["root", "kvm"],
                got + "\n".join(calls)))

    w, m = world("td-absent", accounts=LOOPBACK_USERS[:1])
    rc, got = teardown(w, m)
    out.append(("teardown allow: an account that is already gone is fine",
                rc == 0 and f"userdel {LOOPBACK_USERS[1]}" in w.calls() and names(w, "/etc/passwd") == ["root"]
                and not (w.root / "srv/kozane-rehearsal").exists(), got))

    w, m = world("td-busy")
    w.settings["fail"] = {"userdel": 8}
    w.save()
    rc, got = teardown(w, m)
    out.append(("teardown deny: a userdel failing for another reason (exit 8) stops the teardown, the prefix kept",
                rc == 1 and "userdel kozane-rehearsal-hop exited 8" in got
                and (w.root / "srv/kozane-rehearsal").exists(), got))

    for line in ("user root", "user kozane-qemu", "group kvm", "user kozane-rehearsal-hop extra"):
        w, m = world("td-" + line.replace(" ", "-"), raw=f"unit {LOOPBACK_UNIT}\n{line}\n")
        before = (names(w, "/etc/passwd"), names(w, "/etc/group"))
        rc, got = teardown(w, m)
        out.append((f"teardown deny: `{line}` in the manifest is no rehearsal account: nothing stopped, removed or "
                    "deleted",
                    rc == 1 and "nor a rehearsal `user|group <name>`" in got and w.calls() == []
                    and w.p(unit_file).exists() and (w.root / "srv/kozane-rehearsal").exists()
                    and (names(w, "/etc/passwd"), names(w, "/etc/group")) == before, got))

    w, m = world("td-other-unit", raw="unit ssh.service\n")
    rc, got = teardown(w, m)
    out.append(("teardown deny: a unit that is not the rehearsal's keeps its file in the runtime directory",
                rc == 1 and "names the unit ssh.service" in got and w.p(f"{H.RUNTIME_UNIT_DIR}/ssh.service").exists()
                and w.calls() == [], got))

    w, m = world("td-dry")
    snap = snapshot(w.root)
    rc, got = teardown(w, m, "--dry-run")
    out.append(("teardown: --dry-run names the unit file and each account, removes and deletes nothing",
                rc == 0 and f"dry-run: would remove {unit_file}" in got
                and all(f"dry-run: would run: userdel {u}" in got for u in LOOPBACK_USERS)
                and f"dry-run: would run: groupdel {LOOPBACK_GROUP}" in got and snapshot(w.root) == snap
                and changing(w.calls()) == [], got + "\n".join(w.calls())))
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
    # Round 2 N3: kozane-vm's swtpm holds the same state; every step refuses
    # beside it and starts nothing.
    for state in ("active", "activating"):
        st = json.loads((w.base / "state.json").read_text())
        st.setdefault("units", {})[H.UNIT] = {"ActiveState": state, "InvocationID": "d" * 32}
        (w.base / "state.json").write_text(json.dumps(st))
        for step in ("clear", "record", "nv"):
            w.log.unlink(missing_ok=True)
            rc, text = w.provision(step)
            out.append((f"provision deny: {step} while {H.UNIT} is {state}", rc == 1
                        and f"{H.UNIT} is active; provisioning shares its TPM state" in text
                        and not any(c.startswith(("systemd-run", "systemctl stop")) for c in w.calls()), text))
    st = json.loads((w.base / "state.json").read_text())
    st["units"][H.UNIT]["ActiveState"] = "inactive"
    (w.base / "state.json").write_text(json.dumps(st))
    rc, text = w.provision("clear")
    out.append(("provision allow: clear with kozane-vm.service inactive", rc == 0, text))
    w.provision("record", HS_PROVISION_FAIL="record")  # stops the swtpm again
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
    link = w.bundle / "keys-pub-link"
    (w.bundle / "keys-pub").rename(link)
    os.symlink(link, w.bundle / "keys-pub")
    rc, text = w.provision("clear")
    rc2, text2 = w.provision("record")
    os.unlink(w.bundle / "keys-pub")
    link.rename(w.bundle / "keys-pub")
    out.append(("provision: a link among the inputs is refused, never followed",
                rc == 0 and rc2 == 1 and "keys-pub: Too many levels of symbolic links" in text2 and clean(), text + text2))
    (w.nodedir / "planted").write_text("SYNTHETIC\n")
    rc, text = w.provision("clear", "--record-keys", w.nodedir / "planted", "--record-keys-sha256", "0" * 64)
    out.append(("provision: --record-keys inside NODEDIR is refused", rc == 1 and "inside the node directory" in text, text))

    # F2: each input from its own flag; NODEDIR's top level is never read.
    for name in ("ledger", "keys-pub"):
        shutil.copytree(w.bundle / name, w.nodedir / name)
    for name in ("gw1.record.sig1", "gw1.record.sig2"):
        shutil.copyfile(w.sigs / name, w.nodedir / name)
    for step, inputs, needle in (
            ("record", [], "provision record needs --bundle"),
            ("nv", ["--bundle", w.bundle, "--record-keys", w.record_keys, "--record-keys-sha256", "0" * 64],
             "provision nv needs --record-sigs"),
            ("nv", ["--bundle", w.bundle, "--record-sigs", w.sigs], "provision nv needs --record-keys")):
        w.log.unlink(missing_ok=True)
        rc, text = w.provision(step, inputs=inputs)
        out.append((f"provision deny F2: {step} with inputs in NODEDIR but {needle.split()[-1]} not given",
                    rc == 1 and needle in text and not any(c.startswith("provision ") for c in w.calls()), text))
    w.provision("clear")
    w.provision("record")
    gone = w.record_keys.parent / "delete-2.pub.pem"
    gone.rename(w.base / "delete-2.pub.pem")
    rc, text = w.provision("nv")
    (w.base / "delete-2.pub.pem").rename(gone)
    out.append(("provision deny F2: nv with delete-2.pub.pem missing beside --record-keys names the file",
                rc == 1 and f"{gone}: No such file" in text and "Traceback" not in text and clean(), text))

    # S9: an output carrying swtpm.key's bytes is never published.
    rc, text = w.provision("clear", HS_PROVISION_LEAK="swtpm")
    out.append(("provision deny S9: an output holding swtpm.key's bytes is not published",
                rc == 1 and "srk.pub is not published" in text and "holds a secret's bytes" in text
                and not w.p(f"{H.PROVISIONED}/srk.pub").exists() and clean(), text))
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
        rc, text = w.provision("nv", "--delete-keys-stdin", stdin=DELETE_KEYS, **env)
        st = w.state()
        um = [u for u in st.get("umounts", []) if u[0].endswith("/run/kozane-delete-keys")]
        ok = (rc == (1 if fail else 0) and "provision saw delete keys [2, 2]" in w.calls()
              and um and um[-1][1] == [] and not w.p("/run/kozane-delete-keys").exists()
              and "mount -t tmpfs -o noswap,mode=0700,size=1m tmpfs $ROOT/run/kozane-delete-keys" in w.calls()
              and any(c.startswith("unshare -m --propagation private --") for c in w.calls()))
        out.append((f"D8: the delete keys are wiped before their tmpfs is unmounted, {name}", ok,
                    text + json.dumps(um)))
    # S8: a wipe that raises still unmounts the tmpfs.
    w.provision("clear")
    w.provision("record")
    n = len(w.state().get("umounts", []))
    rc, text = w.provision("nv", "--delete-keys-stdin", stdin=DELETE_KEYS, HS_PROVISION_PLANT_DIR="1")
    um = [u for u in w.state().get("umounts", [])[n:] if u[0].endswith("/run/kozane-delete-keys")]
    out.append(("D8: a wipe that raises still unmounts the delete keys' tmpfs (S8)",
                rc == 1 and "IsADirectoryError" in text and len(um) == 1 and not w.p("/run/kozane-delete-keys").exists(),
                text + json.dumps(um)))
    # S9: an output carrying a delete key's bytes is never published.
    w.provision("clear")
    w.provision("record")
    rc, text = w.provision("nv", "--delete-keys-stdin", stdin=DELETE_KEYS, HS_PROVISION_LEAK="delete")
    out.append(("D8 deny S9: an output holding a delete key's bytes is not published",
                rc == 1 and "slot-a.bin is not published" in text and "holds a secret's bytes" in text
                and not w.p(f"{H.PROVISIONED}/slot-a.bin").exists(), text))
    w.provision("clear")
    w.provision("record")
    w.p("/proc/swaps").write_text("Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8 0 -2\n")
    rc, text = w.provision("nv", "--delete-keys-stdin", stdin=DELETE_KEYS)
    out.append(("D8: refused with swap on", rc == 1 and "while swap is on" in text, text))
    rc, text = w.setup("manufacture-tpm", "--prefix", "/srv/kozane-m")
    out.append(("D3: manufacture-tpm refused with swap on", rc == 1 and "while swap is on" in text, text))
    return out


def untrusted_use(calls: list) -> list:
    """What install-release did with the hand-off before its keys were
    anchored: release.py verify with them, or the release's kozane-vm run."""
    return [c for c in calls if c.startswith(("release.py verify", "kozane-vm"))]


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
    # The sha256 list moved with it: only the installed keys differ.
    w.pub_sums.write_text("".join(f"{hashlib.sha256((pub.parent / n).read_bytes()).hexdigest()}  {n}\n"
                                  for n in H.RELEASE_KEY_FILES))
    pin = w.p(H.PIN).read_bytes()
    w.log.unlink(missing_ok=True)
    rc, text = w.install_release()
    out.append(("install-release: release-keys that differ refuse (a rotation is its own step) before the release "
                "is verified with them or run",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "a key rotation is its own step" in text
                and w.p(H.PIN).read_bytes() == pin and not untrusted_use(w.calls()), text + "\n".join(w.calls())))

    # S5: the first install takes the key host's sha256 list, apart from
    # the hand-off; without it, or off it, nothing is installed.
    for name, sums, needle in (("without --expect-release-pub-sha256", None, "needs --expect-release-pub-sha256"),
                               ("a release-pub off the sha256 list", "off", "--expect-release-pub-sha256 says")):
        w = fresh(base, f"rel-sums-{sums or 'none'}")
        steps = full(w, release=False)
        if sums == "off":
            (w.handoff / "release-pub/ml-dsa-65.pub").write_text("SYNTHETIC substituted\n")
        w.log.unlink(missing_ok=True)
        rc, text = w.install_release(sums=sums is not None)
        nothing = not any(w.p(f).exists() for f in (H.LAUNCHER, H.PIN, H.RELEASE_KEYS))
        out.append((f"install-release deny S5: first install {name}: refused, nothing installed, the release "
                    "neither verified with the hand-off's keys nor run",
                    all(r == 0 for _, r, _ in steps) and rc == 1 and needle in text and nothing
                    and not untrusted_use(w.calls()), text + "\n".join(w.calls())))

    # S4: the pin's floor before anything is written; pin-firmware run from
    # the verified copy, the launcher renamed in only after it succeeded.
    w = fresh(base, "rel-seq")
    steps = full(w)
    launcher = w.p(H.LAUNCHER).read_bytes()

    def next_release(seq: int):
        rel = w.handoff / "release"
        with open(rel / "kozane-vm", "a") as f:
            f.write(f"# release {seq}\n")
        sha = hashlib.sha256((rel / "kozane-vm").read_bytes()).hexdigest()
        (rel / "manifest").write_text(f"commit={w.commit}\nkozane_vm_sha256={sha}\nrelease_seq={seq}\n")

    pin = w.p(H.PIN)
    pin.write_text(pin.read_text().replace("release_seq=1", "release_seq=3"))
    next_release(2)
    w.log.unlink(missing_ok=True)
    rc, text = w.install_release()
    out.append(("install-release deny S4: a release_seq below the pin's: refused before anything, launcher kept",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "release_seq 2 is below the pinned 3" in text
                and w.p(H.LAUNCHER).read_bytes() == launcher and "release_seq=3" in pin.read_text()
                and not any(c.startswith("kozane-vm pin-firmware") for c in w.calls()), text))
    next_release(4)
    rc, text = w.install_release(HS_PIN_FAIL="1")
    out.append(("install-release deny S4: pin-firmware failing leaves the installed launcher byte-identical",
                rc == 1 and "pin-firmware" in text and w.p(H.LAUNCHER).read_bytes() == launcher, text))
    rc, text = w.install_release()
    out.append(("install-release allow S4: a higher release_seq installs and re-pins",
                rc == 0 and w.p(H.LAUNCHER).read_bytes() == (w.handoff / "release/kozane-vm").read_bytes()
                and "release_seq=4" in pin.read_text() and "pinned release_seq=4" in text, text))
    return out


NONCE = "5a" * 16
# The bytes kozane-vm writes (its own test holds the fixture to its
# writers): this suite's generations and seeds are made from them.
FIXTURE = ROOT / "tests/fixtures/generation"
FIXTURE_NONCE = bytes(range(16)).hex()
SEED = {True: (FIXTURE / "seed-present").read_bytes(), False: (FIXTURE / "seed-absent").read_bytes()}


def header(g: int) -> bytes:
    return (FIXTURE / "header").read_bytes().replace(b"gen=7 ", f"gen={g} ".encode()).replace(
        FIXTURE_NONCE.encode(), NONCE.encode())


def side(g: int, nonce: str = NONCE) -> bytes:
    return (FIXTURE / "sidecar").read_bytes().replace(b"gen=7\n", f"gen={g}\n".encode()).replace(
        FIXTURE_NONCE.encode(), nonce.encode())


def log_files(w: World) -> dict:
    d = w.p(H.LOG_DIR)
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())} if d.is_dir() else {}


def put_logs(w: World, files: dict):
    """The log directory holding exactly `files` (name: bytes), each 0600."""
    d = w.p(H.LOG_DIR)
    for p in list(d.iterdir()):
        p.unlink()
    for name, data in files.items():
        (d / name).write_bytes(data)
        (d / name).chmod(0o600)


def two_rotations(log: bytes | None, counter: int, sides=(0, 1)) -> dict:
    """Generation 0 and 1 renamed, `log` as console.log (generation 2's
    file, or None), the given sidecars and counter."""
    files = {"console.log.0": b"release 2\n", "console.log.1": header(1) + b"one\n",
             "console.gen": f"gen={counter}\n".encode(), **{f"console.side.{g}": side(g, "00" * 16 if g == 0 else NONCE) for g in sides}}
    if log is not None:
        files["console.log"] = log
    return files


def case_generations(base) -> list:
    """M11 plan C1: install-release seeds the generation counter (F37,
    F66, F76, T60, S81) and reseed-gen's recovery column (T65, T115)."""
    out = []
    w = fresh(base, "gen-fresh")
    steps = full(w)
    counter = w.p("/var/log/kozane/console.gen")
    out.append(("generations: a fresh install seeds gen 0 with console.log absent, root-only",
                all(rc == 0 for _, rc, _ in steps) and counter.read_bytes() == SEED[False]
                and (counter.stat().st_mode & 0o777) == 0o600, "\n".join(o for _, _, o in steps)))

    w = fresh(base, "gen-present")
    steps = full(w, release=False)
    w.p(H.LOG_DIR).mkdir(parents=True, exist_ok=True)
    (w.p(H.LOG_DIR) / "console.log").write_bytes(b"release 2 line\n")
    (w.p(H.LOG_DIR) / "console.log").chmod(0o600)
    rc, text = w.install_release()
    out.append(("generations: a release-2 console.log is witnessed as present (S81)",
                rc == 0 and w.p("/var/log/kozane/console.gen").read_bytes() == SEED[True], text))
    w.p("/var/log/kozane/console.gen").write_bytes(b"gen=5\n")
    rel = w.handoff / "release"
    with open(rel / "kozane-vm", "a") as f:
        f.write("# release 2\n")
    sha = hashlib.sha256((rel / "kozane-vm").read_bytes()).hexdigest()
    (rel / "manifest").write_text(f"commit={w.commit}\nkozane_vm_sha256={sha}\nrelease_seq=2\n")
    rc, text = w.install_release()
    out.append(("generations: an existing counter is kept across an install (T60)",
                rc == 0 and w.p("/var/log/kozane/console.gen").read_bytes() == b"gen=5\n"
                and "kept the existing /var/log/kozane/console.gen" in text, text))

    for name, files, needle in (
            ("a renamed generation", {"console.log.3": b"x\n"}, "holds console.log.3 but no console.gen"),
            ("a sidecar", {"console.side.0": side(0)}, "holds console.side.0 but no console.gen"),
            ("a header-bearing console.log", {"console.log": header(4) + b"x\n"}, "has a generation header")):
        w = fresh(base, f"gen-deny-{name.split()[-1]}")
        steps = full(w, release=False)
        w.p(H.LOG_DIR).mkdir(parents=True, exist_ok=True)
        put_logs(w, files)
        rc, text = w.install_release()
        out.append((f"generations deny F66: no counter but {name}: refused before anything is installed",
                    all(r == 0 for _, r, _ in steps) and rc == 1 and needle in text and not w.p(H.LAUNCHER).exists()
                    and log_files(w) == files, text))

    w = fresh(base, "gen-reseed")
    steps = full(w)
    out.append(("generations: reseed-gen's host", all(rc == 0 for _, rc, _ in steps), "\n".join(o for _, _, o in steps)))

    def reseed(name: str, files: dict, want: dict | None, needle: str, *flags):
        put_logs(w, files)
        rc, text = w.setup("reseed-gen", *flags)
        got = log_files(w)
        ok = (rc == 0 and got == want) if want is not None else (rc == 1 and got == files)
        out.append((f"reseed-gen: {name}", ok and needle in text, f"{text}\n{got}"))

    rows = two_rotations(b"", 2)
    reseed("row 3: an empty console.log after the rename is removed; the counter is one ahead",
           rows, {k: v for k, v in rows.items() if k != "console.log"}, "removing /var/log/kozane/console.log")
    rows = two_rotations(header(2), 2)
    reseed("row 4: a header-only console.log is removed",
           rows, {k: v for k, v in rows.items() if k != "console.log"}, "(empty, header only or a torn header)")
    # F-9b-2: a power cut inside the header's write, before its fsync,
    # leaves a strict prefix of it without the newline.
    for name, cut in (("inside its text", 12), ("inside its nonce", 40), ("all but its newline", -1)):
        rows = two_rotations(header(2)[:cut], 2)
        reseed(f"F-9b-2: a console.log torn {name} is removed",
               rows, {k: v for k, v in rows.items() if k != "console.log"}, "a torn header)")
    for name, log in (("another generation's", header(5)[:30]), ("a non-hex nonce byte", header(2)[:40] + b"x"),
                      ("a newline inside it", header(2)[:20] + b"\n"),
                      ("another generation's past its nonce= (TA10-4)", header(5)[:40]),
                      ("33 nonce digits (TA10-4)", header(2)[:-1] + b"0")):
        rows = two_rotations(log, 2)
        reseed(f"F-9b-2 deny: a header prefix with {name} is refused, nothing changed",
               rows, None, "no header naming generation 2")
    rows = two_rotations(header(2) + b"data\n", 2)
    reseed("row 6: data whose sidecar was deleted gets it from its header; the counter follows",
           rows, {**rows, "console.side.2": side(2), "console.gen": b"gen=3\n"}, "sidecar 2 from its header")
    rows = {**two_rotations(header(2) + b"data\n", 2), "console.side.2": b"gen=2\nnonce=12"}
    reseed("row 7: a torn sidecar is replaced from the header",
           rows, {**rows, "console.side.2": side(2), "console.gen": b"gen=3\n"}, "sidecar 2 from its header")
    rows = two_rotations(None, 2, sides=(0, 1, 2))
    reseed("row 8: console.log absent with the counter at the highest sidecar: the counter one ahead",
           rows, {**rows, "console.gen": b"gen=3\n"}, "console.gen set to 3")
    rows = {k: v for k, v in two_rotations(header(2) + b"data\n", 2).items() if not k.startswith("console.side.")}
    reseed("row 9 deny: no sidecar at all is refused, the parseable header notwithstanding (T115)",
           rows, None, "no generation has a sidecar")
    rows = two_rotations(b"no header, data\n", 2)
    reseed("deny: data under no parseable header is refused, nothing changed",
           rows, None, "no header naming generation 2")
    rows = two_rotations(header(5) + b"data\n", 2)
    reseed("deny: a header naming another generation is refused, nothing changed",
           rows, None, "no header naming generation 2")
    # Review 1 F14: release 2's log, renamed at the first rotation, has no
    # header to rebuild its sidecar from; its nonce is 0 whatever it holds.
    zero = side(0, "00" * 16)
    rows = two_rotations(header(2) + b"data\n", 3, sides=(1, 2))
    reseed("F14: a renamed generation 0 whose sidecar was lost gets nonce 0",
           rows, {**rows, "console.side.0": zero}, "sidecar 0 for release 2's log (nonce 0)")
    rows = {**rows, "console.log.0": header(0) + b"the guest printed that\n"}
    reseed("F14: a generation 0 that begins like a header still gets nonce 0, its bytes unread",
           rows, {**rows, "console.side.0": zero}, "sidecar 0 for release 2's log (nonce 0)")
    rows = {**two_rotations(header(2) + b"data\n", 3, sides=(0, 2)), "console.log.1": b"no header\n"}
    reseed("F14 deny: any later generation without its header is still refused",
           rows, None, "no header naming generation 1")

    # Review 1 S9: a host no rotating launcher ran on. The log's first bytes
    # are the guest's, and plain reseed-gen has no sidecar to work from.
    seed = SEED
    headed = header(4) + b"release 2 line\n"
    rows = {"console.gen": seed[True], "console.log": headed}
    reseed("S9 deny: without the flag a header-like log and no sidecar is refused, naming --as-generation-0",
           rows, None, "`host-setup reseed-gen --as-generation-0`")
    reseed("S9: --as-generation-0 takes a log that begins like a header for generation 0, its bytes untouched",
           rows, {**rows, "console.side.0": zero}, "is generation 0 (the owner's --as-generation-0)", "--as-generation-0")
    rows = {"console.log": headed}
    reseed("S9: --as-generation-0 with no counter seeds it for the log that is there",
           rows, {**rows, "console.side.0": zero, "console.gen": seed[True]}, "console.gen seeded with console_log=present",
           "--as-generation-0")
    rows = {"console.gen": seed[True]}
    reseed("S9: --as-generation-0 with the log gone (S81) seeds an empty generation 0",
           rows, {"console.gen": seed[False]}, "generation 0 starts empty", "--as-generation-0")
    rows = two_rotations(header(2) + b"data\n", 3, sides=(0, 1, 2))
    reseed("S9 deny: --as-generation-0 where generations exist is refused, nothing changed",
           rows, None, f"in {H.LOG_DIR}: a rotating launcher ran here", "--as-generation-0")
    rows = {"console.gen": b"gen=5\n", "console.log": headed}
    reseed("S9 deny: --as-generation-0 under a counter past the seed is refused, nothing changed",
           rows, None, "console.gen that is not the seed", "--as-generation-0")
    rows = {"console.gen": seed[True], "console.log": headed, "console.side.3": b"gen=3\nnonce=12"}
    reseed("S9 deny: --as-generation-0 beside a torn sidecar of a later generation is refused",
           rows, None, f"in {H.LOG_DIR}: a rotating launcher ran here", "--as-generation-0")

    st = w.state()
    st.setdefault("units", {})[H.UNIT] = {"ActiveState": "active"}
    (w.base / "state.json").write_text(json.dumps(st))
    reseed("deny: refused while kozane-vm runs", two_rotations(b"", 2), None, "stop it before reseed-gen")
    reseed("deny: --as-generation-0 is refused while kozane-vm runs", {"console.log": headed}, None,
           "stop it before reseed-gen", "--as-generation-0")

    # T202: a console.log that is no regular file is not read as one.
    w = fresh(base, "gen-fifo")
    steps = full(w, release=False)
    w.p(H.LOG_DIR).mkdir(parents=True, exist_ok=True)
    os.mkfifo(w.p(H.LOG_DIR) / "console.log", 0o600)
    rc, text = w.setup("reseed-gen", "--as-generation-0")
    out.append(("reseed-gen deny T202: a console.log that is a FIFO is refused by name, no sidecar or counter written",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "host-setup: console.log is not a regular file" in text
                and sorted(os.listdir(w.p(H.LOG_DIR))) == ["console.log"], text))

    # S9 end to end: the refused install names the command, the command
    # repairs, and the install then keeps what it wrote.
    w = fresh(base, "gen-s9")
    steps = full(w, release=False)
    w.p(H.LOG_DIR).mkdir(parents=True, exist_ok=True)
    put_logs(w, {"console.log": headed})
    rc, text = w.install_release()
    rc2, text2 = w.setup("reseed-gen", "--as-generation-0")
    rc3, text3 = w.install_release()
    out.append(("S9: an install refused for a header-like release-2 log names --as-generation-0, which lets it through",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "`host-setup reseed-gen --as-generation-0`" in text
                and (rc2, rc3) == (0, 0) and w.p(H.LAUNCHER).exists()
                and log_files(w) == {"console.log": headed, "console.side.0": zero, "console.gen": seed[True]},
                text + text2 + text3))

    # Review 1 A3: this file's readers against the bytes kozane-vm writes
    # (its own test holds the fixture to its writers).
    hs = host_setup()
    fx = {n: (FIXTURE / n).read_bytes() for n in ("header", "sidecar", "counter", "seed-present", "seed-absent")}
    nonce = FIXTURE_NONCE.encode()
    h, s = hs.GEN_HEADER.fullmatch(fx["header"]), hs.GEN_SIDE_TEXT.fullmatch(fx["sidecar"])
    out.append(("formats: host-setup's header, sidecar and seed readers take kozane-vm's own bytes (fixture)",
                h is not None and (h[1], h[2]) == (b"7", nonce) and fx["header"].startswith(hs.GEN_HEADER_HEAD)
                and s is not None and (s[1], s[2]) == (b"7", nonce)
                and hs.GEN_SEEDS == {True: fx["seed-present"], False: fx["seed-absent"]}
                and hs.GEN_SIDE_0 == fx["sidecar"].replace(b"gen=7", b"gen=0").replace(nonce, b"0" * 32), repr(fx)))
    # The counter a rotation wrote (the fixture's, generation 8) with the
    # sidecars below it missing one: reseed-gen reads it and writes it back.
    w = fresh(base, "gen-fixture")
    steps = full(w)
    rows = {**two_rotations(header(2) + b"data\n", 3, sides=(0, 1)), "console.gen": fx["counter"]}
    put_logs(w, rows)
    rc, text = w.setup("reseed-gen")
    out.append(("formats: reseed-gen over kozane-vm's own counter bytes writes a counter and sidecar of the same form",
                all(r == 0 for _, r, _ in steps) and rc == 0
                and log_files(w) == {**rows, "console.side.2": side(2), "console.gen": fx["counter"].replace(b"8", b"3")},
                text))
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


def ed25519_pub(seed: int) -> tuple:
    """(a .pub line, its SHA256 fingerprint) for a SYNTHETIC host key."""
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([seed]) * 32
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} root@synthetic\n", fp


# ---------------------------------------------------------------- M11 plan C4, C5: upgrade, write-slot, the gate

REHEARSAL_UNIT = H.REHEARSAL_VM_UNIT
SHIP = {"gateway": "gw1", "island": "192.0.2.7", "island_port": "22", "hop_user": "kozane-hop",
        "inbox_user": "kozane-inbox", "inbox_port": "3843"}


def set_release(w: World, seq: int, launcher: bytes = None):
    """The hand-off's release at `seq`, its kozane-vm `launcher` (the fake
    host's by default), the manifest's sha256 following it."""
    rel = w.handoff / "release"
    if launcher is not None:
        (rel / "kozane-vm").write_bytes(launcher)
    with open(rel / "kozane-vm", "a") as f:
        f.write(f"# release {seq}\n")
    sha = hashlib.sha256((rel / "kozane-vm").read_bytes()).hexdigest()
    (rel / "manifest").write_text(f"commit={w.commit}\nkozane_vm_sha256={sha}\nrelease_seq={seq}\n")


def host_conf_file(w: World):
    GF.put(w.root, H.HOST_CONF, f"cpuset={CPUSET}\noutside_host_address=none\nuplink={UPLINK}\n".encode())


def prefix_world(base, name: str, launcher="marker") -> World:
    """A rehearsal's prefix as rehearse-deploy leaves it before `upgrade`:
    release N (release_seq 2) pinned and running from v0.3.0's seams
    launcher (`launcher`: "marker" for a marker-writing seams launcher,
    None for none, else its bytes), a headerless console.log and no
    counter; the hand-off holds N+1 (release_seq 3)."""
    w = fresh(base, name)
    host_conf_file(w)
    p = lambda fixed: H.prefixed(GF.PREFIX, fixed)
    GF.put(w.root, p(f"{H.PROVISIONED}/slot-a.bin"), b"SYNTHETIC rehearsal slot\n")
    w.p(p(H.NODE)).mkdir(parents=True)
    GF.put(w.root, p(f"{H.LOG_DIR}/console.log"), b"release 2 line\n", 0o600)
    GF.put(w.root, p(H.PIN), b"boot_desc_sha256=00\nfirmware_sha256=00\nloader_img_sha256=00\nrelease_seq=2\n", 0o600)
    GF.place_launcher(w.root, GF.launcher(marker=w.base / "marker") if launcher == "marker" else launcher)
    set_release(w, 3)
    return w


# Boots of the prefix's console: B0 before B1, B1 running when upgrade
# reads it, B2 the restarted one.
B0, B1, B2, B3 = "a0" * 16, "a1" * 16, "b2" * 16, "c3" * 16


def tool_module(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


# The marker's reader (retire-package), and its writer's constants.
NH = tool_module("nodehost")
HS = tool_module("host-setup")


def text_of(path: pathlib.Path):
    try:
        return path.read_text()
    except OSError:
        return None


def checkpoint(boot: str, seq: int = 5) -> bytes:
    """audit-verify's SIGNED line (crates/pds/audit's checkpoint_line), as
    the console holds it."""
    return (f"audit: checkpoint srk={'00' * 34} boot={boot} reset=1 restart=0 chain={'00' * 32} lost=0 "
            f"sig={'00' * 64} seq={seq}\r\r\n").encode()


def upgrade(w: World, *extra, prefix: str = GF.PREFIX, status_before: str = "none", status_boot: str = "none",
            wrap: str = None, timeout: float = None, **env) -> tuple:
    return w.setup("upgrade", w.handoff, "--package", w.package, "--expect-release-pub-sha256", w.pub_sums,
                   *(["--status-before", status_before] if status_before is not None else []),
                   *(["--status-boot", status_boot] if status_boot is not None else []),
                   *(["--prefix", prefix] if prefix else []), *extra, wrap=wrap, timeout=timeout, **env)


def ran_prefix_launcher(w: World) -> bool:
    return (w.base / "marker").exists()


def upgraded(w: World, rc: int) -> bool:
    """The good install under the prefix: X's seams launcher in place, N+1
    pinned, the counter seeded with console.log present, and the
    rehearsal's own unit restarted, never kozane-vm.service."""
    p = lambda fixed: w.p(H.prefixed(GF.PREFIX, fixed))
    calls = w.calls()
    return (rc == 0 and p(H.LAUNCHER).read_bytes() == (w.tree / "build/host-seams/target/release/kozane-vm").read_bytes()
            and "release_seq=3" in p(H.PIN).read_text()
            and p("/var/log/kozane/console.gen").read_bytes() == b"gen=0\nconsole_log=present\n"
            and f"systemctl stop {REHEARSAL_UNIT}" in calls
            and any(c.startswith(f"systemd-run --unit={REHEARSAL_UNIT} ") for c in calls)
            and not any(H.UNIT in c.split() for c in calls)
            and all("--release-bin $BASE/tree/build/host-seams/target/release/release" in c
                    for c in calls if c.startswith("release.py verify")))


def case_upgrade(base) -> list:
    """C4: upgrade in production (seeds the counter, keeps one, restarts
    kozane-vm.service) and under the prefix (T116), each deny paired with
    the good install."""
    out = []
    w = fresh(base, "up-prod")
    steps = full(w)
    counter = w.p("/var/log/kozane/console.gen")
    counter.unlink()
    GF.put(w.root, H.LOG_DIR + "/console.log", b"release 2 line\n", 0o600)
    set_release(w, 2)
    w.log.unlink(missing_ok=True)
    rc, text = upgrade(w, prefix="")
    out.append(("upgrade: from a release-2 launcher (no counter) seeds gen 0, pins, restarts kozane-vm.service",
                all(r == 0 for _, r, _ in steps) and rc == 0 and counter.read_bytes() == b"gen=0\nconsole_log=present\n"
                and f"systemctl restart {H.UNIT}" in w.calls() and "release_seq=2" in w.p(H.PIN).read_text()
                and not any(REHEARSAL_UNIT in c for c in w.calls()), text))
    counter.write_bytes(b"gen=4\n")
    rc, text = upgrade(w, prefix="")
    out.append(("upgrade: a counter at gen k is left at k (T60)",
                rc == 0 and counter.read_bytes() == b"gen=4\n" and "kept the existing" in text, text))

    w = prefix_world(base, "up-prefix")
    rc, text = upgrade(w)
    out.append(("upgrade allow: under the prefix past the gate: the seams launcher installed, N+1 pinned, the "
                "counter seeded, the rehearsal's unit restarted (T116, F102)", upgraded(w, rc), text + "\n".join(w.calls())))

    # T116: each refusal leaves the prefix as it was; each is paired with
    # the good install above.
    for name, setup, env, needle in (
            ("an envelope the test-policy verifier refuses", None, {"HS_VERIFY_ENVELOPE_FAIL": "1"},
             "release.py verify exited 1"),
            ("a release kozane-vm with the wrong sha256", "sha", {}, "its manifest says"),
            ("a release kozane-vm reporting SEAMS=1", "seams", {}, "not SEAMS=0"),
            ("no counter but a console.log.*", "renamed", {}, "holds console.log.0 but no console.gen"),
            ("no counter but a sidecar", "sidecar", {}, "holds console.side.0 but no console.gen")):
        w = prefix_world(base, f"up-deny-{setup or 'envelope'}")
        if setup == "sha":
            (w.handoff / "release/manifest").write_text(f"commit={w.commit}\nkozane_vm_sha256={'1' * 64}\nrelease_seq=3\n")
        elif setup == "seams":
            set_release(w, 3, GF.launcher())
        elif setup == "renamed":
            GF.put(w.root, H.prefixed(GF.PREFIX, f"{H.LOG_DIR}/console.log.0"), b"x\n", 0o600)
        elif setup == "sidecar":
            GF.put(w.root, H.prefixed(GF.PREFIX, f"{H.LOG_DIR}/console.side.0"), side(0), 0o600)
        before = GF.snapshot(w.p(GF.PREFIX))
        rc, text = upgrade(w, **env)
        out.append((f"upgrade deny T116: {name}: refused, the prefix byte-identical, no unit touched",
                    rc == 1 and needle in text and GF.snapshot(w.p(GF.PREFIX)) == before
                    and not any(c.startswith(("systemctl", "systemd-run")) for c in w.calls()), text))

    # T118: the seams builds are this commit's.
    w = prefix_world(base, "up-stale")
    (w.tree / "build/host-setup/commit").write_text("0" * 40 + "\n")
    before = GF.snapshot(w.p(GF.PREFIX))
    rc, text = upgrade(w)
    out.append(("upgrade deny T118: build/host-seams built at another commit is refused, the prefix unchanged",
                rc == 1 and "the binaries were built at 0000" in text and GF.snapshot(w.p(GF.PREFIX)) == before, text))
    (w.tree / "build/host-setup/commit").write_text(w.commit + "\n")
    rc, text = upgrade(w)
    out.append(("upgrade allow T118: after a fresh build the same upgrade installs", upgraded(w, rc), text))
    return out


def case_build_seams(base) -> list:
    """T118: `build` checks what it put in build/host-seams before it
    records the commit."""
    out = []
    w = fresh(base, "build-seams")
    stamp = w.tree / "build/host-setup/commit"
    stamp.write_text("0" * 40 + "\n")
    rc, text = w.setup("build", "--pin-file", w.pin_file)
    out.append(("build allow T118: three SEAMS=1 artifacts in build/host-seams; the commit recorded",
                rc == 0 and stamp.read_text() == w.commit + "\n" and "host-seams" in "\n".join(w.calls()), text))
    stamp.write_text("0" * 40 + "\n")
    seams = w.tree / "build/host-seams/target/release/kozane-vm"
    seams.write_bytes(GF.launcher("SEAMS=0"))
    rc, text = w.setup("build", "--pin-file", w.pin_file)
    out.append(("build deny T118: a SEAMS=0 artifact in build/host-seams fails the build; the commit is not recorded",
                rc == 1 and "not SEAMS=1" in text and stamp.read_text() == "0" * 40 + "\n", text))
    return out


IMAGE_ID = "sha256:" + "5e" * 32


def case_build_image(base) -> list:
    """M11 ops plan C11: `build --image` runs in the image D18 built, named
    by its ID as keyhost-docker takes it, and records it beside the commit
    (gateway-ops' done-marker for its build step)."""
    out = []
    w = fresh(base, "build-image")
    record = w.tree / "build/host-setup/image"
    rc, text = w.setup("build", "--pin-file", w.pin_file, "--image", IMAGE_ID)
    out.append(("build --image allow: an image ID runs the build in that image and is recorded",
                rc == 0 and any(c.startswith("docker run ") and f" {IMAGE_ID} make " in c for c in w.calls())
                and record.is_file() and record.read_text() == IMAGE_ID + "\n", text))

    def refused(given: str) -> tuple:
        w.log.unlink(missing_ok=True)
        rc, text = w.setup("build", "--pin-file", w.pin_file, "--image", given)
        return (rc == 1 and "must be the ID of the image D18 built" in text
                and not any(c.startswith("docker") for c in w.calls()) and record.is_file()
                and record.read_text() == IMAGE_ID + "\n"), text
    out.append(("build --image deny: a tag is refused before docker runs; the record is kept",
                *refused("kozane-dev:latest")))
    out.append(("build --image deny: a short ID is refused before docker runs; the record is kept",
                *refused("sha256:" + "5e" * 6)))
    out.append(("build --image deny: an upper-case ID is refused before docker runs; the record is kept",
                *refused("sha256:" + "5E" * 32)))
    rc, text = w.setup("build", "--pin-file", w.pin_file)
    out.append(("build allow: without --image the default image is recorded",
                rc == 0 and record.is_file() and record.read_text() == "kozane-dev:latest\n", text))
    return out


# One boot's console as QEMU's serial gave it (test_rehearse_deploy's
# CHECKPOINT_REAL and CONSOLE_HEAD, pinned equal there): the "\r\r\n"
# ends, audit's ` seq=<n>` trailer, the ready checkpoint once every PD is
# ready.
CHECKPOINT_REAL = ("audit: checkpoint srk=000b6617a41af5fdd250827a21388ad0e98903098d0fcf5c1f3b86ce04c85522f11d "
                   "boot=8c3d9e02ea3f11f5847d19e6cb37a9fc reset=1 restart=0 "
                   "chain=026a062a72d70f83aef6ed0ef7aef809fe5622a053adf34c3ae54ba24d6c1626 lost=0 "
                   "sig=f6f702ec4fd74497f345b9566496b0c4df21730ef3abc9fa73986f1a6bff0356b5b7172891c1a96ac633d1d6e4b66476"
                   "cec07a95b3093b393acd503052a06304 seq=16\r\r\n")
CONSOLE_HEAD = ("audit: ready seq=0\r\r\neth_out: ready seq=1\r\r\neth_in: ready seq=2\r\r\n"
                "policy: accepted version=0 slot=A lost=0 seq=3\r\r\npolicy: release_seq=1 lost=0 seq=4\r\r\n"
                "audit: src=policy StackHighWater bytes=68832 lost=0 seq=5\r\r\npolicy: ready seq=6\r\r\n"
                "data: ready seq=7\r\r\ntls: ready seq=8\r\r\naudit: src=tls StackHighWater bytes=133888 lost=0 seq=9\r\r\n"
                "inner: ready seq=10\r\r\ningress: ready seq=11\r\r\nhs: ready seq=12\r\r\n"
                "audit: src=hs KeyWaitHighWater us=666 lost=0 seq=13\r\r\n"
                "audit: src=pq KeyStackHighWater bytes=103120 lost=0 seq=14\r\r\npq: ready seq=15\r\r\n")
REAL_BOOT = "8c3d9e02ea3f11f5847d19e6cb37a9fc"


def real_boot(boot: str, seq: int = 16) -> bytes:
    """CONSOLE_HEAD and CHECKPOINT_REAL as boot `boot` printed them."""
    return (CONSOLE_HEAD + CHECKPOINT_REAL.replace(REAL_BOOT, boot).replace("seq=16", f"seq={seq}")).encode()


# An unsigned checkpoint (audit-verify's UNSIGNED: no TPM key that boot).
UNSIGNED = b"audit: checkpoint boot=unavailable chain=" + b"00" * 32 + b" lost=0 sig=unavailable reason=2 seq=30\r\r\n"
# A wrap that makes `HS_FOREIGN`'s path another uid's to lstat and fstat
# (the suite cannot chown): the owner check is what is judged.
FOREIGN = ("import os, runpy, sys\nwant = os.environ['HS_FOREIGN']\n"
           "def foreign(st, path):\n"
           "    if not str(path).endswith(want):\n"
           "        return st\n"
           "    f = list(st)\n"
           "    f[4] = st.st_uid + 1\n"
           "    return os.stat_result(f)\n"
           "real_lstat, real_fstat = os.lstat, os.fstat\n"
           "os.lstat = lambda p, *a, **k: foreign(real_lstat(p, *a, **k), p)\n"
           "os.fstat = lambda fd: foreign(real_fstat(fd), os.readlink(f'/proc/self/fd/{fd}'))\n"
           "sys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")

# os.lstat reporting the path ending in HS_NOT_DIR as a regular file, its
# owner and mode kept: only the file-type clause can refuse it.
NOT_DIR = ("import os, runpy, stat, sys\nwant = os.environ['HS_NOT_DIR']\n"
           "real_lstat = os.lstat\n"
           "def lstat(p, *a, **k):\n"
           "    st = real_lstat(p, *a, **k)\n"
           "    if not str(p).endswith(want):\n"
           "        return st\n"
           "    f = list(st)\n"
           "    f[0] = stat.S_IFREG | stat.S_IMODE(st.st_mode)\n"
           "    return os.stat_result(f)\n"
           "os.lstat = lstat\n"
           "sys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")


def case_upgrade_marker(base) -> list:
    """M11 ops plan C11 (rounds 3, 4): upgrade reads the boot running and
    every other boot the prefix's own console holds right before the
    restart, notes them with --status-before in upgrading-<manifest
    sha256>, and after the restart writes upgraded-<manifest sha256>
    naming them; a rerun takes the note's, never the console's restarted
    boot; a marker already there is read again (S4-3)."""
    out = []
    logs = H.prefixed(GF.PREFIX, H.LOG_DIR)
    state = H.prefixed(GF.PREFIX, "/var/lib/kozane")

    def world(name: str, console: bytes = None, gens: dict = None, counter: bytes = b"gen=0\nconsole_log=present\n"):
        w = prefix_world(base, f"up-marker-{name}")
        GF.put(w.root, f"{logs}/console.gen", counter, 0o600)
        if console is not None:
            GF.put(w.root, f"{logs}/console.log", console, 0o600)
        for g, data in (gens or {}).items():
            GF.put(w.root, f"{logs}/console.log.{g}", data, 0o600)
        digest = hashlib.sha256((w.handoff / "release/manifest").read_bytes()).hexdigest()
        return w, digest, w.p(f"{state}/upgraded-{digest}"), w.p(f"{state}/upgrading-{digest}")

    def says(digest: str, boot: str, held: str = "none", status: str = "none") -> str:
        return f"manifest_sha256={digest}\nbefore_boot={boot}\nheld_boots={held}\nstatus_before={status}\n"

    w, digest, marker, note = world("allow", b"guest\n" + checkpoint(B0) + b"x" * 9000 + b"\n" + checkpoint(B1)
                                    + b"policy: accepted version=0 slot=A lost=0 seq=9\r\r\n")
    rc, text = upgrade(w, status_before="400")
    written = text_of(marker)
    out.append(("upgrade marker allow: upgraded-<manifest sha256> written after the restart, naming the boot of "
                "console.log's last checkpoint, the other boot held and --status-before; the note removed",
                upgraded(w, rc) and written == says(digest, B1, B0, "400") and not os.path.lexists(note), text))
    out.append(("upgrade marker twin T3-7: the written marker is nodehost's UPGRADE_MARKER, before_boot its boot",
                written is not None and (m := NH.UPGRADE_MARKER.fullmatch(written)) is not None
                and m["digest"] == digest and m["boot"] == B1 and m["held"] == B0 and m["status"] == "400",
                repr(written)))
    # Round 5 F35: --status-boot, the boot the newest signed status last
    # accepted, is held though the console no longer holds it; the boot
    # running before the upgrade stays its before_boot, not held.
    w, digest, marker, note = world("status-boot", checkpoint(B1))
    rc, text = upgrade(w, status_before="400", status_boot=B2)
    out.append(("upgrade marker allow F35: --status-boot, a boot the console no longer holds, is held",
                upgraded(w, rc) and text_of(marker) == says(digest, B1, B2, "400"), text))
    w, digest, marker, note = world("status-boot-running", checkpoint(B0) + checkpoint(B1))
    rc, text = upgrade(w, status_before="400", status_boot=B1)
    out.append(("upgrade marker allow F35: --status-boot the boot running before the upgrade: its before_boot, not "
                "held", upgraded(w, rc) and text_of(marker) == says(digest, B1, B0, "400"), text))
    # Round 4 T4-7: the generations as the launcher leaves them (the
    # counter one past the newest, console.log under its header), each
    # boot's console the real one's lines.
    gens = {9: real_boot(B0), 10: real_boot(B1) + b"torn audit: checkpoint srk=", 2: real_boot(B2)}
    w, digest, marker, note = world("gens", b"kozane-vm: generation gen=11 nonce=" + b"0" * 32 + b"\nguest\n", gens,
                                    b"gen=11\n")
    rc, text = upgrade(w)
    out.append(("upgrade marker allow: no checkpoint in console.log: the newest console.log.<gen> holding one "
                "(10 over 9 and 2), the boots of 9 and 2 held",
                rc == 0 and ran_prefix_launcher(w) and text_of(marker) == says(digest, B1, f"{B0},{B2}"), text))
    w, digest, marker, note = world("unsigned", real_boot(B1) + UNSIGNED)
    rc, text = upgrade(w)
    out.append(("upgrade marker allow T4-7: an unsigned checkpoint after a signed one: the signed one's boot",
                upgraded(w, rc) and text_of(marker) == says(digest, B1), text))
    # Another PD's output landing first on the line the audit PD's
    # checkpoint of the running boot is printed into (the serial
    # interleaves them): that boot is held, never passed over.
    w, digest, marker, note = world("interleaved", real_boot(B0) + CONSOLE_HEAD.encode()
                                    + b"policy: accepted vers" + CHECKPOINT_REAL.replace(REAL_BOOT, B1).encode()
                                    + b"ion=0 slot=A lost=0 seq=41\r\r\n")
    rc, text = upgrade(w)
    out.append(("upgrade marker allow T4-7: a checkpoint inside another PD's line: its boot is held beside the last "
                "line-start checkpoint's", upgraded(w, rc) and text_of(marker) == says(digest, B0, B1), text))
    w, digest, marker, note = world("none", b"release 2 line\n")
    rc, text = upgrade(w)
    out.append(("upgrade marker allow: no checkpoint in any generation: before_boot=none",
                upgraded(w, rc) and text_of(marker) == says(digest, "none"), text))
    # The checkpoint's text begins exactly at the fourth 1 MiB piece, inside
    # a line that began three pieces earlier.
    w, digest, marker, note = world("long", b"y" * (3 << 20) + checkpoint(B1) + b"z" * 9 + b"\n")
    rc, text = upgrade(w)
    out.append(("upgrade marker allow T5-4: a line longer than a piece is skipped whole, even where a piece begins "
                "with a checkpoint's text, but its boot is held", upgraded(w, rc)
                and text_of(marker) == says(digest, "none", B1), text))
    # Round 5 T5-4: one skipped line, a checkpoint near its head (in the
    # carry dropped); another line with two across a piece's edge (the
    # first, the second) and one inside the second piece.
    head = b"q" * 10 + checkpoint(B2)[:-3] + b"q" * (1 << 20) + b"\n"
    w, digest, marker, note = world("long-head", head + checkpoint(B3))
    rc, text = upgrade(w)
    out.append(("upgrade marker allow T5-4: a checkpoint near the head of a skipped line (the carry dropped) is held",
                upgraded(w, rc) and text_of(marker) == says(digest, B3, B2), text))
    split = b"y" * ((1 << 20) - 50) + checkpoint(B1)[:-3]
    split += b"y" * ((3 << 19) - len(split)) + checkpoint(B3)[:-3]
    split += b"y" * ((2 << 20) - 50 - len(split)) + checkpoint(B2)
    w, digest, marker, note = world("long-split", split)
    rc, text = upgrade(w)
    out.append(("upgrade marker allow T5-4: checkpoints of a skipped line across the first and the second piece's "
                "edge and inside the second piece are held",
                upgraded(w, rc) and text_of(marker) == says(digest, "none", f"{B1},{B2},{B3}"), text))
    w, digest, marker, note = world("unterminated", checkpoint(B0) + checkpoint(B1)[:-3])
    rc, text = upgrade(w)
    out.append(("upgrade marker allow: an unterminated last checkpoint line counts",
                upgraded(w, rc) and text_of(marker) == says(digest, B1, B0), text))
    w, digest, marker, note = world("midline", b"q" * 5000 + b" " + checkpoint(B1) + checkpoint(B0)[6:])
    rc, text = upgrade(w)
    out.append(("upgrade marker allow: a checkpoint's text inside another line is no last checkpoint, but its boot "
                "is held", upgraded(w, rc) and text_of(marker) == says(digest, "none", B1), text))
    w, digest, marker, note = world("many", b"".join(checkpoint(f"{i:032x}") for i in range(HS.HELD_MAX + 2)))
    rc, text = upgrade(w)
    out.append((f"upgrade marker deny: checkpoints of more than {HS.HELD_MAX} other boots: refused before any "
                "restart, no marker", rc == 1 and f"more than {HS.HELD_MAX}" in text and not os.path.lexists(marker)
                and not any(c.startswith(("systemctl", "systemd-run")) for c in w.calls()), text))
    w, digest, marker, note = world("many-inline", b"".join(b"x " + checkpoint(f"{i:032x}")
                                                            for i in range(HS.HELD_MAX + 1)))
    rc, text = upgrade(w)
    out.append((f"upgrade marker deny: {HS.HELD_MAX + 1} boots held and no line-start checkpoint (none running): "
                "refused before any restart, no marker", rc == 1 and f"of {HS.HELD_MAX + 1} other boots, more than "
                f"{HS.HELD_MAX}" in text and not os.path.lexists(marker)
                and not any(c.startswith(("systemctl", "systemd-run")) for c in w.calls()), text))
    # Round 5 S5-1: the bound refuses as the set grows, inside the first
    # file read, before the next (here one no file read could pass).
    w, digest, marker, note = world("many-early", b"".join(checkpoint(f"{i:032x}") for i in range(HS.HELD_MAX + 2)))
    os.mkfifo(w.p(f"{logs}/console.log.1"), 0o600)
    rc, text = upgrade(w, timeout=60)
    out.append((f"upgrade marker deny S5-1: more than {HS.HELD_MAX} other boots in console.log refuse while it is "
                "read, before an older generation is opened", rc == 1 and f"more than {HS.HELD_MAX}" in text
                and "is not a regular file" not in text and not os.path.lexists(marker), text))
    w, digest, marker, note = world("most", b"".join(checkpoint(f"{i:032x}") for i in range(HS.HELD_MAX + 1)))
    rc, text = upgrade(w)
    out.append((f"upgrade marker allow: checkpoints of {HS.HELD_MAX} other boots fit the marker nodehost reads",
                upgraded(w, rc) and (m := NH.UPGRADE_MARKER.fullmatch(text_of(marker) or "")) is not None
                and len(m["held"].split(",")) == HS.HELD_MAX and len(marker.read_bytes()) <= NH.MARKER_MAX, text))

    # Round 3 S3-3: the boots read before the first restart survive a
    # rerun, from the note (the restart failed), with its status_before.
    w, digest, marker, note = world("note", checkpoint(B1))
    w.settings["fail"] = {"systemd-run": 1}
    w.save()
    rc1, text1 = upgrade(w, status_before="400")
    noted = rc1 == 1 and not os.path.lexists(marker) and text_of(note) == says(digest, B1, status="400")
    out.append(("upgrade marker deny: a failed restart leaves no upgraded-<manifest sha256>, its note naming the "
                "boot read and --status-before", noted, text1))
    with open(w.p(f"{logs}/console.log"), "ab") as f:
        f.write(checkpoint(B2))
    w.settings["fail"] = {}
    w.save()
    rc, text = upgrade(w, status_before="500")
    out.append(("upgrade marker resume S3-3: the rerun after a failed restart takes the note's boot and "
                "status_before, not the console's newer boot nor the rerun's --status-before",
                noted and upgraded(w, rc) and text_of(marker) == says(digest, B1, status="400")
                and not os.path.lexists(note), text1 + text))
    # Round 4 S4-3: the same release upgraded again after a completed
    # upgrade reads the console again and replaces the marker.
    with open(w.p(f"{logs}/console.log"), "ab") as f:
        f.write(checkpoint(B3))
    rc, text = upgrade(w, status_before="600")
    out.append(("upgrade marker S4-3: a re-upgrade after a completed one reads the console again: the marker names "
                "the boot running now, the earlier ones held, and the new --status-before",
                upgraded(w, rc) and text_of(marker) == says(digest, B3, f"{B1},{B2}", "600")
                and not os.path.lexists(note), text))
    w, digest, marker, note = world("marker-writable", checkpoint(B1))
    GF.put(w.root, f"{state}/upgraded-{digest}", says(digest, B0).encode(), 0o666)
    rc, text = upgrade(w)
    out.append(("upgrade marker S4-3: a marker others can write is replaced after the restart, root's and only "
                "root's to write, naming the console's boot",
                upgraded(w, rc) and text_of(marker) == says(digest, B1)
                and not stat.S_IMODE(os.lstat(marker).st_mode) & 0o022, text))

    def refused(name: str, fault, needle: str, before_install: bool, wrap: str = None, timeout: float = None,
                **env) -> tuple:
        w, digest, marker, note = world(name, checkpoint(B1))
        fault(w, digest, marker, note)
        snap = GF.snapshot(w.p(GF.PREFIX)) if before_install else None
        rc, text = upgrade(w, wrap=wrap, timeout=timeout, **env)
        names = os.listdir(w.p(state)) if w.p(state).is_dir() else []
        return (rc == 1 and needle in text and not any(c.startswith(("systemctl", "systemd-run")) for c in w.calls())
                and (GF.snapshot(w.p(GF.PREFIX)) == snap if before_install
                     else not any(n.startswith("upgraded-") for n in names))), text

    def fifo(w, *_):
        w.p(f"{logs}/console.log").unlink()
        os.mkfifo(w.p(f"{logs}/console.log"), 0o600)

    def dir_link(w, *_):
        d = w.p(logs)
        d.rename(d.with_name("kozane-elsewhere"))
        d.symlink_to(d.with_name("kozane-elsewhere"))
    for label, fault, needle, early, extra in (
            ("a console.log others can write", lambda w, *_: w.p(f"{logs}/console.log").chmod(0o666),
             "only root can write; nothing was restarted", False, {}),
            ("a console.log that cannot be read", lambda w, *_: w.p(f"{logs}/console.log").chmod(0),
             "nothing was restarted", False, {}),
            ("a console.log.<gen> that is a link, console.log holding no checkpoint", lambda w, *_: (
                w.p(f"{logs}/console.log").write_bytes(b"guest\n"),
                w.p(f"{logs}/console.log.3").symlink_to(w.p(f"{logs}/console.log"))), "nothing was restarted",
             False, {}),
            ("T4-1: a console.log that is a FIFO (opened without blocking)", fifo,
             "is not a regular file of root's", False, {"timeout": 60}),
            ("T4-1: a console.log of another uid", lambda *_: None, "is not a regular file of root's", False,
             {"wrap": FOREIGN, "HS_FOREIGN": "/var/log/kozane/console.log"}),
            ("T4-1: a log directory that is a link (its mode 0777: the mode clause's guard too)", dir_link,
             "is not a directory of root's", False, {}),
            ("T5-2: a log directory that is no directory, root's and only root's to write (swapped after the "
             "install, which writes into it)", lambda *_: None, "is not a directory of root's", False,
             {"wrap": NOT_DIR, "HS_NOT_DIR": "/var/log/kozane"}),
            ("S4-2: a log directory others can write", lambda w, *_: w.p(logs).chmod(0o777),
             "is not a directory of root's", False, {}),
            ("S4-2: a log directory of another uid", lambda *_: None, "is not a directory of root's", False,
             {"wrap": FOREIGN, "HS_FOREIGN": "/var/log/kozane"}),
            ("S4-2: a log directory that cannot be listed", lambda w, *_: w.p(logs).chmod(0o300),
             "the console capture: Permission denied; nothing was restarted", False, {}),
            ("a note others can write", lambda w, d, m, n: GF.put(w.root, f"{state}/upgrading-{d}",
                                                                  says(d, B0).encode(), 0o666),
             "nothing was installed", True, {}),
            ("a note naming another release", lambda w, d, m, n: GF.put(w.root, f"{state}/upgrading-{d}",
                                                                       says("0" * 64, B0).encode()),
             "is not upgrade's record", True, {}),
            ("a note in round 3's grammar (no held_boots, no status_before)", lambda w, d, m, n: GF.put(
                w.root, f"{state}/upgrading-{d}", f"manifest_sha256={d}\nbefore_boot={B0}\n".encode()),
             "is not upgrade's record", True, {})):
        out.append((f"upgrade marker deny: {label}: refused before any restart, no marker",
                    *refused(label, fault, needle, early, **extra)))
    w, digest, marker, note = world("args", checkpoint(B1))
    snap = GF.snapshot(w.p(GF.PREFIX))
    rc, text = upgrade(w, "--accepted-boot", B0, "--accepted-time", "400")
    out.append(("upgrade marker deny F22: --accepted-boot and --accepted-time are no arguments: refused, the prefix "
                "byte-identical", rc == 2 and "unrecognized arguments" in text and GF.snapshot(w.p(GF.PREFIX)) == snap,
                text))
    for label, value, code, needle in (("absent", None, 1, "upgrade needs --status-before"),
                                       ("not a time", "-1", 1, "upgrade needs --status-before"),
                                       ("a time with a leading zero", "0400", 1, "upgrade needs --status-before")):
        w, digest, marker, note = world(f"status-{code}-{label[:6].replace(' ', '')}", checkpoint(B1))
        snap = GF.snapshot(w.p(GF.PREFIX))
        rc, text = upgrade(w, status_before=value)
        out.append((f"upgrade marker deny round 4: --status-before {label}: refused, the prefix byte-identical",
                    rc == code and needle in text and GF.snapshot(w.p(GF.PREFIX)) == snap, text))
    for i, (label, value) in enumerate((("absent", None), ("not a boot ID", "B1"),
                                        ("a boot ID inside other text", f"x{B1}"))):
        w, digest, marker, note = world(f"status-boot-bad-{i}", checkpoint(B1))
        snap = GF.snapshot(w.p(GF.PREFIX))
        rc, text = upgrade(w, status_boot=value)
        out.append((f"upgrade marker deny F35: --status-boot {label}: refused, the prefix byte-identical",
                    rc == 1 and "upgrade needs --status-boot" in text and GF.snapshot(w.p(GF.PREFIX)) == snap, text))
    return out


def case_upgrade_log_mount(base) -> list:
    """Round 4 S4-2: in production the console capture is read only from
    its own mounted filesystem; an unmounted /var/log/kozane refuses
    before the restart (no marker), the mounted one upgrades."""
    out = []
    for name, mounted in (("up-mount", True), ("up-unmounted", False)):
        w = fresh(base, name)
        full(w)
        GF.put(w.root, H.LOG_DIR + "/console.log", checkpoint(B1), 0o600)
        st = json.loads((w.base / "state.json").read_text())
        st["logfs"] = True
        (w.base / "state.json").write_text(json.dumps(st))
        w.settings["logfs_unmounted"] = not mounted
        w.save()
        w.log.unlink(missing_ok=True)
        rc, text = upgrade(w, prefix="")
        markers = [n for n in os.listdir(w.p("/var/lib/kozane")) if n.startswith("upgraded-")]
        if mounted:
            out.append(("upgrade allow S4-2: the mounted console capture is read, kozane-vm.service restarted",
                        rc == 0 and f"systemctl restart {H.UNIT}" in w.calls() and len(markers) == 1, text))
        else:
            out.append(("upgrade deny S4-2: an unmounted console capture: refused before the restart, no marker",
                        rc == 1 and "is not mounted; nothing was restarted" in text and not markers
                        and f"systemctl restart {H.UNIT}" not in w.calls(), text))
    return out


def case_marker_twin(base) -> list:
    """Testing T3-2/T3-7: the marker's and the boot's grammar is one, across
    host-setup (writer), nodehost and gateway-ops (readers) and
    audit-verify (the checkpoint line)."""
    def load(name):
        loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_twin", str(ROOT / "tools" / name))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        return module
    HS, GO, AV = load("host-setup"), load("gateway-ops"), load("audit-verify")
    d = "ab" * 32
    texts = [HS.before_text(d, b).decode() for b in ((B1, (), "none"), ("none", (), "400"), (B1, (B0, B2), "0"))]
    old = [f"manifest_sha256={d}\nboot={B1}\nstatus_time=400\n", f"manifest_sha256={d}\nbefore_boot={B1}\n"]
    line = checkpoint(B1).rstrip(b"\r\n")
    signed = AV.SIGNED.match(AV.TRAILER.match(line)["body"])
    inside = b"policy: accepted vers" + line
    m = HS.CHECKPOINT_BOOT.match(line)
    return [("marker twin T3-7: host-setup's before_text is nodehost's UPGRADE_MARKER and its own BEFORE_TEXT",
             all(NH.UPGRADE_MARKER.fullmatch(t) and HS.BEFORE_TEXT.fullmatch(t) for t in texts), repr(texts)),
            ("marker twin T3-7: round 2's and round 3's marker grammars are neither",
             not any(NH.UPGRADE_MARKER.fullmatch(t) or HS.BEFORE_TEXT.fullmatch(t) for t in old), ""),
            ("marker twin T3-7: one boot ID grammar in host-setup, nodehost and gateway-ops",
             HS.BOOT_ID.pattern == NH.BOOT_ID.pattern == GO.BOOT_ID.pattern,
             repr((HS.BOOT_ID.pattern, NH.BOOT_ID.pattern, GO.BOOT_ID.pattern))),
            ("marker twin T3-7: host-setup's checkpoint boot is audit-verify's SIGNED boot",
             signed is not None and m is not None and m[1].decode() == signed["boot"].decode() == B1, repr(line)),
            ("marker twin round 4: the held boot is the checkpoint boot anywhere in a line",
             HS.HELD_BOOT.pattern == HS.CHECKPOINT_BOOT.pattern[1:] and HS.CHECKPOINT_BOOT.match(inside) is None
             and (h := HS.HELD_BOOT.search(inside)) is not None and h[1].decode() == B1, repr(inside)),
            ("marker twin round 4: host-setup's MARKER_MAX is what nodehost reads",
             HS.MARKER_MAX == NH.MARKER_MAX, repr((HS.MARKER_MAX, NH.MARKER_MAX)))]


def gate_cases(base, tool: str, run, target, world) -> list:
    """C4's gate cases for `tool`: `world(name, launcher)` makes a world
    whose prefix holds `launcher`; `run(w)` runs the tool under the prefix;
    `target(w)` is what it writes. Every deny leaves `target` and the
    prefix byte-identical; a launcher at a path that fails is never run."""
    out = []
    for name, launcher, setup, needle in (
            ("the real release build (SEAMS=0)", GF.release_launcher(), None, "not SEAMS=1"),
            ("an absent launcher", None, None, "is absent"),
            ("a launcher exiting non-zero", GF.launcher(code=3), None, "--build-info exited 3"),
            ("a group-writable launcher, marker-writing", "marker", "mode", "has mode 0775"),
            ("a group-writable directory on the way", "marker", "dir", "has mode 0775"),
            ("a symlinked component", "marker", "link", "is a symbolic link")):
        w = world(f"{tool}-gate-{setup or name.split()[1]}", launcher)
        lpath = w.p(H.prefixed(GF.PREFIX, H.LAUNCHER))
        if setup == "mode":
            lpath.chmod(0o775)
        elif setup == "dir":
            lpath.parent.chmod(0o775)
        elif setup == "link":
            local = w.p(H.prefixed(GF.PREFIX, "/usr/local"))
            local.rename(local.with_name("local.real"))
            local.symlink_to("local.real")
        before = (GF.snapshot(w.p(GF.PREFIX)), target(w))
        rc, text = run(w)
        out.append((f"{tool} gate deny: {name}: refused, nothing written, the launcher at a failing path never run",
                    rc == 1 and needle in text and (GF.snapshot(w.p(GF.PREFIX)), target(w)) == before
                    and (setup is None or not (w.base / "marker").exists()), text))
    return out


def case_gate(base) -> list:
    """C4's gate for upgrade and write-slot (T70, T79, T98, T104, T111,
    T112, S62, S78), install-release's refusal of any prefix (S79, T113,
    T119), and a prefix overlapping CLIENT_STATE (T119)."""
    out = []
    out += gate_cases(base, "upgrade", upgrade, lambda w: None, lambda name, l: prefix_world(base, name, l))
    out += gate_cases(base, "write-slot", lambda w: write_slot(w, w.base / "new.bin", w.base / "status.json",
                                                               prefix=GF.PREFIX),
                      lambda w: slot_bytes(w, GF.PREFIX), lambda name, l: slot_world(base, name, prefix=GF.PREFIX,
                                                                                    launcher=l))

    # T113, T119: a prefix that would pass the gate, its launcher writing
    # a marker: install-release refuses it at its entry.
    w = prefix_world(base, "rel-prefix")
    before = GF.snapshot(w.p(GF.PREFIX))
    rc, text = w.install_release("--prefix", GF.PREFIX)
    out.append(("install-release deny S79: a gate-passing prefix is refused at the entry, the prefix unchanged, "
                "no marker",
                rc == 1 and "install-release takes no --prefix" in text and GF.snapshot(w.p(GF.PREFIX)) == before
                and not ran_prefix_launcher(w) and w.calls() == [], text))

    # T119: CLIENT_STATE, paired with the disjoint prefix the allow cases use.
    w = prefix_world(base, "client-state")
    for prefix in ("/var/lib/kozane-psk/kozane-rehearsal", "/etc/kozane/kozane-rehearsal"):
        rc, text = upgrade(w, prefix=prefix)
        out.append((f"upgrade deny T119: the prefix {prefix} overlaps client-setup's state",
                    rc == 1 and ("touches the system path" in text or "touches the production path" in text)
                    and not ran_prefix_launcher(w), text))

    # T98: another uid's component, through the gate itself (the CLI's
    # tree check refuses the whole tree first under a foreign trusted uid).
    w = prefix_world(base, "uid")
    try:
        H.prefix_gate(GF.PREFIX, H.Seam(str(w.root), os.getuid() + 1), "t")
        got = "accepted"
    except H.GateError as e:
        got = str(e)
    out.append(("gate deny T98: a component owned by another uid is refused, never run",
                f"is owned by uid {os.getuid()}" in got and not ran_prefix_launcher(w), got))
    try:
        H.prefix_gate(GF.PREFIX, H.Seam(str(w.root), os.getuid()), "t")
        got = "accepted"
    except H.GateError as e:
        got = str(e)
    out.append(("gate allow T98: the all-trusted path is accepted and its seams launcher run",
                got == "accepted" and ran_prefix_launcher(w), got))
    return out


def slot(version: int, prev: str, body: str) -> bytes:
    return f"SYNTHETIC slot\nversion={version}\nprev={prev}\nbody={body}\n".encode()


A_BODY, B_BODY = "aa" * 32, "bb" * 32


def slot_world(base, name: str, prefix: str = "", launcher="marker") -> World:
    """write-slot's host: slot A version 4 (body A_BODY), slot B version 3
    (body B_BODY), install-ship's ship.conf and the owner's
    allowed_signers, root's; under a prefix, the prefix's own and its
    seams launcher."""
    w = prefix_world(base, name, launcher) if prefix else fresh(base, name)
    if not prefix:
        host_conf_file(w)
    w.signer = GF.Signer(w.base / "keys", "owner")
    node = H.prefixed(prefix, H.NODE)
    GF.put(w.root, f"{node}/slot-a.bin", slot(4, "11" * 32, A_BODY))
    GF.put(w.root, f"{node}/slot-b.bin", slot(3, "22" * 32, B_BODY))
    GF.put(w.root, H.prefixed(prefix, H.SHIP_CONF), H.render_kv(SHIP).encode())
    GF.put(w.root, H.prefixed(prefix, H.ALLOWED_SIGNERS), w.signer.allowed)
    (w.base / "fleet.toml").write_text("SYNTHETIC fleet\n")
    (w.base / "keys-pub").mkdir()
    (w.base / "keys-pub/ed25519.pub").write_text("SYNTHETIC\n")
    (w.base / "new.bin").write_bytes(slot(5, A_BODY, "cc" * 32))
    GF.export(w.base / "status.json", w.signer)
    return w


def slot_bytes(w: World, prefix: str = "") -> tuple:
    node = H.prefixed(prefix, H.NODE)
    return tuple(w.p(f"{node}/{n}").read_bytes() for n in H.SLOTS)


def write_slot(w: World, file, status, prefix: str = "", timeout: float = None, pin="", **env) -> tuple:
    """Production's write-slot takes the world's pin file unless `pin` is
    another one, or None for none."""
    pin = w.pin_file if pin == "" and not prefix else pin
    return w.setup("write-slot", file, "--status", status, "--fleet", w.base / "fleet.toml", "--keys-pub",
                   w.base / "keys-pub", *(["--prefix", prefix] if prefix else []),
                   *(["--expect-pin", pin] if pin else []), timeout=timeout, **env)


def trust_cases(w: World) -> list:
    """Review 1 T5, on write-slot's host before its good write: the trust
    files, the export and the tool's own production guards, each fault put
    back after its refusal."""
    out = []
    signers, conf = w.p(H.ALLOWED_SIGNERS), w.p(H.SHIP_CONF)
    policy = w.tree / "build/policy/target/release/policy"
    good = slot(5, A_BODY, "cc" * 32)

    def swapped(path: pathlib.Path, make):
        """`path` set aside and `make(path, aside)` in its place; the undo."""
        aside = path.with_name(path.name + ".aside")
        path.rename(aside)
        make(path, aside)

        def undo():
            if path.is_dir() and not path.is_symlink():
                path.rmdir()
            else:
                path.unlink()
            aside.rename(path)
        return undo

    def mode(path: pathlib.Path, bits: int):
        path.chmod(bits)
        return lambda: path.chmod(0o644)

    def rewritten(path: pathlib.Path, data: bytes):
        old, bits = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
        path.write_bytes(data)

        def undo():
            path.write_bytes(old)
            path.chmod(bits)
        return undo

    def exported(**fields):
        """An export of the real shape with `fields` of the last acceptance
        or the top level changed, signed by the owner's key."""
        last = {"id": "x", "boot": "b", "seq": 9, "version": 4, "slot": "A", "release_seq": 3, "receipt": 1,
                "group": "consistent"}
        top = {"time": 100, "gateways": {"gw1": {"floor": 3, "last_accepted": last}}, "releases": {}}
        for k, v in fields.items():
            target = top if k in top else last
            if v is None:
                target.pop(k)
            else:
                target[k] = v
        (w.base / "t5.json").write_text(json.dumps(top))
        w.signer.sign(w.base / "t5.json")
        return lambda: None

    def big():
        (w.base / "t5.json").write_bytes(b" " * (H.STATUS_MAX + 1))
        (w.base / "t5.json.sig").write_bytes(b"x")
        return lambda: None

    def not_regular(name: str):
        GF.export(w.base / "t5.json", w.signer)
        return swapped(w.base / name, lambda p, aside: p.mkdir())

    # T10-7: the export and its signature are opened without following a
    # link and without blocking on a FIFO.
    def linked(name: str):
        GF.export(w.base / "t5.json", w.signer)
        return swapped(w.base / name, lambda p, aside: p.symlink_to(aside))

    def fifo(name: str):
        GF.export(w.base / "t5.json", w.signer)
        return swapped(w.base / name, lambda p, aside: os.mkfifo(p))

    current = w.p(f"{H.NODE}/slot-a.bin")
    for name, fault, status, needle in (
            ("a group-writable allowed_signers", lambda: mode(signers, 0o664), None,
             "allowed_signers is not a regular file of root's that only root can write"),
            ("a world-writable allowed_signers", lambda: mode(signers, 0o646), None,
             "allowed_signers is not a regular file of root's that only root can write"),
            ("a symlinked allowed_signers", lambda: swapped(signers, lambda p, aside: p.symlink_to(aside)), None,
             "allowed_signers: Too many levels of symbolic links"),
            ("an allowed_signers that is a directory", lambda: swapped(signers, lambda p, aside: p.mkdir()), None,
             "allowed_signers is not a regular file of root's that only root can write"),
            ("a group-writable ship.conf", lambda: mode(conf, 0o664), None,
             "ship.conf is not a regular file of root's that only root can write"),
            ("a symlinked ship.conf", lambda: swapped(conf, lambda p, aside: p.symlink_to(aside)), None,
             "ship.conf: Too many levels of symbolic links"),
            ("a ship.conf naming no gateway", lambda: rewritten(conf, H.render_kv({**SHIP, "gateway": "GW"}).encode()),
             None, "ship.conf names no gateway"),
            ("a ship.conf of another shape", lambda: rewritten(conf, b"gateway=gw1\n"), None, "ship.conf: 1 lines"),
            ("an export that is a directory", lambda: not_regular("t5.json"), "t5.json", "t5.json is not a regular file"),
            ("an export signature that is a directory", lambda: not_regular("t5.json.sig"), "t5.json",
             "t5.json.sig is not a regular file"),
            ("an export past STATUS_MAX", big, "t5.json", f"t5.json is larger than {H.STATUS_MAX} bytes"),
            ("an export that is a link", lambda: linked("t5.json"), "t5.json",
             "t5.json: Too many levels of symbolic links"),
            ("an export signature that is a FIFO", lambda: fifo("t5.json.sig"), "t5.json",
             "t5.json.sig is not a regular file"),
            ("a signed export whose last acceptance names no slot", lambda: exported(slot=None), "t5.json",
             "is not a monitor status export: gateway gw1's last acceptance is malformed"),
            ("a signed export whose version is a string", lambda: exported(version="4"), "t5.json",
             "is not a monitor status export: gateway gw1's last acceptance is malformed"),
            ("a signed export whose release_seq is missing", lambda: exported(release_seq=None), "t5.json",
             "is not a monitor status export: gateway gw1's last acceptance is malformed"),
            ("a signed export whose time is a string", lambda: exported(time="100"), "t5.json",
             "is not a monitor status export: no time, releases or gateways"),
            ("a signed export without releases", lambda: exported(releases=None), "t5.json",
             "is not a monitor status export: 'releases'"),
            ("a current slot of another version than the export's",
             lambda: rewritten(current, slot(3, "11" * 32, A_BODY)), None,
             "slot-a.bin holds version 3, the monitor's last acceptance is version 4"),
            ("a current slot the policy tool prints no version for",
             lambda: rewritten(current, slot(4, "11" * 32, A_BODY).replace(b"version=4", b"version=four")), None,
             "policy verify printed no single version and digest line"),
            ("a policy tool that reports SEAMS=1",
             lambda: rewritten(policy, policy.read_bytes().replace(b"SEAMS=0", b"SEAMS=1")), None,
             "reports 'SEAMS=1', not SEAMS=0")):
        undo = fault()
        before = slot_bytes(w)
        w.log.unlink(missing_ok=True)
        try:
            rc, text = write_slot(w, w.base / "new.bin", w.base / (status or "status.json"), timeout=120)
            after = slot_bytes(w)
        finally:
            undo()
        out.append((f"write-slot deny T5: {name}: refused, both slots unchanged, nothing restarted",
                    rc == 1 and needle in text and after == before and good not in after
                    and not any(c.startswith("systemctl restart") for c in w.calls()), text))

    # Another uid's file: through the reader itself (the CLI's tree check
    # refuses the whole tree first under a foreign trusted uid, as in T98).
    for path in (signers, conf):
        got = {}
        for who, uid in (("foreign", os.getuid() + 1), ("root", os.getuid())):
            try:
                got[who] = H.read_root_only(path, H.Seam(str(w.root), uid), "t")
            except H.GateError as e:
                got[who] = str(e)
        out.append((f"trust file deny T5: {path.name} owned by another uid is refused; root's own is read",
                    got["foreign"] == f"t: {path} is not a regular file of root's that only root can write"
                    and got["root"] == path.read_bytes(), repr(got)))
    try:
        got = H.read_root_only(signers, H.Seam(str(w.root), os.getuid()), "t", limit=len(signers.read_bytes()) - 1)
    except H.GateError as e:
        got = str(e)
    out.append(("trust file deny T5: one byte past the bound is refused; at the bound it is read",
                str(got).endswith(f"is larger than {len(signers.read_bytes()) - 1} bytes")
                and H.read_root_only(signers, H.Seam(str(w.root), os.getuid()), "t", limit=len(signers.read_bytes()))
                == signers.read_bytes(), repr(got)))
    return out


def case_review1(base) -> list:
    """Review 1: T11 (the CLIENT_STATE overlap itself), T13 (parse_kv),
    T5 (release-pub's file set)."""
    out = []
    # T11. Every CLIENT_STATE path lies under /etc or /var/lib, so no prefix
    # reaches the overlap rule before SYSTEM_DIRS refuses it (the T119 case
    # above): the rule is held with SYSTEM_DIRS out of the way.
    w = prefix_world(base, "client-state-rule")
    seam = H.Seam(str(w.root), os.getuid())
    real = H.SYSTEM_DIRS
    H.SYSTEM_DIRS = ()
    try:
        got = {}
        for prefix in ("/var/lib/kozane-psk/kozane-rehearsal", "/var/lib/kozane-net/kozane-rehearsal", GF.PREFIX):
            try:
                H.prefix_gate(prefix, seam, "t")
                got[prefix] = "accepted"
            except (H.GateError, OSError) as e:
                got[prefix] = str(e)
    finally:
        H.SYSTEM_DIRS = real
    out.append(("gate deny T119: a prefix under client-setup's state is refused by the overlap rule itself, naming "
                "the path; the rehearsal's own prefix passes",
                "touches the system path /var/lib/kozane-psk" in got["/var/lib/kozane-psk/kozane-rehearsal"]
                and "touches the system path /var/lib/kozane-net" in got["/var/lib/kozane-net/kozane-rehearsal"]
                and got[GF.PREFIX] == "accepted", repr(got)))

    # T13: parse_kv's four refusals, beside the text it takes.
    keys = ("a", "b")
    for name, text, needle in (
            ("no final LF", "a=1\nb=2", "does not end with LF"),
            ("a line too many", "a=1\nb=2\nc=3\n", "3 lines, expected exactly a, b"),
            ("a line too few", "a=1\n", "1 lines, expected exactly a, b"),
            ("keys out of order", "b=2\na=1\n", "line 'b=2', expected key a"),
            ("a line without =", "a=1\nb\n", "line 'b', expected key b"),
            ("an empty value", "a=\nb=2\n", "a: value is empty or not printable ASCII"),
            ("a value with a space", "a=1\nb=2 3\n", "b: value is empty or not printable ASCII"),
            ("a value with a control character", "a=1\nb=2\x7f\n", "b: value is empty or not printable ASCII")):
        try:
            got = repr(H.parse_kv(text, keys))
        except ValueError as e:
            got = str(e)
        out.append((f"parse_kv deny T13: {name}", got == needle, got))
    out.append(("parse_kv allow T13: exactly the keys, in order, printable values",
                H.parse_kv("a=1\nb=x=y~!\n", keys) == {"a": "1", "b": "x=y~!"}, ""))

    # T5: the hand-off's release-pub holds exactly the three key files.
    w = fresh(base, "rel-pub-extra")
    steps = full(w, release=False)
    (w.handoff / "release-pub/extra.pub").write_text("SYNTHETIC extra\n")
    w.log.unlink(missing_ok=True)
    rc, text = w.install_release()
    nothing = not any(w.p(f).exists() for f in (H.LAUNCHER, H.PIN, H.RELEASE_KEYS)) and not untrusted_use(w.calls())
    (w.handoff / "release-pub/extra.pub").unlink()
    rc2, text2 = w.install_release()
    out.append(("install-release deny T5: a release-pub holding another file is refused, nothing installed or run; "
                "without it the install goes through",
                all(r == 0 for _, r, _ in steps) and rc == 1 and "release-pub holds" in text and nothing
                and rc2 == 0 and w.p(H.LAUNCHER).exists(), text + text2))
    return out


def case_write_slot(base) -> list:
    """C5: write-slot derives the slot from the signed export, both ways
    (T54), and refuses every mismatch with both slots unchanged (T73)."""
    out = []
    w = slot_world(base, "ws-a")
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json", HS_POLICY_LOG=str(w.base / "policy.log"))
    a, b = slot_bytes(w)
    out.append(("write-slot allow: an export showing slot A writes B, then restarts kozane-vm.service",
                rc == 0 and a == slot(4, "11" * 32, A_BODY) and b == slot(5, A_BODY, "cc" * 32)
                and f"systemctl restart {H.UNIT}" in w.calls(), text))
    verified = (w.base / "policy.log").read_text().splitlines() if (w.base / "policy.log").exists() else []
    out.append(("write-slot allow T10-1: the file is verified under --keys-pub and --fleet, the current slot under "
                "--keys-pub alone", verified == ["verify --keys-pub keys-pub --slot slot.bin --fleet fleet.toml",
                                                 "verify --keys-pub keys-pub --slot current.bin"], repr(verified)))
    w = slot_world(base, "ws-b")
    GF.export(w.base / "status.json", w.signer, slot="B", version=3)
    (w.base / "new.bin").write_bytes(slot(4, B_BODY, "dd" * 32))
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    a, b = slot_bytes(w)
    out.append(("write-slot allow: an export showing slot B writes A",
                rc == 0 and a == slot(4, B_BODY, "dd" * 32) and b == slot(3, "22" * 32, B_BODY), text))

    w = slot_world(base, "ws-deny")
    other = GF.Signer(w.base / "keys", "other")
    for name, new, status, needle in (
            ("a version other than + 1", slot(6, A_BODY, "cc" * 32), {}, "not 5 (the last accepted + 1)"),
            ("prev equal to the other slot's body", slot(5, B_BODY, "cc" * 32), {}, "prev_sha256 is not the body"),
            ("a mismatched prev", slot(5, "ee" * 32, "cc" * 32), {}, "prev_sha256 is not the body"),
            ("a file policy verify refuses", slot(5, A_BODY, "cc" * 32) + b"refused\n", {}, "policy verify refuses"),
            ("an export signed under another namespace", None, {"namespace": "kozane-tags"}, "is not signed by"),
            ("an export signed by another key", None, {"signer": other}, "is not signed by"),
            ("an export for another gateway", None, {"gateway": "gw2"}, "holds no acceptance for the gateway gw1")):
        (w.base / "deny.bin").write_bytes(new if new is not None else slot(5, A_BODY, "cc" * 32))
        signer = status.pop("signer", w.signer)
        GF.export(w.base / "deny.json", signer, **status)
        before = slot_bytes(w)
        w.log.unlink(missing_ok=True)
        rc, text = write_slot(w, w.base / "deny.bin", w.base / "deny.json")
        out.append((f"write-slot deny: {name}: refused, both slots unchanged, nothing restarted",
                    rc == 1 and needle in text and slot_bytes(w) == before
                    and not any(c.startswith("systemctl restart") for c in w.calls()), text))
    # T10-1: the file is verified under the operator's --fleet and
    # --keys-pub, each fault put back after its refusal.
    before = slot_bytes(w)
    (w.base / "fleet.toml").write_text("SYNTHETIC fleet\nreject\n")
    w.log.unlink(missing_ok=True)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    (w.base / "fleet.toml").write_text("SYNTHETIC fleet\n")
    out.append(("write-slot deny T10-1: a fleet whose node rejects the slot: refused, both slots unchanged, "
                "nothing restarted",
                rc == 1 and "the fleet's node rejects the slot" in text and slot_bytes(w) == before
                and not any(c.startswith("systemctl restart") for c in w.calls()), text))
    (w.base / "keys-pub/reject").write_text("SYNTHETIC\n")
    w.log.unlink(missing_ok=True)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    (w.base / "keys-pub/reject").unlink()
    out.append(("write-slot deny T10-1: keys-pub under which the slot does not verify: refused, both slots "
                "unchanged, nothing restarted",
                rc == 1 and "do not verify under --keys-pub" in text and slot_bytes(w) == before
                and not any(c.startswith("systemctl restart") for c in w.calls()), text))
    # RD-1: the shipped policy build carries the fleet's roster pin, not the
    # throwaway one a rehearsal rebuilt it with.
    other_pin = w.base / "other-pin"
    other_pin.write_text("00" * 32 + "\n")
    for name, pin, needle in (("no --expect-pin", None, "write-slot needs --expect-pin F"),
                              ("a policy build pinned to another roster", other_pin, f"pins {PIN}, {other_pin} says")):
        before = slot_bytes(w)
        w.log.unlink(missing_ok=True)
        rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json", pin=pin)
        out.append((f"write-slot deny RD-1: {name}: refused, both slots unchanged, nothing restarted",
                    rc == 1 and needle in text and slot_bytes(w) == before
                    and not any(c.startswith("systemctl restart") for c in w.calls()), text))
    out += trust_cases(w)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    out.append(("write-slot allow: the correct write on the same host (the denies' pair)", rc == 0, text))
    # S10-4: the export last taken again is a retry of that write and
    # nothing else.
    w.log.unlink(missing_ok=True)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    out.append(("write-slot allow S10-4: a retry with the export last taken, the slot already holding the file, "
                "writes the same bytes and restarts",
                rc == 0 and slot_bytes(w)[1] == slot(5, A_BODY, "cc" * 32)
                and f"systemctl restart {H.UNIT}" in w.calls(), text))
    (w.base / "other.bin").write_bytes(slot(5, A_BODY, "dd" * 32))
    before = slot_bytes(w)
    w.log.unlink(missing_ok=True)
    rc, text = write_slot(w, w.base / "other.bin", w.base / "status.json")
    out.append(("write-slot deny S10-4: the export last taken with another file for the slot it wrote: refused, "
                "both slots unchanged, nothing restarted",
                rc == 1 and "no newer than the last one this host took" in text and slot_bytes(w) == before
                and not any(c.startswith("systemctl restart") for c in w.calls()), text))
    GF.export(w.base / "stale.json", w.signer, time=99, version=5, slot="B")
    (w.base / "stale.bin").write_bytes(slot(6, "cc" * 32, "ff" * 32))
    before = slot_bytes(w)
    rc, text = write_slot(w, w.base / "stale.bin", w.base / "stale.json")
    out.append(("write-slot deny T54: an export older than the last one taken is refused, both slots unchanged",
                rc == 1 and "older than the export of 100" in text and slot_bytes(w) == before, text))

    w = slot_world(base, "ws-prefix", prefix=GF.PREFIX)
    root_signer = GF.Signer(w.base / "keys", "root-owner")
    GF.put(w.root, H.ALLOWED_SIGNERS, root_signer.allowed)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json", prefix=GF.PREFIX)
    a, b = slot_bytes(w, GF.PREFIX)
    out.append(("write-slot allow: under the prefix past the gate, the test signer's export in the prefix's "
                "allowed_signers, the rehearsal's unit restarted",
                rc == 0 and b == slot(5, A_BODY, "cc" * 32) and any(c.startswith(f"systemd-run --unit={REHEARSAL_UNIT}")
                                                                    for c in w.calls())
                and not any(c == f"systemctl restart {H.UNIT}" for c in w.calls()), text))
    w = slot_world(base, "ws-noprefix-test-signer")
    GF.put(w.root, H.ALLOWED_SIGNERS, GF.Signer(w.base / "keys", "root-owner").allowed)
    before = slot_bytes(w)
    rc, text = write_slot(w, w.base / "new.bin", w.base / "status.json")
    out.append(("write-slot deny S77: without a prefix the test signer's export is refused (/etc/kozane's "
                "allowed_signers only)", rc == 1 and "is not signed by" in text and slot_bytes(w) == before, text))
    return out


def case_install_ship(base) -> list:
    """M11 plan C1: install-ship's writes, its fingerprint compare, the
    logrotate refusal, the pins never rewritten; the installed copy runs."""
    out = []
    island, island_fp = ed25519_pub(1)
    monitor, monitor_fp = ed25519_pub(2)

    def ship(w: World, *, fps=(island_fp, monitor_fp), gateway="gw1", extra=(), address="192.0.2.13",
             keys=True) -> tuple:
        if keys:
            (w.base / "island.pub").write_text(island)
            (w.base / "monitor.pub").write_text(monitor)
        return w.setup("install-ship", "--gateway", gateway, "--island", address, "--island-port", "22",
                       "--hop-user", "kozane-hop", "--inbox-user", "kozane-inbox", "--inbox-port", "3843",
                       "--island-host-key", w.base / "island.pub", "--island-fingerprint", fps[0],
                       "--monitor-host-key", w.base / "monitor.pub", "--monitor-fingerprint", fps[1], *extra)

    known = f"ul9c-island {' '.join(island.split()[:2])}\nul9c {' '.join(monitor.split()[:2])}\n"

    def nothing_written(w: World) -> bool:
        return not any(w.p(f).exists() for f in (H.SHIP_CONF, H.SHIP_KNOWN_HOSTS, H.SHIP_KEY,
                                                 "/etc/systemd/system/kozane-capture-ship.timer")) \
            and not any(c.startswith(("ssh-keygen", "systemctl enable")) for c in w.calls())

    w = fresh(base, "ship")
    # Another package's rule: not the console log's, so allowed.
    w.p("/etc/logrotate.d").mkdir(parents=True)
    w.p("/etc/logrotate.d/rsyslog").write_text("/var/log/syslog {\n  rotate 7\n}\n# not /var/log/kozane\n")
    rc, text = ship(w)
    known = w.p(H.SHIP_KNOWN_HOSTS).read_text() if w.p(H.SHIP_KNOWN_HOSTS).exists() else ""
    out.append(("install-ship: both host keys pinned under capture-ship's aliases, the conf in its key order",
                rc == 0 and known == f"ul9c-island {' '.join(island.split()[:2])}\nul9c {' '.join(monitor.split()[:2])}\n"
                and w.p(H.SHIP_CONF).read_text() == "gateway=gw1\nisland=192.0.2.13\nisland_port=22\nhop_user=kozane-hop\n"
                                                   "inbox_user=kozane-inbox\ninbox_port=3843\n"
                and all(stat.S_IMODE(w.p(f).stat().st_mode) == 0o600 for f in (H.SHIP_CONF, H.SHIP_KNOWN_HOSTS)),
                text + known))
    out.append(("install-ship: the key made once, its public half and fingerprint printed, the timer enabled",
                rc == 0 and "ssh-keygen -q -t ed25519 -N  -C kozane-ship@gw1 -f $ROOT/etc/kozane/ship/id" in w.calls()
                and re.search(r"shipping key for monitorhost: ssh-ed25519 \S+ \(SHA256:[A-Za-z0-9+/]{43}\)", text)
                and "systemctl enable --now kozane-capture-ship.timer" in w.calls()
                and stat.S_IMODE(w.p("/etc/kozane/ship").stat().st_mode) == 0o700, text + "\n".join(w.calls())))
    timer = w.p("/etc/systemd/system/kozane-capture-ship.timer")
    timer = timer.read_text() if timer.exists() else ""
    out.append(("install-ship: the timer's period is hostspec's SHIP_PERIOD_S, the one number the monitor host sizes "
                "its inbox by, and no more than D4's minute",
                re.findall(r"(?m)^OnUnitActiveSec=(.*)$", timer) == [f"{H.SHIP_PERIOD_S}s"] and 0 < H.SHIP_PERIOD_S <= 60,
                timer))
    lib = w.p("/usr/local/lib/kozane/ship")
    r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import hostspec; "
                        "print(hostspec.capture_const('CAPTURE_MAX'))", str(lib / "tools")],
                       capture_output=True, text=True)
    unit = w.p("/etc/systemd/system/kozane-capture-ship.service").read_text()
    out.append(("install-ship: the installed copy reads CAPTURE_MAX from its own layout source, the unit runs it",
                r.returncode == 0 and r.stdout.strip() == str(64 << 20)
                and "ExecStart=/usr/bin/python3 -I /usr/local/lib/kozane/ship/tools/capture-ship run" in unit
                and (lib / "tools/capture-ship").read_bytes() == (ROOT / "tools/capture-ship").read_bytes(),
                r.stdout + r.stderr + unit))
    pub = w.p(H.SHIP_KEY + ".pub").read_text()
    w.log.unlink()
    rc, text = ship(w)
    out.append(("install-ship: a re-run changes nothing and keeps the key",
                rc == 0 and changing(w.calls()) == [] and w.p(H.SHIP_KEY + ".pub").read_text() == pub,
                text + "\n".join(w.calls())))
    rc, text = ship(w, gateway="gw2")
    out.append(("install-ship deny: a different ship.conf is never rewritten",
                rc == 1 and "ship.conf exists and differs" in text and "gateway=gw1\n" in w.p(H.SHIP_CONF).read_text(), text))

    w = fresh(base, "ship-pin")
    w.p(H.SHIP_KNOWN_HOSTS).parent.mkdir(parents=True)
    w.p(H.SHIP_KNOWN_HOSTS).write_text("ul9c-island ssh-ed25519 AAAAold\n")
    rc, text = ship(w)
    out.append(("install-ship deny: a different known_hosts pin is never rewritten",
                rc == 1 and "known_hosts exists and differs" in text
                and w.p(H.SHIP_KNOWN_HOSTS).read_text() == "ul9c-island ssh-ed25519 AAAAold\n"
                and not w.p(H.SHIP_CONF).exists(), text))

    for name, fps, needle in (
            ("ul9c-island's", (monitor_fp, monitor_fp), f"--island-host-key {base}/ship-island-fp/island.pub has fingerprint {island_fp}"),
            ("ul9c's", (island_fp, island_fp), f"has fingerprint {monitor_fp}, not the compared {island_fp}")):
        w = fresh(base, f"ship-{'island' if name.startswith('ul9c-') else 'monitor'}-fp")
        rc, text = ship(w, fps=fps)
        out.append((f"install-ship deny: {name} host key off the compared fingerprint, nothing written",
                    rc == 1 and needle in text and nothing_written(w), text))

    w = fresh(base, "ship-logrotate")
    w.p("/etc/logrotate.d").mkdir(parents=True)
    w.p("/etc/logrotate.d/kozane").write_text("/var/log/kozane/console.log {\n  size 10M\n}\n")
    rc, text = ship(w)
    out.append(("install-ship deny: a logrotate rule naming /var/log/kozane, nothing written",
                rc == 1 and "/etc/logrotate.d/kozane names /var/log/kozane" in text and nothing_written(w), text))

    w = fresh(base, "ship-badkey")
    rsa = base64.b64encode(b"\0\0\0\x07ssh-rsa" + b"\1" * 64).decode()
    (w.base / "island.pub").write_text(f"ssh-rsa {rsa} root@synthetic\n")
    rc, text = w.setup("install-ship", "--gateway", "gw1", "--island", "192.0.2.13", "--island-port", "22",
                       "--hop-user", "kozane-hop", "--inbox-user", "kozane-inbox", "--inbox-port", "3843",
                       "--island-host-key", w.base / "island.pub", "--island-fingerprint", island_fp,
                       "--monitor-host-key", w.base / "monitor.pub", "--monitor-fingerprint", monitor_fp)
    out.append(("install-ship deny: a host key that is not ssh-ed25519",
                rc == 1 and "is not one ssh-ed25519 public key" in text, text))

    w = fresh(base, "ship-gw")
    rc, text = ship(w, gateway="GW/1")
    out.append(("install-ship deny: a gateway name outside [a-z0-9_-], nothing written",
                rc == 1 and "is not a gateway name" in text and nothing_written(w), text))

    # Review 1 S8: what goes into ssh's ProxyCommand.
    w = fresh(base, "ship-scoped")
    rc, text = ship(w, address="fe80::1%eth0")
    out.append(("install-ship deny S8: a scoped address (`%` is a ProxyCommand token), nothing written",
                rc == 1 and "--island 'fe80::1%eth0' is not an IP address" in text and nothing_written(w), text))
    w = fresh(base, "ship-v6")
    rc, text = ship(w, address="2001:DB8::13")
    out.append(("install-ship allow S8: an unscoped address is written in its canonical form",
                rc == 0 and "island=2001:db8::13\n" in w.p(H.SHIP_CONF).read_text(), text))

    # Review 1 S10: a key file is read through one bounded private copy.
    def fifo(path: pathlib.Path):
        os.mkfifo(path)

        def feed():
            try:
                with open(path, "w") as f:
                    f.write(island)
            except OSError:
                pass
        t = threading.Thread(target=feed)
        t.start()
        return t

    for name, make, needle in (
            ("a symlink to the key", lambda p: os.symlink(p.with_name("real.pub"), p), "Too many levels of symbolic links"),
            ("a FIFO that yields the key", fifo, "is not a regular file or a directory"),
            ("a key file past 4096 bytes", lambda p: p.write_text(island.strip() + "x" * 4096 + "\n"),
             "is larger than 4096 bytes")):
        for flag in ("island", "monitor"):
            w = fresh(base, f"ship-named-{name.split()[1]}-{flag}")
            (w.base / "island.pub").write_text(island)
            (w.base / "monitor.pub").write_text(monitor)
            (w.base / "real.pub").write_text(island if flag == "island" else monitor)
            (w.base / f"{flag}.pub").unlink()
            feeder = make(w.base / f"{flag}.pub")
            rc, text = ship(w, keys=False)
            if isinstance(feeder, threading.Thread):
                # A feeder nobody opened for is let go.
                os.close(os.open(w.base / f"{flag}.pub", os.O_RDONLY | os.O_NONBLOCK))
                feeder.join()
            out.append((f"install-ship deny S10: --{flag}-host-key naming {name}, nothing written",
                        rc == 1 and f"--{flag}-host-key" in text and needle in text and nothing_written(w), text))

    # Review 1 T5: each name install-ship writes into ssh's argv.
    for flag, value, needle in (
            ("--island", "bad_host", "--island 'bad_host' is not an IP address"),
            ("--island", "host;id", "--island 'host;id' is not an IP address"),
            ("--hop-user", "Root", "--hop-user 'Root' is not a user name"),
            ("--inbox-user", "9inbox", "--inbox-user '9inbox' is not a user name"),
            ("--island-port", "0", "--island-port '0' is not a port"),
            ("--inbox-port", "65536", "--inbox-port '65536' is not a port")):
        w = fresh(base, f"ship-name-{flag[2:]}-{len(out)}")
        (w.base / "island.pub").write_text(island)
        (w.base / "monitor.pub").write_text(monitor)
        args = {"--gateway": "gw1", "--island": "192.0.2.13", "--island-port": "22", "--hop-user": "kozane-hop",
                "--inbox-user": "kozane-inbox", "--inbox-port": "3843", "--island-host-key": w.base / "island.pub",
                "--island-fingerprint": island_fp, "--monitor-host-key": w.base / "monitor.pub",
                "--monitor-fingerprint": monitor_fp, flag: value}
        rc, text = w.setup("install-ship", *(x for kv in args.items() for x in kv))
        out.append((f"install-ship deny T5: {flag} {value}: refused, nothing written",
                    rc == 1 and needle in text and nothing_written(w), text))
    # T14-7: the shipper's sandbox has no AF_UNIX, and a resolver may need
    # one: the island is an address, never a name.
    for name, address in (("a host name", "ul9c-island.example"), ("an empty --island", "")):
        w = fresh(base, f"ship-name-{len(out)}")
        rc, text = ship(w, address=address)
        out.append((f"install-ship deny T14-7: {name} is refused, naming the address to give; nothing written",
                    rc == 1 and f"--island {address!r} is not an IP address: give the island's address, not a host "
                    "name" in text and nothing_written(w), text))

    w = fresh(base, "ship-dry")
    snap = snapshot(w.root)
    rc, text = ship(w, extra=("--dry-run",))
    out.append(("install-ship: --dry-run writes nothing and runs no changing command",
                rc == 0 and changing(w.calls()) == [] and snapshot(w.root) == snap and "dry-run: would" in text,
                text + "\n".join(changing(w.calls()))))

    # M11 plan C8 leg 4: under a rehearsal prefix, past the gate.
    P = GF.PREFIX
    pp = lambda w, fixed: w.p(H.prefixed(P, fixed))
    text_at = lambda path: path.read_text() if path.is_file() else ""
    runtime_unit = f"{H.RUNTIME_UNIT_DIR}/kozane-rehearsal-capture-ship.service"
    conf_text = ("gateway=gw1\nisland=192.0.2.13\nisland_port=22\nhop_user=kozane-hop\ninbox_user=kozane-inbox\n"
                 "inbox_port=3843\n")

    def outside(w: World) -> dict:
        """Everything under the root but the prefix and the one runtime unit
        (with its directory's mtime)."""
        return {k: v for k, v in snapshot(w.root).items()
                if not k.startswith(str(w.p(P))) and k not in (str(w.p(runtime_unit)), str(w.p(H.RUNTIME_UNIT_DIR)))}

    def ship_prefix(w: World, prefix: str = P, **kw) -> tuple:
        return ship(w, extra=("--prefix", prefix), **kw)

    w = prefix_world(base, "ship-prefix")
    # rehearse-deploy's prepare wrote the prefix's ship.conf already.
    GF.put(w.root, H.prefixed(P, H.SHIP_CONF), conf_text.encode(), 0o600)
    w.p(H.RUNTIME_UNIT_DIR).mkdir(parents=True)
    before = outside(w)
    rc, text = ship_prefix(w)
    lib = pp(w, "/usr/local/lib/kozane/ship")
    out.append(("install-ship prefix allow: the conf, both pins, the key, the state directory and the program are "
                "the prefix's",
                rc == 0 and text_at(pp(w, H.SHIP_CONF)) == conf_text
                and text_at(pp(w, H.SHIP_KNOWN_HOSTS)) == known
                and all(stat.S_IMODE(pp(w, f).stat().st_mode) == 0o600 for f in (H.SHIP_CONF, H.SHIP_KNOWN_HOSTS))
                and f"ssh-keygen -q -t ed25519 -N  -C kozane-ship@gw1 -f $ROOT{P}/etc/kozane/ship/id" in w.calls()
                and stat.S_IMODE(pp(w, "/etc/kozane/ship").stat().st_mode) == 0o700
                and stat.S_IMODE(pp(w, "/var/lib/kozane/ship").stat().st_mode) == 0o700
                and (lib / "tools/capture-ship").read_bytes() == (ROOT / "tools/capture-ship").read_bytes()
                and (lib / "tools/hostspec.py").is_file() and (lib / "crates/layout/src/lib.rs").is_file()
                and re.search(r"shipping key for monitorhost: ssh-ed25519 \S+ \(SHA256:[A-Za-z0-9+/]{43}\)", text)
                and text.rstrip().endswith(f"install-ship done under the prefix {P}: "
                                           "kozane-rehearsal-capture-ship.service is written, not started"),
                text + "\n".join(w.calls())))
    out.append(("install-ship prefix allow: nothing is written at a production path",
                rc == 0 and outside(w) == before,
                "\n".join(sorted(k for k in {*outside(w), *before} if outside(w).get(k) != before.get(k)))))
    unit = text_at(w.p(runtime_unit))
    out.append(("install-ship prefix allow: one unit in the runtime directory running the prefix's copy with "
                "--prefix on the prefix's paths; no timer, nothing enabled or started",
                rc == 0 and os.listdir(w.p(H.RUNTIME_UNIT_DIR)) == ["kozane-rehearsal-capture-ship.service"]
                and f"ExecStart=/usr/bin/python3 -I {P}/usr/local/lib/kozane/ship/tools/capture-ship run --prefix {P}\n" in unit
                and f"ReadWritePaths={P}/var/log/kozane\n" in unit and f"BindPaths={P}/var/lib/kozane/ship\n" in unit
                and "ProtectSystem=strict\n" in unit and "CapabilityBoundingSet=\n" in unit
                and [c for c in w.calls() if c.startswith("systemctl")] == ["systemctl daemon-reload"]
                and not any("timer" in c for c in w.calls()), unit + "\n".join(w.calls())))
    pub = text_at(pp(w, H.SHIP_KEY + ".pub"))
    w.log.unlink()
    rc, text = ship_prefix(w)
    out.append(("install-ship prefix allow: a re-run changes nothing and keeps the key",
                rc == 0 and changing(w.calls()) == [] and pub and text_at(pp(w, H.SHIP_KEY + ".pub")) == pub,
                text + "\n".join(w.calls())))
    rc, text = ship_prefix(w, gateway="gw2")
    out.append(("install-ship prefix deny: a ship.conf at the prefix that differs is never rewritten",
                rc == 1 and f"{P}/etc/kozane/ship.conf exists and differs" in text
                and text_at(pp(w, H.SHIP_CONF)) == conf_text, text))

    def ship_target(w: World) -> tuple:
        return snapshot(w.root), [c for c in w.calls() if c.startswith(("ssh-keygen", "systemctl"))]

    out += gate_cases(base, "install-ship", ship_prefix, ship_target, lambda name, l: prefix_world(base, name, l))
    for name, prefix, needle in (
            ("a prefix no rehearsal makes", "/srv/other", "its last component must start with kozane-rehearsal"),
            ("a prefix systemd would read as more than a path", "/srv/kozane-rehearsal %h",
             "'/srv/kozane-rehearsal %h' has a character outside [A-Za-z0-9._/-]")):
        w = prefix_world(base, f"ship-prefix-{prefix.split('/')[-1].replace(' ', '-').replace('%', '')}")
        GF.place_launcher(w.root, GF.launcher(), prefix=prefix)
        before = snapshot(w.root)
        rc, text = ship_prefix(w, prefix)
        out.append((f"install-ship prefix deny: {name} ({prefix}): refused, nothing written",
                    rc == 1 and needle in text and snapshot(w.root) == before
                    and not any(c.startswith(("ssh-keygen", "systemctl")) for c in w.calls()), text))
    # hostspec's gate refuses that prefix first; the unit's own check
    # stays for any caller that reaches it past another gate.
    try:
        got = host_setup().rehearsal_ship_unit("/srv/kozane-rehearsal %h").decode()
    except host_setup().Refused as e:
        got = str(e)
    out.append(("install-ship prefix deny: the unit refuses a prefix systemd would read as more than a path",
                "cannot be written into a unit" in got, got))

    w = fresh(base, "ship-prod-bytes")
    rc, text = ship(w)
    out.append(("install-ship: without --prefix the service is production's own text, nothing in the runtime "
                "directory or under a prefix",
                rc == 0 and w.p("/etc/systemd/system/kozane-capture-ship.service").read_text() == PRODUCTION_SHIP_UNIT
                and not w.p(H.RUNTIME_UNIT_DIR).exists() and not w.p(P).exists()
                and text.rstrip().endswith("host-setup: install-ship done"), text))
    # S10-2: the sandbox, line by line, in the unit installed and in the
    # rehearsal's (both are ship_unit's).
    units = (w.p("/etc/systemd/system/kozane-capture-ship.service").read_text().splitlines(),
             host_setup().rehearsal_ship_unit(P).decode().splitlines())
    for name in ("install-ship unit S10-2: PrivateDevices=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: ProtectKernelTunables=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: ProtectKernelModules=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: ProtectKernelLogs=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: ProtectControlGroups=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: ProtectClock=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: RestrictNamespaces=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: RestrictSUIDSGID=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: LockPersonality=yes in production's and the rehearsal's",
                 "install-ship unit S10-2: SystemCallFilter=@system-service in production's and the rehearsal's",
                 "install-ship unit S11-3: InaccessiblePaths=/etc/ssh /etc/shadow /etc/gshadow in production's and the "
                 "rehearsal's",
                 "install-ship unit S11-3: SystemCallArchitectures=native in production's and the rehearsal's"):
        line = name.split(": ")[1].split(" in production's")[0]
        out.append((name, all(lines.count(line) == 1 for lines in units), "\n".join(units[1])))
    # S12-1: uid 0 with no capability still reads every root 0600 file, so
    # what the shipper sees of Kozane's is an allow-list, in each unit.
    prod, rehearsal = units
    for name, want in (
            ("install-ship unit S12-1: /etc/kozane and /var/lib/kozane are empty read-only tmpfs in production's",
             (prod, "TemporaryFileSystem=/etc/kozane:ro /var/lib/kozane:ro")),
            ("install-ship unit S12-1: production's and the prefix's /etc/kozane and /var/lib/kozane are empty "
             "read-only tmpfs in the rehearsal's",
             (rehearsal, f"TemporaryFileSystem=/etc/kozane:ro /var/lib/kozane:ro {P}/etc/kozane:ro "
                         f"{P}/var/lib/kozane:ro")),
            ("install-ship unit S12-1: only ship.conf and ship/ are bound read-only in production's",
             (prod, "BindReadOnlyPaths=/etc/kozane/ship.conf /etc/kozane/ship")),
            ("install-ship unit S12-1: only the prefix's ship.conf and ship/ are bound read-only in the rehearsal's",
             (rehearsal, f"BindReadOnlyPaths={P}/etc/kozane/ship.conf {P}/etc/kozane/ship")),
            ("install-ship unit S12-1: only the state's directory is bound writable in production's",
             (prod, "BindPaths=/var/lib/kozane/ship")),
            ("install-ship unit S12-1: only the console logs are ReadWritePaths in production's",
             (prod, "ReadWritePaths=/var/log/kozane")),
            ("install-ship unit S12-1: production's console logs are out of the rehearsal's reach",
             (rehearsal, "InaccessiblePaths=-/var/log/kozane")),
            ("install-ship unit S12-1: RestrictAddressFamilies=AF_INET AF_INET6 in production's",
             (prod, "RestrictAddressFamilies=AF_INET AF_INET6")),
            ("install-ship unit S12-1: RestrictAddressFamilies=AF_INET AF_INET6 in the rehearsal's",
             (rehearsal, "RestrictAddressFamilies=AF_INET AF_INET6"))):
        lines, line = want
        out.append((name, lines.count(line) == 1, "\n".join(lines)))
    out.append(("install-ship unit S12-1: no AF_UNIX in production's or the rehearsal's (no D-Bus, no docker.sock)",
                not any("AF_UNIX" in line for lines in units for line in lines), "\n".join(units[1])))
    reach = ("BindReadOnlyPaths=", "BindPaths=", "ReadWritePaths=", "ReadOnlyPaths=")
    for name, lines, top in (("production's", prod, ""), ("the rehearsal's", rehearsal, P)):
        key = pathlib.PurePosixPath(f"{top}{H.SWTPM_KEY}")
        bound = [pathlib.PurePosixPath(w.lstrip("-")) for line in lines if line.startswith(reach)
                 for w in line.split("=", 1)[1].split()]
        out.append((f"install-ship unit S12-1: neither swtpm.key nor a directory above it is bound in {name}",
                    bound != [] and not any(b == key or b in key.parents for b in bound), "\n".join(lines)))
    return out


# A kill during the key lines' rewrite (M11 plan C7): the rename of the
# staged file over them kills the process, as a power cut would.
KILL_AT_KEYS = ("import os, runpy, signal, sys\nreal = os.rename\n"
                "def rename(a, b, *k, **kw):\n"
                "    if str(b).endswith('/authorized_keys'):\n"
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(a, b, *k, **kw)\n"
                "os.rename = rename\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
# `exchange store` never answering: its run reaches the timeout.
STORE_HANGS = ("import runpy, subprocess, sys\nreal = subprocess.run\n"
               "def run(argv, *a, **k):\n"
               "    if 'store' in argv and 'timeout' in k:\n"
               "        raise subprocess.TimeoutExpired(argv, k['timeout'])\n"
               "    return real(argv, *a, **k)\n"
               "subprocess.run = run\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
XCHG_KEYS = "/etc/kozane/exchange/authorized_keys"


def checkout(w: World, name: str) -> pathlib.Path:
    """A second checkout of the tree at the same commit (a new tag's)."""
    t2 = w.base / name
    shutil.copytree(w.tree, t2, symlinks=True)
    return t2


# The far end of the monitor link (ops automation plan C8), as ssh reaches
# it: this stand-in logs its argv and runs the real `monitorhost link` for
# the request ssh would carry, under the monitor's root.
LINK_SSH = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
conf = json.load(open(__CONF__))
with open(conf["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
r = subprocess.run([sys.executable, "-B", conf["monitorhost"], "link", "gw1", "--root", conf["mon"], "--trusted-uid",
                    str(os.getuid())], env={**os.environ, "SSH_ORIGINAL_COMMAND": sys.argv[-1]})
sys.exit(r.returncode)
'''
LINK_REL, LINK_ATT, LINK_T = "ab" * 32, "cd" * 32, 1_800_000_000


def case_link_ship(base) -> list:
    """install-ship --link-key's key and units; link-ship's pushes through
    the link (the real `monitorhost link` behind a stand-in ssh) and its
    status pull into the spool by `exchange store`."""
    import xfer
    out = []
    island, island_fp = ed25519_pub(1)
    monitor, monitor_fp = ed25519_pub(2)
    w = fresh(base, "link-ship")
    (w.base / "island.pub").write_text(island)
    (w.base / "monitor.pub").write_text(monitor)
    ship = ["install-ship", "--gateway", "gw1", "--island", "192.0.2.13", "--island-port", "22", "--hop-user",
            "kozane-hop", "--inbox-user", "kozane-inbox", "--inbox-port", "3843", "--island-host-key",
            w.base / "island.pub", "--island-fingerprint", island_fp, "--monitor-host-key", w.base / "monitor.pub",
            "--monitor-fingerprint", monitor_fp]
    rc, text = w.setup(*ship, "--link-key")
    unit = w.p("/etc/systemd/system/kozane-link-ship.service")
    unit = unit.read_text() if unit.exists() else ""
    timer = w.p("/etc/systemd/system/kozane-link-ship.timer")
    timer = timer.read_text() if timer.exists() else ""
    out.append(("install-ship --link-key: the link key made, printed for install-link; the 5-minute timer enabled",
                rc == 0 and "ssh-keygen -q -t ed25519 -N  -C kozane-link@gw1 -f $ROOT/etc/kozane/ship/link-id" in w.calls()
                and re.search(r"link key for `monitorhost install-link --link-key gw1`: ssh-ed25519 \S+ SHA256:", text)
                and "systemctl enable --now kozane-link-ship.timer" in w.calls()
                and re.findall(r"(?m)^OnUnitActiveSec=(.*)$", timer) == ["5min"], text + timer))
    out.append(("install-ship --link-key: the service runs link-ship from this checkout at its commit",
                f"ExecStart=/usr/bin/python3 -I {w.tree}/tools/host-setup link-ship --expect-commit {w.commit}\n" in unit,
                unit))
    w.log.unlink()
    rc, text = w.setup(*ship, "--link-key")
    out.append(("install-ship --link-key: a re-run changes nothing", rc == 0 and changing(w.calls()) == [],
                text + "\n".join(w.calls())))

    # The exchange's spool (the test's uid its owner), and the monitor's link.
    spool = w.p(xfer.SPOOL)
    spool.mkdir(parents=True)
    for kind, ident, files in (("status-sig", str(LINK_T - 60), {"status.json": b"T", "status.json.sig": b"O"}),
                               ("attestation", LINK_ATT, {"attestation": b"A"}),
                               ("release", LINK_REL, {"release/manifest": b"M", "ack.sig": b"S"})):
        src = w.base / f"src-{kind}"
        for name, data in files.items():
            (src / name).parent.mkdir(parents=True, exist_ok=True)
            (src / name).write_bytes(data)
        with xfer.Spool(spool) as s, xfer.pack(src) as stream:
            xfer.put(s, kind, ident, stream)
    mon = w.base / "mon"
    for d in ("artifacts/release", "artifacts/bundle", "artifacts/attestation", "artifacts/status-sig",
              "artifacts/.arrived/release", "artifacts/.arrived/bundle", "artifacts/.arrived/attestation",
              "artifacts/.arrived/status-sig", "rejected", f"outbox/{LINK_T}"):
        (mon / "var/spool/kozane/link" / d).mkdir(parents=True)
    (mon / f"var/spool/kozane/link/outbox/{LINK_T}/status.json").write_text(json.dumps({"time": LINK_T}))
    (mon / f"var/spool/kozane/link/outbox/{LINK_T}/status.json.monitor-sig").write_text("SYNTHETIC sig\n")
    stub_conf, stub_log = w.base / "link-ssh.json", w.base / "link-ssh.log"
    stub_conf.write_text(json.dumps({"log": str(stub_log), "mon": str(mon), "monitorhost": str(ROOT / "tools/monitorhost")}))
    stub = w.base / "link-ssh"
    stub.write_text(LINK_SSH.replace("__CONF__", repr(str(stub_conf))))
    stub.chmod(0o755)

    def link_ship() -> tuple:
        return w.setup("link-ship", "--ssh", stub)

    def calls() -> list:
        return [json.loads(x) for x in stub_log.read_text().splitlines()] if stub_log.exists() else []
    arts = mon / "var/spool/kozane/link/artifacts"
    rc, text = link_ship()
    sent = [c[-1] for c in calls()]
    out.append(("link-ship: the release, then the attestation, put to the link; the status pulled last",
                rc == 0 and sent == [f"put release {LINK_REL}", f"put attestation {LINK_ATT}",
                                     f"put status-sig {LINK_T - 60}", "status"]
                and (arts / "release" / LINK_REL / "release/manifest").read_bytes() == b"M"
                and (arts / "attestation" / LINK_ATT / "attestation").read_bytes() == b"A", text + repr(sent)))
    out.append(("link-ship: the owner's status-sig put to the link after the other kinds (A0 H2)",
                rc == 0 and (arts / "status-sig" / str(LINK_T - 60) / "status.json.sig").is_file()
                and (arts / "status-sig" / str(LINK_T - 60) / "status.json.sig").read_bytes() == b"O",
                text + repr(sent)))
    stored = spool / "status" / str(LINK_T)
    out.append(("link-ship: the status stored in the spool as status/<its time> by exchange store",
                stored.is_dir() and (stored / "status.json").read_text() == json.dumps({"time": LINK_T})
                and (stored / "status.json.monitor-sig").read_text() == "SYNTHETIC sig\n", text))
    argv = calls()[0] if calls() else []
    proxy = next((x for x in argv if x.startswith("ProxyCommand=")), "")
    out.append(("link-ship: ssh pinned and batch, the link key through the island's hop by the shipping key",
                all(o in argv for o in ("StrictHostKeyChecking=yes", "BatchMode=yes", "HostKeyAlias=ul9c",
                                        f"UserKnownHostsFile={w.p(H.SHIP_KNOWN_HOSTS)}"))
                and argv[argv.index("-i") + 1] == str(w.p("/etc/kozane/ship/link-id"))
                and argv[argv.index("-l") + 1] == "kozane-link"
                and f"-i {w.p(H.SHIP_KEY)} " in proxy and "HostKeyAlias=ul9c-island" in proxy
                and "-W 127.0.0.1:3843 kozane-hop@192.0.2.13" in proxy, repr(argv)))
    stub_log.unlink()
    before = sorted(str(p.relative_to(spool)) for p in spool.rglob("*"))
    rc, text = link_ship()
    out.append(("link-ship: a second run puts nothing acknowledged and stores nothing again",
                rc == 0 and [c[-1] for c in calls()] == ["status"] and "stored already" in text
                and sorted(str(p.relative_to(spool)) for p in spool.rglob("*")) == before, text))
    shutil.rmtree(stored)
    rc, text = w.setup("link-ship", "--ssh", stub, wrap=STORE_HANGS)
    out.append(("link-ship deny: an exchange store that does not answer is named and fails the run for the next",
                rc == 1 and "link-ship: status: " in text and "timed out after 600 seconds" in text
                and "not done: status; the next run tries again" in text and "Traceback" not in text
                and not stored.exists(), text))
    w.p("/var/lib/kozane/ship/link-acked.json").unlink()
    rc, text = link_ship()
    out.append(("link-ship: a push whose acknowledgement was lost is sent again, and the link's equal tree is a no-op",
                rc == 0 and f"put release {LINK_REL}: exists " in text and f"put attestation {LINK_ATT}: exists " in text
                and f"put status-sig {LINK_T - 60}: exists " in text,
                text))
    shutil.rmtree(arts / "release" / LINK_REL)
    (arts / "release" / LINK_REL).mkdir()
    (arts / "release" / LINK_REL / "other").write_text("another tree")
    w.p("/var/lib/kozane/ship/link-acked.json").unlink()
    rc, text = link_ship()
    acked = json.loads(w.p("/var/lib/kozane/ship/link-acked.json").read_text())
    out.append(("link-ship deny: a put the link refuses fails the run, naming it; the other kinds still go",
                rc == 1 and f"release/{LINK_REL}" in text and acked.get("release") == []
                and acked.get("attestation") == [LINK_ATT], text))
    (spool / "attestation").rename(spool / "elsewhere")
    (spool / "attestation").symlink_to(spool / "elsewhere")
    w.p("/var/lib/kozane/ship/link-acked.json").unlink()
    rc, text = link_ship()
    acked = json.loads(w.p("/var/lib/kozane/ship/link-acked.json").read_text())
    out.append(("link-ship deny: a kind's directory in the spool that is a link is not read through",
                rc == 1 and f"attestation/{LINK_ATT}" in text and acked.get("attestation") == [], text))
    return out


def case_link_ship_prefix(base) -> list:
    """link-ship --prefix (ops automation plan C15): past the prefix's
    gate, the prefix's ship.conf, pins, keys, records and spool, the link's
    and the exchange's accounts by their rehearsal names."""
    import xfer
    out = []
    P = GF.PREFIX
    pp = lambda fixed: H.prefixed(P, fixed)  # noqa: E731

    def world(name: str, launcher=True) -> tuple:
        w = fresh(base, name)
        if launcher:
            GF.place_launcher(w.root, GF.launcher())
        conf = {"gateway": "gw1", "island": "127.0.0.1", "island_port": "51822", "hop_user": "kozane-rehearsal-hop",
                "inbox_user": "kozane-rehearsal-inbox", "inbox_port": "51822"}
        GF.put(w.root, pp(H.SHIP_CONF), "".join(f"{k}={conf[k]}\n" for k in H.SHIP_CONF_KEYS).encode(), 0o600)
        for fixed in (H.SHIP_KNOWN_HOSTS, H.SHIP_KEY, "/etc/kozane/ship/link-id"):
            GF.put(w.root, pp(fixed), b"SYNTHETIC\n", 0o600)
        w.p(pp("/var/lib/kozane/ship")).mkdir(parents=True, exist_ok=True)
        spool = w.p(pp(xfer.SPOOL))
        spool.mkdir(parents=True)
        src = w.base / "src-release"
        (src / "release").mkdir(parents=True)
        (src / "release/manifest").write_bytes(b"M")
        with xfer.Spool(spool) as s, xfer.pack(src) as stream:
            xfer.put(s, "release", LINK_REL, stream)
        mon = w.base / "mon"
        for d in ("artifacts/release", "artifacts/bundle", "artifacts/attestation", "artifacts/.arrived/release",
                  "artifacts/.arrived/bundle", "artifacts/.arrived/attestation", "rejected", f"outbox/{LINK_T}"):
            (mon / "var/spool/kozane/link" / d).mkdir(parents=True)
        (mon / f"var/spool/kozane/link/outbox/{LINK_T}/status.json").write_text(json.dumps({"time": LINK_T}))
        (mon / f"var/spool/kozane/link/outbox/{LINK_T}/status.json.monitor-sig").write_text("SYNTHETIC sig\n")
        stub_conf, stub_log = w.base / "link-ssh.json", w.base / "link-ssh.log"
        stub_conf.write_text(json.dumps({"log": str(stub_log), "mon": str(mon),
                                         "monitorhost": str(ROOT / "tools/monitorhost")}))
        stub = w.base / "link-ssh"
        stub.write_text(LINK_SSH.replace("__CONF__", repr(str(stub_conf))))
        stub.chmod(0o755)
        return w, stub, stub_log, mon

    w, stub, stub_log, mon = world("link-ship-prefix")
    rc, text = w.setup("link-ship", "--prefix", P, "--ssh", stub)
    calls = [json.loads(x) for x in stub_log.read_text().splitlines()] if stub_log.exists() else []
    argv = calls[0] if calls else []
    out.append(("link-ship prefix allow: the prefix's spool pushed to the link and its status stored there",
                rc == 0 and [c[-1] for c in calls] == [f"put release {LINK_REL}", "status"]
                and (mon / f"var/spool/kozane/link/artifacts/release/{LINK_REL}/release/manifest").read_bytes() == b"M"
                and (w.p(pp(xfer.SPOOL)) / "status" / str(LINK_T) / "status.json").is_file()
                and json.loads(w.p(pp("/var/lib/kozane/ship/link-acked.json")).read_text())["release"] == [LINK_REL]
                and not w.p(xfer.SPOOL).exists() and not w.p("/var/lib/kozane/ship/link-acked.json").exists(), text))
    out.append(("link-ship prefix allow: the rehearsal's link account, the prefix's link key and pins",
                "-l" in argv and "-i" in argv and argv[argv.index("-l") + 1:][:1] == ["kozane-rehearsal-link"]
                and argv[argv.index("-i") + 1] == str(w.p(pp("/etc/kozane/ship/link-id")))
                and f"UserKnownHostsFile={w.p(pp(H.SHIP_KNOWN_HOSTS))}" in argv
                and any(f"-i {w.p(pp(H.SHIP_KEY))} " in x for x in argv), repr(argv)))
    w, stub, stub_log, _ = world("link-ship-prefix-gate", launcher=False)
    rc, text = w.setup("link-ship", "--prefix", P, "--ssh", stub)
    out.append(("link-ship prefix deny: no seams launcher at the prefix, the gate refuses before anything is pushed",
                rc == 1 and "--prefix" in text and not stub_log.exists(), text))
    return out


# ---------------------------------------------------------------- repin (ops automation A0, H3)


def tool_module(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_") + "_t", str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


REPIN_TAG, REPIN_COMMIT, REPIN_OID = "v0.4.1", "4c" * 20, "0f" * 20


def repin_world(base, name: str, *, head: str = REPIN_COMMIT, env_tag: str = REPIN_TAG, row: bool = True,
                units=None, commit: str = None) -> tuple:
    """A gateway host running this tree's exchange key lines and driver
    units (as install-exchange, install-ship and the owner wrote them), and
    verify-tag's record of REPIN_TAG with its checkout: (world, the new
    checkout, the host-setup module)."""
    hs, vt = tool_module("host-setup"), tool_module("verify-tag")
    w = fresh(base, name)
    top = w.p("/opt/kozane")
    new = top / REPIN_TAG
    (new / ".git").mkdir(parents=True)
    (new / ".git/HEAD").write_text(head + "\n")
    (new / "tools").mkdir(mode=0o755)
    if row:
        vt.record_tag(top, REPIN_TAG, REPIN_OID, REPIN_COMMIT, 4)
    vt.write_env(top, (env_tag, REPIN_OID, REPIN_COMMIT, 4), None)
    key = " ".join(ed25519_pub(3)[0].split()[:2])
    w.p(XCHG_KEYS).parent.mkdir(parents=True, exist_ok=True)
    w.p(XCHG_KEYS).write_text(hs.exchange_line(w.tree, "z1mn", key) + hs.exchange_line(w.tree, "mrx33", key))
    units_dir = w.p(H.UNIT_DIR)
    units_dir.mkdir(parents=True, exist_ok=True)
    for unit, render in hs.repin_units().items():
        if units is None or unit in units:
            (units_dir / unit).write_text(render(w.tree, commit or w.commit))
    return w, new, hs


def repinned_files(w: World) -> dict:
    out = {str(p): p.read_bytes() for p in sorted(w.p(H.UNIT_DIR).iterdir())}
    out[XCHG_KEYS] = w.p(XCHG_KEYS).read_bytes()
    return out


def case_verify_tag_unit(base) -> list:
    """Testing T2-2: the verify-tag unit counts verify-tag's own BLOCKED exit
    (a tag that blocks) as success, and no other."""
    hs, vt = tool_module("host-setup"), tool_module("verify-tag")
    lines = [line for line in hs.verify_tag_unit("/opt/kozane/v0.4.1").splitlines()
             if line.startswith("SuccessExitStatus=")]
    return [("verify-tag unit T2-2: SuccessExitStatus= is verify-tag's BLOCKED alone",
             lines == [f"SuccessExitStatus={vt.BLOCKED}"], repr(lines))]


def case_repin(base) -> list:
    out = []
    w, new, hs = repin_world(base, "repin")
    key = " ".join(ed25519_pub(3)[0].split()[:2])
    rc, text = w.setup("repin", "--to", new)
    want = {name: render(new, REPIN_COMMIT) for name, render in hs.repin_units().items()}
    got = {name: (w.p(H.UNIT_DIR) / name).read_text() for name in want}
    out.append(("host-setup repin allow: every driver unit moved to the verified checkout, link-ship at its commit",
                rc == 0 and got == want and "systemctl daemon-reload" in w.calls()
                and set(want) == {"kozane-verify-tag.service", "kozane-repin.service", "kozane-gateway-retire.service",
                                  "kozane-gateway-prepare.service", "kozane-link-ship.service"}, text))
    out.append(("host-setup repin allow: the exchange's key lines moved to the verified checkout, keys and options unchanged",
                rc == 0 and w.p(XCHG_KEYS).read_text()
                == hs.exchange_line(new, "z1mn", key) + hs.exchange_line(new, "mrx33", key), text))
    before = repinned_files(w)
    w.log.unlink(missing_ok=True)
    rc, text = w.setup("repin", "--to", new)
    out.append(("host-setup repin allow: a second run changes nothing", rc == 0 and repinned_files(w) == before
                and changing(w.calls()) == [] and "nothing moved" in text, text))

    w, new, hs = repin_world(base, "repin-some", units=(hs.LINK_SHIP_SERVICE,))
    rc, text = w.setup("repin", "--to", new)
    out.append(("host-setup repin allow: a unit not installed stays absent",
                rc == 0 and sorted(os.listdir(w.p(H.UNIT_DIR))) == [hs.LINK_SHIP_SERVICE], text))

    def refused(name: str, needle: str, edit=None, to=None, **kw) -> tuple:
        w, new, hs = repin_world(base, name, **kw)
        if edit:
            edit(w)
        before = repinned_files(w)
        rc, text = w.setup("repin", "--to", to(w) if to else new)
        return rc == 1 and needle in text and repinned_files(w) == before, text

    out.append(("host-setup repin deny: --to not the tag verified.env names; nothing written",
                *refused("repin-env", "the tag verified.env names", env_tag="v0.4.2")))
    out.append(("host-setup repin deny: --to a tag with no verified-tags row; nothing written",
                *refused("repin-row", "holds no row of", row=False)))
    out.append(("host-setup repin deny: --to a checkout whose HEAD is not its row's commit; nothing written",
                *refused("repin-head", "is not a checkout of", head="5d" * 20)))
    def outside(w: World) -> pathlib.Path:
        """A checkout of the tag beside the base, its HEAD the row's commit."""
        (w.base / REPIN_TAG / ".git").mkdir(parents=True)
        (w.base / REPIN_TAG / ".git/HEAD").write_text(REPIN_COMMIT + "\n")
        return w.base / REPIN_TAG
    out.append(("host-setup repin deny: --to a path outside the verified base; nothing written",
                *refused("repin-outside", "the tag verified.env names", to=outside)))

    def hand_edited(w):
        unit = w.p(H.UNIT_DIR) / "kozane-gateway-retire.service"
        if unit.exists():
            unit.write_text(unit.read_text().replace("Type=oneshot\n", "Type=oneshot\nUser=nobody\n"))
    out.append(("host-setup repin deny: a unit changed by hand is refused and nothing is written, the key lines neither",
                *refused("repin-unit", "kozane-gateway-retire.service exists and differs", edit=hand_edited)))

    def key_options(w):
        keys = w.p(XCHG_KEYS)
        keys.write_text(keys.read_text().replace("restrict,command=", "restrict,pty,command=", 1))
    out.append(("host-setup repin deny: an exchange key line with other options is refused and nothing is written",
                *refused("repin-keys", "authorized_keys exists and differs", edit=key_options)))

    def writable_tools(w):
        (w.p("/opt/kozane") / REPIN_TAG / "tools").chmod(0o775)
    out.append(("host-setup repin deny: --to a checkout whose tools/ others can write; nothing written",
                *refused("repin-new-writable", "refusing to run from a tree a non-root user can write",
                         edit=writable_tools)))

    def no_tools(w):
        (w.p("/opt/kozane") / REPIN_TAG / "tools").rmdir()
    out.append(("host-setup repin deny: --to a checkout with no tools/; nothing written",
                *refused("repin-new-empty", "holds no tools/", edit=no_tools)))

    w, new, hs = repin_world(base, "repin-old-commit", commit="7a" * 20)
    rc, text = w.setup("repin", "--to", new)
    out.append(("host-setup repin allow: a unit's old text is rendered from its own --expect-commit, not this tree's",
                rc == 0 and (w.p(H.UNIT_DIR) / hs.LINK_SHIP_SERVICE).read_text()
                == hs.link_ship_unit(REPIN_COMMIT, new), text))
    return out


def case_install_exchange(base) -> list:
    """M11 plan C7: install-exchange's account, filesystem, key lines and
    sshd drop-in; its fingerprint compare; a peer appended; the re-pin
    rule from a new checkout and each of its refusals."""
    out = []
    keys = {name: ed25519_pub(seed) for name, seed in (("z1mn", 21), ("mrx33", 22), ("gx10-node", 23))}

    def peers(w: World, *names, fps: dict = None) -> list:
        args = []
        for name in names:
            (w.base / f"{name}.pub").write_text(keys[name][0])
            args += ["--peer", name, w.base / f"{name}.pub", (fps or {}).get(name, keys[name][1])]
        return args

    def line(tree: pathlib.Path, name: str) -> str:
        return (f'restrict,command="/usr/bin/python3 -I {tree}/tools/exchange serve {name}" '
                f'{" ".join(keys[name][0].split()[:2])} kozane-exchange@{name}\n')

    def nothing_written(w: World) -> bool:
        return not w.p(XCHG_KEYS).exists() and not any(c.startswith(("useradd", "fallocate", "systemctl"))
                                                       for c in w.calls())

    w = fresh(base, "xchg")
    rc, text = w.setup("install-exchange", *peers(w, "z1mn", "mrx33"))
    calls = w.calls()
    passwd = w.p("/etc/passwd").read_text()
    out.append(("install-exchange: the account kozane-xchg with /bin/sh and a root-owned home, no group but its own",
                rc == 0 and "useradd --system --user-group --no-create-home --home-dir /var/lib/kozane-xchg --shell "
                "/bin/sh kozane-xchg" in calls and f"kozane-xchg:x:{os.getuid()}:" in passwd
                and stat.S_IMODE(w.p("/var/lib/kozane-xchg").stat().st_mode) == 0o755, text + "\n".join(calls)))
    out.append(("install-exchange: the spool on a 4 GiB loop image of its own, mounted before it is made, the "
                "spool's owner's",
                "fallocate -l 4G $ROOT/var/lib/kozane-exchange.img.new" in calls
                and "systemctl enable --now var-lib-kozane\\x2dexchange.mount" in calls
                and "Where=/var/lib/kozane-exchange\n" in w.p("/etc/systemd/system/var-lib-kozane\\x2dexchange.mount").read_text()
                and w.p("/var/lib/kozane-exchange.img").exists()
                and stat.S_IMODE(w.p("/var/lib/kozane-exchange").stat().st_mode) == 0o700, "\n".join(calls)))
    got = w.p(XCHG_KEYS).read_text() if w.p(XCHG_KEYS).exists() else ""
    out.append(("install-exchange: one root-owned key line per peer, its forced command `exchange serve <peer>` from "
                "this checkout", got == line(w.tree, "z1mn") + line(w.tree, "mrx33")
                and stat.S_IMODE(w.p(XCHG_KEYS).stat().st_mode) == 0o644, got))
    hs = host_setup()
    mh = importlib.util.module_from_spec(importlib.util.spec_from_loader(
        "monitorhost", importlib.machinery.SourceFileLoader("monitorhost", str(ROOT / "tools/monitorhost"))))
    mh.__loader__.exec_module(mh)

    def restrictions(text: str) -> list:
        return [x.strip() for x in text.splitlines() if x.startswith("    ") and "AuthorizedKeysFile" not in x]
    dropin = w.p("/etc/ssh/sshd_config.d/60-kozane-exchange.conf").read_text()
    out.append(("install-exchange: the sshd drop-in holds the inbox's restrictions line for line",
                "Match User kozane-xchg\n    AuthorizedKeysFile /etc/kozane/exchange/authorized_keys\n" in dropin
                and restrictions(dropin) == restrictions(mh.SSHD_TEXT) and len(restrictions(dropin)) == 8
                and "sshd -t" in calls and "systemctl reload ssh.service" in calls, dropin))
    w.log.unlink()
    rc, text = w.setup("install-exchange", *peers(w, "z1mn", "mrx33"))
    out.append(("install-exchange: a re-run with the same peers changes nothing",
                rc == 0 and changing(w.calls()) == [] and w.p(XCHG_KEYS).read_text() == got, text + "\n".join(w.calls())))
    rc, text = w.setup("install-exchange", *peers(w, "z1mn", "mrx33", "gx10-node"))
    out.append(("install-exchange: a new peer is appended, the existing lines byte-equal",
                rc == 0 and w.p(XCHG_KEYS).read_text() == got + line(w.tree, "gx10-node"), text))
    before = w.p(XCHG_KEYS).read_bytes()
    rc, text = w.setup("install-exchange", *peers(w, "z1mn", "gx10-node"))
    out.append(("install-exchange deny: a peer left out is not dropped silently",
                rc == 1 and "names mrx33, not given as --peer" in text and w.p(XCHG_KEYS).read_bytes() == before, text))

    t2 = checkout(w, "t2")
    rc, text = w.setup("install-exchange", *peers(w, "z1mn", "mrx33", "gx10-node"), tree=t2)
    out.append(("install-exchange re-pin allow: run from a new checkout, every line names it, keys and options unchanged",
                rc == 0 and w.p(XCHG_KEYS).read_text() == line(t2, "z1mn") + line(t2, "mrx33") + line(t2, "gx10-node"),
                text))

    def denied(name: str, needle: str, prepare=lambda w: None, tree_name: str = "t2", trusted: int = None) -> tuple:
        w = fresh(base, name)
        w.setup("install-exchange", *peers(w, "z1mn", "mrx33"))
        prepare(w)
        before = w.p(XCHG_KEYS).read_bytes()
        t2 = checkout(w, tree_name)
        args = peers(w, "z1mn", "mrx33")
        if trusted is not None:
            r = subprocess.run([sys.executable, "-B", str(t2 / "tools/host-setup"), "install-exchange", *map(str, args),
                                "--expect-commit", w.commit, "--root", str(w.root), "--trusted-uid", str(trusted)],
                               capture_output=True, text=True, env=w.env())
            rc, text = r.returncode, r.stdout + r.stderr
        else:
            rc, text = w.setup("install-exchange", *args, tree=t2)
        return rc == 1 and needle in text and w.p(XCHG_KEYS).read_bytes() == before, text

    def new_key(w: World):
        keys["z1mn"] = ed25519_pub(31)
    out.append(("install-exchange re-pin deny: a changed key blob refuses, the lines kept",
                *denied("xchg-key", "exists and differs", new_key)))
    keys["z1mn"] = ed25519_pub(21)

    def option(w: World):
        w.p(XCHG_KEYS).write_text(w.p(XCHG_KEYS).read_text().replace("restrict,command=", "restrict,pty,command=", 1))
    out.append(("install-exchange re-pin deny: a changed option refuses, the lines kept",
                *denied("xchg-option", "exists and differs", option)))

    def added(w: World):
        with open(w.p(XCHG_KEYS), "a") as f:
            f.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn kozane-extra\n")
    out.append(("install-exchange re-pin deny: a line added refuses, the lines kept",
                *denied("xchg-added", "exists and differs", added)))
    quoted = "has a character a forced command or ExecStart= would need quoted"
    out.append(("install-exchange re-pin deny: a new checkout whose path holds a quote",
                *denied("xchg-quote", quoted, tree_name='t"2')))
    out.append(("install-exchange re-pin deny: a new checkout whose path holds a space",
                *denied("xchg-space", quoted, tree_name="t 2")))

    w2 = fresh(base, "xchg-writable")
    w2.setup("install-exchange", *peers(w2, "z1mn"))
    before = w2.p(XCHG_KEYS).read_bytes()
    t2 = checkout(w2, "t2")
    (t2 / "tools").chmod(0o777)
    rc, text = w2.setup("install-exchange", *peers(w2, "z1mn"), tree=t2)
    out.append(("install-exchange re-pin deny: a new checkout that is not verified (others can write its tools/)",
                rc == 1 and "refusing to run from a tree a non-root user can write" in text
                and w2.p(XCHG_KEYS).read_bytes() == before, text))
    out.append(("install-exchange re-pin deny: a new checkout that is not root's",
                *denied("xchg-owner", f"is owned by uid {os.getuid()}", trusted=os.getuid() + 1)))
    w2 = fresh(base, "xchg-kill")
    w2.setup("install-exchange", *peers(w2, "z1mn"))
    before = w2.p(XCHG_KEYS).read_bytes()
    t2 = checkout(w2, "t2")
    rc, text = w2.setup("install-exchange", *peers(w2, "z1mn"), tree=t2, wrap=KILL_AT_KEYS)
    killed = rc == -9 and w2.p(XCHG_KEYS).read_bytes() == before
    rc2, text2 = w2.setup("install-exchange", *peers(w2, "z1mn"), tree=t2)
    out.append(("install-exchange re-pin: a kill during the rewrite leaves the old lines intact; the next run "
                "re-points them", killed and rc2 == 0 and w2.p(XCHG_KEYS).read_text() == line(t2, "z1mn"),
                f"{rc} {text}\n{rc2} {text2}"))

    for name, args, needle in (
            ("a key off the compared fingerprint", lambda w: peers(w, "z1mn", fps={"z1mn": keys["mrx33"][1]}),
             f"has fingerprint {keys['z1mn'][1]}, not the compared {keys['mrx33'][1]}"),
            ("a peer the exchange does not know", lambda w: ["--peer", "ul9c", *peers(w, "z1mn")[2:]],
             "--peer 'ul9c' is no exchange peer"),
            ("one key for two peers", lambda w: [*peers(w, "z1mn"), "--peer", "mrx33", w.base / "z1mn.pub",
                                                 keys["z1mn"][1]], "a peer or a key is named twice")):
        w = fresh(base, f"xchg-deny-{len(out)}")
        rc, text = w.setup("install-exchange", *args(w))
        out.append((f"install-exchange deny: {name}, nothing written", rc == 1 and needle in text and nothing_written(w),
                    text))
    w = fresh(base, "xchg-dry")
    rc, text = w.setup("install-exchange", *peers(w, "z1mn"), "--dry-run")
    out.append(("install-exchange: --dry-run writes nothing and runs no changing command",
                rc == 0 and changing(w.calls()) == [] and not w.p(XCHG_KEYS).exists()
                and "would write /etc/kozane/exchange/authorized_keys" in text, text))
    w = fresh(base, "xchg-mount")
    w.settings["xchg_mount_fails"] = True
    w.save()
    rc, text = w.setup("install-exchange", *peers(w, "z1mn"))
    out.append(("install-exchange deny: the spool not mounted after its unit started: nothing made inside it",
                rc == 1 and "/var/lib/kozane-exchange is not mounted after" in text and not w.p(XCHG_KEYS).exists(), text))
    w = fresh(base, "xchg-sshd")
    w.settings.setdefault("fail", {})["sshd"] = 255
    w.save()
    rc, text = w.setup("install-exchange", *peers(w, "z1mn"))
    out.append(("install-exchange deny: a drop-in sshd -t refuses is removed again",
                rc == 1 and "sshd -t refuses" in text and not w.p("/etc/ssh/sshd_config.d/60-kozane-exchange.conf").exists(),
                text))
    return out


# install-ship's service, whole (M11 slice 1, its sandbox widened by
# review S10-2): a prefix's variant must never change it.
PRODUCTION_SHIP_UNIT = """[Unit]
Description=Kozane console log shipper (M11 plan D4)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/kozane/ship/tools/capture-ship run
ProtectSystem=strict
TemporaryFileSystem=/etc/kozane:ro /var/lib/kozane:ro
BindReadOnlyPaths=/etc/kozane/ship.conf /etc/kozane/ship
BindPaths=/var/lib/kozane/ship
ReadWritePaths=/var/log/kozane
ProtectHome=yes
InaccessiblePaths=/etc/ssh /etc/shadow /etc/gshadow
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=512M
TimeoutStartSec=1h
"""


def case_rehearsal_vm(base) -> list:
    """M11 plan C8 leg 4: the rehearsal's transient unit, with and without
    the seams launcher's rotation threshold."""
    out = []
    hs = host_setup()
    w = fresh(base, "rehearsal-vm")
    host_conf_file(w)
    host = hs.Host(types.SimpleNamespace(root=str(w.root), trusted_uid=os.getuid(), dry_run=True))

    def start(*args) -> str:
        said = io.StringIO()
        try:
            with contextlib.redirect_stdout(said):
                hs.start_rehearsal_vm(host, GF.PREFIX, *args)
        except hs.Refused as e:
            return f"refused: {e}"
        return said.getvalue()

    top = w.p(GF.PREFIX)
    head = ("dry-run: would run: systemd-run --unit=kozane-rehearsal-vm.service --slice=kozane.slice --collect --quiet "
            "--property=KillMode=mixed --property=TimeoutStopSec=30 --property=LimitMEMLOCK=infinity "
            f"--property=LimitCORE=0 --property=CPUAffinity={CPUSET}")
    tail = f" -- {top}/usr/local/sbin/kozane-vm --root-prefix {top}\n"
    got = start()
    out.append(("start_rehearsal_vm: without a threshold the unit's argv is the one upgrade and write-slot start",
                got.startswith(head + tail), got))
    got = start(4096)
    out.append(("start_rehearsal_vm allow: a threshold reaches the launcher as KOZANE_TEST_ROTATE_AT in the unit's "
                "environment", got.startswith(head + " --setenv=KOZANE_TEST_ROTATE_AT=4096" + tail), got))
    for bad in (0, -1, "4096", True):
        got = start(bad)
        out.append((f"start_rehearsal_vm deny: the threshold {bad!r} is refused, nothing started",
                    got.startswith("refused: ") and "is not a positive integer" in got, got))
    return out


def case_text(base) -> list:
    """The unit host.md shows is the one install-node writes; and the
    patterns the plan forbids in host-setup are absent."""
    text = (ROOT / "tools/host-setup").read_text()
    md = (ROOT / "docs/operations/host.md").read_text()
    m = re.search(r"```\n(\[Unit\]\n.*?)```", md, re.S)
    unit = text.split('VM_UNIT = """', 1)[1].split('"""', 1)[0].replace("{cpuset}", "<cpuset from /etc/kozane/host.conf>")
    out = [("text: host.md's unit is install-node's", m is not None and m.group(1) == unit, unit)]
    # M11 plan D11: the seams builds are named only in the rehearsal
    # prefix's own section, which every prefix path reaches past its gate.
    head = "# ---------------------------------------------------------------- the rehearsal prefix (M11 plan D11)\n"
    before, sep, after = text.partition(head)
    section, _, rest = after.partition("\n# ---------------------------------------------------------------- ")
    out.append(("text: the rehearsal prefix has its own section, which names the seams builds",
                sep != "" and "SEAMS=1" in section and "--release-bin" in section, section[:400]))
    text = before + rest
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
    # The manifest and tree checks judge modes: the gate's umask, on any host.
    os.umask(0o022)
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="host-setup-") as d:
        base = pathlib.Path(d)
        for case in (case_empty_root, case_dry_run, case_netplan, case_reruns, case_tree_guards, case_teardown,
                     case_teardown_loopback, case_provision, case_delete_keys, case_install_release, case_generations,
                     case_upgrade, case_build_seams, case_build_image, case_upgrade_marker, case_upgrade_log_mount, case_marker_twin, case_gate, case_write_slot, case_install_ship,
                     case_link_ship, case_link_ship_prefix, case_install_exchange, case_verify_tag_unit, case_repin,
                     case_rehearsal_vm,
                     case_qemu, case_text, case_one_mksecrets, case_review1):
            # A group that raises, or a fixture of it that exits (the gate
            # fixture without its launcher), is a failing case and not a
            # crash: the groups before and after it still report, each as
            # it ends.
            try:
                results = case(base)
            except (Exception, SystemExit) as e:  # noqa: BLE001
                broken = True
                results = [(f"{case.__name__}: {type(e).__name__}: {e}", False, traceback.format_exc())]
            for name, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:3000]}"), flush=True)
            count += len(results)
    # No count for a run that lost cases: the manifest then misses its line.
    if not broken:
        print(f"HOST-SETUP-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
