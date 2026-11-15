"""tools/host-check (M10 deploy plan C1) under its test seam: a host tree
under --root, owned by the test's uid (--trusted-uid), and a PATH of shims
answering each command.

Every fixture output here is SYNTHETIC: shaped like the outputs of gx10's
commands (`ip -j`, `systemctl show`, `findmnt -J`, QEMU's and swtpm's
`--version`), not recorded there. The owner's recorded outputs replace
them after step 0 of the production run (deploy plan T16).

Per check: an allow case (the whole tree passes), at least one deny and an
"unevaluable" case, each with a needle from the FAIL line. Then the CLI:
`checks=` equals the phase's list, each phase all ok on the full tree, the
drift guard between host.md's `[HC-…]` tags and the checks (both ways and
on each check's values), red on a copy with a tag deleted, a tag added and
a value changed; and the shipped invocation (no seam), which in the dev
container must name production paths and exit 1.

T14: kozane-vm's refusal tests build their trees inside Rust unit tests
(files.rs, tests.rs) in a single-uid user namespace; host-check's checks
run here against an on-disk tree with shims. The overlap is the owner and
mode rule, and both take it from host.md's path table, which the drift
guard holds to host-check; no fixture tree is shared.

Usage: python3 tests/tools/test_host_check.py
Prints "HOST-CHECK-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/host-check"
HOST_MD = ROOT / "docs/operations/host.md"
sys.path.insert(0, str(ROOT / "tools"))
import hostspec as H  # noqa: E402


def load(path: pathlib.Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


HC = load(TOOL, "host_check")
RD = load(ROOT / "tools/rehearse-deploy", "rehearse_deploy")

# A command stand-in: answers from responses.json by its argv (the tree's
# root spelled $ROOT), exactly or by the longest `prefix *` key, and logs
# each call. An entry is [exit, stdout] or [exit, stdout, python] whose code
# runs first with `argv`, `root` and `state` (a dict saved across calls).
SHIM = """#!/usr/bin/env python3
import json, os, sys
DATA = {data!r}
with open(DATA) as f:
    d = json.load(f)
argv = sys.argv[1:]
key = " ".join([os.path.basename(sys.argv[0]), *argv]).replace(d["root"], "$ROOT")
with open(d["log"], "a") as f:
    f.write(key + "\\n")
r = d["responses"].get(key)
if r is None:
    best = max((k for k in d["responses"] if k.endswith(" *") and key.startswith(k[:-1])), key=len, default=None)
    r = d["responses"].get(best)
if r is None:
    sys.stderr.write("shim: no response for " + key + "\\n")
    sys.exit(99)
if len(r) > 2:
    state_path = d["state"]
    state = json.load(open(state_path)) if os.path.exists(state_path) else {{}}
    root = d["root"]
    exec(r[2])
    json.dump(state, open(state_path, "w"))
sys.stdout.write(r[1])
sys.exit(r[0])
"""

UPLINK = "enP7s7"
CPUSET = "16-19"
ONLINE = "0-19"
HOST_ADDR = "192.168.20.10/24"


def ip_addr(dev: str, addrs: list) -> str:
    info = [{"family": "inet6" if ":" in a else "inet", "local": a.split("/")[0], "prefixlen": int(a.split("/")[1]),
             "scope": "global", "valid_life_time": 4294967295, "preferred_life_time": 4294967295} for a in addrs]
    return json.dumps([{"ifindex": 7, "ifname": dev, "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
                        "mtu": 1500, "qdisc": "noqueue", "operstate": "UP", "group": "default",
                        "link_type": "ether", "address": "02:00:00:00:00:07", "addr_info": info}]) + "\n"


def responses() -> dict:
    """SYNTHETIC outputs in the shape of gx10's."""
    show = "systemctl show -p {} --value {}"
    r = {
        f"ip -j addr show dev {H.BRIDGE_OUT}": [0, ip_addr(H.BRIDGE_OUT, [HOST_ADDR])],
        f"ip -j addr show dev {H.BRIDGE_IN}": [0, ip_addr(H.BRIDGE_IN, [])],
        f"ip -j addr show dev {UPLINK}": [0, ip_addr(UPLINK, [])],
        f"ip -j link show master {H.BRIDGE_OUT}": [0, json.dumps([{"ifindex": 2, "ifname": UPLINK,
                                                                     "master": H.BRIDGE_OUT}]) + "\n"],
        "systemctl --version": [0, "systemd 255 (255.4-1ubuntu8.6)\n+PAM +AUDIT +SELINUX +APPARMOR\n"],
        show.format("LoadState", "hibernate.target"): [0, "masked\n"],
        show.format("LoadState", "hybrid-sleep.target"): [0, "masked\n"],
        show.format("CPUAffinity", H.UNIT): [0, f"{CPUSET}\n"],
        show.format("LimitCORE", H.UNIT): [0, "0\n"],
        show.format("LimitMEMLOCK", H.UNIT): [0, "infinity\n"],
        show.format("LoadState", "kozane-rehearsal-swtpm.service"): [0, "not-found\n"],
        show.format("LoadState", "kozane-rehearsal-vm.service"): [0, "not-found\n"],
        f"findmnt -J -b -o TARGET,SIZE --mountpoint $ROOT{H.LOG_DIR}": [0, json.dumps(
            {"filesystems": [{"target": H.LOG_DIR, "size": 4227842048}]}) + "\n"],
        f"openssl x509 -noout -in $ROOT{H.EK_ROOT}": [0, ""],
        f"openssl x509 -noout -in $ROOT{H.EK_INTERMEDIATES}": [0, ""],
        "qemu-system-aarch64 --version": [0, "QEMU emulator version 9.0.0\n"
                                             "Copyright (c) 2003-2024 Fabrice Bellard and the QEMU Project developers\n"],
        "qemu-system-aarch64 -machine help": [0, "Supported machines are:\nvirt-8.2              QEMU 8.2 ARM Virtual Machine\n"
                                                 "virt-9.0              QEMU 9.0 ARM Virtual Machine\n"
                                                 "virt                  QEMU 9.0 ARM Virtual Machine (alias of virt-9.0)\n"],
        "swtpm --version": [0, "TPM emulator version 0.7.3, Copyright (c) 2014-2021 IBM Corp.\n"],
        "swtpm socket --print-capabilities": [0, '{ "type": "swtpm", "features": [ "tpm-1.2", "tpm-2.0", '
                                                 '"tpm-send-command-header", "flags-opt-startup", "flags-opt-disable-auto-shutdown", '
                                                 '"ctrl-opt-terminate", "cmdarg-seccomp", "cmdarg-key-fd", "cmdarg-pwd-fd", '
                                                 '"cmdarg-print-states", "cmdarg-chroot", "cmdarg-migration", "nvram-backend-dir", '
                                                 '"nvram-backend-file" ], "profiles": [ ], "version": "0.7.3" }\n'],
        "kozane-vm --build-info": [0, "SEAMS=0\nVM_ARGS_SHA256=" + "ab" * 32 + "\n"],
        f"pgrep -u {H.SWTPM_USER},{H.QEMU_USER}": [1, ""],
    }
    for unit in H.CPUSET_UNITS:
        r[show.format("AllowedCPUs", unit)] = [0, "0-15\n"]
    r[show.format("AllowedCPUs", H.VM_SLICE)] = [0, f"{CPUSET}\n"]
    r[show.format("Slice", H.UNIT)] = [0, f"{H.VM_SLICE}\n"]
    r[show.format("ActiveState", H.BACKEND_UNIT)] = [0, "active\n"]
    r[f"ip -j link show master {H.BRIDGE_IN}"] = [0, json.dumps([{"ifindex": 9, "ifname": H.BACKEND_VETH,
                                                                  "master": H.BRIDGE_IN}]) + "\n"]
    return r


class World:
    """A host tree for every phase, all ok, and its shims."""

    def __init__(self, base: pathlib.Path):
        self.base = base
        self.root = base / "root"
        self.bin = base / "bin"
        self.uid, self.gid = os.getuid(), os.getgid()
        self.data = base / "shim.json"
        self.log = base / "calls.log"
        self.responses = responses()
        self.root.mkdir(mode=0o755)
        self.bin.mkdir()
        self.build()
        self.save()

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")

    def dir(self, fixed: str, mode: int = 0o755):
        path = self.p(fixed)
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(mode)

    def file(self, fixed: str, data, mode: int = 0o644):
        path = self.p(fixed)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        path.chmod(mode)

    def shim_text(self) -> str:
        return SHIM.format(data=str(self.data))

    def shim(self, fixed_or_name: str, mode: int = 0o755):
        """A stand-in on PATH (a bare name) or at a fixed path in the tree."""
        if "/" in fixed_or_name:
            self.file(fixed_or_name, self.shim_text(), mode)
        else:
            (self.bin / fixed_or_name).write_text(self.shim_text())
            (self.bin / fixed_or_name).chmod(0o755)

    def save(self):
        self.data.write_text(json.dumps({"root": str(self.root), "log": str(self.log), "state": str(self.base / "state.json"),
                                         "responses": self.responses}))

    def calls(self) -> list:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def build(self):
        for d in ("/etc", "/proc", "/sys", "/dev", "/usr", "/usr/bin", "/usr/local", "/usr/local/sbin", "/opt",
                  "/var", "/var/lib", "/var/log", "/opt/kozane-qemu", "/opt/kozane-qemu/bin"):
            self.dir(d)
        os.symlink("/dev/null", self.p("/dev/kvm"))
        self.file("/proc/sys/kernel/osrelease", "6.17.0-1031-nvidia\n")
        self.file("/proc/swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
        self.file("/sys/devices/system/cpu/smt/control", "notsupported\n")
        self.file("/sys/devices/system/cpu/online", f"{ONLINE}\n")
        self.file("/sys/kernel/mm/ksm/run", "0\n")
        self.file("/etc/passwd", f"root:x:0:0:root:/root:/bin/bash\n"
                                 f"{H.SWTPM_USER}:x:{self.uid}:{self.gid}::/nonexistent:/usr/sbin/nologin\n"
                                 f"{H.QEMU_USER}:x:4243:4243::/nonexistent:/usr/sbin/nologin\n")
        self.file("/etc/group", f"root:x:0:\nkvm:x:994:\n{H.SWTPM_USER}:x:{self.gid}:\n{H.QEMU_USER}:x:4243:\n")
        self.dir("/etc/apparmor.d")
        self.dir("/etc/apparmor.d/local")
        self.file(H.SWTPM_APPARMOR_PROFILE, "profile swtpm /usr/bin/swtpm {\n  #include <local/usr.bin.swtpm>\n}\n")
        self.file(H.SWTPM_APPARMOR_LOCAL, H.SWTPM_APPARMOR_TEXT)
        self.dir(H.ETC)
        self.file(H.VM_CONF, H.VM_CONF_TEXT)
        self.file(H.SWTPM_KEY, "5a" * 32 + "\n", 0o600)
        cert = "-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n"
        self.file(H.EK_ROOT, cert)
        self.file(H.EK_INTERMEDIATES, cert)
        self.file(H.HOST_CONF, f"cpuset={CPUSET}\noutside_host_address={HOST_ADDR}\nuplink={UPLINK}\n")
        self.dir(H.RELEASE_KEYS)
        self.expect_keys = self.base / "release-pub"
        self.expect_keys.mkdir()
        for name in H.RELEASE_KEY_FILES:
            self.file(f"{H.RELEASE_KEYS}/{name}", f"synthetic {name}\n")
            (self.expect_keys / name).write_text(f"synthetic {name}\n")
        self.dir(H.VAR)
        self.dir(H.NODE)
        media = {}
        for name in (*H.MEDIA, *H.ENVELOPES, *H.SLOTS):
            data = f"synthetic {name}\n".encode()
            self.file(f"{H.NODE}/{name}", data)
            media[name] = hashlib.sha256(data).hexdigest()
        self.file(H.PIN, f"boot_desc_sha256={media['boot.desc']}\nfirmware_sha256={media['u-boot.bin']}\n"
                         f"loader_img_sha256={media['published.img']}\nrelease_seq=1\n", 0o600)
        self.dir(H.SWTPM_STATE, 0o700)
        self.file(f"{H.SWTPM_STATE}/{H.PERMALL}", b"synthetic state", 0o600)
        self.dir(H.LOG_DIR, 0o700)
        self.file(f"{H.LOG_DIR}/console.log", "", 0o600)
        self.shim(H.QEMU)
        self.shim(H.SWTPM)
        self.shim(H.LAUNCHER)
        self.release = self.base / "release"
        self.release.mkdir()
        digest = hashlib.sha256(self.p(H.LAUNCHER).read_bytes()).hexdigest()
        (self.release / "manifest").write_text(f"commit={'0' * 40}\nkozane_vm_sha256={digest}\nrelease_seq=1\n")
        # The key host's `sha256sum` of release-pub (S5's anchor).
        self.expect_sums = self.base / "release-pub.sha256"
        self.expect_sums.write_text("".join(f"{hashlib.sha256((self.expect_keys / n).read_bytes()).hexdigest()}  {n}\n"
                                            for n in H.RELEASE_KEY_FILES))
        # T8: the manifest rehearse-deploy writes, through its Manifest: its
        # build in the tree and its two transient units (no unit file).
        self.manifest = self.base / "rehearsal.manifest"
        m = RD.Manifest.create(self.manifest, "/srv/kozane-rehearsal")
        m.add("path", str(RD.REHEARSAL_BUILD))
        m.add("unit", RD.SWTPM_UNIT)
        m.add("unit", RD.VM_UNIT)
        for name in ("ip", "systemctl", "findmnt", "openssl", "pgrep"):
            self.shim(name)

    def args(self, **kw):
        class A:
            release = str(self.release)
            expect_release_keys = str(self.expect_keys)
            expect_release_keys_sha256 = None
            manifest = str(self.manifest)
        for k, v in kw.items():
            setattr(A, k, v)
        return A

    def env(self) -> dict:
        return {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}"}

    def cli(self, *args) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(TOOL), *args, "--root", str(self.root),
                            "--trusted-uid", str(self.uid)], capture_output=True, text=True, env=self.env())
        return r.returncode, r.stdout + r.stderr


def run_check(w: World, cid: str, **args) -> str | None:
    """The one check `cid` in process: None when ok, else its FAIL text."""
    fn = next(c[3] for c in HC.CHECKS if c[0] == cid)
    saved = os.environ["PATH"]
    os.environ["PATH"] = f"{w.bin}:{saved}"
    try:
        fn(HC.Ctx(H.Seam(str(w.root), w.uid), w.args(**args)))
        return None
    except HC.Fail as e:
        return str(e)
    finally:
        os.environ["PATH"] = saved


def respond(key: str, rc: int, out: str):
    def mutate(w: World):
        w.responses[key] = [rc, out]
        w.save()
    return mutate


def unrespond(key: str):
    def mutate(w: World):
        del w.responses[key]
        w.save()
    return mutate


def write(fixed: str, data: str, mode: int = 0o644):
    return lambda w: w.file(fixed, data, mode)


def chmod(fixed: str, mode: int):
    return lambda w: w.p(fixed).chmod(mode)


def remove(fixed: str):
    def mutate(w: World):
        p = w.p(fixed)
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
    return mutate


def args(**kw):
    def mutate(w: World):
        return kw
    return mutate


SHOW = "systemctl show -p {} --value {}"
QEMU_VERSION = "qemu-system-aarch64 --version"

# check -> ([(deny name, mutation, needle)], (unevaluable mutation, needle)).
# A mutation may return keyword arguments for the check's CLI options.
CASES = {
    "HC-kvm": ([("a regular file", lambda w: (w.p("/dev/kvm").unlink(), w.file("/dev/kvm", "")), "not a character device")],
               (remove("/dev/kvm"), "/dev/kvm: No such file")),
    "HC-kernel": ([("6.8", write("/proc/sys/kernel/osrelease", "6.8.0-45-generic\n"), "kernel 6.8.0-45-generic, below 6.17")],
                  (remove("/proc/sys/kernel/osrelease"), "/proc/sys/kernel/osrelease")),
    "HC-smt": ([("SMT on", write("/sys/devices/system/cpu/smt/control", "on\n"), "reads 'on'")],
               (remove("/sys/devices/system/cpu/smt/control"), "smt/control: No such file")),
    "HC-qemu": ([("the distribution's 8.2.2", respond(QEMU_VERSION, 0, "QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.4)\n"),
                  "QEMU 8.2, below 9.0"),
                 ("no virt-9.0", respond("qemu-system-aarch64 -machine help", 0, "virt-8.2  QEMU 8.2 ARM Virtual Machine\n"),
                  "no virt-9.0 machine type"),
                 ("a user-writable prefix", chmod("/opt/kozane-qemu/bin", 0o777), "/opt/kozane-qemu/bin is uid"),
                 ("vm.conf names the distribution's", write(H.VM_CONF, H.VM_CONF_TEXT.replace(H.QEMU, "/usr/bin/qemu-system-aarch64")),
                  "vm.conf names qemu=/usr/bin/qemu-system-aarch64")],
                (remove(H.QEMU), f"{H.QEMU}: No such file")),
    "HC-swtpm": ([("0.6", respond("swtpm --version", 0, "TPM emulator version 0.6.3, Copyright (c) 2014-2021 IBM Corp.\n"),
                   "swtpm 0.6, below 0.7"),
                  ("no key fd", respond("swtpm socket --print-capabilities", 0, '{ "type": "swtpm", "features": [ "tpm-2.0" ] }\n'),
                   "lacks cmdarg-key-fd")],
                 (unrespond("swtpm --version"), "swtpm --version exited 99")),
    "HC-swtpm-apparmor": ([("Ubuntu's empty include", write(H.SWTPM_APPARMOR_LOCAL, ""), "is not kozane's rules")],
                          (remove(H.SWTPM_APPARMOR_LOCAL), "usr.bin.swtpm: No such file")),
    "HC-systemd": ([("not systemd", respond("systemctl --version", 0, "openrc 0.52\n"), "not systemd")],
                   (unrespond("systemctl --version"), "systemctl --version exited 99")),
    "HC-users": ([("kozane-qemu in /dev/kvm's group", write("/etc/group", f"root:x:0:{H.QEMU_USER}\n"), "member of /dev/kvm's group root"),
                  ("a root service user", lambda w: w.file("/etc/passwd", w.p("/etc/passwd").read_text().replace(
                      f"{H.QEMU_USER}:x:4243:4243", f"{H.QEMU_USER}:x:0:4243")), "kozane-qemu is uid 0"),
                  ("a login shell", lambda w: w.file("/etc/passwd", w.p("/etc/passwd").read_text().replace(
                      "4243::/nonexistent:/usr/sbin/nologin", "4243::/nonexistent:/bin/bash")), "login shell /bin/bash")],
                 (lambda w: w.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"), "no user kozane-swtpm")),
    "HC-etc": ([("group-writable", chmod(H.ETC, 0o775), "mode 0775, wider than 0755")],
               (remove(H.ETC), "/etc/kozane: No such file")),
    "HC-vmconf": ([("another qemu", write(H.VM_CONF, H.VM_CONF_TEXT.replace(H.QEMU, "/usr/bin/qemu-system-aarch64")),
                    "not the canonical text"),
                   ("world-writable", chmod(H.VM_CONF, 0o666), "mode 0666, wider than 0644")],
                  (remove(H.VM_CONF), "/etc/kozane/vm.conf: No such file")),
    "HC-swtpm-key": ([("0640", chmod(H.SWTPM_KEY, 0o640), "mode 0640, not 0600"),
                      ("uppercase", write(H.SWTPM_KEY, "5A" * 32 + "\n", 0o600), "not 64 lowercase hex")],
                     (remove(H.SWTPM_KEY), "/etc/kozane/swtpm.key: No such file")),
    "HC-ek-certs": ([("no certificate", respond(f"openssl x509 -noout -in $ROOT{H.EK_ROOT}", 1, ""), "holds no PEM certificate"),
                     ("0600", chmod(H.EK_INTERMEDIATES, 0o600), "mode 0600, not 0644")],
                    (unrespond(f"openssl x509 -noout -in $ROOT{H.EK_ROOT}"), "openssl x509 -noout -in")),
    "HC-ca-absent": ([("a CA key in swtpm-localca", write("/var/lib/swtpm-localca/signkey.pem",
                                                          "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC\n"),
                       "/var/lib/swtpm-localca/signkey.pem holds a private key"),
                      ("a CA key beside ek-root", write(f"{H.ETC}/ca.key", "-----BEGIN PRIVATE KEY-----\n"),
                       "/etc/kozane/ca.key holds a private key")],
                     (write(f"{H.ETC}/unreadable", "x", 0o000), "unreadable: Permission denied")),
    "HC-node-dir": ([("world-writable", chmod(H.NODE, 0o777), "mode 0777, wider than 0755")],
                    (remove(H.NODE), "/var/lib/kozane/node: No such file")),
    "HC-swtpm-state": ([("a stray file", write(f"{H.SWTPM_STATE}/tpm.sock", ""), "want tpm2-00.permall alone"),
                        ("0750", chmod(H.SWTPM_STATE, 0o750), "mode 0750, not 0700"),
                        ("owned by another", lambda w: w.file("/etc/passwd", w.p("/etc/passwd").read_text().replace(
                            f"{H.SWTPM_USER}:x:{w.uid}:", f"{H.SWTPM_USER}:x:4242:")), "not 4242")],
                       (lambda w: w.file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"), "no user kozane-swtpm")),
    "HC-log": ([("0755", chmod(H.LOG_DIR, 0o755), "mode 0755, not 0700"),
                ("console.log 0644", chmod(f"{H.LOG_DIR}/console.log", 0o644), "console.log has mode 0644")],
               (remove(H.LOG_DIR), "/var/log/kozane: No such file")),
    "HC-log-quota": ([("not a mount point", respond(f"findmnt -J -b -o TARGET,SIZE --mountpoint $ROOT{H.LOG_DIR}", 1, ""),
                       "not its own filesystem"),
                      ("1 GiB", respond(f"findmnt -J -b -o TARGET,SIZE --mountpoint $ROOT{H.LOG_DIR}", 0,
                                        json.dumps({"filesystems": [{"target": H.LOG_DIR, "size": 1 << 30}]})),
                       "below 2 GiB")],
                     (respond(f"findmnt -J -b -o TARGET,SIZE --mountpoint $ROOT{H.LOG_DIR}", 0, "garbage"),
                      "findmnt printed 'garbage'")),
    "HC-host-conf": ([("world-writable", chmod(H.HOST_CONF, 0o666), "mode 0666, wider than 0644"),
                      ("an address without its length", write(H.HOST_CONF, f"cpuset={CPUSET}\noutside_host_address=192.168.20.10\n"
                                                                            f"uplink={UPLINK}\n"), "has no prefix length")],
                     (remove(H.HOST_CONF), "/etc/kozane/host.conf: No such file")),
    "HC-bridge-out": ([("an unrecorded address", respond(f"ip -j addr show dev {H.BRIDGE_OUT}", 0,
                                                         ip_addr(H.BRIDGE_OUT, [HOST_ADDR, "10.0.0.5/8"])),
                        "holds ['10.0.0.5/8', '192.168.20.10/24']"),
                       ("the recorded address missing", respond(f"ip -j addr show dev {H.BRIDGE_OUT}", 0, ip_addr(H.BRIDGE_OUT, [])),
                        "holds no address"),
                       ("no uplink", respond(f"ip -j link show master {H.BRIDGE_OUT}", 0, "[]\n"), "does not hold the uplink")],
                      (remove(H.HOST_CONF), "/etc/kozane/host.conf: No such file")),
    "HC-bridge-in": ([("an address", respond(f"ip -j addr show dev {H.BRIDGE_IN}", 0, ip_addr(H.BRIDGE_IN, ["10.99.0.254/24"])),
                       "br-kozane-in holds ['10.99.0.254/24']")],
                     (respond(f"ip -j addr show dev {H.BRIDGE_IN}", 1, 'Device "br-kozane-in" does not exist.\n'),
                      "exited 1")),
    "HC-backend": ([("failed", respond(SHOW.format("ActiveState", H.BACKEND_UNIT), 0, "failed\n"),
                     "kozane-backend.service is failed, not active"),
                    ("the veth off the bridge", respond(f"ip -j link show master {H.BRIDGE_IN}", 0, "[]\n"),
                     "does not hold the backend's kb-host")],
                   (respond(f"ip -j link show master {H.BRIDGE_IN}", 1, 'Device "br-kozane-in" does not exist.\n'),
                    "exited 1")),
    "HC-uplink": ([("the address left on the uplink", respond(f"ip -j addr show dev {UPLINK}", 0, ip_addr(UPLINK, [HOST_ADDR])),
                    "the uplink enP7s7 holds")],
                  (remove(H.HOST_CONF), "/etc/kozane/host.conf: No such file")),
    "HC-swap": ([("a swap file", write("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8388604 0 -2\n"),
                  "swap is on: /swap.img")],
                (remove("/proc/swaps"), "/proc/swaps: No such file")),
    "HC-ksm": ([("KSM on", write("/sys/kernel/mm/ksm/run", "1\n"), "reads '1'")],
               (remove("/sys/kernel/mm/ksm/run"), "ksm/run: No such file")),
    "HC-sleep": ([("hybrid-sleep loaded", respond(SHOW.format("LoadState", "hybrid-sleep.target"), 0, "loaded\n"),
                   "hybrid-sleep.target is loaded, not masked")],
                 (unrespond(SHOW.format("LoadState", "hibernate.target")), "exited 99")),
    "HC-cpuset": ([("user.slice on every core", respond(SHOW.format("AllowedCPUs", "user.slice"), 0, "\n"),
                    "user.slice AllowedCPUs=(all), want 0-15"),
                   ("init.scope on the VM's", respond(SHOW.format("AllowedCPUs", "init.scope"), 0, "0-19\n"),
                    "init.scope AllowedCPUs=0-19, want 0-15"),
                   ("the VM's slice on every core", respond(SHOW.format("AllowedCPUs", H.VM_SLICE), 0, "\n"),
                    "kozane.slice AllowedCPUs=(all), want 16-19")],
                  (remove("/sys/devices/system/cpu/online"), "cpu/online: No such file")),
    "HC-affinity": ([("every core", respond(SHOW.format("CPUAffinity", H.UNIT), 0, "0-19\n"), "CPUAffinity=0-19, want 16-19"),
                     ("in system.slice", respond(SHOW.format("Slice", H.UNIT), 0, "system.slice\n"),
                      "Slice=system.slice, want kozane.slice")],
                    (respond(SHOW.format("CPUAffinity", H.UNIT), 0, "x-y\n"), "CPUAffinity='x-y'")),
    "HC-unit-limits": ([("core dumps", respond(SHOW.format("LimitCORE", H.UNIT), 0, "infinity\n"), "LimitCORE=infinity, want 0"),
                        ("a memlock limit", respond(SHOW.format("LimitMEMLOCK", H.UNIT), 0, "8388608\n"),
                         "LimitMEMLOCK=8388608, want infinity")],
                       (unrespond(SHOW.format("LimitCORE", H.UNIT)), "exited 99")),
    "HC-pin": ([("0644", chmod(H.PIN, 0o644), "mode 0644, not 0600"),
                ("an M9 pin", write(H.PIN, f"firmware_sha256={'0' * 64}\nrelease_seq=1\n", 0o600), "2 lines")],
               (remove(H.PIN), "/etc/kozane/firmware.pin: No such file")),
    "HC-release-keys": ([("another key", lambda w: (w.expect_keys / "ml-dsa-65.pub").write_text("rotated\n"),
                          "ml-dsa-65.pub differs from --expect-release-keys"),
                         ("an extra file", write(f"{H.RELEASE_KEYS}/old.pub", "x\n"), "holds ['ed25519.pub', 'ml-dsa-65.pub', "
                                                                                     "'old.pub'"),
                         ("a digest off --expect-release-keys-sha256", lambda w: (
                             w.expect_sums.write_text(w.expect_sums.read_text().replace(
                                 hashlib.sha256(b"synthetic ml-dsa-65.pub\n").hexdigest(), "5" * 64)),
                             {"expect_release_keys": None, "expect_release_keys_sha256": str(w.expect_sums)})[1],
                          "ml-dsa-65.pub has sha256")],
                        (args(expect_release_keys=None), "--expect-release-keys and --expect-release-keys-sha256 "
                                                         "are missing")),
    "HC-node-files": ([("another image", write(f"{H.NODE}/published.img", "another image\n"),
                        "published.img has sha256"),
                       ("an envelope 0666", chmod(f"{H.NODE}/tls_secrets.env", 0o666), "tls_secrets.env has mode 0666")],
                      (remove(f"{H.NODE}/slot-b.bin"), "slot-b.bin: No such file")),
    "HC-launcher": ([("a test-seams build", respond("kozane-vm --build-info", 0, "SEAMS=1\n"), "not SEAMS=0"),
                     ("another binary", lambda w: (w.release / "manifest").write_text(f"kozane_vm_sha256={'1' * 64}\n"),
                      "the release manifest says 1111"),
                     ("0775", chmod(H.LAUNCHER, 0o775), "kozane-vm is uid")],
                    (args(release=None), "--release is missing")),
    "CL-paths": ([("the rehearsal's build left", write(f"{RD.REHEARSAL_BUILD}/policy-seams/release/policy", "x\n"),
                   f"left {RD.REHEARSAL_BUILD}")],
                 (args(manifest=None), "--manifest is missing")),
    "CL-prefix": ([("the prefix left", lambda w: w.dir("/srv/kozane-rehearsal/etc"), "prefix /srv/kozane-rehearsal exists")],
                  (lambda w: w.manifest.write_text("path relative\n"), "is not a plain absolute path")),
    "CL-units": ([("the rehearsal VM's transient unit loaded",
                   respond(SHOW.format("LoadState", "kozane-rehearsal-vm.service"), 0, "loaded\n"),
                   "kozane-rehearsal-vm.service is loaded"),
                  ("the rehearsal swtpm's transient unit loaded",
                   respond(SHOW.format("LoadState", "kozane-rehearsal-swtpm.service"), 0, "loaded\n"),
                   "kozane-rehearsal-swtpm.service is loaded")],
                 (unrespond(SHOW.format("LoadState", "kozane-rehearsal-swtpm.service")), "exited 99")),
    "CL-processes": ([("a swtpm left", respond(f"pgrep -u {H.SWTPM_USER},{H.QEMU_USER}", 0, "4242\n"), "run: 4242")],
                     (respond(f"pgrep -u {H.SWTPM_USER},{H.QEMU_USER}", 2, ""), "pgrep -u kozane-swtpm,kozane-qemu exited 2")),
}


def check_cases(base: pathlib.Path) -> list:
    out = []
    ids = [c[0] for c in HC.CHECKS]
    if sorted(ids) != sorted(CASES) or len(set(ids)) != len(ids):
        out.append(("every check has its cases", False, f"checks {sorted(ids)} vs cases {sorted(CASES)}"))
    for cid in ids:
        if cid not in CASES:
            continue
        denies, (unev, unev_needle) = CASES[cid]
        n = 0

        def fresh():
            nonlocal n
            n += 1
            d = base / f"{cid}-{n}"
            d.mkdir()
            return World(d)

        got = run_check(fresh(), cid)
        out.append((f"allow: {cid}", got is None, got or ""))
        for name, mutate, needle in denies:
            w = fresh()
            kw = mutate(w) or {}
            got = run_check(w, cid, **(kw if isinstance(kw, dict) else {}))
            ok = got is not None and not got.startswith("cannot evaluate") and needle in got
            out.append((f"deny: {cid} {name}", ok, got or "passed"))
        w = fresh()
        kw = unev(w)
        got = run_check(w, cid, **(kw if isinstance(kw, dict) else {}))
        ok = got is not None and got.startswith("cannot evaluate") and unev_needle in got
        out.append((f"unevaluable: {cid}", ok, got or "passed"))
    return out


# ---------------------------------------------------------------- drift guard


TAG = re.compile(r"\[((?:HC)-[a-z0-9-]+)\]")


def drift(text: str, checks: list) -> list:
    """host.md's `[HC-…]` tags against the checks: each tag once, in a table
    row, naming a check; each HC check tagged; each of a check's values in
    its row as a token of its own."""
    problems, rows = [], {}
    for n, line in enumerate(text.splitlines(), 1):
        for tag in TAG.findall(line):
            if not line.startswith("|"):
                problems.append(f"line {n}: [{tag}] outside a table row")
            if tag in rows:
                problems.append(f"line {n}: [{tag}] tagged twice")
            rows[tag] = line
    ids = {c[0]: c[2] for c in checks if c[0].startswith("HC-")}
    problems += [f"[{t}] in host.md has no check" for t in sorted(set(rows) - set(ids))]
    problems += [f"check {c} has no [{c}] in host.md" for c in sorted(set(ids) - set(rows))]
    for cid, values in ids.items():
        for v in values:
            if cid in rows and not re.search(rf"(?<![\w.-]){re.escape(v)}(?![\w.])", rows[cid]):
                problems.append(f"[{cid}]'s row lacks {v!r}")
    return problems


def drift_cases() -> list:
    text = HOST_MD.read_text()
    out = []
    got = drift(text, HC.CHECKS)
    out.append(("drift: host.md and host-check agree", got == [], "\n".join(got)))
    for name, old, new, needle in (
            ("a tag deleted", "[HC-swap] ", "", "check HC-swap has no [HC-swap]"),
            ("a tag added", "| [HC-ksm] KSM off", "| [HC-ksm] KSM off |\n| [HC-thp] THP off", "[HC-thp] in host.md has no check"),
            ("a tag in prose", "- **A dedicated host** (A19).", "- **A dedicated host** [HC-numa] (A19).", "outside a table row"),
            ("the kernel version changed", "Linux 6.17 or later", "Linux 6.18 or later", "[HC-kernel]'s row lacks '6.17'"),
            ("the QEMU version changed", "9.0 or later, stock", "9.1 or later, stock", "[HC-qemu]'s row lacks '9.0'"),
            ("the key's mode changed", "| [HC-swtpm-key] `/etc/kozane/swtpm.key` | root, 0600",
             "| [HC-swtpm-key] `/etc/kozane/swtpm.key` | root, 0640", "[HC-swtpm-key]'s row lacks '0600'")):
        if text.count(old) != 1:
            out.append((f"drift red: {name}", False, f"anchor {old!r} matched {text.count(old)} times"))
            continue
        with tempfile.TemporaryDirectory() as d:
            copy = pathlib.Path(d) / "host.md"
            copy.write_text(text.replace(old, new))
            got = drift(copy.read_text(), HC.CHECKS)
        out.append((f"drift red: {name}", any(needle in p for p in got), "\n".join(got) or "no problem found"))
    return out


# ---------------------------------------------------------------- the CLI


def cli_cases(base: pathlib.Path) -> list:
    out = []
    for phase in ("install", "start", "clean"):
        d = base / f"cli-{phase}"
        d.mkdir()
        w = World(d)
        extra = {"install": [], "start": ["--release", w.release, "--expect-release-keys", w.expect_keys],
                 "clean": ["--manifest", w.manifest]}[phase]
        rc, text = w.cli(phase, *map(str, extra))
        want = [c[0] for c in HC.checks_for(phase)]
        lines = text.splitlines()
        ok = (rc == 0 and lines[0] == f"root={w.root}" and lines[1:-1] == [f"ok {c}" for c in want]
              and lines[-1] == f"checks={len(want)}")
        out.append((f"cli: {phase} all ok, checks={len(want)}", ok, text))
    d = base / "cli-sums"
    d.mkdir()
    w = World(d)
    rc, text = w.cli("start", "--release", str(w.release), "--expect-release-keys-sha256", str(w.expect_sums))
    out.append(("cli: start against the key host's sha256 list alone (S5) all ok",
                rc == 0 and "ok HC-release-keys" in text and "FAIL" not in text, text))
    d = base / "cli-deny"
    d.mkdir()
    w = World(d)
    w.file("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8 0 -2\n")
    rc, text = w.cli("install")
    out.append(("cli: one FAIL exits 1 and still counts every check",
                rc == 1 and "FAIL HC-swap: swap is on: /swap.img" in text
                and f"checks={len(HC.checks_for('install'))}" in text, text))
    # The shipped invocation, no seam, in the dev container: no Kozane host.
    r = subprocess.run([sys.executable, "-B", str(TOOL), "install"], capture_output=True, text=True)
    lines = r.stdout.splitlines()
    fails = {line.split(":")[0][5:]: line for line in lines if line.startswith("FAIL ")}
    want = {"HC-etc": "/etc/kozane", "HC-vmconf": "/etc/kozane/vm.conf", "HC-swtpm-key": "/etc/kozane/swtpm.key",
            "HC-node-dir": "/var/lib/kozane", "HC-log": "/var/log/kozane", "HC-host-conf": "/etc/kozane/host.conf"}
    ok = (r.returncode == 1 and lines[:1] == ["root=/"] and lines[-1:] == [f"checks={len(HC.checks_for('install'))}"]
          and all(c in fails and f"FAIL {c}: cannot evaluate: {p}:" in fails[c] for c, p in want.items())
          and len([x for x in lines if x.startswith(("ok ", "FAIL "))]) == len(HC.checks_for("install")))
    out.append(("smoke: the shipped invocation names production paths and exits 1", ok, r.stdout + r.stderr))
    return out


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory(prefix="host-check-") as d:
        base = pathlib.Path(d)
        results += check_cases(base)
        results += drift_cases()
        results += cli_cases(base)
        # The unevaluable case made a file unreadable; let the cleanup in.
        for p in base.rglob("unreadable"):
            p.chmod(0o600)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"HOST-CHECK-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
