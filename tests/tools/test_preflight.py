"""tools/preflight (ops automation plan C14) under its test seam: fixed paths
under a fixture --root, the owner's home under --home, stand-ins for
python3, timedatectl, sntp, ip, ping, ssh-keygen and docker-credential-*
on --path; keyhost-ops' config under --home.

Cases: each check red and green on fixture roots (python per role,
/opt/sigsum/bin and SOURCE, the clock on Linux and macOS, WSL's interop
entry and /mnt/wsl, the path MTU, Docker's credential helpers, Docker
Desktop's free VM disk, the key host's ssh-keygen from keyhost-ops'
config and its owner key's type); each role runs its checks and no other; the exit
and the stderr line that names what is missing; and the drivers' entry:
a source whose main runs tools/preflight before any other command passes,
one with the call removed or moved after another command (subprocess.* or
os.system) does not, and each driver the units, the launchd job and
C15_DRIVERS name passes or is exempt with its reason (EXEMPT), a new one
with neither found on a fixture, and an ExecStart naming tools/ that the
derivation cannot read is unread.

Usage: python3 -B tests/tools/test_preflight.py
Prints "PREFLIGHT-CASES <n>" and exits non-zero on any mismatch.
"""

import ast
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/preflight"
# Where the drivers are named: the units host-setup and monitorhost render
# (their ExecStart=), the key host's and rebuilder's launchd job
# (deploy.md 14.6), and the rehearsal's drivers (C15_DRIVERS).
UNIT_SOURCES = ("tools/host-setup", "tools/monitorhost")
JOB_SOURCE = "docs/operations/deploy.md"
REHEARSAL = "tools/rehearse-deploy"
COMMAND = re.compile(r"python3 -I [^\n\"]*?tools/([\w.-]+)(?: ([a-z][\w-]*))?")
# A C15_DRIVERS name that is a subcommand, not a file of tools/.
SUBCOMMAND_OF = {"link-ship": "host-setup"}
# A driver that does not run preflight, and why. Every other driver's
# main() runs tools/preflight first.
EXEMPT = {
    "verify-tag": "it decides which checkout is verified, so it runs before that checkout's preflight can be trusted",
    "host-setup link-ship": "it carries signed files over ssh and builds or verifies nothing",
    "host-setup repin": "it rewrites units and key lines only; nothing built, run or verified",
    "monitorhost repin": "it rewrites units and key lines only; nothing built, run or verified",
    "monitorhost tick": "the monitor role's preflight runs by hand at install (deploy.md 12, 14.2)",
    "monitorhost notify": "a daemon that delivers alerts; it runs no release step",
    "capture-ship run": "install-ship's capture shipper, older than the drivers; no build, docker or sigsum tool",
}


class Fixture:
    def __init__(self, top: pathlib.Path, name: str):
        self.d = top / name
        self.root = self.d / "root"
        self.home = self.d / "home"
        self.bin = self.d / "bin"
        for p in (self.root, self.home, self.bin):
            p.mkdir(parents=True)
        self.python("3.11")
        self.stub("timedatectl", "echo yes")
        self.stub("sntp", "echo '+0.012 +/- 0.004 time.apple.com 17.253.1.1'")
        self.stub("ip", "echo '1.2.3.4 via 10.0.0.1 dev eth0 src 10.0.0.2 uid 0'")
        self.stub("ping", f'echo "$@" > {self.d}/ping.args; exit 0')
        net = self.root / "sys/class/net/eth0"
        net.mkdir(parents=True)
        (net / "mtu").write_text("1500\n")
        for tool in ("sigsum-verify", "sigsum-key", "sigsum-submit"):
            self.sigsum(tool)
        (self.root / "opt/sigsum/SOURCE").write_text("v1.0.0\n")
        (self.root / "proc/sys/fs/binfmt_misc").mkdir(parents=True)
        (self.root / "proc/sys/fs/binfmt_misc/status").write_text("enabled\n")
        (self.root / "mnt/wsl").mkdir(parents=True)
        (self.root / "mnt/wsl").chmod(0o755)
        self.stub("ssh-keygen", f'echo "$@" > {self.d}/keygen.args; echo "256 SHA256:{"A" * 43} owner (ED25519-SK)"')
        (self.d / "owner.pub").write_text("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5 owner\n")
        self.keyhost_conf()
        raw = self.home / "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"
        raw.parent.mkdir(parents=True)
        with open(raw, "wb") as f:
            f.truncate(1 << 30)

    def stub(self, name: str, body: str):
        p = self.bin / name
        p.write_text(f"#!/bin/sh\n{body}\n")
        p.chmod(0o755)

    def python(self, version: str, *, linux: str = None):
        """python3 on PATH reporting `version`, and /usr/bin/python3 under
        --root reporting `linux` (else the same), its argv kept."""
        self.stub("python3", f"echo {version}")
        p = self.root / "usr/bin/python3"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f'#!/bin/sh\necho "$@" > {self.d}/python.args\necho {linux or version}\n')
        p.chmod(0o755)

    def keyhost_conf(self, *extra: str):
        conf = self.home / ".config/kozane/keyhost.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text(f"keydir={self.d}/keys\nwork={self.d}/work\nverified={self.d}/verified\n"
                        f"exchange_host=192.0.2.1\nexchange_known_hosts={self.d}/known_hosts\n"
                        f"exchange_key={self.d}/xchg-id\nowner_key={self.d}/owner\ngateway=gw1\n"
                        f"status_key=SHA256:{'C' * 43}\n" + "".join(x + "\n" for x in extra))

    def sigsum(self, tool: str, mode: int = 0o755):
        p = self.root / "opt/sigsum/bin" / tool
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\n")
        p.chmod(mode)

    def run(self, role: str, *extra, os_name: str = "linux", vm_free_min: int = 512 << 20, path: str = None):
        argv = [sys.executable, "-B", str(TOOL), role, "--root", str(self.root), "--home", str(self.home),
                "--os", os_name, "--path", path or f"{self.bin}:/usr/bin:/bin", "--vm-free-min", str(vm_free_min), *extra]
        r = subprocess.run(argv, capture_output=True, text=True)
        return r.returncode, r.stdout, r.stderr

    def line(self, role: str, check: str, *extra, **kw) -> str:
        rc, out, err = self.run(role, *extra, **kw)
        found = [x for x in out.splitlines() if x.split(" ", 1)[-1].split(":")[0] == check]
        return found[0] if found else f"(no {check} line) {out} {err}"


def ok(line: str, check: str) -> bool:
    return line == f"ok {check}"


def missing(line: str, check: str, why: str) -> bool:
    return line.startswith(f"missing {check}: ") and why in line


def case_python(top) -> list:
    f = Fixture(top, "python")
    got = f.line("gateway", "python")
    args = (f.d / "python.args").read_text().split()[:1] if (f.d / "python.args").exists() else []
    out = [("allow: python 3.11 for the gateway", ok(got, "python") and args == ["-I"], got + str(args))]
    f.python("3.10")
    got = f.line("gateway", "python")
    out.append(("deny: python 3.10 for the gateway (tomllib)", missing(got, "python", "need 3.11"), got))
    got = f.line("monitor", "python", "--mtu-target", "x")
    out.append(("allow: python 3.10 on the monitor (P8)", ok(got, "python"), got))
    f.python("3.9")
    got = f.line("monitor", "python", "--mtu-target", "x")
    out.append(("deny: python 3.9 on the monitor", missing(got, "python", "need 3.10"), got))
    f.python("3.12", linux="3.10")
    got = f.line("gateway", "python")
    out.append(("deny: Linux: an old /usr/bin/python3 behind a newer PATH python3",
                missing(got, "python", "/usr/bin/python3 is 3.10"), got))
    got = f.line("keyhost", "python", os_name="macos")
    out.append(("allow: macOS: the python3 on PATH", ok(got, "python"), got))
    (f.root / "usr/bin/python3").unlink()
    got = f.line("gateway", "python")
    out.append(("deny: Linux: no /usr/bin/python3", missing(got, "python", "/usr/bin/python3 is not an executable"), got))
    (f.bin / "python3").unlink()
    got = f.line("keyhost", "python", os_name="macos", path=str(f.bin))
    out.append(("deny: no python3 on PATH", missing(got, "python", "not on PATH"), got))
    return out


def case_sigsum(top) -> list:
    f = Fixture(top, "sigsum")
    out = [("allow: the rebuilder's sigsum-key and sigsum-submit", ok(f.line("rebuilder", "sigsum"), "sigsum"), ""),
           ("allow: the gateway's sigsum-verify and SOURCE", ok(f.line("gateway", "sigsum"), "sigsum"), "")]
    (f.root / "opt/sigsum/bin/sigsum-submit").unlink()
    got = f.line("rebuilder", "sigsum")
    out.append(("deny: a missing /opt/sigsum/bin tool", missing(got, "sigsum", "sigsum-submit"), got))
    f.sigsum("sigsum-verify", 0o644)
    got = f.line("gateway", "sigsum")
    out.append(("deny: an /opt/sigsum/bin tool that is not executable", missing(got, "sigsum", "not an executable"), got))
    f.sigsum("sigsum-verify")
    (f.root / "opt/sigsum/SOURCE").write_text("v0.9.0\n")
    got = f.line("gateway", "sigsum")
    out.append(("deny: /opt/sigsum/SOURCE not v1.0.0", missing(got, "sigsum", "SOURCE"), got))
    return out


def case_clock(top) -> list:
    f = Fixture(top, "clock")
    out = [("allow: Linux: NTPSynchronized=yes", ok(f.line("gateway", "clock"), "clock"), "")]
    f.stub("timedatectl", "echo no")
    got = f.line("gateway", "clock")
    out.append(("deny: Linux: the clock not synchronised", missing(got, "clock", "not synchronised"), got))
    got = f.line("keyhost", "clock", os_name="macos")
    out.append(("allow: macOS: sntp's offset within the bound", ok(got, "clock"), got))
    f.stub("sntp", "echo '-120.5 +/- 0.004 time.apple.com 17.253.1.1'")
    got = f.line("keyhost", "clock", os_name="macos")
    out.append(("deny: macOS: sntp's offset beyond the bound", missing(got, "clock", "s off"), got))
    return out


def case_wsl(top) -> list:
    f = Fixture(top, "wsl")
    out = [("allow: no WSLInterop entry and /mnt/wsl 0755", ok(f.line("monitor", "wsl", "--mtu-target", "x"), "wsl"), "")]
    for entry, label in (("WSLInterop", "deny: interop's binfmt entry WSLInterop registered"),
                         ("WSLInterop-late", "deny: interop's binfmt entry WSLInterop-late registered")):
        p = f.root / "proc/sys/fs/binfmt_misc" / entry
        p.write_text("enabled\n")
        got = f.line("monitor", "wsl", "--mtu-target", "x")
        out.append((label, missing(got, "wsl", entry), got))
        p.unlink()
    (f.root / "mnt/wsl").chmod(0o1777)
    got = f.line("monitor", "wsl", "--mtu-target", "x")
    out.append(("deny: /mnt/wsl 1777", missing(got, "wsl", "/mnt/wsl has mode 1777"), got))
    return out


def case_mtu(top) -> list:
    f = Fixture(top, "mtu")
    got = f.line("monitor", "mtu", "--mtu-target", "log.example")
    args = (f.d / "ping.args").read_text().split()
    out = [("allow: a full-MTU packet with DF set reaches the target",
            ok(got, "mtu") and args == ["-c", "1", "-W", "3", "-M", "do", "-s", "1472", "log.example"], got + str(args))]
    f.stub("ping", "exit 1")
    got = f.line("monitor", "mtu", "--mtu-target", "log.example")
    out.append(("deny: the path MTU below eth0's", missing(got, "mtu", "path MTU is below eth0's 1500"), got))
    got = f.line("monitor", "mtu")
    out.append(("deny: no --mtu-target leaves the path MTU unchecked", missing(got, "mtu", "no --mtu-target"), got))
    return out


def case_credentials(top) -> list:
    f = Fixture(top, "creds")
    out = [("allow: no docker config", ok(f.line("keyhost", "credentials", os_name="macos"), "credentials"), "")]
    (f.home / ".docker").mkdir()
    (f.home / ".docker/config.json").write_text(json.dumps({"credsStore": "desktop"}))
    got = f.line("keyhost", "credentials", os_name="macos")
    out.append(("deny: credsStore's helper not on PATH", missing(got, "credentials", "docker-credential-desktop"), got))
    f.stub("docker-credential-desktop", "exit 0")
    got = f.line("keyhost", "credentials", os_name="macos")
    out.append(("allow: credsStore's helper on PATH", ok(got, "credentials"), got))
    (f.home / ".docker/config.json").write_text(json.dumps({"credsStore": "desktop",
                                                            "credHelpers": {"ghcr.io": "osxkeychain"}}))
    got = f.line("rebuilder", "credentials", os_name="macos")
    out.append(("deny: a credHelpers helper not on PATH", missing(got, "credentials", "docker-credential-osxkeychain"), got))
    return out


def case_vm_disk(top) -> list:
    f = Fixture(top, "vm")
    out = [("allow: Docker Desktop's VM disk has the space",
            ok(f.line("keyhost", "vm-disk", os_name="macos", vm_free_min=512 << 20), "vm-disk"), "")]
    got = f.line("keyhost", "vm-disk", os_name="macos", vm_free_min=2 << 30)
    out.append(("deny: Docker Desktop's VM disk short of space", missing(got, "vm-disk", "MiB free"), got))
    (f.home / "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw").unlink()
    got = f.line("rebuilder", "vm-disk", os_name="macos")
    out.append(("deny: no Docker Desktop disk image", missing(got, "vm-disk", "disk image"), got))
    return out


def case_signer(top) -> list:
    f = Fixture(top, "signer")
    got = f.line("keyhost", "ssh-keygen", os_name="macos")
    args = (f.d / "keygen.args").read_text().split() if (f.d / "keygen.args").exists() else []
    out = [("allow: ssh-keygen on PATH reads the owner key's fingerprint without signing",
            ok(got, "ssh-keygen") and args == ["-l", "-f", f"{f.d}/owner.pub"], got + str(args))]
    other = f.d / "other-bin/ssh-keygen"
    other.parent.mkdir()
    other.write_text(f'#!/bin/sh\necho "$@" > {f.d}/other.args; echo "256 SHA256:{"B" * 43} owner (ED25519-SK)"\n')
    other.chmod(0o755)
    f.stub("ssh-keygen", "exit 1")
    f.keyhost_conf(f"ssh_keygen={other}")
    got = f.line("keyhost", "ssh-keygen", os_name="macos")
    out.append(("allow: keyhost-ops' ssh_keygen is the one run, not PATH's",
                ok(got, "ssh-keygen") and (f.d / "other.args").exists(), got))
    f.keyhost_conf()
    got = f.line("keyhost", "ssh-keygen", os_name="macos")
    out.append(("deny: an ssh-keygen that does not run", missing(got, "ssh-keygen", "does not run"), got))
    conf = f.home / ".config/kozane/keyhost.conf"
    lines = conf.read_text().splitlines(keepends=True)
    conf.write_text("".join([*lines[:6], lines[7], lines[6], *lines[8:]]))
    got = f.line("keyhost", "owner-key", os_name="macos")
    out.append(("deny: a keyhost.conf keyhost-ops refuses (keys out of order)",
                missing(got, "owner-key", "keyhost-ops refuses it"), got))
    f.keyhost_conf("ssh_keygen=bin/ssh-keygen")
    got = f.line("keyhost", "ssh-keygen", os_name="macos")
    out.append(("deny: a relative ssh_keygen in keyhost-ops' config",
                missing(got, "ssh-keygen", "neither an absolute path"), got))
    f.keyhost_conf(f"ssh_keygen={f.d}/no-such-keygen")
    got = f.line("keyhost", "ssh-keygen", os_name="macos")
    out.append(("deny: an ssh_keygen that is not there", missing(got, "ssh-keygen", "not an executable file"), got))
    (f.home / ".config/kozane/keyhost.conf").unlink()
    got = f.line("keyhost", "owner-key", os_name="macos")
    out.append(("deny: no keyhost-ops config names no owner key", missing(got, "owner-key", "keyhost.conf: [Errno 2]"), got))
    f.keyhost_conf()
    for kind in ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"):
        (f.d / "owner.pub").write_text(f"{kind} AAAA owner\n")
        got = f.line("keyhost", "owner-key", os_name="macos")
        out.append((f"allow: an owner key of type {kind}", ok(got, "owner-key"), got))
    (f.d / "owner.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 owner\n")
    got = f.line("keyhost", "owner-key", os_name="macos")
    out.append(("deny: a plain ssh-ed25519 owner key (no touch)", missing(got, "owner-key", "not a FIDO key"), got))
    return out


def case_roles(top) -> list:
    f = Fixture(top, "roles")
    out = []
    for label, role, extra, os_name, want in (
            ("allow: gateway runs its checks and no other, all green", "gateway", (), "linux",
             ["python", "sigsum", "clock"]),
            ("allow: keyhost runs its checks and no other, all green", "keyhost", (), "macos",
             ["python", "clock", "credentials", "vm-disk", "ssh-keygen", "owner-key"]),
            ("allow: rebuilder runs its checks and no other, all green", "rebuilder", (), "macos",
             ["python", "sigsum", "clock", "credentials", "vm-disk"]),
            ("allow: monitor runs its checks and no other, all green", "monitor", ("--mtu-target", "x"), "linux",
             ["python", "sigsum", "clock", "wsl", "mtu"])):
        rc, stdout, err = f.run(role, *extra, os_name=os_name)
        got = [x.split(" ", 1)[1].split(":")[0] for x in stdout.splitlines()]
        out.append((label, rc == 0 and got == want
                    and stdout.splitlines() == [f"ok {c}" for c in want], stdout + err))
    # Docker Desktop's checks are macOS's (C14): a host with no Docker.raw
    # and a helper missing passes them on Linux and fails them on macOS.
    d = Fixture(top, "roles-docker")
    (d.home / "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw").unlink()
    (d.home / ".docker").mkdir()
    (d.home / ".docker/config.json").write_text(json.dumps({"credsStore": "desktop"}))
    for role in ("keyhost", "rebuilder"):
        rc, stdout, err = d.run(role, os_name="linux")
        got = [x.split(" ", 1)[1].split(":")[0] for x in stdout.splitlines()]
        out.append((f"allow: Linux: {role} runs no Docker Desktop check (credentials, vm-disk)",
                    rc == 0 and "credentials" not in got and "vm-disk" not in got, stdout + err))
    rc, stdout, err = d.run("rebuilder", os_name="macos")
    out.append(("deny: macOS: the same host fails the Docker Desktop checks",
                rc == 1 and err == "preflight: rebuilder: missing credentials, vm-disk\n", stdout + err))
    f.stub("timedatectl", "echo no")
    rc, stdout, err = f.run("gateway")
    out.append(("deny: a missing check exits 1 and stderr names it",
                rc == 1 and err == "preflight: gateway: missing clock\n", stdout + err))
    rc, stdout, err = f.run("island")
    out.append(("deny: an unknown role is a usage error", rc == 2, err))
    return out


# os's calls that run a command, beside subprocess.*.
OS_COMMANDS = re.compile(r"system|popen|exec\w*|spawn\w*|posix_spawnp?")


def calls_preflight(src: str) -> bool:
    """main()'s first call that runs a command (subprocess.*, os.system,
    os.exec*, os.spawn*, os.popen) runs tools/preflight. Its boundary: a
    command run inside another function main calls first is not seen."""
    tree = ast.parse(src)
    mains = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]
    if len(mains) != 1:
        return False
    calls = sorted((n for n in ast.walk(mains[0]) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name)
                    and (n.func.value.id == "subprocess"
                         or n.func.value.id == "os" and OS_COMMANDS.fullmatch(n.func.attr))),
                   key=lambda n: (n.lineno, n.col_offset))
    if not calls:
        return False
    return any(isinstance(c, ast.Constant) and isinstance(c.value, str) and c.value.endswith("tools/preflight")
               for c in ast.walk(calls[0]))


DRIVER_OK = '''
def main():
    subprocess.run([sys.executable, "-I", str(ROOT / "tools/preflight"), "keyhost"], check=True)
    subprocess.run(["docker", "ps"])
'''


def unit_drivers(text: str) -> set:
    """"<tool> <subcommand>" (or "<tool>") of each ExecStart= in a source
    that runs a tool of tools/. ExecStart={var} is read from `var = f"…"`,
    else from a command whose subcommand is `var` (an argument passed in);
    one it cannot read is returned as "unread {var}", and one naming
    tools/ more often than COMMAND reads a tool in it as "unread {line}",
    which no rule passes."""
    out = set()
    for m in re.finditer(r"^ExecStart=(.*)$", text, re.M):
        cmd = m[1]
        var = re.fullmatch(r"\{(\w+)\}", cmd)
        if var:
            assigned = re.search(rf"^\s*{var[1]} = f\"([^\"]*)\"", text, re.M)
            passed = [c for c in COMMAND.finditer(text) if c[2] == var[1]]
            cmd = assigned[1] if assigned else passed[0][0] if passed else None
            if cmd is None:
                out.add(f"unread {var[1]}")
                continue
        read = list(COMMAND.finditer(cmd))
        if len(re.findall(r"tools/", cmd)) != len(read):
            out.add(f"unread {cmd}")
            continue
        out |= {" ".join(x for x in c.groups() if x) for c in read}
    return out


def job_drivers(text: str) -> set:
    """The tools a launchd job's ProgramArguments run (deploy.md 14.6)."""
    return {" ".join(x for x in c.groups() if x) for line in text.splitlines() if "<string>" in line
            for c in COMMAND.finditer(line)}


def all_drivers(root: pathlib.Path = ROOT) -> set:
    drivers = set()
    for rel in UNIT_SOURCES:
        drivers |= unit_drivers((root / rel).read_text())
    drivers |= job_drivers((root / JOB_SOURCE).read_text())
    rehearsal = ast.parse((root / REHEARSAL).read_text())
    named = [ast.literal_eval(n.value) for n in rehearsal.body if isinstance(n, ast.Assign)
             and [getattr(t, "id", None) for t in n.targets] == ["C15_DRIVERS"]]
    for name in named[0] if named else ["unread C15_DRIVERS"]:
        drivers.add(f"{SUBCOMMAND_OF[name]} {name}" if name in SUBCOMMAND_OF
                    else name if (root / "tools" / name).is_file() else f"unread {name}")
    return drivers


def unchecked(drivers: set, root: pathlib.Path = ROOT) -> list:
    """Drivers that neither run preflight first nor are EXEMPT."""
    out = []
    for d in sorted(drivers):
        tool = d.split(" ")[0]
        if d in EXEMPT or tool in EXEMPT:
            continue
        path = root / "tools" / tool
        if d.startswith("unread ") or not path.is_file() or not calls_preflight(path.read_text()):
            out.append(d)
    return out


def case_drivers(top) -> list:
    out = [("allow: a driver whose main runs tools/preflight first", calls_preflight(DRIVER_OK), DRIVER_OK),
           ("deny: a driver with the preflight call removed",
            not calls_preflight(DRIVER_OK.replace('    subprocess.run([sys.executable, "-I", str(ROOT / "tools/preflight"), '
                                                  '"keyhost"], check=True)\n', "")), ""),
           ("deny: a driver that runs another command before preflight",
            not calls_preflight(DRIVER_OK.replace("def main():\n", 'def main():\n    subprocess.run(["true"])\n')), ""),
           ("deny: a driver that runs an os.system command before preflight",
            not calls_preflight(DRIVER_OK.replace("def main():\n", 'def main():\n    os.system("true")\n')), "")]
    drivers = all_drivers()
    bad = unchecked(drivers)
    out.append(("allow: each driver a unit, the launchd job or C15_DRIVERS names calls preflight first or is exempt",
                bad == [] and {"gateway-ops retire", "keyhost-ops release", "rebuild-ops"} <= drivers,
                f"{bad} of {sorted(drivers)}"))
    used = {k for k in EXEMPT if k in drivers or any(d.split(" ")[0] == k for d in drivers)}
    out.append(("allow: every exemption names a driver there is", used == set(EXEMPT), sorted(set(EXEMPT) - used)))
    # The derivation, on a fixture: a new unit's tool with neither is
    # found, a var-indirect ExecStart is read, an unreadable one fails.
    unit = 'ExecStart=/usr/bin/python3 -I {top}/tools/newtool run\nExecStart={tick}\n' \
           'tick = f"/usr/bin/python3 -I {top}/tools/monitorhost tick"\nExecStart={other}\n'
    got = unit_drivers(unit)
    out.append(("deny: a new driver unit that neither runs preflight nor is exempt is named",
                got == {"newtool run", "monitorhost tick", "unread other"}
                and unchecked(got) == ["newtool run", "unread other"], f"{sorted(got)} {unchecked(got)}"))
    unit = ('ExecStart=/usr/bin/python3 {top}/tools/gateway-ops prepare\n'
            'ExecStart=/usr/bin/python3 -I {top}/tools/monitorhost tick && {top}/tools/newtool run\n')
    got = unit_drivers(unit)
    out.append(("deny: an ExecStart naming tools/ that COMMAND does not read is unread",
                got == {"unread /usr/bin/python3 {top}/tools/gateway-ops prepare",
                        "unread /usr/bin/python3 -I {top}/tools/monitorhost tick && {top}/tools/newtool run"}
                and unchecked(got) == sorted(got), f"{sorted(got)} {unchecked(got)}"))
    job = ('    <string>cd "$HOME/x" &amp;&amp; python3 -I tools/verify-tag --latest &amp;&amp; '
           'python3 -I tools/newjob go</string>\n')
    got = job_drivers(job)
    out.append(("deny: a launchd job's new driver is named", got == {"verify-tag", "newjob go"}, sorted(got)))
    return out


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    with tempfile.TemporaryDirectory(prefix="pf-") as d:
        top = pathlib.Path(d)
        for case in (case_python, case_sigsum, case_clock, case_wsl, case_mtu, case_credentials, case_vm_disk,
                     case_signer, case_roles, case_drivers):
            try:
                got = case(top)
            except (Exception, SystemExit) as e:  # a fixture that breaks is that function's failing line
                got = [(f"{case.__name__}: {type(e).__name__}: {e}", False, "")]
                broken = True
            for name, good, text in got:
                print(f"{'ok  ' if good else 'FAIL'} {name}" + ("" if good else f"\n  {str(text).strip()[:3000]}"),
                      flush=True)
            results += got
    bad = sum(not good for _, good, _ in results)
    if not broken:
        print(f"PREFLIGHT-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
