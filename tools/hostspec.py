"""What tools/host-check checks and tools/host-setup installs, in one place
(M10 deploy plan C1, C2): the production paths and values of
docs/operations/host.md, the host record install-system writes, the
rehearsal manifest, and the two tools' test seam.

The seam is `--root PATH --trusted-uid N` (deploy plan T15): every fixed
absolute path is read under PATH, and "owned by root" means owned by uid N.
The shipped invocation passes neither, so PATH is `/` and N is 0.
"""

import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile

ETC = "/etc/kozane"
VM_CONF = f"{ETC}/vm.conf"
PIN = f"{ETC}/firmware.pin"
SWTPM_KEY = f"{ETC}/swtpm.key"
RELEASE_KEYS = f"{ETC}/release-keys"
EK_ROOT = f"{ETC}/ek-root.pem"
EK_INTERMEDIATES = f"{ETC}/ek-intermediates.pem"
# install-system's record of the host's own network (deploy plan D1, RM10-P7).
HOST_CONF = f"{ETC}/host.conf"
VAR = "/var/lib/kozane"
NODE = f"{VAR}/node"
SWTPM_STATE = f"{VAR}/swtpm"
# host-setup provision's outputs, read by nodehost (deploy plan D4).
PROVISIONED = f"{VAR}/provisioned"
LOG_DIR = "/var/log/kozane"
LAUNCHER = "/usr/local/sbin/kozane-vm"
QEMU_PREFIX = "/opt/kozane-qemu"
QEMU = f"{QEMU_PREFIX}/bin/qemu-system-aarch64"
SWTPM = "/usr/bin/swtpm"
UNIT_DIR = "/etc/systemd/system"
UNIT = "kozane-vm.service"
NETPLAN = "/etc/netplan/60-kozane.yaml"
# `docker run --user 0:0` in the dev image: root's HOME is /root, where
# rustup has no toolchain, and inside /work it would fetch one. These take
# the image's own (dev's), and an unknown one refuses. HOME too: the
# Makefile's pd_target is under it, and ThinLTO hashes that path into the
# PDs, so a root build matches a rebuild only from dev's (C8's rebuild).
DEV_IMAGE_ROOT_ENV = ("--env", "RUSTUP_HOME=/home/dev/.rustup", "--env", "CARGO_HOME=/home/dev/.cargo",
                      "--env", "RUSTUP_AUTO_INSTALL=0", "--env", "HOME=/home/dev")
# Ubuntu confines /usr/bin/swtpm to libvirt's paths; its site include
# gets kozane's: the state, the key descriptor, the provisioning sockets,
# a rehearsal prefix's copies of each, and the socketpairs to the launcher
# and QEMU (an unconfined peer). The first owner run hit the state's .lock.
SWTPM_APPARMOR_PROFILE = "/etc/apparmor.d/usr.bin.swtpm"
SWTPM_APPARMOR_LOCAL = "/etc/apparmor.d/local/usr.bin.swtpm"
SWTPM_APPARMOR_TEXT = """# Kozane (tools/host-setup install-system): the gateway's swtpm.
owner /var/lib/kozane/swtpm/ r,
owner /var/lib/kozane/swtpm/** rwk,
owner /**/kozane-rehearsal*/var/lib/kozane/swtpm/ r,
owner /**/kozane-rehearsal*/var/lib/kozane/swtpm/** rwk,
/etc/kozane/swtpm.key r,
/**/kozane-rehearsal*/etc/kozane/swtpm.key r,
owner /run/kozane-swtpm/tpm.sock{,.ctrl} rw,
owner /**/kozane-rehearsal*/run/kozane-swtpm/tpm.sock{,.ctrl} rw,
unix (send, receive) type=stream peer=(label=unconfined),
"""

BRIDGE_OUT = "br-kozane-out"
BRIDGE_IN = "br-kozane-in"
SWTPM_USER = "kozane-swtpm"
QEMU_USER = "kozane-qemu"
PERMALL = "tpm2-00.permall"
RELEASE_KEY_FILES = ("ed25519.pub", "ml-dsa-65.pub", "sigsum-submitter.pub")
MEDIA = ("u-boot.bin", "published.img", "boot.desc")
# Each envelope and the `release.py verify --kind` it is checked as.
ENVELOPES = {"secrets.env": "key", "pq_secrets.env": "pq", "tls_secrets.env": "tls", "audit_secrets.env": "audit"}
SLOTS = ("slot-a.bin", "slot-b.bin")
CPUSET_UNITS = ("system.slice", "user.slice", "init.scope")
# The VM's own slice, AllowedCPUs= its cpuset: a unit left in system.slice
# (the cores outside cpuset) cannot set CPUAffinity= to the VM's cores and
# fails with 215/CPUAFFINITY (the M10 rehearsal's first boot).
VM_SLICE = "kozane.slice"
# install-system's backend: its unit, and the veth its netns unit joins to
# the inside bridge.
BACKEND_UNIT = "kozane-backend.service"
BACKEND_VETH = "kb-host"
SLEEP_TARGETS = ("hibernate.target", "hybrid-sleep.target")

KERNEL_MIN = "6.17"
QEMU_MIN = "9.0"
QEMU_MACHINE = "virt-9.0"
SWTPM_MIN = "0.7"
SWTPM_KEY_FD = "cmdarg-key-fd"
LOG_FS_MIN_GIB = 2

VM_CONF_KEYS = ("inside_bridge", "outside_bridge", "qemu", "swtpm")
VM_CONF_TEXT = f"inside_bridge={BRIDGE_IN}\noutside_bridge={BRIDGE_OUT}\nqemu={QEMU}\nswtpm={SWTPM}\n"
PIN_KEYS = ("boot_desc_sha256", "firmware_sha256", "loader_img_sha256", "release_seq")
HOST_CONF_KEYS = ("cpuset", "outside_host_address", "uplink")

# What a rehearsal may never be or hold (deploy plan D10): teardown refuses
# them, and the prefix may be none of them, under one, or above one.
PRODUCTION = (ETC, VAR, LOG_DIR, LAUNCHER, QEMU_PREFIX, f"{UNIT_DIR}/{UNIT}", NETPLAN)


# The shipped mksecrets that tools/provision runs as root (check-srk), built
# by `make mksecrets-tool`: one path for provision, nodehost and host-setup,
# which builds it and checks it is root's alone (D11).
MKSECRETS_BIN_REL = "build/mksecrets/target/release/mksecrets"


# crates/layout's capture module (M11 plan D3, D4): the shipper, the inbox
# and the monitor take its numbers from there, never a copy.
LAYOUT_SRC = pathlib.Path(__file__).resolve().parents[1] / "crates/layout/src/lib.rs"
# A gateway's name in the shipper's config, the inbox key's forced command
# and the monitor's state (sigsum-monitor's GATEWAY).
GATEWAY_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
# The shipper on the gateway host (M11 plan D4): `host-setup install-ship`
# writes these and tools/capture-ship reads them.
SHIP_CONF = f"{ETC}/ship.conf"
SHIP_CONF_KEYS = ("gateway", "island", "island_port", "hop_user", "inbox_user", "inbox_port")
SHIP_KEY = f"{ETC}/ship/id"
SHIP_KNOWN_HOSTS = f"{ETC}/ship/known_hosts"
SHIP_STATE = f"{VAR}/ship/state"
# The owner's `capture-ship skip-generation` and `restart` commands, one
# line each.
SHIP_SKIPPED = f"{VAR}/ship/skipped"
# Seconds between two runs of the shipper (D4: off the host within a
# minute): host-setup renders the timer from it, and the monitor host
# sizes its inbox by it.
SHIP_PERIOD_S = 60
# ship.conf's values go into ssh's argv and its ProxyCommand, which a shell
# reads: install-ship checks them when it writes the file and the shipper
# again each time it reads it, by the same expressions.
SHIP_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
SHIP_PORT = re.compile(r"[1-9][0-9]{0,4}")
SSH = "/usr/bin/ssh"

# The restrictions of every forced-command account's sshd `Match` block:
# the inbox's (tools/monitorhost) and the exchange's (tools/host-setup
# install-exchange), line for line (M11 plan C7).
SSHD_RESTRICTIONS = """    AuthenticationMethods publickey
    PermitTTY no
    AllowTcpForwarding no
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitUserRC no
"""
# A checkout path that a forced command or an ExecStart= names unquoted:
# every installer that writes one refuses any other (M11 plan C7).
FORCED_PATH = re.compile(r"[A-Za-z0-9/._-]+")
# The checkout a rendered forced command runs from.
FORCED_CHECKOUT = re.compile(r'command="/usr/bin/python3 -I ([^"]*)/tools/')
# The checkout a rendered unit runs from (A0 H3: `repin`).
UNIT_CHECKOUT = re.compile(r"^ExecStart=/usr/bin/python3 -I (\S*)/tools/", re.M)
# The commit a rendered unit names (`--expect-commit`), the unit's own field.
UNIT_COMMIT = re.compile(r" --expect-commit ([0-9a-f]{40})$", re.M)


class RepinError(ValueError):
    pass


def forced_path_problem(path) -> str | None:
    """Why `path` cannot be named unquoted in a forced command or an
    ExecStart=, or None."""
    if FORCED_PATH.fullmatch(str(path)):
        return None
    return f"{path} has a character a forced command or ExecStart= would need quoted"


def ssh_fingerprint(blob: bytes) -> str:
    """OpenSSH's `SHA256:<base64>` of a public key blob."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def repinned(existing: bytes | None, render, path: str, pattern=FORCED_CHECKOUT) -> bytes:
    """The key lines to write for a checkout at `path` (M11 plan C7's
    re-pin rule): `render(path)` when there are none yet or they are that
    already; when they name one other checkout `old`, a path of the same
    charset, they must equal `render(old)` byte for byte, and then
    `render(path)` replaces them whole (no span is substituted). Any other
    difference raises RepinError: a key, an option or a line changed is
    changed by removing the file first."""
    new = render(path)
    if existing is None or existing == new:
        return new
    olds = set(pattern.findall(existing.decode(errors="replace")))
    old = olds.pop() if len(olds) == 1 else None
    if old is None or forced_path_problem(old) or render(old) != existing:
        raise RepinError("exists and differs from what this install renders for any one checkout; remove it first "
                         "to change what is pinned")
    return new


def repin_target(to: str, base: pathlib.Path, rows: list, env: dict) -> tuple:
    """(the checkout, its commit) `repin --to` moves a host to (A0 H3): a
    directory, not a link, `<base>/<tag>` of the tag verified.env names
    (`env`), whose verified-tags row (`rows`, verify-tag's read_rows) gives
    the commit its .git/HEAD holds. Raises RepinError."""
    path = pathlib.Path(to)
    tag = env.get("TAG")
    why = forced_path_problem(to)
    if why:
        raise RepinError(why)
    if not tag or path != pathlib.Path(base) / tag:
        raise RepinError(f"--to {to} is not {base}/<the tag verified.env names> ({tag or 'none'})")
    row = [r for r in rows if r[0] == tag]
    if len(row) != 1:
        raise RepinError(f"verified-tags holds no row of {tag}")
    commit = row[0][2]
    try:
        st = os.lstat(path)
        head = (path / ".git/HEAD").read_bytes() if stat.S_ISDIR(st.st_mode) else b""
    except OSError as e:
        raise RepinError(f"--to {to}: {e.strerror}")
    if head != f"{commit}\n".encode():
        raise RepinError(f"--to {to} is not a checkout of {tag}'s verified commit {commit}")
    return str(path), commit


def repinned_unit(existing: bytes | None, render, path: str, commit: str) -> bytes | None:
    """A unit's text for the checkout `path` at `commit` under the re-pin
    rule: `render(top, commit)`, the old text rendered from its own fields
    (its ExecStart= checkout, its --expect-commit) and compared byte for
    byte. None when the unit is not installed: repin installs nothing."""
    if existing is None:
        return None
    m = UNIT_COMMIT.search(existing.decode(errors="replace"))
    old = m[1] if m else None
    return repinned(existing, lambda top: render(top, commit if top == path else old), path, UNIT_CHECKOUT)


def ship_island(text: str) -> str | None:
    """The island as ship.conf holds it: an IP address in its canonical
    form, else None. Never a host name (T14-7): the shipper's sandbox has
    no AF_UNIX, and a resolver may need one (nss-resolve over varlink). A
    scoped address is none: `%` is a token in a ProxyCommand."""
    if "%" in text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def ship_conf_problem(conf: dict) -> str | None:
    """Why `conf` (SHIP_CONF_KEYS to text) is no ship.conf, naming the key."""
    if not GATEWAY_NAME.fullmatch(conf["gateway"]):
        return f"gateway {conf['gateway']!r} is not a gateway name"
    if ship_island(conf["island"]) is None:
        return f"island {conf['island']!r} is not an IP address (the shipper's sandbox resolves no host name)"
    for key in ("hop_user", "inbox_user"):
        if not SHIP_USER.fullmatch(conf[key]):
            return f"{key} {conf[key]!r} is not a user name"
    for key in ("island_port", "inbox_port"):
        if not SHIP_PORT.fullmatch(conf[key]) or int(conf[key]) > 65535:
            return f"{key} {conf[key]!r} is not a port"
    return None


def layout_const(module: str, name: str) -> int:
    """`pub const NAME: u64 = <n>;` or `= <a> << <b>;` in crates/layout's
    `module`."""
    text = LAYOUT_SRC.read_text()
    body = text.split(f"pub mod {module} {{", 1)[1].split("\n}\n", 1)[0]
    m = re.findall(rf"^    pub const {name}: u64 = (\d+)(?: << (\d+))?;$", body, re.M)
    if len(m) != 1:
        raise ValueError(f"{LAYOUT_SRC}: no single u64 {name} in the {module} module")
    value, shift = m[0]
    return int(value) << int(shift or 0)


def capture_const(name: str) -> int:
    return layout_const("capture", name)


def audit_const(name: str) -> int:
    """HEARTBEAT_S and CHECKPOINT_EVERY: the monitor's clock (M11 plan D6)."""
    return layout_const("audit", name)


class Seam:
    """Where a fixed path is, and whose ownership counts as root's."""

    def __init__(self, root: str = "/", trusted_uid: int = 0):
        self.root = pathlib.Path(root).resolve()
        self.trusted_uid = trusted_uid
        self.seamed = self.root != pathlib.Path("/") or trusted_uid != 0

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")


def version(text: str) -> tuple:
    return tuple(int(x) for x in text.split("."))


def parse_kv(text: str, keys: tuple) -> dict:
    """Canonical `key=value` text (kozane-vm's kv.rs): exactly `keys`, in
    order, one per LF-ended line, printable values without spaces. Raises
    ValueError naming what is wrong."""
    if not text.endswith("\n"):
        raise ValueError("does not end with LF")
    lines = text[:-1].split("\n")
    if len(lines) != len(keys):
        raise ValueError(f"{len(lines)} lines, expected exactly {', '.join(keys)}")
    out = {}
    for line, key in zip(lines, keys):
        k, sep, v = line.partition("=")
        if not sep or k != key:
            raise ValueError(f"line {line!r}, expected key {key}")
        if not v or not all(0x21 <= ord(c) < 0x7F for c in v):
            raise ValueError(f"{key}: value is empty or not printable ASCII")
        out[k] = v
    return out


def render_kv(pairs: dict) -> str:
    return "".join(f"{k}={v}\n" for k, v in pairs.items())


def parse_cpus(text: str) -> set:
    """A cpu list (`8-11`, `0,2-3`, or systemd's space-separated form)."""
    cpus = set()
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", part)
        if not m or (m.group(2) and int(m.group(2)) < int(m.group(1))):
            raise ValueError(f"{text.strip()!r} is not a cpu list")
        cpus.update(range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1))
    return cpus


def render_cpus(cpus: set) -> str:
    out, run = [], []
    for c in sorted(cpus):
        if run and c == run[-1] + 1:
            run.append(c)
            continue
        if run:
            out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
        run = [c]
    if run:
        out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
    return ",".join(out)


def parse_host_conf(text: str) -> dict:
    """host.conf, every value checked: a non-empty cpu list, `none` or a
    comma list of addresses with prefix length, and an interface name."""
    conf = parse_kv(text, HOST_CONF_KEYS)
    if not parse_cpus(conf["cpuset"]):
        raise ValueError("cpuset is empty")
    host_addresses(conf)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", conf["uplink"]):
        raise ValueError(f"uplink {conf['uplink']!r} is not an interface name")
    return conf


def host_addresses(conf: dict) -> set:
    v = conf["outside_host_address"]
    if v == "none":
        return set()
    out = set()
    for a in v.split(","):
        if "/" not in a:
            raise ValueError(f"outside_host_address {a!r} has no prefix length")
        out.add(str(ipaddress.ip_interface(a)))
    return out


def parse_manifest(text: str) -> dict:
    """rehearse-deploy's manifest of what it made (deploy plan D10): one
    `prefix <abs path>`, then any `path <abs path>` and `unit <name>`
    lines, and (M11 plan C8, the loopback) `user <name>` and `group <name>`
    of rehearsal accounts. Raises ValueError on anything else."""
    prefix, paths, units, users, groups = None, [], [], [], []
    for n, line in enumerate(text.splitlines(), 1):
        kind, _, value = line.partition(" ")
        if kind in ("prefix", "path"):
            p = pathlib.PurePosixPath(value)
            if not p.is_absolute() or ".." in p.parts or str(p) != value:
                raise ValueError(f"line {n}: {value!r} is not a plain absolute path")
            if kind == "prefix":
                if prefix is not None:
                    raise ValueError(f"line {n}: a second prefix")
                prefix = value
            else:
                paths.append(value)
        elif kind == "unit" and re.fullmatch(r"[A-Za-z0-9@_.:-]+\.(service|socket|mount|timer|slice|scope)", value):
            units.append(value)
        elif kind in ("user", "group") and REHEARSAL_ACCOUNT.fullmatch(value):
            (users if kind == "user" else groups).append(value)
        else:
            raise ValueError(f"line {n}: {line!r} is not `prefix|path <abs path>` or `unit <name>`, nor a "
                             "rehearsal `user|group <name>`")
    if prefix is None:
        raise ValueError("no prefix line")
    return {"prefix": prefix, "paths": paths, "units": units, "users": users, "groups": groups}


def parse_sha256sums(text: str, names: tuple) -> dict:
    """`sha256sum`'s output for exactly `names` (`<sha256>  <name>` per
    line; `*` for the second space is admitted): {name: sha256}. Raises
    ValueError naming what is wrong or missing."""
    out = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = re.fullmatch(r"([0-9a-f]{64}) [ *]([^/\s]+)", line)
        if not m or m.group(2) not in names or m.group(2) in out:
            raise ValueError(f"line {n}: {line[:120]!r} is not `<sha256>  <name>` for one of {', '.join(names)}")
        out[m.group(2)] = m.group(1)
    missing = [name for name in names if name not in out]
    if missing:
        raise ValueError(f"no sha256 for {', '.join(missing)}")
    return out


# ---------------------------------------------------------------- the rehearsal's teardown
#
# host-setup and client-setup remove, as root, what rehearse-deploy's
# manifest names (deploy plan D10, code review S1): one reader and one
# removal walk for both.

REHEARSAL_PREFIX_NAME = "kozane-rehearsal"
PREFIX_CHARS = re.compile(r"[A-Za-z0-9._/-]+")
REHEARSAL_UNIT = re.compile(r"kozane-rehearsal-[A-Za-z0-9_.@-]+\.service")
# The loopback's accounts (M11 plan C8 legs 4, 5, 7): the only accounts a
# manifest names and teardown deletes. Its units' files live where a reboot
# removes them, and teardown removes each with its unit.
REHEARSAL_ACCOUNT = re.compile(r"kozane-rehearsal-[a-z0-9-]{1,15}")
RUNTIME_UNIT_DIR = "/run/systemd/system"
SYSTEM_DIRS = ("/etc", "/usr", "/var/lib", "/run", "/proc", "/sys", "/dev", "/boot")
MANIFEST_MAX = 1 << 20


class TeardownError(ValueError):
    pass


def rehearsal_prefix_problem(prefix: str, also=()) -> str | None:
    """Why `prefix` is no rehearsal prefix (a plain absolute path two levels
    deep, its own `kozane-rehearsal*` directory, no production, system or
    `also` path: teardown removes it whole); None when it is one."""
    p = pathlib.PurePosixPath(prefix)
    if not p.is_absolute() or ".." in p.parts or str(p) != prefix or len(p.parts) < 3:
        return f"{prefix!r} is not a plain absolute path two levels deep"
    # Consumers put the prefix into a shell-run ProxyCommand, forced
    # commands and ExecStart= unquoted: one set refused for all of them.
    if not PREFIX_CHARS.fullmatch(prefix):
        return f"{prefix!r} has a character outside [A-Za-z0-9._/-]"
    if not p.name.startswith(REHEARSAL_PREFIX_NAME):
        return f"{prefix}: its last component must start with {REHEARSAL_PREFIX_NAME}"
    hit = touches_production(prefix)
    if hit:
        return f"{prefix} touches the production path {hit}"
    for system in (*SYSTEM_DIRS, *also):
        s = pathlib.PurePosixPath(system)
        if p == s or s in p.parents or p in s.parents:
            return f"{prefix} touches the system path {system}"
    return None


def read_manifest(path: str, seam: Seam, tool: str) -> dict:
    """The manifest, read only when it is a regular file of root's (the
    trusted uid under the seam) that no one else can write, opened without
    following a link, at most MANIFEST_MAX bytes (S1)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise TeardownError(f"{tool}: {path}: {e.strerror}")
    # Checked on the descriptor before a file object is made of it: Python
    # refuses a directory there with an error of its own.
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TeardownError(f"{tool}: {path} is not a regular file")
        if st.st_uid != seam.trusted_uid:
            raise TeardownError(f"{tool}: {path} is owned by uid {st.st_uid}, not root's; teardown reads only "
                                "the manifest rehearse-deploy wrote as root")
        if stat.S_IMODE(st.st_mode) & 0o022:
            raise TeardownError(f"{tool}: {path} has mode {stat.S_IMODE(st.st_mode):04o}; another user could "
                                "write it")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(MANIFEST_MAX + 1)
    finally:
        os.close(fd)
    try:
        if len(data) > MANIFEST_MAX:
            raise ValueError(f"larger than {MANIFEST_MAX} bytes")
        return parse_manifest(data.decode())
    except (UnicodeDecodeError, ValueError) as e:
        raise TeardownError(f"{tool}: {path}: {e}")


def open_dir(top: pathlib.Path, parts: tuple, tool: str):
    """A descriptor of `top`/`parts`, each component opened through its
    parent's descriptor with O_NOFOLLOW; None when one is absent. A link
    or a non-directory on the way is refused, never followed."""
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    for i, part in enumerate(parts):
        try:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except FileNotFoundError:
            os.close(fd)
            return None
        except OSError as e:
            os.close(fd)
            raise TeardownError(f"{tool}: {top / pathlib.PurePosixPath(*parts[:i + 1])} is a link or not a "
                                f"directory ({e.strerror}); teardown never follows one")
        os.close(fd)
        fd = nxt
    return fd


def rmtree_at(dir_fd: int, name: str):
    """`name` under `dir_fd` removed as a tree through descriptors, never
    following a link: shutil.rmtree takes dir_fd from Python 3.11, and the
    client host's is 3.10 (Ubuntu 22.04)."""
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        for entry in os.listdir(fd):
            if stat.S_ISDIR(os.stat(entry, dir_fd=fd, follow_symlinks=False).st_mode):
                rmtree_at(fd, entry)
            else:
                os.unlink(entry, dir_fd=fd)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=dir_fd)


def remove_at(top: pathlib.Path, parts: tuple, shown: str, tool: str):
    """`top`/`parts` removed: its parent reached by open_dir, the entry
    itself unlinked or removed as a tree through that descriptor."""
    fd = open_dir(top, parts[:-1], tool)
    if fd is None:
        return
    try:
        try:
            st = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(st.st_mode):
            rmtree_at(fd, parts[-1])
        else:
            os.unlink(parts[-1], dir_fd=fd)
    except OSError as e:
        raise TeardownError(f"{tool}: removing {shown}: {e}")
    finally:
        os.close(fd)


def touches_production(path: str) -> str | None:
    """The production path `path` is, lies under, or lies above; None if
    none."""
    p = pathlib.PurePosixPath(path)
    if p == pathlib.PurePosixPath("/"):
        return "/"
    for prod in map(pathlib.PurePosixPath, PRODUCTION):
        if p == prod or prod in p.parents or p in prod.parents:
            return str(prod)
    return None


class TreeError(ValueError):
    pass


def writable_by_others(path: pathlib.Path, seam: Seam, sticky_ok: bool,
                       root: pathlib.Path = pathlib.Path("/"), within=None) -> str | None:
    st = path.lstat()
    if st.st_uid not in (0, seam.trusted_uid):
        return f"{path} is owned by uid {st.st_uid}"
    # A link's own mode is always 0777 and grants nothing: who may replace
    # it is its directory's question (U-Boot's tree holds links; C8). What
    # it leads to is checked (round 5 S2), hop by hop (round 6 N2).
    if stat.S_ISLNK(st.st_mode):
        return link_problem(path, seam, sticky_ok, root, within)
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022 and not (sticky_ok and stat.S_ISDIR(st.st_mode) and mode & stat.S_ISVTX and st.st_uid == 0):
        return f"{path} has mode {mode:04o}"
    return None


LINK_HOPS = 40


def link_problem(path: pathlib.Path, seam: Seam, sticky_ok: bool, root: pathlib.Path, within) -> str | None:
    """Why the link `path` may lead root elsewhere than it reads, or None.
    Each name of its text, and of every link it passes through, is taken in
    turn: none may leave `root` (passing down through root's own parents
    is allowed), every link passed through is root's (the trusted uid)
    with its directories up to `root` writable by nobody else, and so is
    the target and its directories, and every directory a `..` leaves
    (round 7 S4: whoever can write it can swap what the `..` comes back
    through). A link to a directory must lead into
    one of `within` (the checked tops), whose contents are checked; None
    (the directories above the tree) asks no such thing."""
    real_root = pathlib.Path(os.path.realpath(root))

    def inside(q: pathlib.Path) -> bool:
        return q == real_root or real_root in q.parents

    def dirs_problem(q: pathlib.Path) -> str | None:
        for d in [q, *q.parents]:
            if d == real_root:
                return None
            if os.path.lexists(d) and (why := writable_by_others(d, seam, sticky_ok, root)):
                return f"{path} leads to {why}"
        return None

    cur = pathlib.Path(os.path.realpath(path.parent))
    parts = list(pathlib.PurePosixPath(os.readlink(path)).parts)
    hops = 0
    while parts:
        part = parts.pop(0)
        if part == ".." and inside(cur) and (why := dirs_problem(cur)):
            return why
        cur = pathlib.Path("/") if part == "/" else cur.parent if part == ".." else cur / part
        if not (inside(cur) or cur in real_root.parents):
            return f"{path} is a link to {cur}, outside {root}"
        if not os.path.islink(cur):
            continue
        hops += 1
        if hops > LINK_HOPS:
            return f"{path} leads through more than {LINK_HOPS} links"
        uid = cur.lstat().st_uid
        if uid not in (0, seam.trusted_uid):
            return f"{path} leads through {cur}, owned by uid {uid}"
        if why := dirs_problem(cur.parent):
            return why
        parts = [*pathlib.PurePosixPath(os.readlink(cur)).parts, *parts]
        cur = cur.parent
    if not inside(cur):
        return f"{path} is a link to {cur}, outside {root}"
    if why := dirs_problem(cur):
        return why
    if within is not None and cur.is_dir():
        tops = [pathlib.Path(os.path.realpath(t)) for t in within]
        if not any(cur == t or t in cur.parents for t in tops):
            return f"{path} is a link to the directory {cur}, outside every checked top"
    return None


def check_tree(root: pathlib.Path, tops: list, files: list, seam: Seam, tool: str):
    """Refuses, for a tool root runs from a checkout (deploy plan D11), a tree
    a non-root user could change under root's feet: the directories down to
    `root`, everything under `tops`, and each of `files` and `tops` with its
    directories inside `root` (round 7 S3: whoever can write build/ can
    swap a top under it); a link among them leads, hop by hop, inside `root`, and to
    a directory only inside one of `tops` (link_problem). The test seam
    alone admits a root-owned sticky directory (its /tmp), where only an
    entry's owner or root can replace it."""
    problems = []
    for d in [*reversed(root.parents), root]:
        # Judged against /: a link above the tree may lead outside it.
        why = writable_by_others(d, seam, sticky_ok=seam.seamed)
        if why:
            problems.append(why)
    for top in tops:
        if not os.path.lexists(top):
            continue
        for p in [top, *top.rglob("*")]:
            why = writable_by_others(p, seam, sticky_ok=False, root=root, within=tops)
            if why:
                problems.append(why)
    for b in [*files, *tops]:
        for p in [b, *b.parents]:
            if p == root or root not in p.parents:
                break
            if os.path.lexists(p) and (why := writable_by_others(p, seam, sticky_ok=False, root=root, within=tops)):
                problems.append(why)
    if problems:
        raise TreeError(f"{tool}: refusing to run from a tree a non-root user can write:\n  "
                        + "\n  ".join(sorted(set(problems))[:20]))


# ---------------------------------------------------------------- the rehearsal prefix's gate (M11 plan D11)
#
# upgrade, write-slot and retire-package take a rehearsal prefix only past
# this gate; install-release takes none (S79). One predicate for every
# tool (F95, F103).

# client-setup's state on the client host: what its teardown removes, so a
# rehearsal prefix on either host is none of it (F103).
CLIENT_STATE = (f"{ETC}/client.conf", f"{ETC}/gw-rp.pub", "/var/lib/kozane-psk", "/var/lib/kozane-net")
# The owner's allowed_signers (D18), the YubiKey key's principal in it, and
# the namespace every owner-signed evidence artifact is signed under (VE45,
# S30).
ALLOWED_SIGNERS = f"{ETC}/allowed_signers"
EVIDENCE_PRINCIPAL = "github.com@jpng.jp"
EVIDENCE_NAMESPACE = "kozane-evidence"
SSH_KEYGEN = "/usr/bin/ssh-keygen"
# The rehearsal's own launcher unit (rehearse-deploy's VM_UNIT): what an
# `upgrade` under a prefix restarts, never kozane-vm.service (F102).
REHEARSAL_VM_UNIT = "kozane-rehearsal-vm.service"
TRUST_FILE_MAX = 1 << 20
STATUS_MAX = 4 << 20


class GateError(ValueError):
    pass


def parent_problems(path: pathlib.Path, seam: Seam) -> list:
    """hostspec.check_tree's rule for the directories above `path`: root's
    (the trusted uid), writable by nobody else; the seam alone admits a
    sticky directory (its /tmp)."""
    return [why for d in [*reversed(path.parents)] if (why := writable_by_others(d, seam, sticky_ok=seam.seamed))]


def component_problems(top: pathlib.Path, fixed: str, seam: Seam) -> list:
    """`top` and every component of `fixed` below it, down to the file
    itself: each present, no link, root's (the trusted uid) and neither
    group- nor other-writable (T98). Stops at the first absent or linked
    one: nothing below it is looked at."""
    parts = pathlib.PurePosixPath(fixed).parts[1:]
    problems = []
    for p in [top, *(top.joinpath(*parts[:i + 1]) for i in range(len(parts)))]:
        try:
            st = p.lstat()
        except FileNotFoundError:
            return problems + [f"{p} is absent"]
        if stat.S_ISLNK(st.st_mode):
            return problems + [f"{p} is a symbolic link"]
        why = writable_by_others(p, seam, sticky_ok=False)
        if why:
            problems.append(why)
    return problems


def prefix_gate(prefix: str, seam: Seam, tool: str, trust_files=()):
    """D11's gate (S56, S62, T79, F80, S67, F87, F91, S78, F98), before any
    write: the prefix is a rehearsal prefix clear of CLIENT_STATE; its
    parents, itself and every component down to the launcher and to each
    of `trust_files` are root's, unlinked and writable by no one else; only
    then is the launcher already at the prefix opened (O_NOFOLLOW) and run
    from that descriptor (S80), and it must report SEAMS=1. A launcher
    that is absent, that fails, or that is the release build refuses."""
    why = rehearsal_prefix_problem(prefix, also=CLIENT_STATE)
    if why:
        raise GateError(f"{tool}: --prefix {why}")
    top = seam.p(prefix)
    problems = parent_problems(top, seam)
    for fixed in (LAUNCHER, *trust_files):
        problems += component_problems(top, fixed, seam)
    if problems:
        raise GateError(f"{tool}: --prefix {prefix} is refused; nothing was run or written:\n  "
                        + "\n  ".join(dict.fromkeys(problems)))
    launcher = top / LAUNCHER.lstrip("/")
    try:
        fd = os.open(launcher, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        raise GateError(f"{tool}: --prefix {prefix}: the launcher {launcher}: {e.strerror}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, seam.trusted_uid) or stat.S_IMODE(st.st_mode) & 0o022:
            raise GateError(f"{tool}: --prefix {prefix}: the launcher {launcher} changed after its check")
        try:
            r = subprocess.run([f"/proc/self/fd/{fd}", "--build-info"], pass_fds=(fd,), capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise GateError(f"{tool}: --prefix {prefix}: the launcher {launcher} did not run: {e}")
    finally:
        os.close(fd)
    if r.returncode != 0:
        raise GateError(f"{tool}: --prefix {prefix}: the launcher {launcher} --build-info exited {r.returncode}")
    first = r.stdout.decode(errors="replace").splitlines()[:1]
    if first != ["SEAMS=1"]:
        raise GateError(f"{tool}: --prefix {prefix}: the launcher {launcher} reports {first}, not SEAMS=1; a prefix "
                        "is taken only where the rehearsal's seams launcher already runs")


def read_root_only(path: pathlib.Path, seam: Seam, tool: str, limit: int = TRUST_FILE_MAX) -> bytes:
    """A trust file (allowed_signers, ship.conf), read as read_manifest reads
    the manifest (S80): a regular file of root's that no one else can
    write, opened without following a link, at most `limit` bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError as e:
        raise GateError(f"{tool}: {path}: {e.strerror}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, seam.trusted_uid) or stat.S_IMODE(st.st_mode) & 0o022:
            raise GateError(f"{tool}: {path} is not a regular file of root's that only root can write")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise GateError(f"{tool}: {path} is larger than {limit} bytes")
    return data


def prefixed(prefix: str, fixed: str) -> str:
    return f"{prefix.rstrip('/')}{fixed}" if prefix else fixed


def verified_status(status: pathlib.Path, signers: bytes, gateway: str, seen: int | None, tool: str) -> dict:
    """The monitor's status export (sigsum-monitor's status_of), signed by
    the owner (D11, D13, T54): `status`.sig verifies under `signers` for
    EVIDENCE_PRINCIPAL in EVIDENCE_NAMESPACE over a private copy, the copy
    is what is parsed, it holds a last acceptance for `gateway`, and its
    time is not older than `seen` (the last export this tool took).
    Returns {time, last_accepted, releases}."""
    copies = {}
    for name, src in (("status", status), ("sig", status.with_name(status.name + ".sig"))):
        try:
            fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as e:
            raise GateError(f"{tool}: --status {src}: {e.strerror}")
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise GateError(f"{tool}: --status {src} is not a regular file")
            with os.fdopen(os.dup(fd), "rb") as f:
                copies[name] = f.read(STATUS_MAX + 1)
        finally:
            os.close(fd)
        if len(copies[name]) > STATUS_MAX:
            raise GateError(f"{tool}: --status {src} is larger than {STATUS_MAX} bytes")
    with tempfile.TemporaryDirectory(prefix=f"{tool}-status-") as d:
        (pathlib.Path(d) / "signers").write_bytes(signers)
        (pathlib.Path(d) / "status.sig").write_bytes(copies["sig"])
        try:
            r = subprocess.run([SSH_KEYGEN, "-Y", "verify", "-f", str(pathlib.Path(d) / "signers"), "-I",
                                EVIDENCE_PRINCIPAL, "-n", EVIDENCE_NAMESPACE, "-s", str(pathlib.Path(d) / "status.sig")],
                               input=copies["status"], capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise GateError(f"{tool}: ssh-keygen: {e}")
    if r.returncode != 0:
        raise GateError(f"{tool}: --status {status} is not signed by {EVIDENCE_PRINCIPAL} under {EVIDENCE_NAMESPACE} "
                        f"({(r.stderr or r.stdout).decode(errors='replace').strip()})")
    try:
        export = json.loads(copies["status"])
        when, releases, gateways = export["time"], export["releases"], export["gateways"]
        if not isinstance(when, int) or not isinstance(releases, dict) or not isinstance(gateways, dict):
            raise ValueError("no time, releases or gateways")
        last = gateways[gateway]["last_accepted"] if gateway in gateways else None
        if last is not None and not (isinstance(last.get("version"), int) and last.get("slot") in ("A", "B")
                                     and isinstance(last.get("release_seq"), int)):
            raise ValueError(f"gateway {gateway}'s last acceptance is malformed")
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise GateError(f"{tool}: --status {status} is not a monitor status export: {e}")
    if last is None:
        raise GateError(f"{tool}: --status {status} holds no acceptance for the gateway {gateway}")
    if seen is not None and when < seen:
        raise GateError(f"{tool}: --status {status} is from {when}, older than the export of {seen} already taken")
    return {"time": when, "last_accepted": last, "releases": releases}


def read_seen(path: pathlib.Path, tool: str) -> int | None:
    """The time of the last status export a tool took (verified_status's
    `seen`), or None before the first."""
    if not os.path.lexists(path):
        return None
    try:
        return int(parse_kv(path.read_text(), ("time",))["time"])
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise GateError(f"{tool}: {path}: {e}")


def slot_fields(policy_bin, slot: pathlib.Path, keys_pub, fleet=None) -> dict:
    """`policy verify` over a slot file, the wire format read by the policy
    tool alone (F69): {version, prev_sha256, body_sha256}. Raises GateError
    with the tool's refusal."""
    cmd = [str(policy_bin), "verify", "--keys-pub", str(keys_pub), "--slot", str(slot)]
    if fleet is not None:
        cmd += ["--fleet", str(fleet)]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise GateError(f"policy: {e}")
    out = r.stdout.decode(errors="replace")
    if r.returncode != 0:
        raise GateError(f"policy verify refuses {slot}: {(r.stderr or r.stdout).decode(errors='replace').strip()}")
    version = re.findall(r"^policy: both signatures verify; version=(\d+) ", out, re.M)
    digests = re.findall(r"^policy: prev_sha256=([0-9a-f]{64}) body_sha256=([0-9a-f]{64})$", out, re.M)
    if len(version) != 1 or len(digests) != 1:
        raise GateError(f"policy verify printed no single version and digest line for {slot}: {out.strip()[:400]}")
    return {"version": int(version[0]), "prev_sha256": digests[0][0], "body_sha256": digests[0][1]}
