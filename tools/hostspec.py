"""What tools/host-check checks and tools/host-setup installs, in one place
(M10 deploy plan C1, C2): the production paths and values of
docs/operations/host.md, the host record install-system writes, the
rehearsal manifest, and the two tools' test seam.

The seam is `--root PATH --trusted-uid N` (deploy plan T15): every fixed
absolute path is read under PATH, and "owned by root" means owned by uid N.
The shipped invocation passes neither, so PATH is `/` and N is 0.
"""

import ipaddress
import os
import pathlib
import re
import stat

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
# the image's own (dev's), and an unknown one refuses.
DEV_IMAGE_ROOT_ENV = ("--env", "RUSTUP_HOME=/home/dev/.rustup", "--env", "CARGO_HOME=/home/dev/.cargo",
                      "--env", "RUSTUP_AUTO_INSTALL=0")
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
    lines. Raises ValueError on anything else."""
    prefix, paths, units = None, [], []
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
        else:
            raise ValueError(f"line {n}: {line!r} is not `prefix|path <abs path>` or `unit <name>`")
    if prefix is None:
        raise ValueError("no prefix line")
    return {"prefix": prefix, "paths": paths, "units": units}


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
REHEARSAL_UNIT = re.compile(r"kozane-rehearsal-[A-Za-z0-9_.@-]+\.service")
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
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise TeardownError(f"{tool}: {path} is not a regular file")
        if st.st_uid != seam.trusted_uid:
            raise TeardownError(f"{tool}: {path} is owned by uid {st.st_uid}, not root's; teardown reads only "
                                "the manifest rehearse-deploy wrote as root")
        if stat.S_IMODE(st.st_mode) & 0o022:
            raise TeardownError(f"{tool}: {path} has mode {stat.S_IMODE(st.st_mode):04o}; another user could "
                                "write it")
        data = f.read(MANIFEST_MAX + 1)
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


def writable_by_others(path: pathlib.Path, seam: Seam, sticky_ok: bool) -> str | None:
    st = path.lstat()
    if st.st_uid not in (0, seam.trusted_uid):
        return f"{path} is owned by uid {st.st_uid}"
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022 and not (sticky_ok and stat.S_ISDIR(st.st_mode) and mode & stat.S_ISVTX and st.st_uid == 0):
        return f"{path} has mode {mode:04o}"
    return None


def check_tree(root: pathlib.Path, tops: list, files: list, seam: Seam, tool: str):
    """Refuses, for a tool root runs from a checkout (deploy plan D11), a tree
    a non-root user could change under root's feet: the directories down to
    `root`, everything under `tops`, and each of `files` with its directories
    inside `root`. The test seam alone admits a root-owned sticky directory
    (its /tmp), where only an entry's owner or root can replace it."""
    problems = []
    for d in [*reversed(root.parents), root]:
        why = writable_by_others(d, seam, sticky_ok=seam.seamed)
        if why:
            problems.append(why)
    for top in tops:
        if not os.path.lexists(top):
            continue
        for p in [top, *top.rglob("*")]:
            why = writable_by_others(p, seam, sticky_ok=False)
            if why:
                problems.append(why)
    for b in files:
        for p in [b, *b.parents]:
            if p == root or root not in p.parents:
                break
            if os.path.lexists(p) and (why := writable_by_others(p, seam, sticky_ok=False)):
                problems.append(why)
    if problems:
        raise TreeError(f"{tool}: refusing to run from a tree a non-root user can write:\n  "
                        + "\n  ".join(sorted(set(problems))[:20]))
