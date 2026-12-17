"""The exchange's one validator (M11 plan C7a): every side that writes or
reads an exchange payload imports this module, so names, tar members and
bounds have one verdict site.

  request(text) -> (verb, kind, id)   a forced command's request, by fullmatch
  pack(src) -> stream                 a tree as a tar stream, by unpack's rules
  unpack(stream, dest, bounds)        a tar stream into a new directory
  client(host, user, known_hosts, key) -> Client   the ssh side: put, get, list
  put, get, listing                   the spool side, run as its owner

A tar stream holds regular files and directories only: no link, device,
FIFO or sparse member; each name relative, of components in NAME (no `.`,
`..`, empty or dot-led one), at most DEPTH_MAX deep, each named once and
under a directory member before it; at most MEMBERS_MAX members and
BYTES_MAX bytes of content. unpack makes `dest` (it must not exist) and
writes through directory descriptors, O_NOFOLLOW and O_EXCL: directories
2770 and files 0640, the destination's group by its setgid parent (ul9c's
kozane-mon), so the consumer account can move and remove what the writer
stored. A refusal removes everything it made. pack checks the source tree
by the same rules, so a put never ships what the far end refuses.

The spool (tools/exchange's, on gx10): `KIND/ID` trees, each kind's
arrivals counted in `.arrival/KIND/ID` from one counter, a put under the
spool's lock: debris of a killed put removed first, the stream unpacked
into `.tmp-*` beside the kinds, fsynced and renamed to `KIND/ID` (a
refusal leaves the spool as it was). A put of a stored ID
succeeds when the stored tree's digest is equal and refuses otherwise.
Each kind keeps KEEP IDs, the oldest consumed one pruned for an arrival
past that; a pending ID (pending()) is never pruned, and a kind holding
only pending IDs refuses the put.

The client's ssh: no config file, the one key, BatchMode=yes,
StrictHostKeyChecking=yes against the pinned UserKnownHostsFile,
ConnectTimeout=20 and ServerAliveInterval=15, and a whole-call timeout.
The forced commands never exit 255 (ssh's own failure code): a refusal
exits 1 and is final; 255 is retried (C1's shape: TRIES in all, WAIT
seconds apart, one `retried` line when a retry succeeds) unless ssh says
the host key failed verification or the key was refused.
"""

import collections
import fcntl
import hashlib
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import hostspec as H  # noqa: E402

KINDS = ("pkg-public", "inputs", "fleet", "status", "release", "bundle", "status-sig", "attestation")
COMMIT = r"[0-9a-f]{40}"
SHA256 = r"[0-9a-f]{64}"
# The export's signed `time` (seconds) and the ledger's version.
TIME = r"0|[1-9][0-9]{0,18}"
VERSION = r"0|[1-9][0-9]{0,9}"
# What the exchange checks of an ID; the consumer checks, after verifying
# the artifact, that it equals the verified field (C7's table).
IDS = {"pkg-public": COMMIT, "inputs": COMMIT, "fleet": SHA256, "status": TIME, "release": SHA256,
       "bundle": VERSION, "status-sig": TIME, "attestation": SHA256}
# The spool on gx10, and its ACL (the kinds table): the kinds each peer
# writes and reads. gx10-node is the NODEDIR owner on gx10; root on gx10
# writes `status` locally (ROOT_WRITES) and reads the spool through
# safecopy.copy_in. ul9c is reached by the monitor link (C8), not here.
SPOOL = "/var/lib/kozane-exchange"
WRITES = {"gx10-node": ("pkg-public", "inputs", "fleet"),
          "z1mn": ("release", "bundle", "status-sig"),
          "mrx33": ("attestation",)}
READS = {"gx10-node": ("release", "bundle", "status-sig", "attestation"),
         "z1mn": ("pkg-public", "fleet", "status"),
         "mrx33": ("inputs", "release")}
PEERS = tuple(WRITES)
ROOT_WRITES = ("status",)
assert set(WRITES) == set(READS) and all(set(k) <= set(KINDS) for k in (*WRITES.values(), *READS.values()))
REQUEST_MAX = 256
_KIND = "|".join(re.escape(k) for k in KINDS)
REQUEST = re.compile(rf"(list) ({_KIND})|(get|put) ({_KIND}) ([0-9a-f]{{1,64}})")
# One component of a member's name.
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,254}")
Bounds = collections.namedtuple("Bounds", "members bytes depth")
MEMBERS_MAX = 4096
BYTES_MAX = 256 << 20
DEPTH_MAX = 8
BOUNDS = Bounds(MEMBERS_MAX, BYTES_MAX, DEPTH_MAX)
# What a stream may hold beyond its content: a header and a PAX header for
# each member with their padding, and the end-of-archive record.
HEADER_ALLOWANCE = 4096
END_ALLOWANCE = 20 * 512
CHUNK = 1 << 16
DIR_MODE, FILE_MODE = 0o2770, 0o640

# The spool: each kind keeps KEEP IDs; `list` answers the newest LIST_MAX.
KEEP = 16
LIST_MAX = 1000
LOCK = ".lock"
COUNTER = ".counter"
ARRIVALS = ".arrival"
TEMP = ".tmp-"
COUNTER_MAX = 64
MANIFEST_MAX = 1 << 16

# The client's ssh (C7a).
SSH = H.SSH
CONNECT_TIMEOUT = 20
SERVER_ALIVE = 15
CALL_TIMEOUT = 1800
TRIES = 3
WAIT = 2
REFUSED = 1
SSH_FAILED = 255
# OpenSSH's own words for the two final failures of an exit 255.
FINAL_SSH = ("Host key verification failed.", "Permission denied")
ANSWER_MAX = 1 << 20
# What a refused stream is still read for, to learn how its call ended.
DRAIN_MAX = BYTES_MAX + (MEMBERS_MAX + 1) * HEADER_ALLOWANCE + END_ALLOWANCE


class Refused(Exception):
    pass


def request(text: str) -> tuple:
    """(verb, kind, id) of one request, `list KIND`, `get KIND ID` or
    `put KIND ID` by fullmatch; id is None for list. Raises Refused."""
    m = REQUEST.fullmatch(text) if len(text) <= REQUEST_MAX else None
    if m is None:
        raise Refused(f"xfer: {text[:80]!r} is not `list KIND`, `get KIND ID` or `put KIND ID` "
                      f"(KIND one of {', '.join(KINDS)})")
    verb, kind, ident = (m[1], m[2], None) if m[1] else (m[3], m[4], m[5])
    if ident is not None:
        check_id(kind, ident)
    return verb, kind, ident


# The monitor link (C8): what gx10 asks of ul9c's kozane-link, one request
# per connection: `put KIND ID` of a kind the monitor ingests, or `status`.
# status-sig (A0 H2) last: the owner's signed status clears restart tails.
LINK_KINDS = ("release", "bundle", "attestation", "status-sig")


def link_request(text: str) -> tuple:
    """(verb, kind, id) of one link request: `status` (no argument) or
    `put KIND ID` of LINK_KINDS, by request()'s fullmatch. Raises Refused."""
    if text == "status":
        return "status", None, None
    try:
        verb, kind, ident = request(text)
    except Refused:
        verb = kind = ident = None
    if verb != "put" or kind not in LINK_KINDS:
        raise Refused(f"xfer: the link takes `status` or `put KIND ID` (KIND one of {', '.join(LINK_KINDS)}), "
                      f"not {text[:80]!r}")
    return verb, kind, ident


def check_id(kind: str, ident: str):
    if kind not in IDS or not re.fullmatch(IDS[kind], ident):
        raise Refused(f"xfer: {ident!r} is not a {kind} ID")


# ---------------------------------------------------------------- the tar rules


def member_name(name: str, bounds: Bounds) -> tuple:
    """A member's name as its components, by the rules every side applies."""
    parts = tuple(name.split("/"))
    if not all(NAME.fullmatch(p) for p in parts):
        raise Refused(f"xfer: member {name[:200]!r}: each name component is [A-Za-z0-9_][A-Za-z0-9._+-]*: no "
                      "absolute, `.`, `..`, empty or dot-led one")
    if len(parts) > bounds.depth:
        raise Refused(f"xfer: member {name[:200]!r} is deeper than {bounds.depth}")
    return parts


class Tally:
    """The bounds and the parent rule over a tree's members, in order."""

    def __init__(self, bounds: Bounds):
        self.bounds, self.members, self.bytes, self.dirs, self.names = bounds, 0, 0, {()}, set()

    def add(self, name: str, is_dir: bool, size: int) -> tuple:
        parts = member_name(name, self.bounds)
        self.members += 1
        if self.members > self.bounds.members:
            raise Refused(f"xfer: more than {self.bounds.members} members")
        if parts in self.names:
            raise Refused(f"xfer: member {name!r} named twice")
        if parts[:-1] not in self.dirs:
            raise Refused(f"xfer: member {name!r} is not under a directory member before it")
        self.bytes += size
        if self.bytes > self.bounds.bytes:
            raise Refused(f"xfer: more than {self.bounds.bytes} bytes of content")
        self.names.add(parts)
        if is_dir:
            self.dirs.add(parts)
        return parts


class Capped:
    """A stream read no further than `cap` bytes: a peer decides what it
    sends, never how much of it is read."""

    def __init__(self, raw, cap: int):
        self.raw, self.left = raw, cap

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = self.left + 1
        data = self.raw.read(min(n, self.left + 1))
        self.left -= len(data)
        if self.left < 0:
            raise Refused("xfer: the stream is longer than its bounds allow")
        return data


def open_parent(top_fd: int, parts: tuple) -> int:
    """A descriptor of the directory `parts` under `top_fd`, each
    component opened with O_NOFOLLOW."""
    fd = os.dup(top_fd)
    for part in parts:
        try:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        finally:
            os.close(fd)
        fd = nxt
    return fd


def unpack(stream, dest, bounds: Bounds = BOUNDS, *, dir_fd: int = None):
    """`stream`'s members into the new directory `dest` (relative to
    `dir_fd` when given), member by member by the rules above; anything
    else refuses and removes what was made."""
    if dir_fd is None:
        dest = pathlib.Path(os.path.abspath(dest))
        parent_fd, dest = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY), dest.name
    else:
        parent_fd, dest = os.dup(dir_fd), str(dest)
    old_umask = os.umask(0o007)
    made = False
    try:
        try:
            os.mkdir(dest, DIR_MODE, dir_fd=parent_fd)
        except FileExistsError:
            raise Refused(f"xfer: {dest} exists; unpack makes a new directory")
        made = True
        top_fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            set_mode(top_fd, DIR_MODE)
            try:
                extract(Capped(stream, bounds.bytes + (bounds.members + 1) * HEADER_ALLOWANCE + END_ALLOWANCE),
                        top_fd, bounds)
            except OSError as e:
                raise Refused(f"xfer: writing {dest}: {e}")
            os.fsync(top_fd)
        finally:
            os.close(top_fd)
        os.fsync(parent_fd)
    except BaseException:
        if made:
            remove_at(parent_fd, dest)
        raise
    finally:
        os.umask(old_umask)
        os.close(parent_fd)


def set_mode(fd: int, mode: int):
    if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
        os.fchmod(fd, mode)


def extract(stream, top_fd: int, bounds: Bounds):
    tally = Tally(bounds)
    try:
        tar = tarfile.open(fileobj=stream, mode="r|")
    except tarfile.TarError as e:
        raise Refused(f"xfer: not a tar stream: {e}")
    with tar:
        while True:
            try:
                m = tar.next()
            except tarfile.TarError as e:
                raise Refused(f"xfer: a malformed tar member: {e}")
            if m is None:
                break
            if m.type == tarfile.DIRTYPE:
                parts = tally.add(m.name.rstrip("/") if m.name.endswith("/") and m.name != "/" else m.name, True, 0)
                fd = open_parent(top_fd, parts[:-1])
                try:
                    os.mkdir(parts[-1], DIR_MODE, dir_fd=fd)
                    sub = os.open(parts[-1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        set_mode(sub, DIR_MODE)
                    finally:
                        os.close(sub)
                finally:
                    os.close(fd)
            elif m.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
                # A PAX sparse member is type 0 too (R49).
                if m.issparse():
                    raise Refused(f"xfer: member {m.name[:200]!r} is sparse")
                parts = tally.add(m.name, False, m.size)
                try:
                    write_member(tar.extractfile(m), m.size, top_fd, parts)
                except tarfile.TarError as e:
                    raise Refused(f"xfer: member {m.name[:200]!r}: {e}")
            else:
                raise Refused(f"xfer: member {m.name[:200]!r} is not a regular file or a directory")


def write_member(src, size: int, top_fd: int, parts: tuple):
    fd = open_parent(top_fd, parts[:-1])
    try:
        out = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, FILE_MODE, dir_fd=fd)
        try:
            set_mode(out, FILE_MODE)
            left = size
            while left:
                data = src.read(min(CHUNK, left))
                if not data:
                    raise Refused(f"xfer: member {'/'.join(parts)!r} ends before its size")
                os.write(out, data)
                left -= len(data)
            os.fsync(out)
        finally:
            os.close(out)
        os.fsync(fd)
    finally:
        os.close(fd)


def walk(top_fd: int, parts: tuple = ()):
    """(parts, is_dir, fd or None) of every entry under `top_fd`, sorted,
    directories before what they hold; a link or another type refuses. A
    file's descriptor is open for the caller and closed after it."""
    fd = open_parent(top_fd, parts)
    try:
        names = sorted(os.listdir(fd))
        for name in names:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            here = (*parts, name)
            if stat.S_ISDIR(st.st_mode):
                yield here, True, None
                yield from walk(top_fd, here)
            elif stat.S_ISREG(st.st_mode):
                f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                try:
                    if not stat.S_ISREG(os.fstat(f).st_mode):
                        raise Refused(f"xfer: {'/'.join(here)} changed while it was read")
                    yield here, False, f
                finally:
                    os.close(f)
            else:
                raise Refused(f"xfer: {'/'.join(here)} is not a regular file or a directory")
    finally:
        os.close(fd)


def open_tree(src, dir_fd: int = None) -> int:
    try:
        return os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as e:
        raise Refused(f"xfer: {src}: {e.strerror}")


def pack(src, out=None, bounds: Bounds = BOUNDS, *, dir_fd: int = None):
    """The tree `src` as a tar stream onto `out`, or into a new temporary
    file returned rewound: each member checked by unpack's rules, its
    headers carrying no owner, mode or time of the source's."""
    made = out is None
    out = tempfile.TemporaryFile() if made else out
    tally = Tally(bounds)
    top = open_tree(src, dir_fd)
    try:
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for parts, is_dir, fd in walk(top):
                name = "/".join(parts)
                info = tarfile.TarInfo(name)
                info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
                if is_dir:
                    tally.add(name, True, 0)
                    info.type, info.mode = tarfile.DIRTYPE, 0o750
                    tar.addfile(info)
                else:
                    info.size, info.mode = os.fstat(fd).st_size, 0o640
                    tally.add(name, False, info.size)
                    with os.fdopen(os.dup(fd), "rb") as f:
                        tar.addfile(info, Exact(f, info.size, name))
    finally:
        os.close(top)
    out.flush()
    if made:
        out.seek(0)
    return out


class Exact:
    """A file read as exactly the size its header claims."""

    def __init__(self, f, size: int, name: str):
        self.f, self.left, self.name = f, size, name

    def read(self, n: int = -1) -> bytes:
        data = self.f.read(self.left if n is None or n < 0 else min(n, self.left))
        self.left -= len(data)
        if not data and n != 0 and self.left:
            raise Refused(f"xfer: {self.name} shrank while it was packed")
        return data


def tree_digest(src, *, dir_fd: int = None) -> str:
    """One sha256 over a tree's names, types and file contents."""
    h = hashlib.sha256()
    top = open_tree(src, dir_fd)
    try:
        for parts, is_dir, fd in walk(top):
            name = "/".join(parts).encode()
            if is_dir:
                h.update(b"d " + name + b"\n")
                continue
            f = hashlib.sha256()
            while data := os.read(fd, CHUNK):
                f.update(data)
            h.update(b"f " + name + b" " + f.hexdigest().encode() + b"\n")
    finally:
        os.close(top)
    return h.hexdigest()


def remove_at(dir_fd: int, name: str):
    """`name` under `dir_fd`, a tree or a file, removed without following
    a link; absent is fine."""
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        H.rmtree_at(dir_fd, name)
    else:
        os.unlink(name, dir_fd=dir_fd)


# ---------------------------------------------------------------- the spool


class Spool:
    """The spool's top, opened without following a link, under its lock
    (flock: the kernel drops it when the holder dies) for one request."""

    def __init__(self, top: pathlib.Path):
        try:
            self.fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError as e:
            raise Refused(f"xfer: the spool {top}: {e.strerror}")
        self.top = top

    def __enter__(self):
        # Read-only and 0644: root's `exchange prune` may be the first to
        # make it, and the spool's owner still takes it.
        lock = os.open(LOCK, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o644, dir_fd=self.fd)
        st = os.fstat(lock)
        if st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) != 0o644:
            os.fchmod(lock, 0o644)
        fcntl.flock(lock, fcntl.LOCK_EX)
        self.lock = lock
        self.clean()
        return self

    def __exit__(self, *exc):
        os.close(self.lock)
        os.close(self.fd)

    def kind(self, kind: str, make: bool = False) -> int | None:
        """The kind's directory; None when absent and not made."""
        if make:
            for parts in ((ARRIVALS,), (kind,), (ARRIVALS, kind)):
                fd = open_parent(self.fd, parts[:-1])
                try:
                    os.mkdir(parts[-1], 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                finally:
                    os.close(fd)
        try:
            return os.open(kind, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.fd)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise Refused(f"xfer: the spool's {kind}: {e.strerror}; a link or not a directory")

    def arrivals(self, kind: str) -> int | None:
        try:
            return open_parent(self.fd, (ARRIVALS, kind))
        except FileNotFoundError:
            return None
        except OSError as e:
            raise Refused(f"xfer: the spool's {ARRIVALS}/{kind}: {e.strerror}; a link or not a directory")

    def clean(self):
        """What a killed put left: its temporary trees, and an arrival
        recorded for a tree never renamed into place."""
        for name in os.listdir(self.fd):
            if name.startswith(TEMP):
                remove_at(self.fd, name)
        for kind in KINDS:
            fd = self.kind(kind)
            if fd is None:
                continue
            try:
                held = set(os.listdir(fd))
                arr = self.arrivals(kind)
                if arr is not None:
                    try:
                        for name in os.listdir(arr):
                            if name not in held:
                                os.unlink(name, dir_fd=arr)
                    finally:
                        os.close(arr)
            finally:
                os.close(fd)

    def ids(self, kind: str) -> list:
        """The kind's IDs, newest arrival first."""
        fd = self.kind(kind)
        if fd is None:
            return []
        arr = self.arrivals(kind)
        try:
            names = [n for n in os.listdir(fd) if not n.startswith(".")]
            order = {n: read_count(arr, n) if arr is not None else 0 for n in names}
        finally:
            os.close(fd)
            if arr is not None:
                os.close(arr)
        return sorted(names, key=lambda n: (order[n], n), reverse=True)

    def next_count(self) -> int:
        n = read_count(self.fd, COUNTER) + 1
        write_count(self.fd, COUNTER, n)
        return n

    def manifest_commit(self, ident: str) -> str | None:
        """The `commit=` of a stored release's release/manifest."""
        try:
            fd = open_parent(self.fd, ("release", ident, "release"))
        except OSError:
            return None
        try:
            f = os.open("manifest", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except OSError:
            return None
        finally:
            os.close(fd)
        with os.fdopen(f, "rb") as r:
            text = r.read(MANIFEST_MAX).decode(errors="replace") if stat.S_ISREG(os.fstat(r.fileno()).st_mode) else ""
        hits = re.findall(rf"^commit=({COMMIT})$", text, re.M)
        return hits[0] if len(hits) == 1 else None

    def pending(self, kind: str, ident: str) -> bool:
        """Whether the exchange still sees a reader waiting for `ident`
        (C7): a pkg-public with no release whose manifest names its commit;
        an inputs with no attestation of a release at its commit; a release
        with no attestation; the newest status."""
        if kind == "pkg-public":
            return ident not in {self.manifest_commit(r) for r in self.ids("release")}
        if kind == "inputs":
            attested = set(self.ids("attestation"))
            return ident not in {self.manifest_commit(r) for r in self.ids("release") if r in attested}
        if kind == "release":
            return ident not in self.ids("attestation")
        if kind == "status":
            return ident == max(self.ids("status"), key=int, default=None)
        return False


def read_count(dir_fd: int, name: str) -> int:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return 0
    with os.fdopen(fd, "rb") as f:
        text = f.read(COUNTER_MAX).decode(errors="replace")
    if not re.fullmatch(r"(0|[1-9][0-9]{0,18})\n", text):
        raise Refused(f"xfer: the spool's {name} is not a count")
    return int(text)


def write_count(dir_fd: int, name: str, n: int):
    """`n` at `name`: a temp file written, fsynced and renamed, the
    directory fsynced."""
    temp = f"{TEMP}{name.lstrip('.')}"
    remove_at(dir_fd, temp)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        os.write(fd, f"{n}\n".encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)


def put(spool: Spool, kind: str, ident: str, stream, keep: int = KEEP, bounds: Bounds = BOUNDS) -> str:
    """`stream` stored as `kind/ident` (the caller holds the spool); its
    answer, `stored <digest>` or `exists <digest>`. A refusal leaves the
    spool as it was: the stream is unpacked beside the kinds, and a kind's
    directory is made only for what is stored."""
    check_id(kind, ident)
    temp = f"{TEMP}{secrets.token_hex(8)}"
    unpack(stream, temp, bounds, dir_fd=spool.fd)
    try:
        digest = tree_digest(temp, dir_fd=spool.fd)
        fd = spool.kind(kind)
        if fd is not None:
            try:
                if ident in os.listdir(fd):
                    try:
                        held = tree_digest(ident, dir_fd=fd)
                    except Refused as e:
                        raise Refused(f"xfer: {kind}/{ident} is stored and unreadable ({e}); `exchange prune` it")
                    if held != digest:
                        raise Refused(f"xfer: {kind}/{ident} is stored with another tree ({held}, this {digest})")
                    return f"exists {digest}"
            finally:
                os.close(fd)
        ids = spool.ids(kind)
        while len(ids) >= keep:
            consumed = [i for i in reversed(ids) if not spool.pending(kind, i)]
            if not consumed:
                raise Refused(f"xfer: {kind} holds {len(ids)} IDs, each still pending; the oldest is refused room "
                              f"({ids[-1]}); `exchange prune` an abandoned one")
            prune(spool, kind, consumed[0])
            ids = spool.ids(kind)
        fd = spool.kind(kind, make=True)
        try:
            arr = spool.arrivals(kind)
            try:
                write_count(arr, ident, spool.next_count())
            finally:
                os.close(arr)
            os.rename(temp, ident, src_dir_fd=spool.fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(spool.fd)
        return f"stored {digest}"
    finally:
        remove_at(spool.fd, temp)


def get(spool: Spool, kind: str, ident: str, out):
    """`kind/ident` packed onto `out`."""
    check_id(kind, ident)
    fd = spool.kind(kind)
    if fd is None or ident not in os.listdir(fd):
        if fd is not None:
            os.close(fd)
        raise Refused(f"xfer: no {kind}/{ident}")
    try:
        pack(ident, out, dir_fd=fd)
    finally:
        os.close(fd)


def listing(spool: Spool, kind: str) -> list:
    return spool.ids(kind)[:LIST_MAX]


def prune(spool: Spool, kind: str, ident: str) -> bool:
    """`kind/ident` and its arrival removed; whether it was there."""
    check_id(kind, ident)
    fd = spool.kind(kind)
    if fd is None:
        return False
    try:
        there = ident in os.listdir(fd)
        remove_at(fd, ident)
        os.fsync(fd)
    finally:
        os.close(fd)
    arr = spool.arrivals(kind)
    if arr is not None:
        try:
            remove_at(arr, ident)
        finally:
            os.close(arr)
    return there


# ---------------------------------------------------------------- the client


class Failed(Exception):
    """A call that did not reach a verdict: retried by the caller's shape."""


class Client:
    """One account on one exchange host, reached by ssh with its host key
    pinned (C7a)."""

    def __init__(self, host: str, user: str, known_hosts, key, port: int = 22, ssh: str = SSH,
                 timeout: float = CALL_TIMEOUT, wait: float = WAIT, alias: str = None, parse=request,
                 proxy: str = None):
        self.host, self.user, self.known_hosts, self.key = host, user, str(known_hosts), str(key)
        self.port, self.ssh, self.timeout, self.wait, self.alias = port, ssh, timeout, wait, alias
        # The far end's grammar: the exchange's request(), or link_request();
        # and the hop it is reached through (the link's, ul9c-island).
        self.parse, self.proxy = parse, proxy

    def argv(self, text: str) -> list:
        alias = ["-o", f"HostKeyAlias={self.alias}"] if self.alias else []
        alias += ["-o", f"ProxyCommand={self.proxy}"] if self.proxy else []
        return [self.ssh, "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={self.known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "UpdateHostKeys=no", "-o", f"ConnectTimeout={CONNECT_TIMEOUT}",
                "-o", f"ServerAliveInterval={SERVER_ALIVE}", *alias, "-i", self.key, "-p", str(self.port),
                "-l", self.user, "--", self.host, text]

    def call(self, text: str, stdin=None, take=None) -> bytes:
        """`text` sent, C1's retry shape over ssh's own failures; the
        answer on stdout (or `take(stdout)`'s handling of it). Raises
        Refused for a verdict."""
        self.parse(text)
        for attempt in range(1, TRIES + 1):
            if stdin is not None:
                stdin.seek(0)
            try:
                got = self.once(text, stdin, take)
            except Failed as e:
                if attempt == TRIES:
                    raise Refused(f"xfer: {self.host} {text}: {e} (try {attempt} of {TRIES})")
                time.sleep(self.wait)
                continue
            if attempt > 1:
                print(f"xfer: retried {self.host} {text} after {attempt - 1}", file=sys.stderr, flush=True)
            return got
        raise AssertionError("unreachable")

    def once(self, text: str, stdin, take) -> bytes:
        """One ssh call. The stream is read to its end (at most DRAIN_MAX
        past what `take` read), a refused one too, so ssh's exit tells a
        dropped connection (255, retried) from a far end that ended cleanly
        (the refusal stands)."""
        expired = []

        def expire():
            expired.append(True)
            p.kill()
        with tempfile.TemporaryFile() as err:
            p = subprocess.Popen(self.argv(text), stdin=stdin if stdin is not None else subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=err)
            timer = threading.Timer(self.timeout, expire)
            timer.start()
            verdict, overflow = None, False
            try:
                try:
                    got = take(p.stdout) if take else p.stdout.read(ANSWER_MAX + 1)
                    if not take and len(got) > ANSWER_MAX:
                        raise Refused(f"xfer: {self.host} {text}: an answer over {ANSWER_MAX} bytes")
                except Refused as e:
                    verdict, got = e, None
                drained = 0
                while not overflow and (data := p.stdout.read(CHUNK)):
                    drained += len(data)
                    overflow = drained > DRAIN_MAX
                if overflow:
                    p.kill()
                    verdict = verdict or Refused(f"xfer: {self.host} {text}: more than {DRAIN_MAX} bytes past "
                                                 "the answer")
                p.wait()
            finally:
                timer.cancel()
                p.stdout.close()
                if p.poll() is None:
                    p.kill()
                    p.wait()
            err.seek(0)
            said = err.read()[-ANSWER_MAX:].decode(errors="replace").strip()
        if expired:
            raise Refused(f"xfer: {self.host} {text}: no answer within {self.timeout} s")
        if overflow:
            raise verdict
        if p.returncode == SSH_FAILED and not any(w in said for w in FINAL_SSH):
            raise Failed(f"ssh exited 255: {said}")
        if p.returncode != 0:
            raise Refused(f"xfer: {self.host} {text}: exited {p.returncode}: {said}")
        if verdict is not None:
            raise verdict
        return got

    def put(self, kind: str, ident: str, src) -> str:
        """The tree `src` stored as `kind/ident`; the exchange's answer."""
        with pack(src) as stream:
            return self.call(f"put {kind} {ident}", stdin=stream).decode(errors="replace").strip()

    def get(self, kind: str, ident: str, dest, bounds: Bounds = BOUNDS):
        """`kind/ident` into the new directory `dest`, through unpack. What
        an attempt left there before a dropped connection is this call's
        own (dest was absent when it began) and is removed for the retry."""
        dest = pathlib.Path(dest)
        if os.path.lexists(dest):
            raise Refused(f"xfer: {dest} exists; get makes a new directory")

        def take(out):
            if os.path.lexists(dest):
                parent = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    remove_at(parent, dest.name)
                finally:
                    os.close(parent)
            unpack(out, dest, bounds)
            return b""
        self.call(f"get {kind} {ident}", take=take)

    def list(self, kind: str) -> list:
        """The kind's IDs, newest first; each checked by its kind's syntax."""
        ids = self.call(f"list {kind}").decode(errors="replace").splitlines()
        for ident in ids:
            check_id(kind, ident)
        return ids


def client(host: str, user: str, known_hosts, key, **kw) -> Client:
    return Client(host, user, known_hosts, key, **kw)
