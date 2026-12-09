"""tools/capture-ship (M11 plan D4, C1) under its test seam: a host tree
under --root owned by the test's uid (--trusted-uid), and at its
/usr/bin/ssh a stand-in for the inbox's forced command: it stores each
segment it reads and answers `stored <sha256>` (or fails, as told).

Cases: the shipped segments reassemble each generation's bytes; a rename
between the shipper's open and its read loses nothing; regrowth past an
old offset is lossless and a same-generation shrink is refused; a failed
acknowledgement keeps the offset and the re-sent segment is the same; a
generation is removed only after its end is acknowledged, never the
highest sidecar; release 2's sidecar-less log ships as generation 0, nonce
0; wrong owner, wrong mode and a symlink are refused, each paired with the
allowed shape; ssh's argv pins both hops and names no other identity.
--prefix (M11 plan C8 leg 4): past the prefix gate the prefix's log ships
with the prefix's state, key and pins; each gate denial sends nothing and
leaves the state as it was; the test hook is the CLI seam's alone.
Review 1: console.log never stands in for a generation below the current
one, and skip-generation is that state's recorded exit; a closed
generation is never removed with bytes unsent; an interrupted run's
leftovers are removed, never a generation without a sidecar; ship.conf is
checked again by the shipper; the far end's answer is bounded.
Review 2: of ssh's stderr the end is kept, so a changed host key's refusal
shows ssh's verdict and not its banner; skip-generation works before
anything was acknowledged; restart is the recorded exit of a state that is
no longer the log directory's, refused for one that is, and passes over
nothing; a far end that says nothing, or closes its streams and stays,
is given up at the deadline.

Usage: python3 tests/tools/test_capture_ship.py
Prints "CAPTURE-SHIP-CASES <n>" and exits non-zero on any mismatch.
"""

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gate_fixture as GF  # noqa: E402

TOOL = ROOT / "tools/capture-ship"
# The sidecar and header bytes kozane-vm writes (its own test holds the
# fixture to its writers): this suite's generations are made from them.
FIXTURE = ROOT / "tests/fixtures/generation"
FIXTURE_NONCE = bytes(range(16)).hex()


def side_bytes(g: int, nonce: str) -> bytes:
    return (FIXTURE / "sidecar").read_bytes().replace(b"gen=7\n", f"gen={g}\n".encode()).replace(
        FIXTURE_NONCE.encode(), nonce.encode())


def header_bytes(g: int, nonce: str) -> bytes:
    return (FIXTURE / "header").read_bytes().replace(b"gen=7 ", f"gen={g} ".encode()).replace(
        FIXTURE_NONCE.encode(), nonce.encode())
LOG_DIR = "var/log/kozane"
NONCE = "ab" * 16

# The inbox: one segment per call on stdin, kept as <n>.seg; fail-next makes
# the next call fail after reading (an unacknowledged send), ack-other-next
# answers with another segment's sha256 and keeps nothing; stderr-next is
# what ssh itself says before it gives up (exit 255).
FAKE_SSH = r'''#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys
box = pathlib.Path(os.environ["SHIP_INBOX"])
(box.parent / "ssh-argv.json").write_text(json.dumps(sys.argv[1:]))
data = sys.stdin.buffer.read()
fail = box.parent / "fail-next"
if fail.exists():
    fail.unlink()
    sys.exit(255)
flood = box.parent / "flood-next"
if flood.exists():
    # The right answer first, then far more than anyone should keep.
    flood.unlink()
    sys.stdout.write(f"stored {hashlib.sha256(data).hexdigest()}\n" + "x" * (8 << 20))
    sys.stderr.write("e\x1b[2J" * (1 << 20))
    sys.exit(0)
said = box.parent / "stderr-next"
if said.exists():
    text = said.read_bytes()
    said.unlink()
    sys.stderr.buffer.write(text)
    sys.exit(255)
other = box.parent / "ack-other-next"
if other.exists():
    other.unlink()
    print(f"stored {hashlib.sha256(data + b'x').hexdigest()}")
    sys.exit(0)
n = len(list(box.iterdir()))
(box / f"{n:04d}.seg").write_bytes(data)
print(f"stored {hashlib.sha256(data).hexdigest()}")
'''


# What OpenSSH 10 writes to stderr for a changed host key under
# StrictHostKeyChecking=yes, the hop's ssh first and then the outer one
# (sshconnect.c; the strings are the dev image's /usr/bin/ssh's, and its
# log ends each line CR LF). The verdict is the last line but one, some
# 700 bytes in.
CHANGED_HOST_KEY = "\r\n".join([
    "@" * 59, "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @", "@" * 59,
    "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!",
    "Someone could be eavesdropping on you right now (man-in-the-middle attack)!",
    "It is also possible that a host key has just been changed.",
    "The fingerprint for the ED25519 key sent by the remote host is\nSHA256:" + "A" * 43 + ".",
    "Please contact your system administrator.",
    "Add correct host key in /srv/kozane-rehearsal/etc/kozane/ship/known_hosts to get rid of this message.",
    "Offending ED25519 key in /srv/kozane-rehearsal/etc/kozane/ship/known_hosts:1",
    "Host key for ul9c-island has changed and you have requested strict checking.",
    "Host key verification failed.",
    "Connection closed by UNKNOWN port 65535", ""]).encode()


def refusal_line(base: pathlib.Path, name: str, stderr: bytes) -> tuple:
    """(exit status, output, the host) of `capture-ship run` when ssh
    writes `stderr` and exits 255: capture-ship's own refusal line."""
    h = Host(base, name)
    rotated(h)
    (h.base / "stderr-next").write_bytes(stderr)
    return (*h.ship(), h)


def changed_key_refusal(base: pathlib.Path) -> str:
    """What `capture-ship run` prints when ssh refuses a changed host key
    (the rehearsal's leg 4 reads this line)."""
    return refusal_line(base, "changed-host-key", CHANGED_HOST_KEY)[1]


class Host:
    """`prefix`: the shipper's files under a rehearsal prefix of the seam's
    root instead (--prefix), its seams launcher in place; `root` is then
    the prefix's top."""

    def __init__(self, base: pathlib.Path, name: str, prefix: str = ""):
        self.base = base / name
        self.seam_root = self.base / "root"
        self.prefix = prefix
        self.root = self.seam_root / prefix.lstrip("/")
        self.box = self.base / "inbox"
        self.bin = self.seam_root / "usr/bin"
        for d in (self.root / LOG_DIR, self.root / "etc/kozane/ship", self.root / "var/lib/kozane/ship", self.bin,
                  self.box):
            d.mkdir(parents=True)
        if prefix:
            GF.place_launcher(self.seam_root, GF.launcher(), prefix)
        for d in [self.seam_root, *self.seam_root.rglob("*")]:
            d.chmod(0o755)
        (self.bin / "ssh").write_text(FAKE_SSH)
        (self.bin / "ssh").chmod(0o755)
        # An ssh that PATH finds first is not the one that runs; were it
        # run, it says so and stores nothing, at once.
        self.path = self.base / "path"
        self.path.mkdir()
        (self.path / "ssh").write_text(f"#!/bin/sh\ntouch {self.base}/path-ssh-ran\nexit 1\n")
        (self.path / "ssh").chmod(0o755)
        self.put("etc/kozane/ship.conf", b"gateway=gw1\nisland=192.0.2.13\nisland_port=22\nhop_user=kozane-hop\n"
                                         b"inbox_user=kozane-inbox\ninbox_port=3843\n")
        self.put("etc/kozane/ship/id", b"SYNTHETIC key\n")
        self.put("etc/kozane/ship/known_hosts", b"SYNTHETIC known_hosts\n")

    def put(self, rel: str, data: bytes, mode: int = 0o600):
        p = self.root / rel
        p.write_bytes(data)
        p.chmod(mode)

    def log(self, name: str, data: bytes, mode: int = 0o600):
        self.put(f"{LOG_DIR}/{name}", data, mode)

    def grow(self, name: str, data: bytes):
        with open(self.root / LOG_DIR / name, "ab") as f:
            f.write(data)

    def side(self, g: int, nonce: str = NONCE):
        self.log(f"console.side.{g}", side_bytes(g, nonce))

    def has(self, name: str) -> bool:
        return os.path.lexists(self.root / LOG_DIR / name)

    def ship(self, command: str = "run", *args, **env) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(TOOL), command, *args,
                            *(["--prefix", self.prefix] if self.prefix else []),
                            "--root", str(self.seam_root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True,
                           env={**os.environ, "PATH": f"{self.path}:{os.environ['PATH']}", "SHIP_INBOX": str(self.box),
                                **env})
        return r.returncode, r.stdout + r.stderr

    def state(self):
        p = self.root / "var/lib/kozane/ship/state"
        return json.loads(p.read_text()) if p.exists() else None

    def set_state(self, gen: int, nonce: str, offset: int):
        self.put("var/lib/kozane/ship/state", json.dumps({"gen": gen, "nonce": nonce, "offset": offset}).encode())

    def logs(self) -> dict:
        d = self.root / LOG_DIR
        return {n: (d / n).read_bytes() for n in sorted(os.listdir(d))}

    def segments(self) -> list:
        """(header fields, bytes) of every stored segment, in order."""
        out = []
        for p in sorted(self.box.iterdir()):
            raw = p.read_bytes()
            head, _, body = raw.partition(b"\n")
            fields = dict(kv.split("=", 1) for kv in head.decode().split()[2:])
            out.append((fields, body))
        return out

    def received(self, gen: int) -> bytes:
        """Generation `gen` as the inbox holds it, segments joined by offset."""
        out = b""
        for f, body in self.segments():
            if int(f["gen"]) == gen:
                assert int(f["offset"]) == len(out), (f, len(out))
                out += body
        return out


def rotated(h: Host):
    """Generation 0 (release 2's log) renamed, generation 1 current."""
    h.log("console.gen", b"gen=1\n")
    h.log("console.log.0", b"release 2 one\nrelease 2 two\n")
    h.side(0, "0" * 32)
    h.log("console.log", header_bytes(1, NONCE) + b"line a\npartial")
    h.side(1)


def cases(base: pathlib.Path) -> list:
    out = []

    h = Host(base, "basic")
    rotated(h)
    rc, text = h.ship()
    out.append(("ship: generation 0 whole, generation 1 up to its last newline, generation 0 then removed",
                rc == 0 and h.received(0) == b"release 2 one\nrelease 2 two\n"
                and h.received(1) == f"kozane-vm: generation gen=1 nonce={NONCE}\nline a\n".encode()
                and not h.has("console.log.0") and not h.has("console.side.0") and h.has("console.side.1"), text))
    nonces = {(f["gen"], f["nonce"]) for f, _ in h.segments()}
    out.append(("ship: each segment names its generation's sidecar nonce",
                nonces == {("0", "0" * 32), ("1", NONCE)}, repr(nonces)))
    h.grow("console.log", b" ends\nmore\n")
    rc, text = h.ship()
    out.append(("ship: regrowth past the old offset is sent from it, nothing lost or repeated",
                rc == 0 and h.received(1) == f"kozane-vm: generation gen=1 nonce={NONCE}\nline a\npartial ends\nmore\n".encode(),
                text))
    rc, text = h.ship()
    out.append(("ship: nothing new sends nothing", rc == 0 and len(h.segments()) == 3, text))

    h = Host(base, "shrink")
    rotated(h)
    h.ship()
    h.log("console.log", b"short\n")
    rc, text = h.ship()
    out.append(("ship deny: a same-generation shrink below the acknowledged offset is refused",
                rc == 1 and "below the acknowledged offset" in text, text))

    h = Host(base, "noack")
    rotated(h)
    (h.base / "fail-next").write_text("")
    rc, text = h.ship()
    first = json.loads((h.root / "var/lib/kozane/ship/state").read_text()) if (h.root / "var/lib/kozane/ship/state").exists() else None
    out.append(("ship: a failed acknowledgement keeps the offset (exit 1, nothing removed)",
                rc == 1 and first is None and h.has("console.log.0") and h.segments() == [], text))
    rc, text = h.ship()
    out.append(("ship: the re-sent segment is the one that failed, and then it moves on",
                rc == 0 and h.received(0) == b"release 2 one\nrelease 2 two\n", text))

    h = Host(base, "ack-other")
    rotated(h)
    (h.base / "ack-other-next").write_text("")
    rc, text = h.ship()
    out.append(("ship: an acknowledgement naming other bytes keeps the offset (exit 1, nothing removed)",
                rc == 1 and not (h.root / "var/lib/kozane/ship/state").exists() and h.has("console.log.0")
                and "did not acknowledge" in text, text))

    h = Host(base, "rename")
    h.log("console.gen", b"gen=0\n")
    h.log("console.log", b"before\n")
    h.side(0, "0" * 32)
    rc, text = h.ship(CAPTURE_SHIP_TEST_RENAME="1")
    rc2, text2 = h.ship()
    out.append(("ship: a rotation between the two opens loses no byte and ships none under the wrong generation",
                rc == 0 and rc2 == 0 and h.received(0) == b"before\n"
                and h.received(1).startswith(b"kozane-vm: generation gen=1 "), text + text2))

    h = Host(base, "legacy")
    h.log("console.log", b"release 2 log\nunterminated")
    rc, text = h.ship()
    f = h.segments()[0][0] if h.segments() else {}
    out.append(("ship: release 2's sidecar-less log is generation 0, nonce 0, up to its last newline",
                rc == 0 and f.get("gen") == "0" and f.get("nonce") == "0" * 32
                and h.received(0) == b"release 2 log\n", text))

    for name, setup, needle in (
            ("a log of another owner", "owner", "not root's"),
            ("a log of mode 0644", "mode", "has mode 0644, not 0600"),
            ("a symlinked log", "link", "Too many levels of symbolic links")):
        h = Host(base, f"deny-{setup}")
        h.log("console.gen", b"gen=0\n")
        h.side(0, "0" * 32)
        if setup == "mode":
            h.log("console.log", b"x\n", 0o644)
            rc, text = h.ship(**({}))
        elif setup == "link":
            (h.base / "elsewhere").write_bytes(b"x\n")
            os.symlink(h.base / "elsewhere", h.root / LOG_DIR / "console.log")
            rc, text = h.ship()
        else:
            h.log("console.log", b"x\n")
            r = subprocess.run([sys.executable, "-B", str(TOOL), "run", "--root", str(h.root), "--trusted-uid",
                                str(os.getuid() + 1)], capture_output=True, text=True,
                               env={**os.environ, "SHIP_INBOX": str(h.box)})
            rc, text = r.returncode, r.stdout + r.stderr
        out.append((f"ship deny: {name} is refused, nothing sent", rc == 1 and needle in text and h.segments() == [], text))
    h = Host(base, "allow-shape")
    h.log("console.gen", b"gen=0\n")
    h.side(0, "0" * 32)
    h.log("console.log", b"x\n")
    rc, text = h.ship()
    out.append(("ship allow: a root-owned 0600 regular log is sent", rc == 0 and h.received(0) == b"x\n", text))

    argv = json.loads((h.base / "ssh-argv.json").read_text()) if (h.base / "ssh-argv.json").exists() else []
    joined = " ".join(argv)
    hop = next((a for a in argv if a.startswith("ProxyCommand=")), "")
    out.append(("ship S8: under the seam both hops run the seam root's /usr/bin/ssh, never one PATH finds",
                rc == 0 and hop.startswith(f"ProxyCommand={h.bin}/ssh ") and not (h.base / "path-ssh-ran").exists(),
                hop))
    out.append(("ship: ssh pins both hops against the root-owned known_hosts, one identity, no agent",
                "StrictHostKeyChecking=yes" in argv and "HostKeyAlias=ul9c" in argv
                and "HostKeyAlias=ul9c-island" in joined and "IdentityAgent=none" in argv
                and argv.count("-i") == 1 and "StrictHostKeyChecking=no" not in joined
                and "UserKnownHostsFile=/dev/null" not in joined, joined))
    return out


N3, N4 = "3" * 32, "4" * 32


def row8(h: Host, offset: int = 10):
    """C1 row 8 after its recovery: generation 3's console.log was deleted
    with the shipper at `offset` in it, reseed-gen set the counter to 4 and
    the start made generation 4."""
    h.log("console.gen", b"gen=4\n")
    h.side(3, N3)
    h.side(4, N4)
    h.log("console.log", header_bytes(4, N4) + b"boot line seq=0\n")
    h.set_state(3, N3, offset)


def review_cases(base: pathlib.Path) -> list:
    """Review 1: F5, F12, F13, S8."""
    out = []
    skipped = "var/lib/kozane/ship/skipped"

    # F5: console.log is generation 4's; the shipper is at generation 3.
    h = Host(base, "row8")
    row8(h)
    before = h.logs()
    rc, text = h.ship()
    out.append(("ship deny F5: a lost generation below the current one is refused by name, nothing sent under its "
                "label, state and files as they were",
                rc == 1 and "generation 3 is gone" in text and "capture-ship skip-generation 3 --reason" in text
                and h.segments() == [] and h.state() == {"gen": 3, "nonce": N3, "offset": 10} and h.logs() == before, text))
    h = Host(base, "row8-past")
    row8(h, offset=4096)
    rc, text = h.ship()
    out.append(("ship deny F5: with the offset past the current generation's size the refusal is the same one",
                rc == 1 and "generation 3 is gone" in text and "shipped bytes were replaced" not in text
                and h.segments() == [], text))

    h = Host(base, "skip")
    row8(h)
    rc, text = h.ship("skip-generation", "3", "--reason", "console.log deleted 2026-11-20, reseeded")
    record = (h.root / skipped).read_text() if (h.root / skipped).exists() else ""
    out.append(("skip-generation F5: the lost generation is passed with a record of its nonce, offset and reason",
                rc == 0 and h.state() == {"gen": 4, "nonce": N4, "offset": 0} and not h.has("console.side.3")
                and re.fullmatch(rf"time=[0-9]+ gen=3 nonce={N3} offset=10 next=4 "
                                 r"reason=console\.log deleted 2026-11-20, reseeded\n", record)
                and "generation 3 skipped at offset 10 by the owner" in text
                and stat.S_IMODE((h.root / skipped).stat().st_mode) == 0o600, text + record))
    rc, text = h.ship()
    out.append(("skip-generation F5: the next run ships generation 4 from its first byte under its own label",
                rc == 0 and [(f["gen"], f["nonce"], f["offset"]) for f, _ in h.segments()] == [("4", N4, "0")]
                and h.received(4) == f"kozane-vm: generation gen=4 nonce={N4}\nboot line seq=0\n".encode(), text))

    for name, setup, args, needle in (
            ("a generation whose bytes are there", lambda h: h.log("console.log.3", b"unsent\n"), ("3",),
             "generation 3's bytes are there"),
            ("the current generation", lambda h: h.set_state(4, N4, 0), ("4",), "generation 4 is the current one"),
            ("a generation the shipper is not at", lambda h: None, ("4",), "the shipper is at generation 3, not 4"),
            ("no reason", lambda h: None, ("3", None), "takes a generation and --reason"),
            ("a reason of two lines", lambda h: None, ("3", "one\ntwo"), "--reason is 1 to 200 printable ASCII"),
            ("a generation that is no number", lambda h: None, ("03",), "is not a generation number")):
        h = Host(base, f"skip-deny-{name.split()[-1]}-{len(out)}")
        row8(h)
        setup(h)
        before, state = h.logs(), h.state()
        reason = [] if args[1:] == (None,) else ["--reason", args[1] if len(args) > 1 else "why"]
        rc, text = h.ship("skip-generation", args[0], *reason)
        out.append((f"skip-generation deny: {name}: refused, state, files and record untouched",
                    rc == 1 and needle in text and h.state() == state and h.logs() == before
                    and not (h.root / skipped).exists(), text))
    h = Host(base, "run-extra")
    row8(h)
    rc, text = h.ship("run", "3")
    out.append(("ship deny: run takes no generation", rc == 1 and "run and status take neither" in text, text))

    # F12: a closed generation with a segment's worth of bytes and no newline.
    cs = load_tool()
    conf = {"gateway": "gw1"}
    # A segment's room made 64 bytes.
    cs.capture_max = lambda: (64 + 512, 512)
    fd = os.memfd_create("gen")
    os.write(fd, b"x" * 200)
    segs, offset = [], 0
    try:
        while (seg := cs.segment_for(conf, 2, N3, offset, fd, 200, True)) is not None and len(segs) < 9:
            segs.append(seg.split(b"\n", 1)[1])
            offset += len(segs[-1])
    except cs.Refused as e:
        segs.append(str(e).encode())
    out.append(("ship F12: a closed generation's bytes without a newline go in segment-sized pieces to its end, "
                "none left unsent", b"".join(segs) == b"x" * 200 and [len(s) for s in segs] == [64, 64, 64, 8],
                repr([len(s) for s in segs])))
    try:
        cs.segment_for(conf, 2, N3, 0, fd, 200, False)
        refused = ""
    except cs.Refused as e:
        refused = str(e)
    os.close(fd)
    out.append(("ship F12 pair: the current generation with no newline in a segment's worth is still refused",
                "with no newline" in refused, refused))
    h = Host(base, "closed-long")
    h.log("console.gen", b"gen=1\n")
    h.side(0, "0" * 32)
    h.side(1)
    h.log("console.log.0", b"a line\n" + b"y" * 50)
    h.log("console.log", f"kozane-vm: generation gen=1 nonce={NONCE}\n".encode())
    rc, text = h.ship()
    out.append(("ship F12: a closed generation is removed only once its last byte, newline or not, was acknowledged",
                rc == 0 and h.received(0) == b"a line\n" + b"y" * 50 and not h.has("console.log.0"), text))

    # F13: a run that stopped between the state and the two removals.
    h = Host(base, "sweep")
    rotated(h)
    h.set_state(1, NONCE, 0)
    rc, text = h.ship()
    out.append(("ship F13: generations below the state's are an interrupted run's leftovers and are removed",
                rc == 0 and not h.has("console.log.0") and not h.has("console.side.0") and h.has("console.side.1")
                and "console.log.0 removed" in text and [f["gen"] for f, _ in h.segments()] == ["1"], text))
    h = Host(base, "sweep-foreign")
    rotated(h)
    h.set_state(1, "9" * 32, 0)
    before = h.logs()
    rc, text = h.ship()
    out.append(("ship deny F13: a state whose nonce is not this directory's removes nothing",
                rc == 1 and "nonce is now" in text and h.logs() == before and h.segments() == [], text))
    for name, state in (("no state yet", None), ("the state past it", (1, NONCE, 0))):
        h = Host(base, f"orphan-{'fresh' if state is None else 'past'}")
        rotated(h)
        (h.root / LOG_DIR / "console.side.0").unlink()
        if state:
            h.set_state(*state)
        before = h.logs()
        rc, text = h.ship()
        out.append((f"ship deny F13: a renamed generation without its sidecar ({name}) is never passed over or "
                    "removed: refused, nothing sent",
                    rc == 1 and "console.log.0 has no sidecar" in text and "host-setup reseed-gen" in text
                    and h.logs() == before and h.segments() == [], text))

    # S8: ship.conf is checked by the shipper too.
    good = {"gateway": "gw1", "island": "192.0.2.13", "island_port": "22", "hop_user": "kozane-hop",
            "inbox_user": "kozane-inbox", "inbox_port": "3843"}
    for key, value, needle in (
            ("island", "192.0.2.13;id", "island '192.0.2.13;id' is not an IP address"),
            ("island", "fe80::1%eth0", "island 'fe80::1%eth0' is not an IP address"),
            # T14-7: no host name; its sandbox has no AF_UNIX to resolve one.
            ("island", "ul9c-island.example", "island 'ul9c-island.example' is not an IP address (the shipper's "
             "sandbox resolves no host name)"),
            ("island", "", "island: value is empty"),
            ("hop_user", "hop$(id)", "hop_user 'hop$(id)' is not a user name"),
            ("inbox_user", "-oProxyCommand=id", "inbox_user '-oProxyCommand=id' is not a user name"),
            ("island_port", "22;id", "island_port '22;id' is not a port"),
            ("inbox_port", "70000", "inbox_port '70000' is not a port"),
            ("gateway", "GW", "gateway 'GW' is not a gateway name")):
        h = Host(base, f"conf-{key}-{len(out)}")
        rotated(h)
        h.put("etc/kozane/ship.conf", "".join(f"{k}={v}\n" for k, v in {**good, key: value}.items()).encode())
        rc, text = h.ship()
        out.append((f"ship deny S8: ship.conf's {key} {value!r} is refused before ssh runs",
                    rc == 1 and needle in text and not (h.base / "ssh-argv.json").exists() and h.state() is None, text))
    h = Host(base, "conf-v6")
    rotated(h)
    h.put("etc/kozane/ship.conf", "".join(f"{k}={v}\n" for k, v in {**good, "island": "2001:db8::13"}.items()).encode())
    rc, text = h.ship()
    argv = " ".join(json.loads((h.base / "ssh-argv.json").read_text())) if (h.base / "ssh-argv.json").exists() else ""
    out.append(("ship allow S8: an unscoped IPv6 island reaches ssh",
                rc == 0 and "kozane-hop@2001:db8::13" in argv, text + argv))

    # S8: the answer is bounded.
    h = Host(base, "flood")
    rotated(h)
    (h.base / "flood-next").write_text("")
    rc, text = h.ship()
    out.append(("ship deny S8: megabytes after the right answer are no acknowledgement; what is shown of them is "
                "bounded and escaped",
                rc == 1 and h.state() is None and h.has("console.log.0") and "did not acknowledge" in text
                and len(text) < 2048 and "\x1b" not in text and "\\x1b" in text, text[:600]))
    rc, text = h.ship()
    out.append(("ship allow S8: the 72-byte answer still acknowledges", rc == 0 and h.received(0) != b"", text))
    cs = load_tool()
    loud = [sys.executable, "-c", "import sys; sys.stdout.write('o' * (4 << 20)); sys.stderr.write('e' * (4 << 20)); "
                                  "sys.exit(len(sys.stdin.buffer.read()))"]
    got = cs.exchange(loud, b"12345")
    out.append(("ship S8: of megabytes on either stream 257 bytes of stdout and 256 of stderr are held, the segment "
                "reaches stdin whole",
                got == (5, b"o" * 257, b"e" * 256), repr((got[0], len(got[1]), len(got[2])))))
    argv = cs.ssh_argv(good, cs.H.Seam(str(h.seam_root), os.getuid()))
    out.append(("ship S8: outside the CLI's test seam both hops run /usr/bin/ssh",
                argv[0] == "/usr/bin/ssh" and any(a.startswith("ProxyCommand=/usr/bin/ssh ") for a in argv), repr(argv)))

    # A3: the sidecar reader against the bytes kozane-vm writes.
    s = cs.SIDE_TEXT.fullmatch((FIXTURE / "sidecar").read_bytes())
    out.append(("formats: capture-ship's sidecar reader takes kozane-vm's own bytes (fixture)",
                s is not None and (s[1], s[2]) == (b"7", FIXTURE_NONCE.encode()), repr(s)))
    h = Host(base, "fixture")
    h.log("console.gen", (FIXTURE / "counter").read_bytes())
    h.log("console.side.7", (FIXTURE / "sidecar").read_bytes())
    h.log("console.log", (FIXTURE / "header").read_bytes() + b"line\n")
    rc, text = h.ship()
    out.append(("formats: a generation of kozane-vm's own counter, sidecar and header bytes ships under its nonce",
                rc == 0 and [(f["gen"], f["nonce"]) for f, _ in h.segments()] == [("7", FIXTURE_NONCE)]
                and h.received(7) == (FIXTURE / "header").read_bytes() + b"line\n", text))
    return out


def review2_cases(base: pathlib.Path) -> list:
    """Review 2: F203, F205, and F202's words."""
    out = []
    skipped, state = "var/lib/kozane/ship/skipped", "var/lib/kozane/ship/state"

    # F203: what is shown of ssh's stderr is its end.
    text = changed_key_refusal(base)
    out.append(("ship F203: a changed host key's refusal shows ssh's verdict, not its banner",
                text.startswith("capture-ship: the inbox did not acknowledge (exit 255): b'")
                and "Host key verification failed." in text
                and "Host key for ul9c-island has changed and you have requested strict checking." in text
                and "WARNING" not in text and len(text) < 512, text))
    refused = b"ssh: connect to host 192.0.2.13 port 22: Connection refused\r\n"
    rc, text, h = refusal_line(base, "refused", refused)
    out.append(("ship F203 pair: a short answer is shown whole, and another failure is not taken for the host key's",
                rc == 1 and text == f"capture-ship: the inbox did not acknowledge (exit 255): {refused!r}\n"
                and "Host key verification failed" not in text and h.state() is None, text))
    rc, text, h = refusal_line(base, "answer-256", b"A" + b"b" * 255)
    out.append(("ship F203: an answer of 256 bytes is shown whole",
                rc == 1 and text.endswith(f"(exit 255): {b'A' + b'b' * 255!r}\n"), text))
    rc, text, h = refusal_line(base, "answer-257", b"A" + b"b" * 256)
    out.append(("ship F203: of an answer of 257 bytes the last 256 are shown",
                rc == 1 and text.endswith(f"(exit 255): {b'b' * 256!r}\n"), text))

    # F205 (a): nothing was acknowledged yet, and the lowest generation is gone.
    h = Host(base, "skip-fresh")
    row8(h)
    (h.root / state).unlink()
    rc, text = h.ship()
    rc2, text2 = h.ship("skip-generation", "3", "--reason", "console.log of generation 3 was deleted")
    line = (h.root / skipped).read_text() if (h.root / skipped).exists() else ""
    out.append(("skip-generation F205: with no state yet the lowest generation, gone, is skipped as `run` names it",
                rc == 1 and "capture-ship skip-generation 3 --reason" in text and rc2 == 0
                and h.state() == {"gen": 4, "nonce": N4, "offset": 0}
                and re.fullmatch(rf"time=[0-9]+ gen=3 nonce={N3} offset=0 next=4 reason=console\.log of generation 3 "
                                 r"was deleted\n", line), text + text2 + line))
    out.append(("skip-generation F202: with nothing of the generation acknowledged it names the monitor's hole and "
                "the custodian's command",
                "Nothing of generation 3 reached the monitor" in text2 and "shows the gap" not in text + text2
                and "`sigsum-monitor drop-spool GATEWAY --to 4:0 --from-entry ENTRY --reason TEXT`" in text2, text + text2))
    h = Host(base, "skip-fresh-other")
    row8(h)
    (h.root / state).unlink()
    before = h.logs()
    rc, text = h.ship("skip-generation", "4", "--reason", "why")
    out.append(("skip-generation deny F205: with no state yet a generation other than the lowest is not skipped",
                rc == 1 and "the shipper is at generation 3, not 4" in text and h.state() is None
                and h.logs() == before and not (h.root / skipped).exists(), text))
    h = Host(base, "skip-partly")
    row8(h)
    rc, text = h.ship("skip-generation", "3", "--reason", "why")
    out.append(("skip-generation F202: with some of the generation acknowledged the monitor reads on after it",
                rc == 0 and "The monitor reads generation 4 after an unfinished 3" in text
                and "--from-entry" not in text, text))
    out.append(("skip-generation F-9b-1: an unfinished generation names `failed` at the join and the read position "
                "past generation 4's header",
                "its run reports `failed` (audit-verify's sequence hole at the join)" in text
                and f"`sigsum-monitor drop-spool GATEWAY --to 4:{len(f'kozane-vm: generation gen=4 nonce={N4}')+1} "
                    "--reason TEXT`" in text and "`reanchor` at a later boot" in text, text))
    # F303: some of generation 3 acknowledged, generation 4 gone with its sidecar.
    h = Host(base, "skip-two")
    N5 = "5" * 32
    h.log("console.gen", b"gen=5\n")
    h.side(3, N3)
    h.side(5, N5)
    h.log("console.log", header_bytes(5, N5) + b"boot line seq=0\n")
    h.set_state(3, N3, 10)
    rc, text = h.ship("skip-generation", "3", "--reason", "generations 3 and 4 deleted")
    out.append(("skip-generation F303: with some of the generation acknowledged and the next one there not right "
                "after it, it names the monitor's hole and the custodian's command",
                rc == 0 and h.state() == {"gen": 5, "nonce": N5, "offset": 0} and "reads generation 5" not in text
                and "`sigsum-monitor drop-spool GATEWAY --to 5:0 --from-entry ENTRY --reason TEXT`" in text, text))

    # F205 (b), (c): a state that is no longer the log directory's.
    def left(h):
        return (h.state(), h.logs(), (h.root / skipped).read_text() if (h.root / skipped).exists() else None,
                len(h.segments()))

    def restarted(h, found: str, was: str, first: int) -> tuple:
        """Whether `run` refused naming restart with nothing changed, and
        restart then recorded `was` and `found` and moved to `first` with
        no file touched."""
        before = left(h)
        rc, text = h.ship()
        named = rc == 1 and "`capture-ship restart --reason ...` records it" in text and left(h) == before
        rc, said = h.ship("restart", "--reason", "decided: the log directory was restored")
        line = (h.root / skipped).read_text() if (h.root / skipped).exists() else ""
        ok = (named and rc == 0 and h.logs() == before[1] and h.state()["gen"] == first and h.state()["offset"] == 0
              and re.fullmatch(rf"time=[0-9]+ {was} found={found} restart={first} "
                               r"reason=decided: the log directory was restored\n", line) is not None
              and "shipping restarted by the owner (decided: the log directory was restored)" in said
              and "`sigsum-monitor drop-spool GATEWAY --to GEN:OFFSET --from-entry ENTRY --reason TEXT`" in said
              and stat.S_IMODE((h.root / skipped).stat().st_mode) == 0o600)
        return ok, text + said + line

    h = Host(base, "restart-nonce")
    rotated(h)
    h.set_state(1, "9" * 32, 5)
    ok, text = restarted(h, f"nonce-{NONCE}", f"gen=1 nonce={'9' * 32} offset=5", 0)
    rc, said = h.ship()
    out.append(("restart F205: a generation made again under another nonce: recorded, then every generation there is "
                "is sent from its first byte, none removed unsent",
                ok and rc == 0 and h.received(0) == b"release 2 one\nrelease 2 two\n"
                and h.received(1) == header_bytes(1, NONCE) + b"line a\n", text + said))
    h = Host(base, "restart-reset")
    h.log("console.gen", b"gen=0\n")
    h.side(0, "0" * 32)
    h.log("console.log", b"line\n")
    h.set_state(5, NONCE, 700)
    ok, text = restarted(h, "no-sidecar", f"gen=5 nonce={NONCE} offset=700", 0)
    rc, said = h.ship()
    out.append(("restart F205: a state past every sidecar (the log directory reset): recorded, then shipping begins "
                "at the lowest generation", ok and rc == 0 and h.received(0) == b"line\n", text + said))
    h = Host(base, "restart-shrunk")
    rotated(h)
    h.ship()
    h.log("console.log", b"short\n")
    ok, text = restarted(h, "size-6", f"gen=1 nonce={NONCE} offset=74", 1)
    rc, said = h.ship()
    out.append(("restart F205: shipped bytes replaced: recorded, then the generation is sent again from offset 0",
                ok and rc == 0 and [(f["gen"], f["offset"], body) for f, body in h.segments()][-1] == ("1", "0", b"short\n"),
                text + said))
    h = Host(base, "restart-unreadable")
    rotated(h)
    h.put(state, b"5")
    ok, text = restarted(h, "unreadable-state", r"gen=\? nonce=\? offset=\?", 0)
    out.append(("restart F205: a state file that is no shipper state: recorded, then a state `run` reads",
                ok and h.ship()[0] == 0, text))

    def shipped(name: str) -> Host:
        h = Host(base, name)
        rotated(h)
        h.ship()
        return h

    for name, h, args, needle in (
            ("a state that fits the log directory", shipped("restart-fits"), ("--reason", "why"),
             "the state fits the log directory (generation 1, its nonce, 81 bytes at or past the acknowledged offset 74)"),
            ("no state yet", Host(base, "restart-fresh"), ("--reason", "why"), "the shipper has no state yet"),
            ("a generation that is gone, which skip-generation passes", Host(base, "restart-gone"), ("--reason", "why"),
             "generation 3 is gone"),
            ("no reason", shipped("restart-no-reason"), (), "restart takes --reason"),
            ("a generation", shipped("restart-generation"), ("1", "--reason", "why"), "restart takes --reason"),
            ("a reason of two lines", shipped("restart-two-lines"), ("--reason", "one\ntwo"),
             "--reason is 1 to 200 printable ASCII")):
        if "fresh" in h.base.name:
            rotated(h)
        elif "gone" in h.base.name:
            row8(h)
        before = left(h)
        rc, text = h.ship("restart", *args)
        out.append((f"restart deny F205: {name}: refused, state, files and record untouched, nothing sent",
                    rc == 1 and needle in text and left(h) == before and before[2] is None, text))

    # A state is what the shipper wrote: every refusal and record prints it.
    for name, value in (("a nonce that is none", {"gen": 1, "nonce": "9" * 31 + "\n", "offset": 0}),
                        ("a generation that is no number", {"gen": "1", "nonce": NONCE, "offset": 0})):
        h = shipped(f"state-{len(out)}")
        h.put(state, json.dumps(value).encode())
        before = left(h)
        rc, text = h.ship()
        out.append((f"ship deny F205: a state file with {name} is no shipper state, and restart is named",
                    rc == 1 and "state: not a shipper state; `capture-ship restart --reason ...`" in text
                    and left(h) == before, text))

    # T202: the exchange's deadline, beside the answered one above (S8).
    cs = load_tool()
    cs.SSH_TIMEOUT = 1
    for name, tail in (("says nothing", ""), ("closes its streams and stays", " > /dev/null 2>&1")):
        pid = base / f"silent-{len(out)}.pid"
        began = time.monotonic()
        try:
            got = repr(cs.exchange(["/bin/sh", "-c", f"echo $$ > {pid}; exec sleep 20{tail}"], b""))
        except subprocess.TimeoutExpired:
            got = "given up"
        took = time.monotonic() - began
        try:
            os.kill(int(pid.read_text()), 0)
            left_behind = True
        except ProcessLookupError:
            left_behind = False
        out.append((f"ship deny T202: a far end that {name} is given up at the deadline, and no child is left",
                    got == "given up" and took < 10 and not left_behind, f"{got} after {took:.1f}s, child left: {left_behind}"))
    return out


AS_ROOT = ("import os, runpy, sys\nos.geteuid = lambda: 0\nsys.argv = sys.argv[1:]\n"
           "runpy.run_path(sys.argv[0], run_name='__main__')\n")


def refusal_cases(base: pathlib.Path) -> list:
    """Review 1 T3: each refusal by its own text, exit 1, nothing sent and
    the state file as it was, on a host whose first run shipped (the allow
    side of every one of them)."""
    out = []

    def shipped(name: str) -> Host:
        h = Host(base, name)
        rotated(h)
        rc, text = h.ship()
        h.sent = len(h.segments()) if rc == 0 else -1
        return h

    def side1(h, data: bytes):
        h.log("console.side.1", data)

    def fifo(h):
        (h.root / LOG_DIR / "console.log").unlink()
        os.mkfifo(h.root / LOG_DIR / "console.log", 0o600)

    def unterminated(h):
        # A segment's worth of bytes with no newline (a hole: no disk).
        with open(h.root / LOG_DIR / "console.log", "ab") as f:
            f.truncate(f.tell() + (64 << 20))

    state = "var/lib/kozane/ship/state"
    faults = (
        ("a generation made again under another nonce", lambda h: side1(h, side_bytes(1, "9" * 32)),
         f"generation 1's nonce is now {'9' * 32}, the shipped bytes were under {NONCE}"),
        ("the shipped generation's sidecar gone, a later one there",
         lambda h: ((h.root / LOG_DIR / "console.side.1").unlink(), h.side(2)), "generation 1 (offset 74) has no sidecar any more"),
        ("a counter and no sidecar", lambda h: (h.root / LOG_DIR / "console.side.1").unlink(),
         "has a counter but no sidecar"),
        ("a sidecar naming another generation", lambda h: side1(h, side_bytes(2, NONCE)),
         "console.side.1 is no sidecar of generation 1"),
        ("a sidecar past 256 bytes", lambda h: side1(h, side_bytes(1, NONCE) + b"x" * 256),
         "console.side.1 is larger than 256 bytes"),
        ("a state file of another shape", lambda h: h.put(state, b'{"gen": 1}'), "state: not a shipper state"),
        ("a state file with a negative offset",
         lambda h: h.put(state, json.dumps({"gen": 1, "nonce": NONCE, "offset": -1}).encode()), "state: not a shipper state"),
        ("a state file that holds no object", lambda h: h.put(state, b"5"), "state: not a shipper state"),
        ("a console.log that is a FIFO", fifo, "console.log is not a regular file"),
        ("a sidecar that is a directory",
         lambda h: ((h.root / LOG_DIR / "console.side.1").unlink(), (h.root / LOG_DIR / "console.side.1").mkdir()),
         "console.side.1 is not a regular file"),
        ("a sidecar that is a symbolic link",
         lambda h: ((h.root / LOG_DIR / "console.side.1").rename(h.base / "side"),
                    (h.root / LOG_DIR / "console.side.1").symlink_to(h.base / "side")),
         "console.side.1: Too many levels of symbolic links"),
        ("no console.log and no console.log.1", lambda h: (h.root / LOG_DIR / "console.log").unlink(),
         "console.log.1 nor"),
        ("a current generation with a segment's worth of bytes and no newline", unterminated,
         "with no newline; the launcher's cut should have ended the line"),
    )
    for name, fault, needle in faults:
        h = shipped(f"refusal-{len(out)}")
        fault(h)
        before, files = (h.root / state).read_bytes(), sorted(os.listdir(h.root / LOG_DIR))
        rc, text = h.ship()
        out.append((f"ship deny T3: {name}: refused by name, nothing sent, the state file byte-identical",
                    h.sent == 2 and rc == 1 and needle in text and len(h.segments()) == h.sent
                    and (h.root / state).read_bytes() == before and sorted(os.listdir(h.root / LOG_DIR)) == files,
                    text))

    # The header bound has no input that reaches it (a gateway name is at
    # most 63 characters): held to the function itself.
    cs = load_tool()
    cs.capture_max = lambda: (4096, 16)
    fd = os.memfd_create("gen")
    os.write(fd, b"line\n")
    try:
        cs.segment_for({"gateway": "gw1"}, 1, NONCE, 0, fd, 5, True)
        got = "a segment"
    except cs.Refused as e:
        got = str(e)
    cs.capture_max = lambda: (4096, 512)
    seg = cs.segment_for({"gateway": "gw1"}, 1, NONCE, 0, fd, 5, True)
    os.close(fd)
    out.append(("ship deny T3: a segment header past SEGMENT_HEADER_MAX is refused; within it the segment is made",
                "longer than SEGMENT_HEADER_MAX" in got and seg is not None and seg.endswith(b"\nline\n"), got))

    # Another owner, by the log itself: release 2's layout (no counter, no
    # sidecar) is the one where console.log is the first file checked, and
    # the conf is given, since a foreign uid refuses ship.conf first.
    h = Host(base, "owner-log")
    h.log("console.log", b"x\n")
    cs = load_tool()
    sent = []
    cs.send = lambda conf, seam, segment: sent.append(segment) or True
    cs.load_conf = lambda seam: {"gateway": "gw1"}
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            cs.run(cs.H.Seam(str(h.root), os.getuid() + 1))
        got = "shipped"
    except cs.Refused as e:
        got = str(e)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cs.run(cs.H.Seam(str(h.root), os.getuid()))
    out.append(("ship deny T3: a console.log of another owner is refused by its own name; root's is sent",
                got.endswith(f"console.log is owned by uid {os.getuid()}, not root's") and rc == 0 and len(sent) == 1, got))

    # Who may run it.
    h = shipped("who")
    before = (h.root / state).read_bytes()
    r = subprocess.run([sys.executable, "-B", str(TOOL), "run"], capture_output=True, text=True)
    out.append(("ship deny T3: without the seam and not as root it is refused before anything is read",
                os.geteuid() != 0 and r.returncode == 1 and r.stderr == "capture-ship: run it as root\n", r.stdout + r.stderr))
    r = subprocess.run([sys.executable, "-B", "-c", AS_ROOT, str(TOOL), "run", "--root", str(h.seam_root),
                        "--trusted-uid", str(os.getuid())], capture_output=True, text=True,
                       env={**os.environ, "SHIP_INBOX": str(h.box)})
    out.append(("ship deny T3: as root the test seam is refused, nothing sent, the state file byte-identical",
                r.returncode == 1 and "--root and --trusted-uid are the test seam; refused as root" in r.stderr
                and len(h.segments()) == h.sent and (h.root / state).read_bytes() == before, r.stdout + r.stderr))
    return out


def load_tool():
    loader = importlib.machinery.SourceFileLoader("capture_ship", str(TOOL))
    cs = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(cs)
    return cs


PREFIX_STATE = b'{"gen": 0, "nonce": "' + b"0" * 32 + b'", "offset": 4}'


def prefix_host(base: pathlib.Path, name: str, prefix: str = GF.PREFIX) -> Host:
    """A rehearsal prefix whose console is `prefix line` past an
    acknowledged offset of 4, beside a production log at the same root that
    a prefixed run must never ship."""
    h = Host(base, name, prefix)
    h.log("console.gen", b"gen=0\n")
    h.side(0, "0" * 32)
    h.log("console.log", b"old\nprefix line\n")
    h.put("var/lib/kozane/ship/state", PREFIX_STATE)
    outside = h.seam_root / LOG_DIR
    outside.mkdir(parents=True)
    for rel, data in (("console.gen", b"gen=0\n"), ("console.side.0", b"gen=0\nnonce=" + b"0" * 32 + b"\n"),
                      ("console.log", b"production line\n")):
        (outside / rel).write_bytes(data)
        (outside / rel).chmod(0o600)
    return h


def prefix_cases(base: pathlib.Path) -> list:
    """M11 plan C8 leg 4: --prefix, past hostspec's prefix gate."""
    out = []
    state = "var/lib/kozane/ship/state"

    h = prefix_host(base, "prefix")
    rc, text = h.ship()
    argv = " ".join(json.loads((h.base / "ssh-argv.json").read_text())) if (h.base / "ssh-argv.json").exists() else ""
    out.append(("ship prefix allow: past the gate the prefix's log ships from the prefix's offset, its state moves, "
                "nothing outside the prefix is read or written",
                rc == 0 and [(f["offset"], body) for f, body in h.segments()] == [("4", b"prefix line\n")]
                and json.loads((h.root / state).read_text())["offset"] == 16
                and not (h.seam_root / state).exists(), text))
    out.append(("ship prefix allow: ssh takes the prefix's key and known_hosts",
                f"UserKnownHostsFile={h.root}/etc/kozane/ship/known_hosts" in argv
                and f"-i {h.root}/etc/kozane/ship/id" in argv, argv))
    rc, text = h.ship("status")
    out.append(("ship prefix allow: status reads the prefix's state",
                rc == 0 and json.loads(text)["offset"] == 16, text))

    for name, setup, needle in (
            ("an absent launcher", "absent", "is absent"),
            ("the real release build (SEAMS=0)", "release", "not SEAMS=1"),
            ("a group-writable directory above the prefix's ship.conf", "conf-dir", "has mode 0775"),
            ("a prefix no rehearsal makes", "other", "its last component must start with kozane-rehearsal")):
        h = prefix_host(base, f"prefix-{setup}", "/srv/other" if setup == "other" else GF.PREFIX)
        if setup == "absent":
            GF.place_launcher(h.seam_root, None)
        elif setup == "release":
            GF.place_launcher(h.seam_root, GF.release_launcher())
        elif setup == "conf-dir":
            (h.root / "etc/kozane").chmod(0o775)
        before = GF.snapshot(h.seam_root)
        results = [h.ship(), h.ship("status")]
        out.append((f"ship prefix deny: {name}: run and status refused, nothing sent, the state untouched",
                    all(rc == 1 and needle in text for rc, text in results) and h.segments() == []
                    and GF.snapshot(h.seam_root) == before, results[0][1] + results[1][1]))

    # S9b-1: the prefix reaches ssh's shell-run ProxyCommand, so hostspec's
    # gate refuses a shell character before anything under it is read.
    for prefix in ("/opt/kozane-rehearsal", "/opt/kozane-rehearsal-2"):
        h = prefix_host(base, f"prefix-chars-{prefix[-1]}", prefix)
        rc, text = h.ship()
        out.append((f"ship prefix allow: {prefix} passes the charset",
                    rc == 0 and [body for _, body in h.segments()] == [b"prefix line\n"], text))
    for name, prefix in (("a ;", "/opt/kozane-rehearsal;x"), ("a %", "/opt/kozane-rehearsal%x")):
        h = prefix_host(base, f"prefix-char-{name[-1]}", prefix)
        before = GF.snapshot(h.seam_root)
        rc, text = h.ship()
        out.append((f"ship prefix deny: {name} in the last component: refused before any read or ssh, naming it",
                    rc == 1 and f"{prefix!r} has a character outside [A-Za-z0-9._/-]" in text
                    and h.segments() == [] and not (h.base / "ssh-argv.json").exists()
                    and GF.snapshot(h.seam_root) == before, text))

    # The hook is main()'s to arm, from --root/--trusted-uid alone: a seam
    # rooted at a prefix (what --prefix makes as root, and rehearse-deploy's
    # feed) never renames a log.
    loader = importlib.machinery.SourceFileLoader("capture_ship", str(TOOL))
    cs = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(cs)
    h = prefix_host(base, "prefix-hook")
    sent = []
    cs.send = lambda conf, seam, segment: sent.append(segment) or True
    os.environ["CAPTURE_SHIP_TEST_RENAME"] = "1"
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cs.run(cs.H.Seam(str(h.root), os.getuid()))
    finally:
        os.environ.pop("CAPTURE_SHIP_TEST_RENAME", None)
    out.append(("ship prefix deny: the test hook is not armed by a seam rooted at a prefix",
                rc == 0 and len(sent) == 1 and not h.has("console.log.0") and not h.has("console.side.1"),
                repr(sorted(os.listdir(h.root / LOG_DIR)))))
    return out


def main() -> int:
    os.umask(0o022)
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="capture-ship-") as d:
        for case in (cases, prefix_cases, review_cases, refusal_cases, review2_cases):
            # A group that raises, or a fixture of it that exits, is a
            # failing case and not a crash: the groups before and after it
            # still report, each as it ends.
            try:
                results = case(pathlib.Path(d))
            except (Exception, SystemExit) as e:  # noqa: BLE001
                broken = True
                results = [(f"{case.__name__}: {type(e).__name__}: {e}", False, traceback.format_exc())]
            for name, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:3000]}"), flush=True)
            count += len(results)
    # No count for a run that lost cases: the manifest then misses its line.
    if not broken:
        print(f"CAPTURE-SHIP-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
