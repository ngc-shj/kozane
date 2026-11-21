"""tools/capture-ship (M11 plan D4, C1) under its test seam: a host tree
under --root owned by the test's uid (--trusted-uid), and an `ssh` on PATH
that stands in for the inbox's forced command: it stores each segment it
reads and answers `stored <sha256>` (or fails, as told).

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
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gate_fixture as GF  # noqa: E402

TOOL = ROOT / "tools/capture-ship"
LOG_DIR = "var/log/kozane"
NONCE = "ab" * 16

# The inbox: one segment per call on stdin, kept as <n>.seg; fail-next makes
# the next call fail after reading (an unacknowledged send), ack-other-next
# answers with another segment's sha256 and keeps nothing.
FAKE_SSH = r'''#!/usr/bin/env python3
import hashlib, json, os, pathlib, sys
box = pathlib.Path(os.environ["SHIP_INBOX"])
(box.parent / "ssh-argv.json").write_text(json.dumps(sys.argv[1:]))
data = sys.stdin.buffer.read()
fail = box.parent / "fail-next"
if fail.exists():
    fail.unlink()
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


class Host:
    """`prefix`: the shipper's files under a rehearsal prefix of the seam's
    root instead (--prefix), its seams launcher in place; `root` is then
    the prefix's top."""

    def __init__(self, base: pathlib.Path, name: str, prefix: str = ""):
        self.base = base / name
        self.seam_root = self.base / "root"
        self.prefix = prefix
        self.root = self.seam_root / prefix.lstrip("/")
        self.bin, self.box = self.base / "bin", self.base / "inbox"
        for d in (self.root / LOG_DIR, self.root / "etc/kozane/ship", self.root / "var/lib/kozane/ship", self.bin,
                  self.box):
            d.mkdir(parents=True)
        if prefix:
            GF.place_launcher(self.seam_root, GF.launcher(), prefix)
        for d in [self.seam_root, *self.seam_root.rglob("*")]:
            d.chmod(0o755)
        (self.bin / "ssh").write_text(FAKE_SSH)
        (self.bin / "ssh").chmod(0o755)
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
        self.log(f"console.side.{g}", f"gen={g}\nnonce={nonce}\n".encode())

    def has(self, name: str) -> bool:
        return os.path.lexists(self.root / LOG_DIR / name)

    def ship(self, command: str = "run", **env) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(TOOL), command, *(["--prefix", self.prefix] if self.prefix else []),
                            "--root", str(self.seam_root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True,
                           env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "SHIP_INBOX": str(self.box),
                                **env})
        return r.returncode, r.stdout + r.stderr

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
    h.log("console.log", f"kozane-vm: generation gen=1 nonce={NONCE}\nline a\npartial".encode())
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
                               env={**os.environ, "PATH": f"{h.bin}:{os.environ['PATH']}", "SHIP_INBOX": str(h.box)})
            rc, text = r.returncode, r.stdout + r.stderr
        out.append((f"ship deny: {name} is refused, nothing sent", rc == 1 and needle in text and h.segments() == [], text))
    h = Host(base, "allow-shape")
    h.log("console.gen", b"gen=0\n")
    h.side(0, "0" * 32)
    h.log("console.log", b"x\n")
    rc, text = h.ship()
    out.append(("ship allow: a root-owned 0600 regular log is sent", rc == 0 and h.received(0) == b"x\n", text))

    argv = json.loads((h.base / "ssh-argv.json").read_text())
    joined = " ".join(argv)
    out.append(("ship: ssh pins both hops against the root-owned known_hosts, one identity, no agent",
                "StrictHostKeyChecking=yes" in argv and "HostKeyAlias=ul9c" in argv
                and "HostKeyAlias=ul9c-island" in joined and "IdentityAgent=none" in argv
                and argv.count("-i") == 1 and "StrictHostKeyChecking=no" not in joined
                and "UserKnownHostsFile=/dev/null" not in joined, joined))
    return out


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
    with tempfile.TemporaryDirectory(prefix="capture-ship-") as d:
        results = cases(pathlib.Path(d)) + prefix_cases(pathlib.Path(d))
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:3000]}"))
    print(f"CAPTURE-SHIP-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
