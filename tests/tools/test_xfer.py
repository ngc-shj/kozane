"""tools/xfer.py (M11 plan C7a), the exchange's one validator: request's
fullmatch and each kind's ID syntax; unpack's tar rules, each with a valid
tree as its allow case and nothing left behind by a refusal; each bound at
the limit (allowed) and one past (refused); the modes and the setgid
parent's group; pack's own refusals and its round trip; and the client's
ssh against a stand-in (`ssh`, SYNTHETIC) that prints OpenSSH's own words:
its argv's pins, C1's retry shape (a dropped connection retried and one
`retried` line, a remote refusal, a host-key failure and a refused key not
retried), the whole-call timeout, and the get side refusing each tar rule
from a malicious server. The real ssh and sshd are the rehearsal's (R).

Usage: python3 tests/tools/test_xfer.py
Prints "XFER-CASES <n>" and exits non-zero on any mismatch.
"""

import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tarfile
import tempfile
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import xfer  # noqa: E402

UID, GID = os.getuid(), os.getgid()
OTHER_GID = next((g for g in os.getgroups() if g != GID), None)
COMMIT, SHA = "ab" * 20, "cd" * 32
SMALL = xfer.Bounds(8, 64, 3)

# The stand-in ssh: logs its argv; each call takes the next step of its
# script: `drop` (part of `serve`, then OpenSSH's words for a dropped
# connection, exit 255), `hostkey`, `denied`, `refuse` (the forced
# command's exit 1), `hang`, or `serve` (the step's stdout, exit 0).
FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, sys, time
conf_path = os.environ["FAKE_SSH"]
conf = json.load(open(conf_path))
with open(conf["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
n = sum(1 for _ in open(conf["log"])) - 1
step = conf["steps"][min(n, len(conf["steps"]) - 1)]
sys.stdin.buffer.read()
out = bytes.fromhex(conf.get("out", ""))
if step == "drop":
    sys.stdout.buffer.write(out[:len(out) // 2])
    sys.stdout.flush()
    sys.stderr.write("client_loop: send disconnect: Broken pipe\n")
    sys.exit(255)
if step == "hostkey":
    sys.stderr.write("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
                     "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                     "Host key verification failed.\n")
    sys.exit(255)
if step == "denied":
    sys.stderr.write("kozane-xchg@192.0.2.1: Permission denied (publickey).\n")
    sys.exit(255)
if step == "refuse":
    sys.stderr.write("exchange: z1mn may not put pkg-public\n")
    sys.exit(1)
if step == "hang":
    time.sleep(60)
sys.stdout.buffer.write(out)
'''


def tar_bytes(members: list) -> bytes:
    """A tar stream of (TarInfo fields, data) pairs, written as given."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for fields, data in members:
            info = tarfile.TarInfo(fields["name"])
            for k, v in fields.items():
                if k != "name":
                    setattr(info, k, v)
            if data is not None:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    return buf.getvalue()


def d(name: str) -> tuple:
    return {"name": name, "type": tarfile.DIRTYPE, "mode": 0o755}, None


def f(name: str, data: bytes = b"SYNTHETIC\n") -> tuple:
    return {"name": name, "type": tarfile.REGTYPE, "mode": 0o644}, data


VALID = [d("release"), f("release/manifest", f"commit={COMMIT}\n".encode()), f("release/u-boot.bin", b"x" * 100),
         f("handoff")]


def unpack(base: pathlib.Path, name: str, data: bytes, bounds=xfer.BOUNDS) -> tuple:
    """(refusal or None, dest) of unpacking `data` into base/name."""
    dest = base / name
    try:
        xfer.unpack(io.BytesIO(data), dest, bounds)
        return None, dest
    except xfer.Refused as e:
        return str(e), dest


def tree(p: pathlib.Path) -> dict:
    return {str(q.relative_to(p)): (q.read_bytes() if q.is_file() else None) for q in sorted(p.rglob("*"))}


# ---------------------------------------------------------------- cases


def case_request(base) -> list:
    out = []
    for text, want in (("list release", ("list", "release", None)), (f"get pkg-public {COMMIT}", ("get", "pkg-public", COMMIT)),
                       (f"put release {SHA}", ("put", "release", SHA))):
        try:
            got = xfer.request(text)
        except xfer.Refused as e:
            got = str(e)
        out.append((f"request allow: {text.split()[0]}", got == want, f"{text}: {got}"))
    for name, text in (("an unknown verb", f"del release {SHA}"), ("an unknown kind", f"get keys {SHA}"),
                       ("list with an ID", f"list release {SHA}"), ("get without an ID", "get release"),
                       ("two requests in one connection", f"list release\nget release {SHA}"),
                       ("a request and a shell tail", f"get release {SHA}; rm -rf /"),
                       ("a space doubled", f"get  release {SHA}"), ("a trailing newline", "list release\n"),
                       ("a peer's prune", f"prune release {SHA}"), ("an over-long request", "list " + "r" * 300)):
        try:
            xfer.request(text)
            ok = False
        except xfer.Refused:
            ok = True
        out.append((f"request deny: {name}", ok, text[:80]))
    # Each bad ID is lowercase hex, as the request's own pattern takes: the
    # kind's syntax alone refuses it.
    ids = {"pkg-public": (COMMIT, SHA), "inputs": (COMMIT, "ab" * 21), "fleet": (SHA, COMMIT), "status": ("1734400000", "01"),
           "release": (SHA, COMMIT), "bundle": ("3", "03"), "status-sig": ("0", "1" * 20), "attestation": (SHA, SHA[:-1])}
    out.append(("request: every kind has an ID syntax and a case here", set(ids) == set(xfer.KINDS) == set(xfer.IDS), ""))
    for kind, (good, bad) in ids.items():
        for verdict, ident in (("allow", good), ("deny", bad)):
            try:
                xfer.request(f"get {kind} {ident}")
                ok = verdict == "allow"
            except xfer.Refused:
                ok = verdict == "deny"
            out.append((f"request {verdict}: a {kind} ID {'of' if verdict == 'allow' else 'off'} its kind's syntax",
                        ok, ident))
    return out


def case_unpack(base) -> list:
    out = []
    why, dest = unpack(base, "valid", tar_bytes(VALID))
    out.append(("unpack allow: a valid tree is extracted whole",
                why is None and tree(dest) == {"handoff": b"SYNTHETIC\n", "release": None,
                                               "release/manifest": f"commit={COMMIT}\n".encode(),
                                               "release/u-boot.bin": b"x" * 100}, str(why)))
    modes = {str(p.relative_to(dest)): stat.S_IMODE(p.lstat().st_mode) for p in [dest, *dest.rglob("*")]} if why is None else {}
    out.append(("unpack: directories 2770 and files 0640",
                modes == {".": 0o2770, "release": 0o2770, "release/manifest": 0o640, "release/u-boot.bin": 0o640,
                          "handoff": 0o640}, str(modes)))
    if OTHER_GID is not None:
        parent = base / "setgid"
        parent.mkdir()
        os.chown(parent, -1, OTHER_GID)
        parent.chmod(0o2770)
        why, dest = unpack(parent, "in", tar_bytes(VALID))
        gids = {p.lstat().st_gid for p in [dest, *dest.rglob("*")]} if why is None else set()
        out.append(("unpack: everything takes the destination's group from its setgid parent (ul9c's kozane-mon)",
                    gids == {OTHER_GID}, f"{why} {gids}"))
    (base / "exists").mkdir()
    why, _ = unpack(base, "exists", tar_bytes(VALID))
    out.append(("unpack deny: an existing destination", why is not None and "exists" in why
                and os.listdir(base / "exists") == [], str(why)))

    def link(name, target, kind=tarfile.SYMTYPE):
        return {"name": name, "type": kind, "linkname": target}, None
    # (name, members, the refusal's own words when another check would
    # refuse the same tree too).
    rules = [
        ("a symbolic link", [d("a"), link("a/l", "/etc")]),
        ("a hard link", [f("a"), link("b", "a", tarfile.LNKTYPE)]),
        ("a character device", [({"name": "dev", "type": tarfile.CHRTYPE, "devmajor": 1, "devminor": 3}, None)]),
        ("a block device", [({"name": "dev", "type": tarfile.BLKTYPE, "devmajor": 7, "devminor": 0}, None)]),
        ("a FIFO", [({"name": "fifo", "type": tarfile.FIFOTYPE}, None)]),
        ("a contiguous file (another regular type)", [({"name": "c", "type": tarfile.CONTTYPE}, b"x")]),
        ("an absolute name", [f("/etc/passwd")], "each name component"),
        ("a .. component", [d("a"), f("a/../../x")], "each name component"),
        ("a . component", [d("a"), f("a/./x")], "each name component"),
        ("an empty component", [d("a"), f("a//x")], "each name component"),
        ("a dot-led name", [f(".profile")], "each name component"),
        ("a name of another charset", [f("a b")], "each name component"),
        ("a member named twice", [f("a"), f("a", b"other\n")], "named twice"),
        ("a file under no directory member", [f("a/b")], "is not under a directory member before it"),
        ("a file under a file member", [f("a"), f("a/b")], "is not under a directory member before it"),
    ]
    for name, members, *said in rules:
        why, dest = unpack(base, f"rule-{len(out)}", tar_bytes(members))
        out.append((f"unpack deny: {name}, nothing left behind", why is not None and not os.path.lexists(dest)
                    and all(s in why for s in said), str(why)))
    why, dest = unpack(base, "garbage", b"not a tar stream at all\n" * 40)
    out.append(("unpack deny: a stream that is no tar", why is not None and not os.path.lexists(dest), str(why)))
    cut = tar_bytes([f("a", b"z" * 4000)])[:2048]
    why, dest = unpack(base, "cut", cut)
    out.append(("unpack deny: a member cut short", why is not None and not os.path.lexists(dest), str(why)))

    # A PAX 1.0 sparse member is type 0, its map ahead of the data (R49);
    # the same 8 bytes stored dense are a plain member.
    sparse = ({"name": "s", "type": tarfile.REGTYPE, "pax_headers": {
        "GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.name": "s", "GNU.sparse.realsize": "8"}},
        b"1\n0\n8\n".ljust(512, b"\0") + b"SPARSE!\n")
    why, dest = unpack(base, "sparse", tar_bytes([sparse]))
    out.append(("unpack deny: a PAX sparse member, nothing left behind",
                why is not None and "is sparse" in why and not os.path.lexists(dest), str(why)))
    why, dest = unpack(base, "dense", tar_bytes([f("s", b"SPARSE!\n")]))
    out.append(("unpack allow: the same file stored dense", why is None and tree(dest) == {"s": b"SPARSE!\n"}, str(why)))

    out.append(("bounds: the plan's 4096 members, 256 MiB and depth 8",
                xfer.BOUNDS == xfer.Bounds(4096, 256 << 20, 8), str(xfer.BOUNDS)))
    deep = [d("/".join("d" * (i + 1) for i in range(n))) for n in range(1, 3)]
    for verdict, members in (("allow", [*deep, f("d/dd/x")]), ("deny", [*deep, d("d/dd/ddd"), f("d/dd/ddd/x")])):
        why, dest = unpack(base, f"depth-{verdict}", tar_bytes(members), SMALL)
        out.append((f"unpack {verdict}: depth {'at the limit' if verdict == 'allow' else 'one past it'}",
                    (why is None) == (verdict == "allow") and os.path.lexists(dest) == (verdict == "allow"), str(why)))
    for verdict, n in (("allow", 8), ("deny", 9)):
        why, dest = unpack(base, f"members-{verdict}", tar_bytes([f(f"m{i}", b"") for i in range(n)]), SMALL)
        out.append((f"unpack {verdict}: members {'at the limit' if verdict == 'allow' else 'one past it'}",
                    (why is None) == (verdict == "allow") and os.path.lexists(dest) == (verdict == "allow"), str(why)))
    for verdict, n in (("allow", 64), ("deny", 65)):
        why, dest = unpack(base, f"bytes-{verdict}", tar_bytes([f("a", b"a" * 32), f("b", b"b" * (n - 32))]), SMALL)
        out.append((f"unpack {verdict}: bytes {'at the limit' if verdict == 'allow' else 'one past it'}",
                    (why is None) == (verdict == "allow") and os.path.lexists(dest) == (verdict == "allow"), str(why)))
    # A stream longer than its bounds allow: a PAX header holding more than
    # any member's header could.
    long = tar_bytes([({"name": "a", "type": tarfile.REGTYPE, "pax_headers": {"comment": "c" * 60000}}, b"")])
    why, dest = unpack(base, "long", long, SMALL)
    out.append(("unpack deny: a stream longer than its bounds allow is read no further",
                why is not None and "longer than its bounds" in why and not os.path.lexists(dest), str(why)))
    return out


def case_pack(base) -> list:
    out = []
    why, src = unpack(base, "src", tar_bytes(VALID))
    stream = xfer.pack(src)
    data = stream.read()
    names = []
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar:
            names.append((m.name, m.uid, m.gid, m.uname, m.gname, m.mtime))
    out.append(("pack: members in order, carrying no owner or time of the source's",
                [n[0] for n in names] == ["handoff", "release", "release/manifest", "release/u-boot.bin"]
                and all(n[1:] == (0, 0, "", "", 0) for n in names), str(names)))
    why2, back = unpack(base, "back", data)
    out.append(("pack allow: what pack makes unpacks to an equal tree, with an equal digest",
                why is None and why2 is None and tree(back) == tree(src) and xfer.tree_digest(back) == xfer.tree_digest(src),
                str(why2)))
    for name, plant in (("a symbolic link", lambda p: (p / "l").symlink_to("/etc/passwd")),
                        ("a FIFO", lambda p: os.mkfifo(p / "fifo")),
                        ("a dot-led name", lambda p: (p / ".hidden").write_text("x"))):
        p = base / f"pack-{len(out)}"
        p.mkdir()
        (p / "a").write_text("x")
        plant(p)
        try:
            xfer.pack(p)
            got = None
        except xfer.Refused as e:
            got = str(e)
        out.append((f"pack deny: {name} in the source tree", got is not None, str(got)))
    p = base / "pack-top-link"
    p.symlink_to(src)
    try:
        xfer.pack(p)
        got = None
    except xfer.Refused as e:
        got = str(e)
    out.append(("pack deny: a source that is a link is not followed", got is not None, str(got)))
    return out


class Fake:
    def __init__(self, base: pathlib.Path, name: str, steps: list, out: bytes = b""):
        self.dir = base / name
        self.dir.mkdir()
        self.ssh, self.conf, self.log = self.dir / "ssh", self.dir / "ssh.json", self.dir / "ssh.log"
        self.ssh.write_text(FAKE_SSH)
        self.ssh.chmod(0o755)
        self.conf.write_text(json.dumps({"log": str(self.log), "steps": steps, "out": out.hex()}))
        self.known = self.dir / "known_hosts"
        self.known.write_text("SYNTHETIC\n")

    def client(self, timeout: float = 30) -> xfer.Client:
        return xfer.client("192.0.2.1", "kozane-xchg", self.known, self.dir / "id", ssh=str(self.ssh), wait=0,
                           timeout=timeout)

    def calls(self) -> list:
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def run(self, fn) -> tuple:
        """(result or refusal, stderr) of fn(client), in a child so its
        stderr is its own."""
        code = ("import json, os, sys; sys.path.insert(0, sys.argv[1]); import xfer, pathlib\n"
                "c = xfer.client('192.0.2.1', 'kozane-xchg', sys.argv[2], sys.argv[3], ssh=sys.argv[4], wait=0, "
                "timeout=float(sys.argv[6]))\n"
                "try:\n    r = eval(sys.argv[5])\n    print(json.dumps(['ok', r if not isinstance(r, bytes) else r.hex()]))\n"
                "except xfer.Refused as e:\n    print(json.dumps(['refused', str(e)]))\n")
        r = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT / "tools"), str(self.known), str(self.dir / "id"),
                            str(self.ssh), fn, "30"], capture_output=True, text=True,
                           env={**os.environ, "FAKE_SSH": str(self.conf)}, timeout=120)
        try:
            return tuple(json.loads(r.stdout)), r.stderr
        except ValueError:
            return ("crashed", r.stdout + r.stderr), r.stderr


def case_client(base) -> list:
    out = []
    fk = Fake(base, "argv", ["serve"], b"")
    argv = fk.client().argv("list release")
    opts = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
    out.append(("client: ssh pins the host key (StrictHostKeyChecking=yes, the pinned UserKnownHostsFile) in batch mode",
                "StrictHostKeyChecking=yes" in opts and f"UserKnownHostsFile={fk.known}" in opts
                and "BatchMode=yes" in opts and "GlobalKnownHostsFile=/dev/null" in opts
                and argv[1:3] == ["-F", "/dev/null"], str(argv)))
    out.append(("client: ConnectTimeout=20 and ServerAliveInterval=15, the request after --",
                "ConnectTimeout=20" in opts and "ServerAliveInterval=15" in opts
                and argv[-3:] == ["--", "192.0.2.1", "list release"], str(argv)))

    fk = Fake(base, "drop-once", ["drop", "serve"], f"{SHA}\n".encode())
    got, err = fk.run(f"c.list('release')")
    out.append(("client allow: a dropped connection is retried and the answer taken",
                got == ("ok", [SHA]) and len(fk.calls()) == 2, f"{got} {err}"))
    out.append(("client: a retry that succeeds says so on exactly one line",
                err.count("retried") == 1 and "xfer: retried 192.0.2.1 list release after 1" in err, err))
    fk = Fake(base, "first-try", ["serve"], f"{SHA}\n".encode())
    got, err = fk.run(f"c.list('release')")
    out.append(("client: a first-try success says nothing of retries", got == ("ok", [SHA]) and "retried" not in err, err))
    fk = Fake(base, "drop-always", ["drop"])
    got, err = fk.run(f"c.list('release')")
    out.append(("client deny: dropping every connection: three calls, then refused with the cause",
                got[0] == "refused" and "Broken pipe" in got[1] and f"try {xfer.TRIES} of {xfer.TRIES}" in got[1]
                and len(fk.calls()) == xfer.TRIES == 3, f"{got} {len(fk.calls())}"))
    for name, step, needle in (("a remote refusal (exit 1)", "refuse", "may not put"),
                               ("a host-key verification failure", "hostkey", "Host key verification failed."),
                               ("a refused key (Permission denied)", "denied", "Permission denied")):
        fk = Fake(base, f"final-{step}", [step, "serve"], f"{SHA}\n".encode())
        got, err = fk.run(f"c.list('release')")
        out.append((f"client deny: {name} is final, not retried",
                    got[0] == "refused" and needle in got[1] and len(fk.calls()) == 1, f"{got} {len(fk.calls())}"))
    fk = Fake(base, "hang", ["hang"])
    os.environ["FAKE_SSH"] = str(fk.conf)
    try:
        fk.client(timeout=0.5).list("release")
        got = None
    except xfer.Refused as e:
        got = str(e)
    out.append(("client deny: the whole call is bounded", got is not None and "no answer within 0.5 s" in got, str(got)))

    # get: a malicious server's stream refused by the client, nothing left.
    good = tar_bytes(VALID)
    fk = Fake(base, "get-good", ["drop", "serve"], good)
    dest = base / "got-good"
    got, err = fk.run(f"c.get('release', '{SHA}', '{dest}')")
    out.append(("client get allow: a drop mid-stream, then the whole tree, its partial removed",
                got[0] == "ok" and tree(dest) == {"handoff": b"SYNTHETIC\n", "release": None,
                                                   "release/manifest": f"commit={COMMIT}\n".encode(),
                                                   "release/u-boot.bin": b"x" * 100} and len(fk.calls()) == 2,
                f"{got} {err}"))
    for name, members in (("a symbolic link", [d("a"), ({"name": "a/l", "type": tarfile.SYMTYPE, "linkname": "/etc"}, None)]),
                          ("a hard link", [f("a"), ({"name": "b", "type": tarfile.LNKTYPE, "linkname": "a"}, None)]),
                          ("a device", [({"name": "dev", "type": tarfile.CHRTYPE, "devmajor": 1, "devminor": 3}, None)]),
                          ("a FIFO", [({"name": "fifo", "type": tarfile.FIFOTYPE}, None)]),
                          ("an absolute name", [f("/tmp/x")]),
                          ("a .. name", [f("../x")]),
                          ("a member past the depth", [d("a")] + [d("a/" + "/".join("b" * (i + 1) for i in range(n)))
                                                                   for n in range(1, 8)] + [f("a/b/bb/bbb/bbbb/bbbbb/bbbbbb/bbbbbbb/x")]),
                          ("a member named twice", [f("a"), f("a")])):
        fk = Fake(base, f"get-{len(out)}", ["serve"], tar_bytes(members))
        dest = base / f"got-{len(out)}"
        got, err = fk.run(f"c.get('release', '{SHA}', '{dest}')")
        out.append((f"client get deny: a server's {name} is refused, not retried, nothing left",
                    got[0] == "refused" and not os.path.lexists(dest) and len(fk.calls()) == 1, f"{got} {err}"))
    fk = Fake(base, "get-exists", ["serve"], good)
    (base / "got-exists").mkdir()
    got, err = fk.run(f"c.get('release', '{SHA}', '{base / 'got-exists'}')")
    out.append(("client get deny: an existing destination, no call made", got[0] == "refused" and fk.calls() == [],
                str(got)))
    fk = Fake(base, "list-bad", ["serve"], b"../../etc\n")
    got, err = fk.run("c.list('release')")
    out.append(("client list deny: an ID off its kind's syntax", got[0] == "refused", str(got)))
    return out


def main() -> int:
    os.umask(0o022)
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="xfer-") as tmp:
        for case in (case_request, case_unpack, case_pack, case_client):
            base = pathlib.Path(tmp) / case.__name__
            base.mkdir()
            try:
                results = case(base)
            except (Exception, SystemExit) as e:  # noqa: BLE001
                broken = True
                results = [(f"{case.__name__}: {type(e).__name__}: {e}", False, traceback.format_exc())]
            for name, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"), flush=True)
            count += len(results)
    if not broken:
        print(f"XFER-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
