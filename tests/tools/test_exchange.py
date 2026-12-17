"""tools/exchange (M11 plan C7) under its test seam: a spool under --root
owned by the test's uid (--trusted-uid), each request run as the forced
command runs it, SSH_ORIGINAL_COMMAND set; and the client (tools/xfer.py)
through a stand-in ssh that runs `exchange serve` as the key line does.

Cases: the ACL matrix from the kinds table, both columns (each peer allowed
its written kinds and refused the rest, allowed get and list of its read
kinds and refused the rest, the spool unchanged after a refusal); each
kind's ID syntax; one request per connection; put of a stored ID equal (a
no-op) and differing (refused); pruning (the 17th arrival prunes the
oldest consumed ID, a pending ID survives past 16, a kind of only pending
IDs refuses, an older status pruned once a newer exists, each pending
rule); list's order and bound; debris of a killed put, and a put killed
inside its rename, removed and finished by the next request; root's store
(status only, the spool's owner only, a planted link in status/ not
followed); prune (a peer's refused, root's removes the ID); no exit 255.
The forced command through a real sshd is the rehearsal's (R).

Usage: python3 tests/tools/test_exchange.py
Prints "EXCHANGE-CASES <n>" and exits non-zero on any mismatch.
"""

import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import traceback

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import xfer  # noqa: E402

TOOL = ROOT / "tools/exchange"
UID = os.getuid()
SPOOL = "var/lib/kozane-exchange"
COMMIT, SHA = "ab" * 20, "cd" * 32
SAMPLE = {"pkg-public": COMMIT, "inputs": COMMIT, "fleet": SHA, "status": "1734400000", "release": SHA, "bundle": "3",
          "status-sig": "1734400000", "attestation": SHA}
# A kill inside the rename: the rename of a put's tree (`.tmp-` and 16 hex
# digits) into its kind kills the process, its arrival already recorded.
KILL_AT_RENAME = ("import os, runpy, signal, sys\nreal = os.rename\n"
                  "def rename(a, b, *k, **kw):\n"
                  "    if str(a).startswith('.tmp-') and len(str(a)) == 21:\n"
                  "        os.kill(os.getpid(), signal.SIGKILL)\n"
                  "    return real(a, b, *k, **kw)\n"
                  "os.rename = rename\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")
# The stand-in ssh for the client: runs the forced command as sshd would.
FAKE_SSH = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
conf = json.load(open(os.environ["FAKE_SSH"]))
with open(conf["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
env = {**os.environ, "SSH_ORIGINAL_COMMAND": sys.argv[-1]}
sys.exit(subprocess.run([sys.executable, "-B", conf["tool"], "serve", conf["peer"], "--root", conf["root"],
                         "--trusted-uid", str(os.getuid())], env=env).returncode)
'''


def load(path: pathlib.Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def tar_of(files: dict) -> bytes:
    """A tar stream of {name: bytes or None (a directory)}."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def release_tree(commit: str = COMMIT, extra: bytes = b"") -> bytes:
    return tar_of({"release": None, "release/manifest": f"commit={commit}\nrelease_seq=3\n".encode() + extra})


def snapshot(top: pathlib.Path) -> dict:
    return {str(p.relative_to(top)): (p.read_bytes() if p.is_file() and not p.is_symlink() else
                                      os.readlink(p) if p.is_symlink() else None)
            for p in sorted(top.rglob("*")) if p.name != ".lock"}


class World:
    def __init__(self, base: pathlib.Path, name: str):
        self.base = base / name
        self.root = self.base / "r"
        self.spool = self.root / SPOOL
        self.spool.mkdir(parents=True)
        self.spool.chmod(0o700)

    def seam(self) -> list:
        return ["--root", str(self.root), "--trusted-uid", str(UID)]

    def run(self, *args, stdin: bytes = b"", request: str = None, wrap: str = None, env: dict = None) -> tuple:
        e = {k: v for k, v in os.environ.items() if not k.startswith("SSH_")}
        if request is not None:
            e["SSH_ORIGINAL_COMMAND"] = request
        pre = ["-c", wrap] if wrap else []
        r = subprocess.run([sys.executable, "-B", *pre, str(TOOL), *map(str, args), *self.seam()], input=stdin,
                           capture_output=True, env={**e, **(env or {})}, timeout=300)
        return r.returncode, r.stdout, r.stderr.decode(errors="replace")

    def serve(self, peer: str, request: str, stdin: bytes = b"", **kw) -> tuple:
        return self.run("serve", peer, stdin=stdin, request=request, **kw)

    def put(self, peer: str, kind: str, ident: str, data: bytes, **kw) -> tuple:
        return self.serve(peer, f"put {kind} {ident}", data, **kw)

    def store(self, ident: str, data: bytes, kind: str = "status", **kw) -> tuple:
        return self.run("store", kind, ident, stdin=data, **kw)

    def ids(self, kind: str) -> list:
        d = self.spool / kind
        return sorted(p.name for p in d.iterdir() if not p.name.startswith(".")) if d.is_dir() else []


def writer(kind: str) -> str:
    return next(p for p, kinds in xfer.WRITES.items() if kind in kinds)


# ---------------------------------------------------------------- cases


def case_acl(base) -> list:
    out = []
    out.append(("acl: the peers and kinds are the plan's table",
                xfer.WRITES == {"gx10-node": ("pkg-public", "inputs", "fleet"), "z1mn": ("release", "bundle", "status-sig"),
                                "mrx33": ("attestation",)}
                and xfer.READS == {"gx10-node": ("release", "bundle", "status-sig", "attestation"),
                                   "z1mn": ("pkg-public", "fleet", "status"), "mrx33": ("inputs", "release")}
                and xfer.ROOT_WRITES == ("status",), json.dumps([xfer.WRITES, xfer.READS])))
    for peer in xfer.PEERS:
        w = World(base, f"acl-{peer}")
        w.serve(peer, "list release")
        for kind in xfer.KINDS:
            before = snapshot(w.root)
            rc, so, se = w.put(peer, kind, SAMPLE[kind], release_tree())
            if kind in xfer.WRITES[peer]:
                out.append((f"acl allow: {peer} puts {kind}", rc == 0 and so.startswith(b"stored ")
                            and w.ids(kind) == [SAMPLE[kind]], f"{rc} {so} {se}"))
            else:
                out.append((f"acl deny: {peer} puts {kind}, the spool unchanged",
                            rc == 1 and f"{peer} may not put {kind}" in se and snapshot(w.root) == before, f"{rc} {se}"))
        holder = World(base, f"acl-read-{peer}")
        for kind in xfer.KINDS:
            holder.store(SAMPLE[kind], release_tree()) if kind == "status" else \
                holder.put(writer(kind), kind, SAMPLE[kind], release_tree())
        for kind in xfer.KINDS:
            before = snapshot(holder.root)
            rc, so, se = holder.serve(peer, f"get {kind} {SAMPLE[kind]}")
            rc2, so2, se2 = holder.serve(peer, f"list {kind}")
            if kind in xfer.READS[peer]:
                with tarfile.open(fileobj=io.BytesIO(so)) as tar:
                    names = tar.getnames()
                out.append((f"acl allow: {peer} gets and lists {kind}",
                            rc == 0 and names == ["release", "release/manifest"] and rc2 == 0
                            and so2 == f"{SAMPLE[kind]}\n".encode(), f"{rc} {se} {rc2} {se2}"))
            else:
                out.append((f"acl deny: {peer} gets and lists {kind}, the spool unchanged",
                            rc == 1 and rc2 == 1 and f"{peer} may not get {kind}" in se
                            and f"{peer} may not list {kind}" in se2 and so == so2 == b""
                            and snapshot(holder.root) == before, f"{rc} {se} {rc2} {se2}"))
    w = World(base, "acl-unknown")
    rc, so, se = w.put("ul9c", "release", SHA, release_tree())
    out.append(("acl deny: a peer the table does not name", rc == 1 and "is no peer" in se and w.ids("release") == [], se))
    return out


def case_requests(base) -> list:
    out = []
    w = World(base, "requests")
    w.serve("z1mn", "list release")
    before = snapshot(w.root)
    for name, text in (("two requests in one connection", f"list release\nput release {SHA}"),
                       ("a request with a shell tail", "list release; touch /tmp/x"),
                       ("a peer's prune", f"prune release {SHA}"),
                       ("an ID off its kind's syntax", f"put release {COMMIT}")):
        rc, so, se = w.serve("z1mn", text, release_tree())
        out.append((f"serve deny: {name}, the spool unchanged", rc == 1 and snapshot(w.root) == before, se))
    rc, so, se = w.run("serve", "z1mn")
    out.append(("serve deny: no SSH_ORIGINAL_COMMAND (not an ssh request)",
                rc == 1 and "SSH_ORIGINAL_COMMAND is not set" in se, se))
    rc, so, se = w.put("z1mn", "release", SHA, release_tree() + b"\nlist release\n")
    out.append(("serve: one request per connection: what follows the put's stream is no request",
                rc == 0 and so.startswith(b"stored ") and so.count(b"\n") == 1, f"{so} {se}"))
    rc, so, se = w.run("serve", "z1mn", "--bogus", request="list release")
    out.append(("serve: a malformed command line exits 1, never 255", rc == 1, f"{rc} {se}"))
    rc, so, se = w.put("z1mn", "release", "ef" * 32, b"not a tar stream\n" * 64)
    out.append(("serve: a refused tar stream exits 1, never 255, nothing stored",
                rc == 1 and w.ids("release") == [SHA] and not any(p.name.startswith(".tmp-") for p in w.spool.iterdir()),
                f"{rc} {se}"))
    return out


def case_existing(base) -> list:
    out = []
    w = World(base, "existing")
    rc, so, se = w.put("z1mn", "release", SHA, release_tree())
    before = snapshot(w.root)
    rc, so2, se = w.put("z1mn", "release", SHA, release_tree())
    out.append(("put allow: a stored ID put again with an equal tree is a no-op",
                rc == 0 and so2.replace(b"exists", b"stored") == so and snapshot(w.root) == before, f"{so2} {se}"))
    rc, so, se = w.put("z1mn", "release", SHA, release_tree(extra=b"changed\n"))
    out.append(("put deny: a stored ID put again with another tree, the stored one kept",
                rc == 1 and "is stored with another tree" in se and snapshot(w.root) == before, se))
    return out


def arrival(w: World, kind: str, ident: str, data: bytes = None) -> tuple:
    return (w.store(ident, data or release_tree()) if kind == "status"
            else w.put(writer(kind), kind, ident, data or release_tree()))


def case_prune(base) -> list:
    out = []
    w = World(base, "prune-fleet")
    ids = [f"{i:064x}" for i in range(1, 18)]
    for ident in ids[:16]:
        arrival(w, "fleet", ident)
    out.append(("prune: 16 IDs are kept", w.ids("fleet") == sorted(ids[:16]), str(w.ids("fleet"))))
    rc, so, se = arrival(w, "fleet", ids[16])
    out.append(("prune: the 17th arrival prunes the oldest consumed ID",
                rc == 0 and w.ids("fleet") == sorted(ids[1:17])
                and not (w.spool / ".arrival/fleet" / ids[0]).exists(), f"{se} {w.ids('fleet')}"))

    w = World(base, "prune-pending")
    rels = [f"{i:064x}" for i in range(1, 18)]
    for ident in rels[:16]:
        arrival(w, "release", ident)
    for ident in rels[1:16]:
        arrival(w, "attestation", ident)
    rc, so, se = arrival(w, "release", rels[16])
    out.append(("prune: a pending ID survives past 16 (a release with no attestation), the oldest consumed goes",
                rc == 0 and rels[0] in w.ids("release") and rels[1] not in w.ids("release") and len(w.ids("release")) == 16,
                f"{se} {w.ids('release')}"))

    w = World(base, "prune-full")
    for ident in rels[:16]:
        arrival(w, "release", ident)
    before = snapshot(w.root)
    rc, so, se = arrival(w, "release", rels[16])
    out.append(("prune deny: a kind holding 16 pending IDs refuses the 17th, the spool unchanged",
                rc == 1 and "each still pending" in se and snapshot(w.root) == before, se))

    w = World(base, "prune-status")
    times = [str(1734400000 + i) for i in range(17)]
    for t in times[:16]:
        arrival(w, "status", t)
    rc, so, se = arrival(w, "status", times[16])
    out.append(("prune: an older status is pruned once a newer exists",
                rc == 0 and times[0] not in w.ids("status") and times[16] in w.ids("status"), f"{se} {w.ids('status')}"))

    sp = xfer.Spool(w.spool)
    with sp:
        out.append(("prune: the newest status is pending, an older one consumed",
                    sp.pending("status", times[16]) and not sp.pending("status", times[15]), ""))
    w = World(base, "pending-rules")
    other = "ef" * 20
    for kind, ident in (("pkg-public", COMMIT), ("pkg-public", other), ("inputs", COMMIT), ("inputs", other)):
        arrival(w, kind, ident)
    arrival(w, "release", SHA, release_tree(COMMIT))
    with xfer.Spool(w.spool) as sp:
        before = (sp.pending("pkg-public", COMMIT), sp.pending("pkg-public", other), sp.pending("inputs", COMMIT))
    arrival(w, "attestation", SHA)
    with xfer.Spool(w.spool) as sp:
        after = (sp.pending("inputs", COMMIT), sp.pending("inputs", other), sp.pending("release", SHA),
                 sp.pending("fleet", SHA), sp.pending("bundle", "3"))
    out.append(("prune: a pkg-public is consumed once a release's manifest names its commit, pending until then",
                before[:2] == (False, True), str(before)))
    out.append(("prune: an inputs is consumed once a release at its commit is attested, pending until then",
                before[2] is True and after[:2] == (False, True), f"{before} {after}"))
    out.append(("prune: a release is consumed once attested; fleet and bundle are never pending",
                after[2:] == (False, False, False), str(after)))
    return out


def case_list(base) -> list:
    out = []
    w = World(base, "list")
    ids = [f"{i:064x}" for i in (3, 1, 2)]
    for ident in ids:
        arrival(w, "release", ident)
    rc, so, se = w.serve("mrx33", "list release")
    out.append(("list: the IDs newest arrival first", rc == 0 and so.decode().split() == list(reversed(ids)), so))
    rc, so, se = w.serve("mrx33", "list inputs")
    out.append(("list: a kind never put lists nothing", rc == 0 and so == b"", se))
    ex = load(TOOL, "exchange_list")
    ex.xfer.LIST_MAX = 2
    with ex.xfer.Spool(w.spool) as sp:
        got = ex.xfer.listing(sp, "release")
    ex.xfer.LIST_MAX = 1000
    out.append(("list: the newest LIST_MAX only (1000)", got == list(reversed(ids))[:2] and xfer.LIST_MAX == 1000,
                str(got)))
    return out


def case_debris(base) -> list:
    out = []
    w = World(base, "debris")
    arrival(w, "release", SHA)
    (w.spool / ".tmp-0123456789abcdef").mkdir()
    (w.spool / ".tmp-0123456789abcdef/half").write_bytes(b"x")
    (w.spool / ".arrival/release" / ("ef" * 32)).write_text("9\n")
    rc, so, se = w.serve("mrx33", "list release")
    out.append(("debris: a killed put's temporary tree and stray arrival are removed by the next request",
                rc == 0 and not (w.spool / ".tmp-0123456789abcdef").exists()
                and os.listdir(w.spool / ".arrival/release") == [SHA], se))
    w = World(base, "kill-rename")
    arrival(w, "release", SHA)
    other = "ef" * 32
    rc, so, se = w.put("z1mn", "release", other, release_tree("ef" * 20), wrap=KILL_AT_RENAME)
    killed = rc == -9 and other not in w.ids("release") and any(p.name.startswith(".tmp-") for p in w.spool.iterdir())
    rc2, so2, se2 = w.put("z1mn", "release", other, release_tree("ef" * 20))
    out.append(("debris: a put killed inside its rename is finished by the next run, its debris removed",
                killed and rc2 == 0 and so2.startswith(b"stored ") and w.ids("release") == sorted([SHA, other])
                and not any(p.name.startswith(".tmp-") for p in w.spool.iterdir()), f"{rc} {se} {rc2} {se2}"))
    return out


def case_store(base) -> list:
    out = []
    w = World(base, "store")
    rc, so, se = w.store("1734400000", release_tree())
    out.append(("store allow: root's status, as the spool's owner", rc == 0 and w.ids("status") == ["1734400000"], se))
    rc, so, se = w.store(SHA, release_tree(), kind="release")
    out.append(("store deny: a kind root does not write", rc == 1 and "store writes status only" in se
                and w.ids("release") == [], se))
    rc, so, se = w.store("1734400001", release_tree(), env={"SSH_ORIGINAL_COMMAND": "list status"})
    out.append(("store deny: inside an ssh session", rc == 1 and "inside an ssh session" in se
                and w.ids("status") == ["1734400000"], se))
    ex = load(TOOL, "exchange_store")
    real = os.geteuid
    os.geteuid = lambda: UID + 1
    try:
        ex.cmd_store(ex.H.Seam(str(w.root), UID), "status", "1734400002")
        got = None
    except ex.xfer.Refused as e:
        got = str(e)
    finally:
        os.geteuid = real
    out.append(("store deny: another account than the spool's owner", got is not None and "runuser" in got
                and w.ids("status") == ["1734400000"], str(got)))

    outside = base / "outside"
    outside.mkdir()
    w = World(base, "store-link-kind")
    (w.spool / "status").symlink_to(outside)
    rc, so, se = w.store("1734400000", release_tree())
    out.append(("store deny: a planted link as status/ is not followed", rc == 1 and os.listdir(outside) == [], se))
    w = World(base, "store-link-id")
    (w.spool / "status").mkdir()
    (w.spool / "status/1734400000").symlink_to(outside)
    rc, so, se = w.store("1734400000", release_tree())
    out.append(("store deny: a planted link at status/<time> is not followed", rc == 1 and os.listdir(outside) == []
                and (w.spool / "status/1734400000").is_symlink(), se))
    return out


def case_prune_cmd(base) -> list:
    out = []
    w = World(base, "prune-cmd")
    arrival(w, "release", SHA)
    rc, so, se = w.serve("z1mn", f"prune release {SHA}")
    out.append(("prune deny: a peer's prune request", rc == 1 and w.ids("release") == [SHA], se))
    rc, so, se = w.run("prune", "release", SHA)
    out.append(("prune allow: root's prune removes the ID and its arrival",
                rc == 0 and w.ids("release") == [] and not (w.spool / ".arrival/release" / SHA).exists(), se))
    rc, so, se = w.run("prune", "release", SHA)
    out.append(("prune deny: an ID not stored", rc == 1 and "no release/" in se, se))
    r = subprocess.run([sys.executable, "-B", str(TOOL), "prune", "release", SHA], capture_output=True, text=True,
                       timeout=60)
    out.append(("prune deny: not root (no seam), before the spool is touched",
                (r.returncode == 1 and "run it as root" in r.stderr) or os.geteuid() == 0, r.stderr))
    return out


def case_client(base) -> list:
    """The client through a stand-in ssh that runs the real forced command."""
    out = []
    w = World(base, "client")
    ssh = w.base / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    conf, log = w.base / "ssh.json", w.base / "ssh.log"

    def client(peer: str):
        conf.write_text(json.dumps({"log": str(log), "tool": str(TOOL), "peer": peer, "root": str(w.root)}))
        return xfer.client("192.0.2.1", "kozane-xchg", w.base / "known_hosts", w.base / "id", ssh=str(ssh), wait=0)
    os.environ["FAKE_SSH"] = str(conf)
    src = w.base / "src"
    xfer.unpack(io.BytesIO(release_tree()), src)
    said = client("z1mn").put("release", SHA, src)
    got = w.base / "got"
    client("mrx33").get("release", SHA, got)
    out.append(("client: a put and a get through the forced command round-trip the tree",
                said.startswith("stored ") and xfer.tree_digest(got) == xfer.tree_digest(src)
                and client("mrx33").list("release") == [SHA], said))
    calls = len(log.read_text().splitlines())
    try:
        client("mrx33").put("release", "ef" * 32, src)
        refused = None
    except xfer.Refused as e:
        refused = str(e)
    out.append(("client: the exchange's refusal (exit 1) is final, not retried, and names itself",
                refused is not None and "mrx33 may not put release" in refused
                and len(log.read_text().splitlines()) == calls + 1, str(refused)))
    return out


def main() -> int:
    os.umask(0o022)
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="exchange-") as tmp:
        for case in (case_acl, case_requests, case_existing, case_prune, case_list, case_debris, case_store,
                     case_prune_cmd, case_client):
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
        print(f"EXCHANGE-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
