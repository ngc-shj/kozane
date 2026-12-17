"""tools/rebuild-ops (ops automation plan C12) in-process, against the real
exchange: its client's ssh is a stand-in that runs tools/exchange serve as
peer mrx33 over a spool under a fixture root. The rebuilder's tools are a
stand-in (FakeTools) that states their contract: `rebuild` writes
--work/attestation (naming the sha256 of --release's manifest) and
attestation.sig (or fails); `rebuild verify` exits 0 for a match, 3 for an
authentic non-match, 1 for a refusal, and 0 or 3 only with --authentic and
a --manifest the attestation names (tools/rebuild's own contract; its
NotCounted exit is pinned equal to NOT_COUNTED); `sigsum-submit --rebuild`
logs one leaf and writes --out (or fails). The hand-off check is keyhost's real handed_on over a fixture
rebuilder KEYDIR.

Cases: a release with inputs is rebuilt, verified, logged and put as
attestation/<id>; a release without inputs waits; a second run changes
nothing; a rerun after a failed submit submits and puts without
rebuilding, and after a failed put puts alone; a rebuild failing once is retried, twice records failed/<id>,
which is not retried while a new release is; a verify refusal records
failed/<id>; an authentic mismatch or ct=fail is submitted and put, and
only then failed/<id> (a failed put leaves none); a release whose manifest
is not its ID; a key in the put directory; the checkout and image of the
verified tag at the manifest's commit (the newest of two at one commit),
the newest tag's when that tag has no image (or one that is a directory
or a link) or no checkout or no tag is at that commit, a malformed
verified-tags a wait; the real run_tool over
checkout stand-ins (a killed or absent tool is retried, an exit 1 is
failed/<id>, a mismatch or ct=fail exit 3 is put, -I keeps PYTHONPATH out);
main (preflight first, the lock).

Usage: python3 -B tests/tools/test_rebuild_ops.py
Prints "REBUILD-OPS-CASES <n>" and exits non-zero on any mismatch.
"""

import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import oplock  # noqa: E402
import xfer  # noqa: E402


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


M = load("rebuild-ops")
VT = M.verify_tag
TAG, OID, COMMIT, SEQ = "v0.4.0-rc.3", "a" * 40, "c" * 40, 3
IMAGE = "sha256:" + "ab" * 32
OLD, OLD_OID, OLD_COMMIT, OLD_IMAGE = "v0.3.0", "b" * 40, "e" * 40, "sha256:" + "cd" * 32

SSH = r'''#!/usr/bin/env python3
import os, pathlib, sys
a = sys.argv[1:]
peer = pathlib.Path(a[a.index("-i") + 1]).name
os.execve(sys.executable, [sys.executable, "-B", "{exchange}", "serve", peer, "--root", "{root}", "--trusted-uid", "0"],
          {{**os.environ, "SSH_ORIGINAL_COMMAND": a[-1]}})
'''


def tree(files: dict, d: pathlib.Path) -> pathlib.Path:
    for name, data in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return d


class FakeTools:
    """rebuild, rebuild verify and sigsum-submit --rebuild's contract."""

    def __init__(self, w):
        self.w, self.log, self.fail, self.leaves, self.leak = w, [], set(), 0, False
        self.verdict, self.x, self.where = 0, [], set()

    def __call__(self, name, *args, checkout=None):
        args = [str(a) for a in args]
        what = f"{name} verify" if args[:1] == ["verify"] else name
        self.log.append(what)
        if what != "rebuild":
            self.where.add(checkout)
        if what in self.fail:
            return 1
        if what == "rebuild":
            self.x.append((checkout, args[args.index("--image") + 1]))
            work = pathlib.Path(args[args.index("--work") + 1])
            secret = (self.w.kd / "rebuilder.pem").read_bytes() if self.leak else b"signature"
            named = hashlib.sha256((pathlib.Path(args[args.index("--release") + 1]) / "manifest").read_bytes())
            tree({"attestation": f"manifest_sha256={named.hexdigest()}\nresult=match\n", "attestation.sig": secret, "src/big": "tree"}, work)
        elif what == "rebuild verify":
            # 0 or 3 only with --authentic and the manifest the attestation names.
            att = pathlib.Path(args[args.index("--attestation") + 1]).read_text()
            if "--authentic" not in args or "--manifest" not in args:
                return 1
            named = hashlib.sha256(pathlib.Path(args[args.index("--manifest") + 1]).read_bytes()).hexdigest()
            return self.verdict if f"manifest_sha256={named}\n" in att else 1
        elif what == "sigsum-submit":
            self.leaves += 1
            pathlib.Path(args[args.index("--out") + 1]).write_text(f"proof leaf {self.leaves}\n")
        return 0


class World:
    def __init__(self, top: pathlib.Path, name: str, env: bool = True):
        self.d = d = top / name
        d.mkdir()
        self.kd = tree({"sigsum-submit.toml": f'key = "{d}/keys/sigsum-submitter"\ndomain = "example.org"\n',
                        "sigsum-submitter": os.urandom(64), "sigsum-submitter.pub": "ssh-ed25519 AAAA sub",
                        "rebuilder.pem": os.urandom(64), "rebuilder.pub": "ssh-ed25519 AAAA rb"}, d / "keys")
        self.work = d / "work"
        self.work.mkdir()
        self.base = d / "verified"
        self.base.mkdir()
        if env:
            VT.record_tag(self.base, TAG, OID, COMMIT, SEQ)
            VT.write_env(self.base, (TAG, OID, COMMIT, SEQ), IMAGE)
        xroot = d / "xroot"
        self.spool = xroot / "var/lib/kozane-exchange"
        self.spool.mkdir(parents=True)
        ssh = d / "ssh"
        ssh.write_text(SSH.format(exchange=ROOT / "tools/exchange", root=xroot))
        ssh.chmod(0o755)
        (d / "mrx33").write_text("key\n")
        (d / "known_hosts").write_text("")
        self.conf = {"keydir": self.kd, "work": self.work, "verified": self.base, "exchange_host": "192.0.2.1",
                     "exchange_known_hosts": d / "known_hosts", "exchange_key": d / "mrx33"}
        self.tools = FakeTools(self)
        if env:
            client = xfer.client("192.0.2.1", "kozane-xchg", d / "known_hosts", d / "mrx33", ssh=str(ssh), wait=0)
            self.ops = M.Ops(self.conf, VT.read_env(self.base), client, tool=self.tools)

    def seed(self, kind: str, ident: str, files: dict):
        src = tree(files, pathlib.Path(tempfile.mkdtemp(dir=self.d)))
        with xfer.Spool(self.spool) as s, xfer.pack(src) as stream:
            xfer.put(s, kind, ident, stream)

    def release(self, commit: str = COMMIT, ident=None, inputs: bool = True) -> str:
        manifest = f"commit={commit}\nrelease_seq=3\n".encode()
        rid = ident or hashlib.sha256(manifest).hexdigest()
        self.seed("release", rid, {"release/manifest": manifest, "release/manifest.sig": "s",
                                   "release-pub/ed25519.pub": "p"})
        if inputs and not (self.spool / "inputs" / commit).exists():
            self.seed("inputs", commit, {"image.toml": "[image]\n"})
        return rid

    def spooled(self, kind: str) -> list:
        d = self.spool / kind
        return sorted(os.listdir(d)) if d.is_dir() else []

    def run(self) -> int:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return self.ops.run()


def case_run(top) -> list:
    out = []
    w = World(top, "run")
    rid = w.release()
    code = w.run()
    put = w.spool / f"attestation/{rid}"
    out.append(("allow: a release with inputs is rebuilt, verified, submitted and put as attestation/<id>",
                code == 0 and w.tools.log == ["rebuild", "rebuild verify", "sigsum-submit"]
                and w.spooled("attestation") == [rid]
                and sorted(os.listdir(put)) == ["attestation", "attestation.proof", "attestation.sig"],
                f"{code} {w.tools.log}"))
    before, calls = xfer.tree_digest(put) if put.is_dir() else None, len(w.tools.log)
    code = w.run()
    out.append(("allow: a second run rebuilds, submits and puts nothing",
                code == 0 and len(w.tools.log) == calls and before is not None
                and xfer.tree_digest(put) == before, w.tools.log))

    w = World(top, "wait")
    w.release(inputs=False)
    code = w.run()
    out.append(("allow: a release without its inputs waits; nothing runs, nothing is failed",
                code == 0 and w.tools.log == [] and os.listdir(w.work / "failed") == [], w.tools.log))

    w = World(top, "submit")
    rid = w.release()
    w.tools.fail = {"sigsum-submit"}
    first = w.run()
    w.tools.fail = set()
    code = w.run()
    out.append(("resume: a rerun after a failed submit submits and puts without rebuilding",
                first == 1 and code == 0 and w.tools.log.count("rebuild") == 1
                and w.tools.log.count("sigsum-submit") == 2 and w.spooled("attestation") == [rid]
                and not (w.work / "failed" / rid).exists(), w.tools.log))

    w = World(top, "put")
    rid = w.release()
    put = w.ops.client.put
    w.ops.client.put = lambda *a: (_ for _ in ()).throw(xfer.Refused("xfer: dropped (fault)"))
    first = w.run()
    w.ops.client.put = put
    code = w.run()
    out.append(("resume: a rerun after a failed put puts without rebuilding or submitting again",
                first == 1 and code == 0 and w.tools.log.count("rebuild") == 1
                and w.tools.log.count("sigsum-submit") == 1 and w.tools.leaves == 1
                and w.spooled("attestation") == [rid], w.tools.log))

    w = World(top, "fail")
    rid = w.release()
    w.tools.fail = {"rebuild"}
    first = w.run()
    once = (w.work / "failed" / rid).exists()
    second = w.run()
    out.append(("deny: rebuild failing once is retried; twice records failed/<id>",
                first == 1 and not once and second == 1 and (w.work / "failed" / rid).exists()
                and w.tools.log == ["rebuild", "rebuild"], w.tools.log))
    w.tools.fail = set()
    w.run()
    out.append(("deny: a failed/<id> is not retried", w.tools.log == ["rebuild", "rebuild"]
                and w.spooled("attestation") == [], w.tools.log))
    other = w.release(commit="d" * 40)
    w.run()
    out.append(("allow: a new release is rebuilt beside a failed one",
                w.spooled("attestation") == [other] and w.tools.log.count("rebuild") == 3, w.tools.log))

    w = World(top, "verify")
    rid = w.release()
    w.tools.fail = {"rebuild verify"}
    code = w.run()
    out.append(("deny: rebuild verify refusing the attestation records failed/<id>, nothing submitted",
                code == 1 and (w.work / "failed" / rid).exists() and "sigsum-submit" not in w.tools.log
                and w.spooled("attestation") == [], w.tools.log))

    w = World(top, "mismatch")
    rid = w.release()
    w.tools.verdict = 3
    code = w.run()
    out.append(("allow: an authentic mismatch is submitted and put as attestation/<id>, then failed/<id>",
                code == 1 and w.tools.log == ["rebuild", "rebuild verify", "sigsum-submit"]
                and w.spooled("attestation") == [rid] and (w.work / rid / "put.done").is_file()
                and (w.work / "failed" / rid).exists(), w.tools.log))
    w.run()
    out.append(("allow: a mismatch put and failed is not rebuilt, submitted or put again",
                len(w.tools.log) == 3 and w.tools.leaves == 1, w.tools.log))

    w = World(top, "mismatch-put")
    rid = w.release()
    w.tools.verdict = 3
    put = w.ops.client.put
    w.ops.client.put = lambda *a: (_ for _ in ()).throw(xfer.Refused("xfer: dropped (fault)"))
    first = w.run()
    early = (w.work / "failed" / rid).exists()
    w.ops.client.put = put
    code = w.run()
    out.append(("deny: a mismatch whose put fails records no failed/<id>; the next run puts it, then failed/<id>",
                first == 1 and not early and code == 1 and w.spooled("attestation") == [rid]
                and (w.work / "failed" / rid).exists() and w.tools.leaves == 1, f"{first} {early} {w.tools.log}"))

    w = World(top, "id")
    rid = w.release(ident="f" * 64)
    code = w.run()
    out.append(("deny: a release whose manifest's sha256 is not its ID records failed/<id>, nothing built",
                code == 1 and (w.work / "failed" / rid).exists() and w.tools.log == [], w.tools.log))

    w = World(top, "leak")
    w.release()
    w.tools.leak = True
    code = w.run()
    out.append(("deny: a key's bytes in the put directory fail the hand-off check; nothing put",
                code == 1 and w.spooled("attestation") == [], w.tools.log))
    return out


CHECKOUT_REBUILD = r'''import hashlib, os, pathlib, signal, sys
a = sys.argv[1:]
mode = pathlib.Path(__file__).with_name("mode").read_text().strip()


def named(manifest):
    return "manifest_sha256=" + hashlib.sha256(pathlib.Path(manifest).read_bytes()).hexdigest() + "\n"


if a[:1] == ["verify"]:
    if mode == "kill":
        os.kill(os.getpid(), signal.SIGKILL)
    if mode == "refuse":
        sys.exit(1)
    att = pathlib.Path(a[a.index("--attestation") + 1]).read_text()
    if "--authentic" not in a or "--manifest" not in a or not att.startswith(named(a[a.index("--manifest") + 1])):
        sys.exit(1)
    sys.exit(0 if att.endswith("result=match\nct=pass\n") else 3)
work = pathlib.Path(a[a.index("--work") + 1])
work.mkdir(parents=True)
(work / "attestation").write_text(named(pathlib.Path(a[a.index("--release") + 1]) / "manifest")
                                  + {"mismatch": "result=mismatch:pcrs\nct=pass\n",
                                     "ct-fail": "result=match\nct=fail\n"}.get(mode, "result=match\nct=pass\n"))
(work / "attestation.sig").write_text("signature")
'''
CHECKOUT_SUBMIT = r'''import pathlib, sys
pathlib.Path(sys.argv[sys.argv.index("--out") + 1]).write_text("proof\n")
'''


def checkout_ops(top, name: str, mode: str):
    """A World whose Ops runs the verified checkout's tools (stand-ins at
    <verified>/<TAG>/tools) through its own run_tool."""
    w = World(top, name)
    tools = w.base / TAG / "tools"
    tools.mkdir(parents=True)
    (tools / "rebuild").write_text(CHECKOUT_REBUILD)
    (tools / "sigsum-submit").write_text(CHECKOUT_SUBMIT)
    (tools / "mode").write_text(mode)
    w.ops = M.Ops(w.conf, VT.read_env(w.base), w.ops.client)
    return w, tools


def case_run_tool(top) -> list:
    out = []
    w, tools = checkout_ops(top, "tool-killed", "kill")
    rid = w.release()
    first = w.run()
    killed = first == 1 and not (w.work / "failed" / rid).exists()
    (tools / "mode").write_text("ok")
    code = w.run()
    out.append(("deny: rebuild verify ended by a signal is retried, never failed/<id>",
                killed and code == 0 and w.spooled("attestation") == [rid], f"{first} {code}"))

    w, tools = checkout_ops(top, "tool-refuses", "refuse")
    rid = w.release()
    code = w.run()
    out.append(("allow: rebuild verify exiting 1 records failed/<id>",
                code == 1 and (w.work / "failed" / rid).exists() and w.spooled("attestation") == [], str(code)))

    for mode, what in (("mismatch", "a mismatch"), ("ct-fail", "a match with ct=fail")):
        w, tools = checkout_ops(top, f"tool-{mode}", mode)
        rid = w.release()
        code = w.run()
        out.append((f"allow: rebuild verify exiting 3 for {what} submits and puts it, then records failed/<id>",
                    code == 1 and w.spooled("attestation") == [rid] and (w.work / "failed" / rid).exists()
                    and (w.spool / "attestation" / rid / "attestation.proof").exists(), str(code)))

    w, tools = checkout_ops(top, "tool-absent", "ok")
    (tools / "rebuild").unlink()
    rid = w.release()
    codes = [w.run(), w.run()]
    out.append(("deny: a checkout tool that is not there is retried, never failed/<id>",
                codes == [1, 1] and not (w.work / "failed" / rid).exists()
                and not (w.work / rid / "rebuild.failures").exists(), str(codes)))

    w, tools = checkout_ops(top, "tool-isolated", "ok")
    rid = w.release()
    planted = w.d / "pythonpath"
    planted.mkdir()
    # Any python of the run (the exchange stand-in too) records its script.
    (planted / "sitecustomize.py").write_text(
        f"import sys\nwith open({str(w.d / 'reached')!r}, 'a') as f:\n    f.write(sys.argv[0] + '\\n')\n")
    saved = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = str(planted)
    try:
        code = w.run()
    finally:
        if saved is None:
            del os.environ["PYTHONPATH"]
        else:
            os.environ["PYTHONPATH"] = saved
    out.append(("deny: the checkout's tools run isolated; the caller's PYTHONPATH reaches none of them",
                code == 0 and w.spooled("attestation") == [rid] and (w.d / "reached").exists()
                and f"{TAG}/tools/" not in (w.d / "reached").read_text(), str(code)))
    return out


def case_x(top) -> list:
    """Which verified checkout and image `rebuild` runs from."""
    out = []

    def world(name, rows, images, dirs=None, commit=OLD_COMMIT):
        w = World(top, name)
        for tag, oid in rows:
            VT.record_tag(w.base, tag, oid, OLD_COMMIT, 2)
        for oid, image in images.items():
            (w.base / f".image-{oid}").write_text(image + "\n")
        for tag, _ in rows if dirs is None else dirs:
            (w.base / tag / "tools").mkdir(parents=True)
        w.release(commit=commit)
        return w, w.run()

    old = (OLD, OLD_OID)
    w, code = world("x-old", [old], {OLD_OID: OLD_IMAGE})
    out.append(("allow: a release at an older tag's commit is rebuilt from that tag's checkout and image",
                code == 0 and w.tools.x == [(w.base / OLD, OLD_IMAGE)], str(w.tools.x)))
    out.append(("allow: rebuild verify and sigsum-submit are the newest tag's, whichever checkout rebuilt",
                w.tools.log == ["rebuild", "rebuild verify", "sigsum-submit"] and w.tools.where == {None},
                f"{w.tools.log} {w.tools.where}"))
    w, code = world("x-tie", [("v0.3.0-rc.1", "d" * 40), old], {"d" * 40: "sha256:" + "ef" * 32, OLD_OID: OLD_IMAGE})
    out.append(("allow: of two verified tags at the manifest's commit, the newer one's checkout and image",
                code == 0 and w.tools.x == [(w.base / OLD, OLD_IMAGE)], str(w.tools.x)))
    w, code = world("x-no-image", [old], {})
    out.append(("deny: a tag at the commit with no image recorded falls back to the newest tag's checkout and image",
                code == 0 and w.tools.x == [(w.base / TAG, IMAGE)], str(w.tools.x)))
    w, code = world("x-bad-image", [old], {OLD_OID: "latest"})
    out.append(("deny: a tag at the commit whose recorded image is no sha256 ID falls back to the newest tag's",
                code == 0 and w.tools.x == [(w.base / TAG, IMAGE)], str(w.tools.x)))
    for kind in ("a directory", "a link"):
        w = World(top, f"x-image-{kind[2:]}")
        VT.record_tag(w.base, OLD, OLD_OID, OLD_COMMIT, 2)
        (w.base / OLD / "tools").mkdir(parents=True)
        if kind == "a directory":
            (w.base / f".image-{OLD_OID}").mkdir()
        else:
            (w.d / "image").write_text(OLD_IMAGE + "\n")
            (w.base / f".image-{OLD_OID}").symlink_to(w.d / "image")
        rid = w.release(commit=OLD_COMMIT)
        code = w.run()
        out.append((f"deny: a tag at the commit whose .image-<oid> is {kind} falls back to the newest tag's "
                    "checkout and image, never that tag's checkout with another image",
                    code == 0 and w.tools.x == [(w.base / TAG, IMAGE)] and w.spooled("attestation") == [rid],
                    f"{code} {w.tools.x}"))
    w, code = world("x-no-dir", [old], {OLD_OID: OLD_IMAGE}, dirs=[])
    out.append(("deny: a tag at the commit with no checkout falls back to the newest tag's checkout and image",
                code == 0 and w.tools.x == [(w.base / TAG, IMAGE)], str(w.tools.x)))
    w, code = world("x-none", [old], {OLD_OID: OLD_IMAGE}, commit="d" * 40)
    out.append(("allow: a release at a commit no verified tag is at is rebuilt from the newest tag's",
                code == 0 and w.tools.x == [(w.base / TAG, IMAGE)], str(w.tools.x)))
    w = World(top, "x-malformed")
    rid = w.release()
    with open(w.base / "verified-tags", "a") as f:
        f.write("not a row\n")
    code = w.run()
    out.append(("deny: a malformed verified-tags is a wait: nothing rebuilt, never failed/<id>",
                code == 1 and w.tools.log == [] and not (w.work / "failed" / rid).exists(), w.tools.log))
    return out


def case_contract(top) -> list:
    """The stand-ins answer `rebuild verify` as tools/rebuild does: 0 or 3
    only with --authentic and the manifest the attestation names, else 1;
    and tools/rebuild's NotCounted exit is rebuild-ops' NOT_COUNTED."""
    out = []
    w = World(top, "contract")
    rid = w.release()
    rel = w.d / "contract-release"
    w.ops.fetch("release", rid, rel)
    manifest, other = rel / "release/manifest", w.d / "other-manifest"
    other.write_bytes(manifest.read_bytes() + b"x\n")
    w.tools("rebuild", "--release", rel / "release", "--work", w.d / "contract-build", "--image", IMAGE)
    w.tools.verdict = 3
    w2, _ = checkout_ops(top, "contract-checkout", "mismatch")
    w2.ops.tool("rebuild", "--release", rel / "release", "--work", w.d / "checkout-build", checkout=None)
    for label, flags in (("no --manifest", ["--authentic"]), ("no --authentic", ["--manifest", manifest]),
                         ("another manifest", ["--authentic", "--manifest", other])):
        got = [ops("rebuild", "verify", "--attestation", d / "attestation", "--sig", d / "attestation.sig",
                   "--pub", w.kd / "rebuilder.pub", *flags)
               for ops, d in ((w.tools, w.d / "contract-build"), (w2.ops.tool, w.d / "checkout-build"))]
        out.append((f"deny: the stand-ins' rebuild verify with {label} exits 1, as tools/rebuild's", got == [1, 1],
                    str(got)))
    got = [ops("rebuild", "verify", "--attestation", d / "attestation", "--sig", d / "attestation.sig",
               "--pub", w.kd / "rebuilder.pub", "--authentic", "--manifest", manifest)
           for ops, d in ((w.tools, w.d / "contract-build"), (w2.ops.tool, w.d / "checkout-build"))]
    out.append(("allow: the stand-ins' rebuild verify --authentic with the named manifest exits 3 for a non-match",
                got == [3, 3], str(got)))

    rb = load("rebuild")
    saved = rb.release.checked_release_bin, rb.verify
    said = io.StringIO()

    def verify_exit(*flags, raises=None) -> int:
        rb.release.checked_release_bin = lambda a: "SEAMS=0"
        if raises:
            rb.verify = lambda a: (_ for _ in ()).throw(raises)
        said.seek(0)
        said.truncate()
        try:
            with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
                return rb.main(["verify", "--attestation", "a", "--sig", "s", "--pub", "p", *flags])
        finally:
            rb.release.checked_release_bin, rb.verify = saved
    not_counted = rb.NotCounted("rebuild: not a counted match")
    got = verify_exit("--manifest", "m", "--authentic", raises=not_counted)
    out.append(("allow: tools/rebuild verify --authentic exits rebuild-ops' NOT_COUNTED for an authentic non-match",
                got == M.NOT_COUNTED, f"{got} != {M.NOT_COUNTED}"))
    got = verify_exit("--manifest", "m", raises=not_counted)
    out.append(("deny: tools/rebuild verify exits 1 for a non-match without --authentic", got == 1, str(got)))
    # Testing T3-4: refused for the flag, not by an OSError over the absent files.
    got = verify_exit("--authentic")
    out.append(("deny: tools/rebuild verify --authentic without --manifest exits 1, naming the rule",
                got == 1 and "--authentic needs --manifest" in said.getvalue(), f"{got} {said.getvalue()}"))
    return out


PREFLIGHT = "#!/usr/bin/env python3\nimport sys\nprint('preflight stand-in', sys.argv[1:])\nsys.exit({rc})\n"


def case_main(top) -> list:
    out = []
    w = World(top, "main", env=False)
    conf = w.d / "rebuild.conf"
    conf.write_text("".join(f"{k}={w.conf[k]}\n" for k in M.CONF_KEYS))
    fake = top / "main-root"
    (fake / "tools").mkdir(parents=True)
    lock = w.d / "lock"
    saved = M.ROOT

    def run(rc):
        (fake / "tools/preflight").write_text(PREFLIGHT.format(rc=rc))
        err = io.StringIO()
        M.ROOT = fake
        try:
            with contextlib.redirect_stderr(err):
                code = M.main(["--config", str(conf), "--lock", str(lock), "run"])
        finally:
            M.ROOT = saved
        return code, err.getvalue()
    code, err = run(1)
    out.append(("deny: rebuild-ops main stops when preflight rebuilder fails, before the config or the lock",
                code == 1 and "preflight rebuilder" in err and not lock.exists(), err))
    code, err = run(0)
    out.append(("allow: rebuild-ops main goes past preflight and the free lock to the run (no verified.env here)",
                code == 1 and "names no TAG" in err, err))
    with oplock.held(lock, "another docker job"):
        code, err = run(0)
    out.append(("deny: rebuild-ops main refuses while another job holds the lock, naming it",
                code == 1 and "another docker job" in err, err))
    return out


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    with tempfile.TemporaryDirectory(prefix="rbo-") as d:
        top = pathlib.Path(d)
        for case in (case_run, case_x, case_run_tool, case_contract, case_main):
            try:
                got = case(top)
            except (Exception, SystemExit) as e:  # a fixture that breaks is that function's failing line
                got = [(f"{case.__name__}: {type(e).__name__}: {e}", False, "")]
                broken = True
            for name, ok, text in got:
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"),
                      flush=True)
            results += got
    bad = sum(not ok for _, ok, _ in results)
    if not broken:
        print(f"REBUILD-OPS-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
