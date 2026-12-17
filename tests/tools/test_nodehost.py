"""`tools/nodehost` (M10 deploy plan C4) in a throwaway repository (its own
`git init`, never the shared .git; deploy plan T21) holding nodehost,
handoff.py, pin.py, config/gateway.toml and the vendored trust policy.

Real: mksecrets (make mksecrets-tool's build), tools/policy (fleet,
node-digest, verify --fleet --package-node), handoff and git, and host-setup's
own --gateway-toml parser on the template nodehost writes. Shimmed: `make`
(ct-harness, ct, image, package: the package's files are stand-ins, but its
node.sha256 is `policy node-digest` over the KOZANE_CONFIG make was given),
tools/ct_record.py's check, the policy build's `--genesis-pin` (a wrapper
around the real build printing the pin under test) and `docker` (a stub
recording its argv for tools/nodehost-docker).

Each subcommand has allow and deny cases asserting what is on disk; each
handoff call site (config's fleet/, package's pkg-public/, client-conf's
--out) has a deny of its own.

Usage: python3 tests/tools/test_nodehost.py   (in the dev container, after
`make policy-tool mksecrets-tool`)
Prints "NODEHOST-CASES <n>" and exits non-zero on any mismatch.
"""

import base64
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
import threading
import traceback
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import gate_fixture as GF  # noqa: E402
POLICY = ROOT / "build/policy/target/release/policy"
MKSECRETS = ROOT / "build/mksecrets/target/release/mksecrets"
PIN = "5a" * 32
FLEET_ID = "ab" * 16
TEMPLATE_ARGS = ["--outside-ip", "192.168.20.20", "--router-mac", "02:00:00:00:20:13", "--inside-prefix",
                 "10.98.0.0/24", "--inside-ip", "10.98.0.1", "--backend", "10.98.0.2:8080", "--backend-mac",
                 "02:00:00:00:98:02"]
NV_NAMES = f"nv_ctr_name=000b{'11' * 32}\nnv_base_name=000b{'22' * 32}\nreset_at_provision=0\n"
NODE_FILES = {"gateway.toml", "gw1.toml", "gateway.rp.pk", "secrets.bin", "tls-secrets.bin", "pqkey-secrets.bin",
              "audit-secrets.bin", "audit.pub", "tls.pub", "devca.pem", "tls.der"}
PUBLIC = ["audit.pub", "boot.desc", "commit", "node.sha256", "pcrs", "published.img", "u-boot.bin"]

# The policy build: the real one, but `--genesis-pin` prints the tree's
# build/policy/pin; NH_PLANT_FLEET appends a file's base64 to fleet's --out.
POLICY_WRAPPER = """#!/usr/bin/env python3
import base64, os, pathlib, subprocess, sys
if sys.argv[1:] == ["--genesis-pin"]:
    sys.stdout.write(pathlib.Path(__file__).parents[2].joinpath("pin").read_text())
    sys.exit(0)
r = subprocess.run([__REAL__, *sys.argv[1:]])
if r.returncode == 0 and sys.argv[1] == "fleet" and os.environ.get("NH_PLANT_FLEET"):
    out = sys.argv[sys.argv.index("--out") + 1]
    with open(out, "a") as f:
        f.write("# " + base64.b64encode(pathlib.Path(os.environ["NH_PLANT_FLEET"]).read_bytes()).decode() + "\\n")
sys.exit(r.returncode)
"""

CT_RECORD = """import os, sys
sys.exit(0 if os.environ.get("NH_CT_RECORDED") else 1)
"""

# `make`: logs each call and its KOZANE_CONFIG; `package` writes a stand-in
# package whose node.sha256 is the real node digest of KOZANE_CONFIG.
MAKE = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
args = sys.argv[1:]
with open(os.environ["NH_MAKE_LOG"], "a") as f:
    f.write(json.dumps({"args": args, "config": os.environ.get("KOZANE_CONFIG")}) + "\\n")
if "package" in args:
    v = dict(a.split("=", 1) for a in args if "=" in a)
    out = pathlib.Path(v["OUT"])
    out.mkdir()
    for name in ("published.img", "boot.desc", "u-boot.bin", "pcrs", "secrets.env", "pq_secrets.env",
                 "tls_secrets.env", "audit_secrets.env"):
        (out / name).write_bytes(b"stand-in " + name.encode() + b"\\n")
    (out / "audit.pub").write_text("cd" * 32 + "\\n")
    if os.environ.get("NH_PLANT"):
        with open(out / "published.img", "ab") as f:
            f.write(pathlib.Path(os.environ["NH_PLANT"]).read_bytes())
    r = subprocess.run([__REAL__, "node-digest", "--out", str(out / "node.sha256"), os.environ["KOZANE_CONFIG"]],
                       capture_output=True, text=True)
    if r.returncode:
        sys.stderr.write(r.stderr)
        sys.exit(2)
    if os.environ.get("NH_OTHER_NODE"):
        (out / "node.sha256").write_text("00" * 32 + "\\n")
    if os.environ.get("NH_MOVE_HEAD"):
        # A commit made while the package was being built.
        subprocess.run(["git", "-C", args[args.index("-C") + 1], "-c", "user.name=t", "-c",
                        "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "moved"], check=True)
"""


AS_ROOT = ("import os, runpy, sys\nos.geteuid = lambda: 0\nsys.argv = sys.argv[1:]\n"
           "runpy.run_path(sys.argv[0], run_name='__main__')\n")


def git_env() -> dict:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def tree_hash(d: pathlib.Path) -> dict:
    return {str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "dir"
            for p in sorted(d.rglob("*"))} if d.exists() else {}


def host_setup():
    loader = importlib.machinery.SourceFileLoader("host_setup", str(ROOT / "tools/host-setup"))
    spec = importlib.util.spec_from_loader("host_setup", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def client_setup():
    loader = importlib.machinery.SourceFileLoader("client_setup", str(ROOT / "tools/client-setup"))
    spec = importlib.util.spec_from_loader("client_setup", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class World:
    def __init__(self, base: pathlib.Path):
        self.base = base
        self.tree = base / "tree"
        t = self.tree
        for rel in ("tools/nodehost", "tools/handoff.py", "tools/pin.py", "tools/hostspec.py", "config/gateway.toml",
                    "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy", "tools/release.py", "tools/measure.py",
                    "tools/safecopy.py", "crates/limits/src/lib.rs", "crates/release-seq/src/lib.rs"):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, t / rel)
        (t / "tools/ct_record.py").write_text(CT_RECORD)
        (t / ".gitignore").write_text("build/\n__pycache__/\n")
        vcs = ["git", "-C", str(t), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "throwaway"]):
            subprocess.run(vcs + args, env=git_env(), check=True, capture_output=True)
        self.head = subprocess.run(vcs + ["rev-parse", "HEAD"], env=git_env(), check=True, capture_output=True,
                                   text=True).stdout.strip()
        wrapper = t / "build/policy/target/release/policy"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(POLICY_WRAPPER.replace("__REAL__", repr(str(POLICY))))
        wrapper.chmod(0o755)
        (t / "build/policy/pin").write_text(PIN + "\n")
        (t / "build/mksecrets/target/release").mkdir(parents=True)
        os.symlink(MKSECRETS, t / "build/mksecrets/target/release/mksecrets")
        self.bin = base / "bin"
        self.bin.mkdir()
        (self.bin / "make").write_text(MAKE.replace("__REAL__", repr(str(POLICY))))
        (self.bin / "make").chmod(0o755)
        self.make_log = base / "make.log"
        self.inputs = base / "in"
        self.inputs.mkdir()
        (self.inputs / "roster.sha256").write_text(PIN + "\n")
        (self.inputs / "other.sha256").write_text("5b" * 32 + "\n")
        (self.inputs / "fleet-id").write_text(FLEET_ID + "\n")
        keys = base / "policy-keys"
        r = subprocess.run([str(POLICY), "keygen", "--dir", str(keys)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        self.keys_pub = self.inputs / "keys-pub"
        self.keys_pub.mkdir()
        for f in ("ed25519.pub", "ml-dsa-65.pub"):
            shutil.copyfile(keys / f, self.keys_pub / f)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(base / "submitter")], check=True)
        shutil.copyfile(base / "submitter.pub", self.keys_pub / "sigsum-submitter.pub")
        self.prov = self.inputs / "provisioned"
        self.prov.mkdir()
        (self.prov / "srk.pub").write_bytes(b"\x00\x04srk!")
        (self.prov / "nv-names").write_text(NV_NAMES)
        # The record the operators signed: its srk_name is srk.pub's Name.
        (self.prov / "gw1.record").write_text(record(SRK_NAME))

    def nodehost(self, *args, **env) -> tuple:
        self.make_log.write_text("")
        e = dict(git_env(), PATH=f"{self.bin}:{os.environ['PATH']}", NH_MAKE_LOG=str(self.make_log), **env)
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/nodehost"), *map(str, args)],
                           capture_output=True, text=True, env=e)
        calls = [json.loads(line) for line in self.make_log.read_text().splitlines()]
        return r.returncode, r.stdout + r.stderr, calls

    def template(self, nd: pathlib.Path, *extra) -> tuple:
        return self.nodehost("template", nd, *TEMPLATE_ARGS, *extra)

    def config(self, nd: pathlib.Path, roster=None, **env) -> tuple:
        return self.nodehost("config", nd, "--fleet-id-file", self.inputs / "fleet-id", "--roster",
                             roster or self.inputs / "roster.sha256", **env)

    def configured(self, name: str) -> pathlib.Path:
        nd = self.base / name
        rc, text, _ = self.template(nd)
        assert rc == 0, text
        rc, text, _ = self.config(nd)
        assert rc == 0, text
        return nd

    def package(self, nd: pathlib.Path, pin=None, prov=None, **env) -> tuple:
        return self.nodehost("package", nd, "--keys-pub", self.keys_pub, "--pin-file",
                             pin or self.inputs / "roster.sha256", "--provisioned", prov or self.prov, **env)


SRK_NAME = "000b" + hashlib.sha256(b"srk!").hexdigest()


def record(srk_name: str) -> str:
    return (f"body_sha256={'22' * 32}\nfleet_id={FLEET_ID}\nnode=gw1\nreset_at_provision=0\nsrk_name={srk_name}\n"
            f"v0={'33' * 32}\n")


def template_cases(w: World) -> list:
    out = []
    nd = w.base / "t1"
    rc, text, _ = w.template(nd)
    tpl = nd / "gateway-template.toml"
    ok = rc == 0 and tpl.is_file() and oct(nd.stat().st_mode & 0o777) == "0o700"
    if ok:
        cfg = tomllib.loads(tpl.read_text())
        g = cfg["gateway"]
        ok = ("transparency" not in cfg and "policy" not in cfg and g["outside_ip"] == "192.168.20.20"
              and g["outside_router_mac"] == "02:00:00:00:20:13" and g["inside_prefix"] == "10.98.0.0/24"
              and g["inside_ip"] == "10.98.0.1" and g["backend"] == {"ip": "10.98.0.2", "port": 8080}
              and cfg["neighbors"] == [{"ip": "10.98.0.2", "mac": "02:00:00:00:98:02"}])
    out.append(("allow: template writes the gateway template with the given values and no [transparency]", ok,
                text))
    # host-setup install-system reads this very file (--gateway-toml).
    try:
        b = host_setup().backend_config(str(tpl))
        ok = b == {"ip": "10.98.0.2", "port": 8080, "mac": "02:00:00:00:98:02", "len": 24, "via": "10.98.0.1"}
        text = repr(b)
    except Exception as e:  # noqa: BLE001 - a refusal or a drifted parser, either is the failure shown
        ok, text = False, repr(e)
    out.append(("allow: host-setup's --gateway-toml parser reads the backend from the template", ok, text))

    before = tpl.read_bytes()
    rc, text, _ = w.template(nd)
    out.append(("deny: template over an existing template", rc == 1 and "nothing is overwritten" in text
                and tpl.read_bytes() == before, text))
    for name, flag, value, needle in (
            ("backend outside the inside prefix", "--backend", "10.97.0.2:8080", "is not a host address"),
            ("router MAC malformed", "--router-mac", "02:00:00:00:20", "is not a MAC address"),
            ("backend on the gateway's inside address", "--backend", "10.98.0.1:8080", "the gateway's own inside address")):
        d = w.base / f"t-{flag[2:]}-{len(out)}"
        args = list(TEMPLATE_ARGS)
        args[args.index(flag) + 1] = value
        rc, text, _ = w.nodehost("template", d, *args)
        out.append((f"deny: template with the {name}", rc == 1 and needle in text and not d.exists(), text))
    inside = w.tree / "nodes"
    rc, text, _ = w.template(inside)
    out.append(("deny: template with NODEDIR inside the repository", rc == 1 and "inside the repository" in text
                and not inside.exists(), text))
    return out


def config_cases(w: World) -> list:
    out = []
    nd = w.base / "c1"
    assert w.template(nd)[0] == 0
    (w.tree / "build/policy/pin").write_text("5b" * 32 + "\n")
    rc, text, _ = w.config(nd)
    (w.tree / "build/policy/pin").write_text(PIN + "\n")
    out.append(("deny: config with a policy build pinned to another roster", rc == 1 and "carries genesis pin" in text
                and not (nd / "node").exists(), text))
    rc, text, _ = w.config(nd, roster=w.inputs / "missing.sha256")
    out.append(("deny: config without the handed-on roster.sha256", rc == 1 and "missing.sha256" in text
                and not (nd / "node").exists(), text))
    bad = w.inputs / "fleet-id-upper"
    bad.write_text(FLEET_ID.upper() + "\n")
    rc, text, _ = w.nodehost("config", nd, "--fleet-id-file", bad, "--roster", w.inputs / "roster.sha256")
    out.append(("deny: config with a malformed fleet-id file", rc == 1 and "32 lowercase hex" in text
                and not (nd / "node").exists(), text))
    rc, text, _ = w.config(w.base / "c-none")
    out.append(("deny: config before template", rc == 1 and "nodehost template makes it" in text, text))

    rc, text, _ = w.config(nd)
    node = nd / "node"
    names = {p.name for p in node.iterdir()} if node.is_dir() else set()
    ok = rc == 0 and names == NODE_FILES and (node / "gw1.toml").read_bytes() == (node / "gateway.toml").read_bytes()
    if ok:
        fleet = tomllib.loads((nd / "fleet/fleet.toml").read_text())
        ok = (sorted(p.name for p in (nd / "fleet").iterdir()) == ["fleet.toml"] and fleet["fleet_id"] == FLEET_ID
              and [n["name"] for n in fleet["node"]] == ["gw1"] and fleet["node"][0]["outside_ip"] == "192.168.20.20")
    out.append(("allow: config writes the node's keys (no test outputs), gw1.toml and fleet/fleet.toml", ok,
                text + repr(sorted(names ^ NODE_FILES))))
    before = tree_hash(nd)
    rc, text, _ = w.config(nd)
    out.append(("deny: config over a configured node", rc == 1 and "nothing is overwritten" in text
                and tree_hash(nd) == before, text))

    nd2 = w.base / "c2"
    assert w.template(nd2)[0] == 0
    # The blob mksecrets has just written in this run, appended to fleet.toml.
    rc, text, _ = w.config(nd2, NH_PLANT_FLEET=str(nd2 / "node/secrets.bin"))
    out.append(("deny: config's fleet/ holding the node's secrets blob in base64", rc == 1
                and "holds a secret's bytes" in text and "do not hand" in text, text))
    return out


def package_cases(w: World) -> list:
    out = []
    nd = w.configured("p1")

    rc, text, calls = w.package(nd, pin=w.inputs / "other.sha256")
    out.append(("deny: package with a pin file the build does not carry", rc == 1 and "carries genesis pin" in text
                and calls == [] and not (nd / "pkg").exists(), text))
    bad = w.inputs / "prov-bad"
    shutil.copytree(w.prov, bad)
    (bad / "nv-names").write_text(NV_NAMES.replace("000b", "000c", 1))
    rc, text, calls = w.package(nd, prov=bad)
    out.append(("deny: package with malformed NV Names", rc == 1 and "nv-names" in text and calls == []
                and not (nd / "pkg").exists(), text))
    # Round 2 N6: an abbreviated flag is not the flag nodehost-docker guards.
    rc, text, calls = w.nodehost("package", nd, "--keys-pub", w.keys_pub, "--pin-file", w.inputs / "roster.sha256",
                                 "--prov", w.prov)
    out.append(("deny: package with an abbreviated --prov", rc == 2 and "--provisioned" in text and calls == []
                and not (nd / "pkg").exists(), text))
    # Round 2 N1: a copy over an earlier copy nests (`cp -r`), leaving the
    # earlier run's files on top; and srk.pub must be the record's SRK.
    nested = w.inputs / "prov-nested"
    shutil.copytree(w.prov, nested)
    shutil.copytree(w.prov, nested / "provisioned")
    other = w.inputs / "prov-other"
    shutil.copytree(w.prov, other)
    (other / "gw1.record").write_text(record("000b" + "44" * 32))
    gone = w.inputs / "prov-norecord"
    shutil.copytree(w.prov, gone)
    (gone / "gw1.record").unlink()
    for name, prov, needle in (("a directory inside --provisioned (a nested copy)", nested,
                                "holds provisioned, not a regular file"),
                               ("srk.pub another SRK than the record's", other, "they are not one provisioning's"),
                               ("no record beside srk.pub", gone, "gw1.record")):
        rc, text, calls = w.package(nd, prov=prov)
        out.append((f"deny: package with {name}", rc == 1 and needle in text and calls == []
                    and not (nd / "pkg").exists(), text))
    readme = w.tree / "config/gateway.toml"
    keep = readme.read_bytes()
    readme.write_bytes(keep + b"# changed\n")
    rc, text, calls = w.package(nd)
    readme.write_bytes(keep)
    out.append(("deny: package from a checkout with changes", rc == 1 and "has changes" in text and calls == []
                and not (nd / "pkg").exists(), text))

    rc, text, calls = w.package(nd)
    image_toml = nd / "node/image.toml"
    targets = [[a for a in c["args"] if a in ("ct-harness", "ct", "image", "package")] for c in calls]
    pub = nd / "pkg-public"
    ok = rc == 0 and targets == [["ct-harness"], ["ct"], ["image"], ["package"]] \
        and all(c["config"] == str(image_toml) and "MICROKIT_CONFIG=release" in c["args"] for c in calls)
    if ok:
        cfg = tomllib.loads(image_toml.read_text())
        pkg_args = dict(a.split("=", 1) for a in calls[-1]["args"] if "=" in a)
        ok = (cfg["policy"]["fleet_id"] == FLEET_ID
              and cfg["policy"]["ed25519_pub"] == (w.keys_pub / "ed25519.pub").read_text().strip()
              and pathlib.Path(cfg["policy"]["mldsa65_pub"]).read_bytes()
              == bytes.fromhex((w.keys_pub / "ml-dsa-65.pub").read_text())
              and cfg["policy"]["nv_ctr_name"] == f"000b{'11' * 32}"
              and cfg["transparency"]["policy"] == str(w.tree / "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy")
              and pathlib.Path(cfg["transparency"]["submitter"]).is_absolute()
              and pathlib.Path(cfg["transparency"]["submitter"]).read_bytes()
              == (w.keys_pub / "sigsum-submitter.pub").read_bytes()
              and pkg_args["SRK_PUBLIC"] == str(w.prov / "srk.pub") and pkg_args["OUT"] == str(nd / "pkg")
              and pkg_args["SECRETS"] == str(nd / "node/secrets.bin")
              and sorted(p.name for p in pub.iterdir()) == PUBLIC
              and (pub / "commit").read_text() == w.head + "\n"
              and all((pub / f).read_bytes() == (nd / "pkg" / f).read_bytes() for f in PUBLIC if f != "commit")
              and all((nd / "pkg" / e).is_file() for e in ("secrets.env", "pq_secrets.env", "tls_secrets.env",
                                                           "audit_secrets.env")))
    out.append(("allow: package builds with [policy] and [transparency], verifies the node against fleet.toml "
                "and hands on the public part with HEAD's commit", ok, text + repr(targets)))

    before = tree_hash(nd)
    rc, text, calls = w.package(nd)
    out.append(("deny: package over an existing package", rc == 1 and "nothing is overwritten" in text
                and calls == [] and tree_hash(nd) == before, text))

    shutil.rmtree(nd / "pkg", ignore_errors=True)
    shutil.rmtree(pub, ignore_errors=True)
    rc, text, calls = w.package(nd, NH_CT_RECORDED="1")
    targets = [[a for a in c["args"] if a in ("ct-harness", "ct", "image", "package")] for c in calls]
    out.append(("allow: package with the ct pass record present runs no make ct", rc == 0
                and targets == [["ct-harness"], ["image"], ["package"]] and pub.is_dir(), text + repr(targets)))

    shutil.rmtree(nd / "pkg", ignore_errors=True)
    shutil.rmtree(pub, ignore_errors=True)
    rc, text, _ = w.package(nd, NH_CT_RECORDED="1", NH_OTHER_NODE="1")
    out.append(("deny: package whose node is not fleet.toml's", rc == 1 and "verify" in text and not pub.exists(),
                text))

    shutil.rmtree(nd / "pkg", ignore_errors=True)
    rc, text, _ = w.package(nd, NH_CT_RECORDED="1", NH_PLANT=str(nd / "node/pqkey-secrets.bin"))
    out.append(("deny: package's pkg-public holding a secrets blob", rc == 1 and "holds a secret's bytes" in text
                and "published.img" in text, text))

    # Review 1 T13: the package path's input guards, each fault put back,
    # and the commit a package names (M11: pkg-public/commit).
    def faulted(path: pathlib.Path, data):
        """`path` holding `data` (None: absent) for one package run."""
        keep = path.read_bytes()
        path.unlink()
        if data is not None:
            path.write_bytes(data)
        shutil.rmtree(nd / "pkg", ignore_errors=True)
        shutil.rmtree(pub, ignore_errors=True)
        try:
            return w.package(nd, NH_CT_RECORDED="1")
        finally:
            path.write_bytes(keep)

    ed = (w.keys_pub / "ed25519.pub").read_bytes()
    for name, path, data, needle in (
            ("an ed25519.pub one digit short", w.keys_pub / "ed25519.pub", ed.strip()[:-1] + b"\n",
             "ed25519.pub is not 64 lowercase hex digits"),
            ("an ml-dsa-65.pub of another length", w.keys_pub / "ml-dsa-65.pub", b"00" * 16 + b"\n",
             "ml-dsa-65.pub holds 16 bytes"),
            ("a submitter key that is no ssh-ed25519 line", w.keys_pub / "sigsum-submitter.pub", b"ssh-rsa AAAA x\n",
             "sigsum-submitter.pub is not one ssh-ed25519 public key line"),
            ("no srk.pub in --provisioned", w.prov / "srk.pub", None, "holds no srk.pub"),
            ("an srk.pub that is no TPM2B_PUBLIC", w.prov / "srk.pub", b"\x00\x09srk!", "srk.pub is not one TPM2B_PUBLIC"),
            ("a node directory missing a secrets blob", nd / "node/secrets.bin", None, "holds no mksecrets output"),
            ("a fleet.toml naming two nodes", nd / "fleet/fleet.toml",
             (nd / "fleet/fleet.toml").read_bytes() + b'\n[[node]]\nname = "gw2"\n',
             "does not name one fleet_id and one node")):
        rc, text, calls = faulted(path, data)
        out.append((f"deny T13: package with {name}: refused before any build, no package",
                    rc == 1 and needle in text and calls == [] and not (nd / "pkg").exists() and not pub.exists(), text))
    shutil.rmtree(nd / "pkg", ignore_errors=True)
    shutil.rmtree(pub, ignore_errors=True)
    rc, text, _ = w.package(nd, NH_CT_RECORDED="1", NH_MOVE_HEAD="1")
    subprocess.run(["git", "-C", str(w.tree), "reset", "-q", "--soft", w.head], env=git_env(), check=True)
    out.append(("deny T13: a commit made during the build: the package names no single commit and is not handed on",
                rc == 1 and f"HEAD moved from {w.head} during the build" in text and not pub.exists(), text))
    shutil.rmtree(nd / "pkg", ignore_errors=True)
    rc, text, _ = w.package(nd, NH_CT_RECORDED="1")
    out.append(("allow T13: with every input back and HEAD still, the same node packages at HEAD",
                rc == 0 and (pub / "commit").read_text() == w.head + "\n", text))
    return out


def peers_toml(path: pathlib.Path, fleet_id: str, allowed: list, n: int = 1) -> pathlib.Path:
    path.write_text(f'fleet_id = "{fleet_id}"\nmin_release = 0\n' + "".join(
        f'\n[[peers]]\nwg_pub = "{base64.b64encode(bytes([i + 1]) * 32).decode()}"\nrp_pub_path = "rp.pub"\n'
        f'allowed_ips = {json.dumps(allowed)}\ngroups = ["peers"]\n' for i in range(n)))
    return path


def client_conf_cases(w: World) -> list:
    out = []
    nd = w.configured("cc1")
    peers = peers_toml(w.inputs / "peers.toml", FLEET_ID, ["10.1.0.2/32"])

    def conf(d, out_dir, p=peers):
        return w.nodehost("client-conf", d, "--peers", p, "--wg-endpoint", "192.168.20.20:51820", "--rp-endpoint",
                          "192.168.20.20:51819", "--wg-listen-port", "51830", "--rp-listen-port", "51831",
                          "--out", out_dir)

    o = w.base / "cc-out"
    rc, text, _ = conf(nd, o)
    ok = rc == 0 and sorted(p.name for p in o.iterdir()) == ["client.conf", "gateway.rp.pk"] \
        and (o / "gateway.rp.pk").read_bytes() == (nd / "node/gateway.rp.pk").read_bytes()
    if ok:
        fields = client_setup().conf_fields((o / "client.conf").read_text())
        gw = tomllib.loads((nd / "node/gateway.toml").read_text())["gateway"]
        ok = (fields["address"] == "10.1.0.2/32" and fields["gw_rp_pub_path"] == client_setup().GW_RP_PUB
              and fields["gw_wg_pub"] == gw["public_key"] and fields["wg_endpoint"] == "192.168.20.20:51820"
              and fields["allowed_ips"] == "10.98.0.0/24")
    out.append(("allow: client-conf writes client.conf (the peer's address, client-setup's gw-rp.pub path) and "
                "gateway.rp.pk", ok, text))
    for name, p, needle in (
            ("another fleet's peers.toml", peers_toml(w.inputs / "peers-other.toml", "ef" * 16, ["10.1.0.2/32"]),
             "names fleet"),
            ("two peers", peers_toml(w.inputs / "peers-two.toml", FLEET_ID, ["10.1.0.2/32"], n=2), "one peer"),
            ("an allowed IP without its length", peers_toml(w.inputs / "peers-nolen.toml", FLEET_ID, ["10.1.0.2"]),
             "one peer")):
        d = w.base / f"cc-{len(out)}"
        rc, text, _ = conf(nd, d, p)
        out.append((f"deny: client-conf for {name}", rc == 1 and needle in text and not d.exists(), text))
    rc, text, _ = conf(nd, o)
    out.append(("deny: client-conf into a non-empty --out", rc == 1 and "nothing is overwritten" in text, text))

    # The gateway's key file carrying the node's TLS blob: what is copied
    # out is checked, not trusted.
    nd2 = w.base / "cc2"
    shutil.copytree(nd, nd2, symlinks=True)
    with open(nd2 / "node/gateway.rp.pk", "ab") as f:
        f.write((nd2 / "node/tls-secrets.bin").read_bytes())
    rc, text, _ = conf(nd2, w.base / "cc-leak")
    out.append(("deny: client-conf's --out holding the node's TLS blob", rc == 1 and "holds a secret's bytes" in text
                and "gateway.rp.pk" in text, text))
    return out


def docker_cases(w: World) -> list:
    """tools/nodehost-docker under a `docker` stub that records its argv."""
    out, d = [], w.base / "docker"
    here = d / "here"
    here.mkdir(parents=True)
    shutil.copyfile(w.inputs / "roster.sha256", here / "roster.sha256")
    shim = d / "bin"
    shim.mkdir()
    log = d / "docker.argv"
    (shim / "docker").write_text('#!/bin/sh\nfor a; do printf "%s\\0" "$a"; done > "$NH_DOCKER_LOG"\n')
    (shim / "docker").chmod(0o755)
    nd = d / "node"

    def docker(cwd, *args):
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(ROOT / "tools/nodehost-docker"), *map(str, args)], cwd=cwd, capture_output=True,
                           text=True, env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}", NH_DOCKER_LOG=str(log)))
        return r.returncode, r.stdout + r.stderr, log.read_text().split("\0")[:-1] if log.exists() else None

    def mounts(argv):
        return sorted(argv[i + 1] for i, a in enumerate(argv) if a == "--mount")

    rc, text, argv = docker(here, "template", nd, *TEMPLATE_ARGS)
    want = sorted([f"type=bind,src={ROOT},dst=/work", f"type=bind,src={nd},dst={nd}",
                   f"type=bind,src={here},dst={here}", "type=volume,src=kozane-cargo-registry,dst=/home/dev/.cargo/registry"])
    ok = rc == 0 and argv is not None and mounts(argv) == want and nd.is_dir()
    if ok:
        i = argv.index("-c")
        ok = argv[i + 2:i + 5] == ["nodehost", "", "template"] and argv[-len(TEMPLATE_ARGS):] == TEMPLATE_ARGS
    out.append(("allow: nodehost-docker template mounts only the repo, NODEDIR and the cwd, and builds no pin", ok,
                text + repr(argv)))

    rc, text, argv = docker(here, "config", nd, "--fleet-id-file", "fleet-id", "--roster", "roster.sha256")
    ok = rc == 0 and argv is not None and mounts(argv) == want
    if ok:
        i = argv.index("-c")
        ok = (argv[i + 2:i + 5] == ["nodehost", str(here / "roster.sha256"), "config"]
              and 'GENESIS_PIN_FILE="$pin"' in argv[i + 1] and "tools/pin.py check" in argv[i + 1])
    out.append(("allow: nodehost-docker config pins the build to the handed-on roster.sha256 and checks it", ok,
                text + repr(argv)))

    # A realpath without -m (macOS): the same calls pass, and a path
    # climbing out below a missing directory is refused.
    (shim / "realpath").write_text('#!/bin/sh\n[ "$1" = -m ] && { echo "realpath: illegal option -- m" >&2; exit 64; }\n'
                                   f'exec {shutil.which("realpath")} "$@"\n')
    (shim / "realpath").chmod(0o755)
    rc, text, argv2 = docker(here, "config", nd, "--fleet-id-file", "fleet-id", "--roster", "roster.sha256")
    out.append(("allow: nodehost-docker on a realpath without -m (macOS)", rc == 0 and argv2 == argv, text))
    rc, text, argv = docker(here, "package", nd, "--keys-pub", "new/../../k", "--pin-file", "roster.sha256",
                            "--provisioned", "p")
    out.append(("deny: nodehost-docker an input climbing out below a missing directory", rc == 2
                and "outside NODEDIR and the current directory" in text and argv is None, text))
    (shim / "realpath").unlink()
    rc, text, argv = docker(here, "package", nd, "--keys-pub", "k", "--pin-file", "absent.sha256", "--provisioned", "p")
    out.append(("deny: nodehost-docker package without the roster.sha256", rc == 2 and "absent.sha256 is missing" in text
                and argv is None, text))
    rc, text, argv = docker(here, "config", nd, "--fleet-id-file", "fleet-id")
    out.append(("deny: nodehost-docker config without --roster", rc == 2 and "needs the handed-on roster" in text
                and argv is None, text))
    rc, text, argv = docker(here, "package", nd, "--keys-pub", "k", "--pin-file", "roster.sha256", "--provisioned",
                            "/var/lib/kozane/provisioned")
    out.append(("deny: nodehost-docker with an input outside NODEDIR and the cwd", rc == 2
                and "outside NODEDIR and the current directory" in text and argv is None, text))
    rc, text, argv = docker(here, "package", nd, "--keys-pub", "k", "--pin-file", "roster.sha256",
                            "--provisioned=/var/lib/kozane/provisioned")
    out.append(("deny: nodehost-docker --provisioned=VALUE (round 2 N6)", rc == 2
                and "write --flag value, not --flag=value" in text and argv is None, text))
    rc, text, argv = docker(here, "template", "/etc/kozane/node", *TEMPLATE_ARGS)
    out.append(("deny: nodehost-docker with NODEDIR in root's node state", rc == 2 and "root's node state" in text
                and argv is None, text))
    # S11: a directory holding root's node state would mount it too.
    rc, text, argv = docker(here, "template", "/etc", *TEMPLATE_ARGS)
    out.append(("deny: nodehost-docker with NODEDIR /etc, which holds /etc/kozane", rc == 2
                and "/etc holds root's node state (/etc/kozane)" in text and argv is None, text))
    rc, text, argv = docker("/", "template", nd, *TEMPLATE_ARGS)
    out.append(("deny: nodehost-docker run from /, which holds /etc/kozane", rc == 2
                and "/ holds root's node state (/etc/kozane)" in text and argv is None, text))
    inside = ROOT / "build/nodehost"
    shutil.rmtree(inside, ignore_errors=True)
    inside.mkdir(parents=True)
    try:
        rc, text, argv = docker(inside, "template", nd, *TEMPLATE_ARGS)
        out.append(("deny: nodehost-docker run from inside the repository", rc == 2 and "outside the repository" in text
                    and argv is None and not any(inside.iterdir()), text))
        # R47: a link into the repository is judged where it leads ($PWD is what
        # a shell's logical pwd reports).
        alias = d / "alias-into-repo"
        alias.symlink_to(inside)
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(ROOT / "tools/nodehost-docker"), "template", str(nd), *TEMPLATE_ARGS], cwd=alias,
                           capture_output=True, text=True,
                           env=dict(os.environ, PWD=str(alias), PATH=f"{shim}:{os.environ['PATH']}",
                                    NH_DOCKER_LOG=str(log)))
        out.append(("deny: nodehost-docker run through a link into the repository", r.returncode == 2
                    and "outside the repository" in r.stdout + r.stderr and not log.exists()
                    and not any(inside.iterdir()), r.stdout + r.stderr))
    finally:
        shutil.rmtree(inside, ignore_errors=True)
    return out


TREE_SEQ = int(re.search(r"^pub const RELEASE_SEQ: u32 = (\d+);$",
                         (ROOT / "crates/release-seq/src/lib.rs").read_text(), re.M)[1])
OLD_COMMIT, NEW_COMMIT = "1" * 40, "2" * 40


def load_tool(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


def fifo_opened(fifo: pathlib.Path, run) -> tuple:
    """run()'s result, and whether anything opened `fifo` to read while it
    ran: a writer thread waits on it, and is let go after run() returns by
    an open of this suite's own, so the case is bounded either way."""
    opened = threading.Event()

    def writer():
        os.close(os.open(fifo, os.O_WRONLY))
        opened.set()

    t = threading.Thread(target=writer, daemon=True)
    t.start()
    result = run()
    seen = opened.is_set()
    fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    t.join(timeout=10)
    os.close(fd)
    return result, seen


def rebuild_inputs_cases(w: World) -> list:
    """rebuild-inputs (M11 C5) over a packaged node: the named files only,
    their values bare names, and the hand-off check with the node's blobs."""
    out = []
    nh = load_tool("nodehost_c5", ROOT / "tools/nodehost")
    nd = w.configured("ri")
    rc, text, _ = w.package(nd, NH_CT_RECORDED="1")
    assert rc == 0, text
    node = nd / "node"
    image = node / "image.toml"
    given = image.read_text()
    runs = iter(range(1000))

    def inputs(text=None, **env) -> tuple:
        """rebuild-inputs into a new --out, image.toml holding `text` for
        this run only."""
        o = w.base / f"ri-out-{next(runs)}"
        if text is not None:
            image.write_text(text)
        try:
            rc, said, _ = w.nodehost("rebuild-inputs", nd, "--out", o, **env)
        finally:
            image.write_text(given)
        return rc, said, o

    named = {"rp_pub_path": "gateway.rp.pk", "tls_cert": "tls.der", "mldsa65_pub": nh.MLDSA65_PUB,
             "submitter": nh.SUBMITTER}
    rc, text, o = inputs()
    ok = rc == 0 and sorted(p.name for p in o.iterdir()) == sorted(["image.toml", *named.values()])
    if ok:
        got, want = tomllib.loads((o / "image.toml").read_text()), tomllib.loads(given)
        for table, key in nh.NODE_FILE_KEYS:
            want[table][key] = named[key]
        ok = (got == want and str(node) not in (o / "image.toml").read_text()
              and got["transparency"]["policy"] == str(w.tree / "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy")
              and all((o / f).read_bytes() == (node / f).read_bytes() for f in named.values()))
    out.append(("allow: rebuild-inputs writes image.toml with bare names and the four files it names, the trust "
                "policy's checkout path as it was", ok, text))
    try:
        load_tool("rebuild_c5", ROOT / "tools/rebuild").stage_inputs(o, w.base / "ri-staged")
        staged = sorted(p.name for p in (w.base / "ri-staged").iterdir())
        ok, why = staged == sorted(p.name for p in o.iterdir()), repr(staged)
    except Exception as e:  # noqa: BLE001 - rebuild's refusal is the failure shown
        ok, why = False, repr(e)
    out.append(("allow: rebuild's --inputs check accepts rebuild-inputs' output", ok, why))

    # Each secrets blob named as a node file is copied, then refused by the
    # hand-off check, and nothing is left: the cases come from BLOBS itself.
    for blob in nh.BLOBS:
        rc, text, o = inputs(given.replace('rp_pub_path = "gateway.rp.pk"', f'rp_pub_path = "{blob}"'))
        out.append((f"deny: rebuild-inputs with image.toml naming the secrets blob {blob}", rc == 1
                    and "holds a secret's bytes" in text and not o.exists(), text))

    keep = (node / "gateway.rp.pk").read_bytes()
    (node / "gateway.rp.pk").unlink()
    (node / "gateway.rp.pk").symlink_to(node / "secrets.bin")
    try:
        rc, text, o = inputs()
    finally:
        (node / "gateway.rp.pk").unlink()
        (node / "gateway.rp.pk").write_bytes(keep)
    out.append(("deny: rebuild-inputs with a named node file that is a link", rc == 1
                and "a regular file of the node" in text and not o.exists(), text))
    # A FIFO image.toml names: opened without waiting, refused unread.
    os.mkfifo(node / "named.fifo")
    try:
        rc, text, o = inputs(given.replace('rp_pub_path = "gateway.rp.pk"', 'rp_pub_path = "named.fifo"'))
    finally:
        (node / "named.fifo").unlink()
    out.append(("deny: rebuild-inputs with a named node file that is a FIFO", rc == 1
                and "named.fifo is not a regular file" in text and not o.exists(), text))
    (node / "sub").mkdir()
    shutil.copyfile(node / "tls.der", node / "sub/tls.der")
    for name, text_, needle in (
            ("a name with / below the node directory", given.replace('tls_cert = "tls.der"', 'tls_cert = "sub/tls.der"'),
             "[gateway] tls_cert = 'sub/tls.der' names no file"),
            ("a path outside the node directory", given.replace(f'submitter = "{node}/{nh.SUBMITTER}"',
                                                                 f'submitter = "{w.keys_pub}/{nh.SUBMITTER}"'),
             "[transparency] submitter"),
            ("no tls_cert", given.replace('tls_cert = "tls.der"\n', ""), "[gateway] tls_cert = None names no file"),
            ("the trust policy below the node directory",
             given.replace(f'policy = "{w.tree}/crates/sigsum-wire/policy/sigsum-generic-2025-1.policy"',
                           f'policy = "{node}/gw1.toml"'), "outside rp_pub_path")):
        rc, text, o = inputs(text_)
        out.append((f"deny: rebuild-inputs with image.toml holding {name}", text_ != given and rc == 1
                    and needle in text and not o.exists(), text))
    shutil.rmtree(node / "sub")

    keep = (node / "tls.der").read_bytes()
    (node / "tls.der").unlink()
    try:
        rc, text, o = inputs()
    finally:
        (node / "tls.der").write_bytes(keep)
    out.append(("deny: rebuild-inputs with a named node file missing", rc == 1 and "tls.der: No such file" in text
                and not o.exists(), text))

    mk = w.tree / "build/mksecrets/target/release/mksecrets"
    mk.rename(mk.with_name("mksecrets.away"))
    try:
        rc, text, o = inputs()
    finally:
        mk.with_name("mksecrets.away").rename(mk)
    out.append(("deny: rebuild-inputs when mksecrets cannot run", rc == 1 and "mksecrets spans" in text
                and not o.exists(), text))

    # An unnamed FIFO beside the node files: reading it would wait on a
    # writer; the writer here reports whether anything opened it.
    fifo = node / "sentinel"
    os.mkfifo(fifo)
    try:
        (rc, text, o), seen = fifo_opened(fifo, inputs)
    finally:
        fifo.unlink()
    out.append(("deny: rebuild-inputs opens no file image.toml does not name (an unnamed FIFO beside them)",
                rc == 0 and not seen and not (o / "sentinel").exists(), f"opened={seen} {text}"))
    (node / "notes.txt").write_text("SYNTHETIC\n")
    rc, text, o = inputs(given + '# notes = "notes.txt"\n')
    (node / "notes.txt").unlink()
    out.append(("deny: rebuild-inputs copies no name that is only in a TOML comment", rc == 0
                and not (o / "notes.txt").exists(), text))

    o = w.base / "ri-root"
    r = subprocess.run([sys.executable, "-B", "-c", AS_ROOT, str(w.tree / "tools/nodehost"), "rebuild-inputs", str(nd),
                        "--out", str(o)], capture_output=True, text=True, env=git_env())
    out.append(("deny: rebuild-inputs run by another uid than NODEDIR's owner (root)", r.returncode == 1
                and "run rebuild-inputs as its owner" in r.stderr and not o.exists(), r.stdout + r.stderr))
    rc, text, _ = w.nodehost("rebuild-inputs", nd, "--out", nd / "inputs")
    out.append(("deny: rebuild-inputs with --out inside NODEDIR", rc == 1 and "is inside NODEDIR" in text
                and not (nd / "inputs").exists(), text))
    return out


def retire_world(w: World, name: str, launcher="marker") -> tuple:
    """(NODEDIR, seam root): N's package set aside (pkg.old, pkg-public.old
    of OLD_COMMIT), N+1's in pkg/ and pkg-public/ (NEW_COMMIT); the
    owner's allowed_signers root's under the seam; with a prefix, its own
    allowed_signers (the test signer) and its launcher (`launcher` as
    test_host_setup's prefix_world takes it); host-setup upgrade's marker
    for matched()'s release, before the exports' time 100, at both."""
    nd, root = w.base / f"{name}-node", w.base / f"{name}-root"
    for d, commit in (("pkg", None), ("pkg-public", NEW_COMMIT), ("pkg.old", None), ("pkg-public.old", OLD_COMMIT)):
        (nd / d).mkdir(parents=True)
        (nd / d / "published.img").write_text(f"SYNTHETIC {d}\n")
        if commit:
            (nd / d / "commit").write_text(commit + "\n")
    (nd / "fleet").mkdir()
    (nd / "fleet/fleet.toml").write_text(f'fleet_id = "{FLEET_ID}"\n\n[[node]]\nname = "gw1"\n')
    root.mkdir(mode=0o755)
    w.owner = getattr(w, "owner", None) or GF.Signer(w.base / "signers", "owner")
    w.test_signer = getattr(w, "test_signer", None) or GF.Signer(w.base / "signers", "test")
    GF.put(root, H.ALLOWED_SIGNERS, w.owner.allowed)
    GF.put(root, H.prefixed(GF.PREFIX, H.ALLOWED_SIGNERS), w.test_signer.allowed)
    GF.place_launcher(root, GF.launcher(marker=w.base / f"{name}-marker") if launcher == "marker" else launcher)
    for prefix in ("", GF.PREFIX):
        upgrade_marker(root, prefix)
    return nd, root


UPGRADED = "ef" * 32
# The boot running before the upgrade's restart (the marker's), and the
# one after it (the exports' by default).
BEFORE_BOOT, AFTER_BOOT = "a1" * 16, "b2" * 16


def upgrade_marker(root: pathlib.Path, prefix: str = "", mtime: int = 50, digest: str = UPGRADED,
                   boot: str = BEFORE_BOOT, text: str = None, held: str = "none",
                   status: str = "none") -> pathlib.Path:
    """host-setup upgrade's done-marker for the release of manifest sha256
    `digest`, modified at `mtime`, naming the boot running before its
    restart (or none), the other boots held and status_before."""
    body = text if text is not None else (f"manifest_sha256={digest}\nbefore_boot={boot}\nheld_boots={held}\n"
                                          f"status_before={status}\n")
    path = GF.put(root, H.prefixed(prefix, f"{H.VAR}/upgraded-{UPGRADED}"), body.encode())
    os.utime(path, (mtime, mtime))
    return path


def export(path: pathlib.Path, signer, boot=AFTER_BOOT, namespace: str = H.EVIDENCE_NAMESPACE, **kw) -> pathlib.Path:
    """gate_fixture's export with its last acceptance's boot set."""
    GF.export(path, signer, namespace=namespace, **kw)
    data = json.loads(path.read_text())
    for g in data["gateways"].values():
        g["last_accepted"]["boot"] = boot
    path.write_text(json.dumps(data))
    return signer.sign(path, namespace)


def retire(w: World, nd, root, status, prefix: str = "") -> tuple:
    rc, text, _ = w.nodehost("retire-package", nd, "--status", status, *(["--prefix", prefix] if prefix else []),
                             "--root", root, "--trusted-uid", os.getuid())
    return rc, text


def matched(commit: str = NEW_COMMIT, match: str = "yes") -> dict:
    return {"cd" * 32: {"manifest_sha256": "ef" * 32, "commit": commit, "time": 1, "match": match}}


def retire_cases(w: World) -> list:
    """M11 plan C4: retire-package keeps N's package on an export showing
    the old release_seq or no counted match, removes it at this tree's
    with the match, refuses an export that does not verify under
    kozane-evidence; the prefix gate (T70, T79, T104, T111, T112, S62,
    S78). Every keep and deny leaves pkg/, pkg-public/ and the set-aside
    copies byte-identical."""
    out = []
    status = w.base / "status.json"

    def deny(name: str, nd, root, needle: str, prefix: str = "", marker: pathlib.Path = None):
        before = GF.snapshot(nd)
        rc, text = retire(w, nd, root, status, prefix)
        out.append((f"retire-package keep/deny: {name}: refused, NODEDIR byte-identical",
                    rc == 1 and needle in text and GF.snapshot(nd) == before
                    and (marker is None or not marker.exists()), text))

    nd, root = retire_world(w, "r1")
    export(status, w.owner, release_seq=TREE_SEQ - 1, releases=matched())
    deny(f"an export showing release_seq {TREE_SEQ - 1}", nd, root, f"not this tree's {TREE_SEQ}")
    export(status, w.owner, releases=matched(match="no"))
    deny("no counted rebuild match", nd, root, "with a counted rebuild match")
    export(status, w.owner, releases=matched(OLD_COMMIT))
    deny("a match for another commit only", nd, root, "with a counted rebuild match")
    # S10-5: one release of the commit matched, another of it disputed.
    export(status, w.owner, releases={**matched(), "ab" * 32: {"manifest_sha256": "ef" * 32, "commit": NEW_COMMIT,
                                                                  "time": 1, "match": "mismatch"}})
    before = GF.snapshot(nd)
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package deny S10-5: a standing rebuild mismatch beside a counted match: refused, NODEDIR "
                "byte-identical", rc == 1 and "a standing rebuild mismatch for release" in text
                and GF.snapshot(nd) == before, text))
    # TA11-5: the allow beside it: a mismatch standing for another commit
    # does not keep the current commit's package from retiring.
    nd2, root2 = retire_world(w, "r-other")
    export(status, w.owner, releases={**matched(), "ab" * 32: {"manifest_sha256": "ef" * 32, "commit": OLD_COMMIT,
                                                                  "time": 1, "match": "mismatch"}})
    rc, text = retire(w, nd2, root2, status)
    out.append(("retire-package allow TA11-5: a standing rebuild mismatch for another commit beside a counted match "
                "for the current one retires", rc == 0 and not (nd2 / "pkg.old").exists()
                and not (nd2 / "pkg-public.old").exists(), text))
    export(status, w.owner, releases=matched(), namespace="kozane-tags")
    deny("an export signed under another namespace", nd, root, "is not signed by")
    export(status, w.test_signer, releases=matched())
    deny("the test signer's export without a prefix (S77)", nd, root, "is not signed by")
    export(status, w.owner, releases=matched(), gateway="gw2")
    deny("an export for another gateway", nd, root, "holds no acceptance for the gateway gw1")
    # A deny that wrongly removed the set-aside copies has already failed;
    # the rest still run.
    for d in ("pkg.old", "pkg-public.old"):
        (nd / d).mkdir(exist_ok=True)
    (nd / "pkg-public.old/commit").write_text(NEW_COMMIT + "\n")
    export(status, w.owner, releases=matched())
    deny("a set-aside package of the current commit", nd, root, "it is never retired")
    for d in ("pkg.old", "pkg-public.old"):
        (nd / d).mkdir(exist_ok=True)
    (nd / "pkg-public.old/commit").write_text(OLD_COMMIT + "\n")

    # F10-6: what a write cut before its rename left.
    (nd / "status-seen.new").write_text("time=")
    rc, text = retire(w, nd, root, status)
    out.append((f"retire-package allow: release_seq {TREE_SEQ} with a counted match removes pkg.old and "
                "pkg-public.old, keeps N+1's",
                rc == 0 and not (nd / "pkg.old").exists() and not (nd / "pkg-public.old").exists()
                and (nd / "pkg/published.img").exists() and (nd / "pkg-public/commit").read_text() == NEW_COMMIT + "\n"
                and (nd / "status-seen").read_text() == "time=100\n", text))
    out.append(("retire-package allow F10-6: status-seen is written whole through status-seen.new, a cut write's "
                "leftover replaced and gone",
                rc == 0 and (nd / "status-seen").read_text() == "time=100\n" and not (nd / "status-seen.new").exists(),
                text))
    (nd / "pkg.old").mkdir()
    (nd / "pkg-public.old").mkdir()
    (nd / "pkg-public.old/commit").write_text(OLD_COMMIT + "\n")
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package allow F10-6: a rerun with the export last taken retires again",
                rc == 0 and not (nd / "pkg.old").exists() and (nd / "status-seen").read_text() == "time=100\n", text))
    (nd / "pkg.old").mkdir()
    (nd / "pkg-public.old").mkdir()
    (nd / "pkg-public.old/commit").write_text(OLD_COMMIT + "\n")
    export(status, w.owner, releases=matched(), time=99)
    deny("an export older than the last one taken (T54)", nd, root, "older than the export of 100")

    for name, launcher, setup, needle in (
            ("the real release build (SEAMS=0)", GF.release_launcher(), None, "not SEAMS=1"),
            ("an absent launcher", None, None, "is absent"),
            ("a launcher exiting non-zero", GF.launcher(code=3), None, "--build-info exited 3"),
            ("a group-writable launcher, marker-writing", "marker", "mode", "has mode 0775"),
            ("a symlinked component", "marker", "link", "is a symbolic link")):
        tag = f"g-{setup or name.split()[1]}"
        nd, root = retire_world(w, tag, launcher)
        lpath = root / H.prefixed(GF.PREFIX, H.LAUNCHER).lstrip("/")
        if setup == "mode":
            lpath.chmod(0o775)
        elif setup == "link":
            local = root / H.prefixed(GF.PREFIX, "/usr/local").lstrip("/")
            local.rename(local.with_name("local.real"))
            local.symlink_to("local.real")
        export(status, w.test_signer, releases=matched())
        deny(f"gate: {name}", nd, root, needle, GF.PREFIX, w.base / f"{tag}-marker" if setup else None)
    # Review 1 T5, T13: the trust file and retire-package's own guards.
    def aside(path: pathlib.Path, make):
        kept = path.with_name(path.name + ".aside")
        path.rename(kept)
        make(path, kept)
        return kept

    for name, fault, needle in (
            ("a group-writable allowed_signers", lambda nd, s: s.chmod(0o664),
             "allowed_signers is not a regular file of root's that only root can write"),
            ("a symlinked allowed_signers", lambda nd, s: aside(s, lambda p, kept: p.symlink_to(kept)),
             "allowed_signers: Too many levels of symbolic links"),
            ("an allowed_signers that is a directory", lambda nd, s: aside(s, lambda p, kept: p.mkdir()),
             "allowed_signers is not a regular file of root's that only root can write"),
            ("no package set aside", lambda nd, s: [shutil.rmtree(nd / d) for d in ("pkg.old", "pkg-public.old")],
             "no package set aside"),
            ("a set-aside package that is a symbolic link",
             lambda nd, s: aside(nd / "pkg.old", lambda p, kept: p.symlink_to(kept)), "pkg.old is not a directory"),
            ("a current package whose commit file is no commit",
             lambda nd, s: (nd / "pkg-public/commit").write_text(NEW_COMMIT[:-1] + "\n"),
             "pkg-public/commit is not a commit (40 hex digits and LF)"),
            ("a fleet.toml naming two nodes",
             lambda nd, s: (nd / "fleet/fleet.toml").write_text(
                 f'fleet_id = "{FLEET_ID}"\n\n[[node]]\nname = "gw1"\n\n[[node]]\nname = "gw2"\n'),
             "does not name one fleet_id and one node")):
        nd, root = retire_world(w, f"t5-{len(out)}")
        fault(nd, root / H.ALLOWED_SIGNERS.lstrip("/"))
        export(status, w.owner, releases=matched())
        deny(f"T5: {name}", nd, root, needle)
    nd, root = retire_world(w, "t5-root")
    export(status, w.owner, releases=matched())
    before = GF.snapshot(nd)
    r = subprocess.run([sys.executable, "-B", "-c", AS_ROOT, str(w.tree / "tools/nodehost"), "retire-package", str(nd),
                        "--status", str(status), "--root", str(root), "--trusted-uid", str(os.getuid())],
                       capture_output=True, text=True, env=git_env())
    out.append(("retire-package keep/deny: T5: as root the test seam is refused, NODEDIR byte-identical",
                r.returncode == 1 and "--root and --trusted-uid are the test seam; refused as root" in r.stderr
                and GF.snapshot(nd) == before, r.stdout + r.stderr))
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package allow: T5: the same world, as the seam's user, retires",
                rc == 0 and not (nd / "pkg.old").exists(), text))

    nd, root = retire_world(w, "g-ok")
    export(status, w.test_signer, releases=matched())
    rc, text = retire(w, nd, root, status, GF.PREFIX)
    out.append(("retire-package allow: under the prefix past the gate, the test signer's export in the prefix's "
                "allowed_signers",
                rc == 0 and not (nd / "pkg.old").exists() and (w.base / "g-ok-marker").exists(), text))
    return out + upgraded_cases(w)


def upgraded_cases(w: World) -> list:
    """Func F3: an rc and its release share one release_seq, so the export
    retires N's package only once host-setup upgrade's marker for a release
    of pkg-public's commit is there, root's alone, and the export's last
    acceptance names another boot than the marker's (round 3: gx10's own
    console, read before the restart; no time is compared)."""
    out = []
    status = w.base / "status.json"
    export(status, w.owner, releases=matched())

    def kept(name: str, fault, needle: str, prefix: str = ""):
        nd, root = retire_world(w, f"up-{len(out)}")
        fault(root)
        if prefix:
            export(status, w.test_signer, releases=matched())
        before = GF.snapshot(nd)
        rc, text = retire(w, nd, root, status, prefix)
        if prefix:
            export(status, w.owner, releases=matched())
        out.append((f"retire-package keep/deny F3: {name}: refused, NODEDIR byte-identical",
                    rc == 1 and needle in text and GF.snapshot(nd) == before, text))

    def marker_path(root, prefix=""):
        return root / H.prefixed(prefix, f"{H.VAR}/upgraded-{UPGRADED}").lstrip("/")
    kept("no upgrade marker for the commit's release", lambda root: marker_path(root).unlink(),
         f"no upgrade to commit {NEW_COMMIT} is recorded")
    kept("a marker without before_boot",
         lambda root: upgrade_marker(root, text=f"manifest_sha256={UPGRADED}\n"), "is not host-setup upgrade's")
    kept("a marker in round 2's grammar (boot=, status_time=)",
         lambda root: upgrade_marker(root, text=f"manifest_sha256={UPGRADED}\nboot={BEFORE_BOOT}\nstatus_time=50\n"),
         "is not host-setup upgrade's")
    kept("a marker whose before_boot is not 32 hex digits",
         lambda root: upgrade_marker(root, boot="A1" * 16), "is not host-setup upgrade's")
    kept("the boot running before the upgrade still last accepted",
         lambda root: upgrade_marker(root, boot=AFTER_BOOT), f"shows boot {AFTER_BOOT} last accepted, the boot "
                                                             "running before the upgrade")
    kept("a marker in round 3's grammar (no held_boots, no status_before)",
         lambda root: upgrade_marker(root, text=f"manifest_sha256={UPGRADED}\nbefore_boot={BEFORE_BOOT}\n"),
         "is not host-setup upgrade's")
    kept("a marker longer than host-setup writes one",
         # 16384: nodehost's MARKER_MAX (test_host_setup's twin pins host-setup's to it).
         lambda root: upgrade_marker(root, held=",".join([AFTER_BOOT] * (16384 // 33 + 1))),
         "is not host-setup upgrade's")
    # Round 4 (a), (b): the export signed at or before status_before (the
    # monitor's clock both sides), or naming a boot the console held.
    kept("an export signed at status_before (a tie)", lambda root: upgrade_marker(root, status="100"),
         "is not later than 100, the newest signed status")
    kept("an export signed before status_before", lambda root: upgrade_marker(root, status="101"),
         "is not later than 101")
    kept("an export naming a boot the console held", lambda root: upgrade_marker(root, held=f"{'c3' * 16},{AFTER_BOOT}"),
         f"shows boot {AFTER_BOOT} last accepted, a boot the console held")
    kept("a group-writable upgrade marker", lambda root: marker_path(root).chmod(0o664), "is not host-setup upgrade's")
    kept("an upgrade marker naming another release",
         lambda root: upgrade_marker(root, digest="ab" * 32), "is not host-setup upgrade's")

    def linked(root):
        m = marker_path(root)
        m.rename(m.with_name("elsewhere"))
        m.symlink_to(m.with_name("elsewhere"))
    kept("an upgrade marker that is a symbolic link", linked, "the upgrade marker")
    kept("an unreadable upgrade marker", lambda root: marker_path(root).chmod(0o200), "Permission denied")
    kept("under the prefix, the marker only outside it", lambda root: marker_path(root, GF.PREFIX).unlink(),
         f"no upgrade to commit {NEW_COMMIT} is recorded", GF.PREFIX)

    nd, root = retire_world(w, "up-allow")
    upgrade_marker(root, mtime=500)
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package allow: another boot than the marker's accepted retires (the marker's mtime, "
                "beyond the export's time, is not compared)",
                rc == 0 and not (nd / "pkg.old").exists() and not (nd / "pkg-public.old").exists(), text))

    nd, root = retire_world(w, "up-r4")
    upgrade_marker(root, held=",".join(f"{i:032x}" for i in range(256)), status="99")
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package allow round 4: an export signed after status_before naming a boot neither "
                "before_boot nor one of 256 held retires",
                rc == 0 and not (nd / "pkg.old").exists() and not (nd / "pkg-public.old").exists(), text))

    nd, root = retire_world(w, "up-none")
    upgrade_marker(root, boot="none")
    rc, text = retire(w, nd, root, status)
    out.append(("retire-package allow: before_boot=none (no checkpoint in the console): any boot named retires",
                rc == 0 and not (nd / "pkg.old").exists() and not (nd / "pkg-public.old").exists(), text))

    for label, boot, mark in (("an export naming no boot for the last acceptance", None, BEFORE_BOOT),
                              ("an export naming no boot, the marker's before_boot none", None, "none"),
                              ("an export naming a boot that is not 32 hex digits", "B2" * 16, BEFORE_BOOT)):
        nd, root = retire_world(w, f"up-noboot-{len(out)}")
        upgrade_marker(root, boot=mark)
        export(status, w.owner, releases=matched(), boot=boot)
        before = GF.snapshot(nd)
        rc, text = retire(w, nd, root, status)
        export(status, w.owner, releases=matched())
        out.append((f"retire-package keep/deny S2-2: {label}: refused, NODEDIR byte-identical",
                    rc == 1 and "names no boot" in text and GF.snapshot(nd) == before, text))

    # Func F15: only the pair set aside is retired.
    for name, fault, needle in (
            ("pkg.old alone (a set-aside stopped between its moves)",
             lambda nd: shutil.rmtree(nd / "pkg-public.old"), "pkg-public.old is missing beside pkg.old"),
            ("pkg-public.old alone (a retire stopped between its removals)",
             lambda nd: shutil.rmtree(nd / "pkg.old"), "pkg.old is missing beside pkg-public.old"),
            ("a pkg-public.old without its commit", lambda nd: (nd / "pkg-public.old/commit").unlink(),
             "pkg-public.old/commit")):
        nd, root = retire_world(w, f"f15-{len(out)}")
        fault(nd)
        before = GF.snapshot(nd)
        rc, text = retire(w, nd, root, status)
        out.append((f"retire-package keep/deny F15: {name}: refused, NODEDIR byte-identical",
                    rc == 1 and needle in text and GF.snapshot(nd) == before, text))
    return out


def main() -> int:
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="nodehost-") as d:
        w = World(pathlib.Path(d))
        for cases in (template_cases, config_cases, package_cases, client_conf_cases, docker_cases, retire_cases,
                      rebuild_inputs_cases):
            # A group that raises, or a fixture of it that exits, is a
            # failing case and not a crash: the groups before and after it
            # still report, each as it ends.
            try:
                results = cases(w)
            except (Exception, SystemExit) as e:  # noqa: BLE001
                broken = True
                results = [(f"{cases.__name__}: {type(e).__name__}: {e}", False, traceback.format_exc())]
            for name, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"), flush=True)
            count += len(results)
    # No count for a run that lost cases: the manifest then misses its line.
    if not broken:
        print(f"NODEHOST-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
