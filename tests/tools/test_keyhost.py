"""`tools/keyhost` (the key custodian's runbook steps) with the real key
tools and the test log: `init` with tools/policy, tools/release, sigsum-key
and ssh-keygen; `log-bundle` and `log-release` with a stand-in
`sigsum-submit` that logs into the test log, a policy build pinned to the
key directory's roster (test-seams), and the seams release build. Then
the custodian's M10 deployment steps (deploy plan C5) on a copy of that key
directory: add-operators, record-keys, peers, genesis, record-sign and
sign, each case asserting what changed on disk, not only the exit;
`release` in a throwaway repository (its own `git init`, `make` shimmed);
and tools/keyhost-docker under a `docker` stub that records its argv. Each
--out's handoff check has a deny of its own (a planted file or secret).
Each deny sits beside the allow it differs from in one respect.

Usage: python3 tests/tools/test_keyhost.py   (in the dev container, after
`make policy-tool release-tool release-seams`)
Prints "KEYHOST-CASES <n>" and exits non-zero on any mismatch.
"""

import base64
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
sys.path.insert(0, str(ROOT / "tools"))
import gateway_config  # noqa: E402
import hostspec  # noqa: E402
import test_release as TR  # noqa: E402

TOOL = ROOT / "tools/keyhost"
POLICY = ROOT / "build/policy/target/release/policy"
PINNED_TARGET = ROOT / "build/keyhost/policy-pinned"
TESTLOG = ROOT / "tools/sigsum-testlog"
SIGSUM_KEY = "/opt/sigsum/bin/sigsum-key"
FLEET_ID = "cd" * 16
# The stand-in for sigsum-go's sigsum-submit: the message from stdin, a
# test-log proof for it to -o. PLANT, when set, also lands beside the proof
# (the leak case).
STANDIN = """#!/usr/bin/env python3
import os, shutil, subprocess, sys
out = sys.argv[sys.argv.index("-o") + 1]
message = sys.stdin.read().strip()
if os.environ.get("KH_FAIL"):
    sys.exit(3)
proof = subprocess.run([sys.executable, "-B", {testlog!r}, "proof", "--message", message], capture_output=True, check=True)
open(out, "wb").write(proof.stdout)
if os.environ.get("KH_PLANT"):
    shutil.copyfile(os.environ["KH_PLANT"], os.path.join(os.path.dirname(out), "planted"))
"""


def run(*args, env=None) -> tuple:
    r = subprocess.run([str(a) for a in args], cwd=ROOT, capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr


def keyhost(*args, env=None) -> tuple:
    return run(sys.executable, "-B", TOOL, *args, env=env)


def testlog(*args) -> str:
    return subprocess.run([sys.executable, "-B", str(TESTLOG), *args], capture_output=True, text=True, check=True).stdout


def mode(p: pathlib.Path) -> int:
    return p.stat().st_mode & 0o777


class World:
    """A key directory whose submitter is the test log's, so the stand-in's
    proofs verify; its roster pinned into a test-seams policy build; a
    ledger with version 0 signed; a release made with its release keys."""

    def __init__(self, d: pathlib.Path):
        self.d = d
        sub = d / "submitter"
        sub.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        pathlib.Path(f"{sub}.pub").write_text(testlog("submitter", "--ssh"))
        self.kd = d / "kh"
        rc, out = keyhost("init", self.kd, "--domain", "example.org", "--approver", "alice", "--approver", "bob",
                          "--submitter-key", sub)
        assert rc == 0, out
        self.standin = d / "sigsum-submit"
        self.standin.write_text(STANDIN.format(testlog=str(TESTLOG)))
        self.standin.chmod(0o755)
        pin = (self.kd / "public/roster.sha256").read_text().strip()
        r = subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", "tools/policy/Cargo.toml",
                            "--features", "test-seams", "--target-dir", str(PINNED_TARGET)],
                           cwd=ROOT, capture_output=True, text=True, env=dict(os.environ, KOZANE_POLICY_GENESIS_PIN=pin))
        assert r.returncode == 0, r.stderr
        self.policy = PINNED_TARGET / "release/policy"
        self.seams = ["--policy-bin", self.policy, "--release-bin", TR.SEAMS_BIN]
        self.ledger = d / "ledger"
        self.sign_v0()
        self.release = self.make_release()

    def sign_v0(self) -> None:
        P, kd, d = self.policy, self.kd, self.d
        assert run(P, "ledger", "init", "--dir", self.ledger, "--genesis-roster", kd / "public/roster.toml")[0] == 0
        gw = d / "gw1.toml"
        gw.write_text(gateway_config.relocated())
        rc, out = run(P, "fleet", "--out", d / "fleet.toml", "--fleet-id", FLEET_ID, gw)
        assert rc == 0, out
        (d / "p1.pk").write_bytes(bytes([1]) * 524_160)  # a Classic McEliece public key's length
        (d / "peers.toml").write_text(
            f'fleet_id = "{FLEET_ID}"\nmin_release = 0\n\n[[peers]]\nwg_pub = "{base64.b64encode(bytes([1]) * 32).decode()}"\n'
            'rp_pub_path = "p1.pk"\nallowed_ips = ["10.1.0.0/24"]\n')
        rc, out = run(P, "render", "--input", d / "peers.toml", "--fleet", d / "fleet.toml", "--ledger", self.ledger,
                      "--out", d / "draft.bin")
        assert rc == 0, out
        rc, out = run(P, "diff", "--ledger", self.ledger, "--draft", d / "draft.bin")
        diff = re.search(r"^diff_sha256=([0-9a-f]{64})$", out, re.M)[1]
        approvals = []
        for who in ("alice", "bob"):
            approvals.append(d / f"{who}.approval")
            rc, out = run(P, "approve", "--ledger", self.ledger, "--draft", d / "draft.bin", "--diff-sha256", diff,
                          "--approver-key", kd / "approvers" / who / "ed25519.key", "--approver-id", who,
                          "--head", d / f"{who}.head", "--out", approvals[-1])
            assert rc == 0, out
        rc, out = run(P, "sign", "--ledger", self.ledger, "--draft", d / "draft.bin", "--approvals", *approvals,
                      "--keys", kd / "policy-keys", "--out", d / "v0.bin")
        assert rc == 0, out

    def make_release(self) -> pathlib.Path:
        """test_release's synthetic package (its image carries the test
        submitter's trust blob), released with the key directory's keys."""
        TR.setup(self.d)
        rc, out = run(sys.executable, *TR.RELEASE[1:], "make", "--keys", self.kd / "release-keys", "--pkg", self.d / "pkg",
                      "--out", self.d / "rel", "--kozane-vm", self.d / "kozane-vm", "--allow-dirty",
                      "--release-bin", TR.SEAMS_BIN)
        assert rc == 0, out
        return self.d / "rel"

    def env(self, **extra) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("KOZANE_SIGSUM_SUBMIT", "KH_"))}
        return dict(env, KOZANE_SIGSUM_SUBMIT=str(self.standin), **extra)

    def bundle(self, out: pathlib.Path, ledger=None, **extra) -> tuple:
        return keyhost("log-bundle", self.kd, "--ledger", ledger or self.ledger, "--version", "0", "--out", out,
                       *self.seams, env=self.env(**extra))


def case_init_layout(d):
    kd = d / "kh"
    rc, out = keyhost("init", kd, "--domain", "example.org", "--approver", "alice", "--approver", "bob")
    if rc:
        return False, out
    private = [kd / "ack", kd / "sigsum-submitter", kd / "policy-keys/ed25519.key", kd / "policy-keys/ml-dsa-65.key",
               kd / "release-keys/ed25519.key", kd / "release-keys/ml-dsa-65.key", kd / "approvers/alice/ed25519.key"]
    public = [kd / "public" / f for f in ("keys-pub/ed25519.pub", "keys-pub/ml-dsa-65.pub", "keys-pub/sigsum-submitter.pub",
                                          "release-pub/ed25519.pub", "release-pub/ml-dsa-65.pub",
                                          "release-pub/sigsum-submitter.pub", "ack.allowed-signers", "dns-txt",
                                          "roster.toml", "roster.sha256")]
    _, hexkey = run(SIGSUM_KEY, "to-hex", "-k", kd / "sigsum-submitter.pub")
    _, digest = run(POLICY, "roster-digest", kd / "public/roster.toml")
    ok = (mode(kd) == 0o700 and all(mode(p) == 0o600 for p in private) and all(mode(p) == 0o644 for p in public)
          and (kd / "public/dns-txt").read_text().strip() == hexkey.strip()
          and (kd / "public/roster.sha256").read_text().strip() == digest.strip()
          and (kd / "sigsum-submit.toml").read_text() == f'key = "{kd / "sigsum-submitter"}"\ndomain = "example.org"\n'
          and (kd / "public/ack.allowed-signers").read_text().startswith("owner ssh-ed25519 ")
          and f"TXT _sigsum_v1.example.org = {hexkey.strip()}" in out)
    return ok, out


def case_init_inside_repo(d):
    kd = ROOT / "build/keyhost/inside"
    shutil.rmtree(kd, ignore_errors=True)
    try:
        rc, out = keyhost("init", kd, "--domain", "example.org")
        return rc == 1 and "inside the repository" in out and not kd.exists(), out
    finally:
        shutil.rmtree(kd, ignore_errors=True)


def case_init_not_empty(d):
    kd = d / "kh"
    kd.mkdir()
    (kd / "x").write_text("x")
    rc, out = keyhost("init", kd, "--domain", "example.org")
    return rc == 1 and "not empty" in out and [p.name for p in kd.iterdir()] == ["x"], out


def case_init_existing_submitter(d):
    sub = d / "sub"
    rc, out = run(SIGSUM_KEY, "generate", "-o", sub)
    kd = d / "kh"
    rc, out = keyhost("init", kd, "--domain", "example.org", "--submitter-key", sub)
    ok = (rc == 0 and not (kd / "sigsum-submitter").exists()
          and (kd / "sigsum-submit.toml").read_text().startswith(f'key = "{sub}"\n')
          and (kd / "public/keys-pub/sigsum-submitter.pub").read_bytes() == pathlib.Path(f"{sub}.pub").read_bytes())
    return ok, out


def case_init_duplicate_approver(d):
    kd = d / "kh"
    rc, out = keyhost("init", kd, "--domain", "example.org", "--approver", "alice", "--approver", "alice")
    return rc == 1 and "given twice" in out and not kd.exists(), out


def world_cases(w: World) -> list:
    out = []
    d = w.d

    rc, text = w.bundle(d / "fail", KH_FAIL="1")
    out.append(("deny: sigsum-submit failing attaches nothing", rc == 1
                and not (w.ledger / "proofs/0000000000.proof").exists(), text))

    rc, text = w.bundle(w.kd / "out")
    out.append(("deny: --out inside the key directory", rc == 1 and "inside the key directory" in text
                and not (w.kd / "out").exists(), text))

    leak_ledger = d / "ledger-leak"
    shutil.copytree(w.ledger, leak_ledger)
    rc, text = w.bundle(d / "leak", ledger=leak_ledger, KH_PLANT=str(w.kd / "policy-keys/ed25519.key"))
    out.append(("deny: log-bundle's --out holding a planted file", rc == 1 and "planted is not admitted" in text
                and "do not hand" in text, text))

    rc, text = w.bundle(d / "b")
    b = d / "b"
    ok = rc == 0 and sorted(p.name for p in b.iterdir()) == ["keys-pub", "ledger", "v0.message", "v0.proof", "v0.slot"]
    ok = ok and all((b / "ledger" / p.relative_to(w.ledger)).read_bytes() == p.read_bytes()
                    for p in w.ledger.rglob("*") if p.is_file())
    if ok:
        _, message = run(w.policy, "log-message", "--ledger", w.ledger, "--keys-pub", b / "keys-pub", "--version", "0")
        vrc, vout = run(w.policy, "verify", "--keys-pub", b / "keys-pub", "--slot", b / "v0.slot", "--fleet", d / "fleet.toml")
        ok = ((b / "v0.message").read_text() == message and vrc == 0
              and (w.ledger / "proofs/0000000000.proof").read_bytes() == (b / "v0.proof").read_bytes())
        text += vout
    out.append(("allow: a bundle logged, attached, its slot verifying", ok, text))

    leak_release = d / "rel-leak"
    shutil.copytree(w.release, leak_release)
    rc, text = keyhost("log-release", w.kd, "--release", w.release, "--out", d / "r", *w.seams, env=w.env())
    r = d / "r"
    ok = rc == 0 and sorted(p.name for p in r.iterdir()) == ["ack.allowed-signers", "ack.sig", "release", "release-pub",
                                                             "release.proof"]
    if ok:
        vrc, vout = run(sys.executable, *TR.RELEASE[1:], "verify", "--pub", r / "release-pub", "--release", r / "release",
                        "--allow-dirty", "--release-bin", TR.SEAMS_BIN)
        signed = b"kozane-release-v1\0" + (r / "release/manifest").read_bytes() + (r / "release/manifest.sig").read_bytes()
        data = hashlib.sha256(hashlib.sha256(signed).digest()).digest()
        ack = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(r / "ack.allowed-signers"), "-I", "owner",
                              "-n", "kozane-release-ack", "-s", str(r / "ack.sig")], input=data, capture_output=True)
        ok = vrc == 0 and ack.returncode == 0 and (r / "release/manifest.sigsum-proof").is_file()
        text += vout + ack.stdout.decode() + ack.stderr.decode()
    out.append(("allow: a release logged, attached, verifying, and acked", ok, text))
    # release-pub-sums' whole stdout is host-setup install-release's anchor
    # (S5), the release-pub log-release handed on (round 2 N5, T17).
    sums = subprocess.run([sys.executable, "-B", str(TOOL), "release-pub-sums", str(w.kd)], capture_output=True,
                          text=True, cwd=ROOT)
    try:
        listed = hostspec.parse_sha256sums(sums.stdout, hostspec.RELEASE_KEY_FILES)
    except ValueError as e:
        listed = str(e)
    want = {n: hashlib.sha256((r / "release-pub" / n).read_bytes()).hexdigest() for n in hostspec.RELEASE_KEY_FILES}
    out.append(("allow: release-pub-sums prints exactly release-pub's sha256sum lines",
                sums.returncode == 0 and listed == want and sums.stderr == "", sums.stdout + sums.stderr))
    stray = d / "kd-stray"
    shutil.copytree(w.kd, stray)
    (stray / "public/release-pub/stray.pub").write_text("SYNTHETIC\n")
    rc2, text2 = keyhost("release-pub-sums", stray)
    out.append(("deny: release-pub-sums over a release-pub with another file", rc2 == 1
                and "holds ['ed25519.pub', 'ml-dsa-65.pub', 'sigsum-submitter.pub', 'stray.pub']" in text2, text2))

    # A release `release` would refuse to hand on is never logged.
    unhanded = d / "rel-unhanded"
    shutil.copytree(w.release, unhanded)
    rc, text = keyhost("log-release", w.kd, "--release", unhanded, "--out", d / "r-again", *w.seams, env=w.env())
    out.append(("deny: log-release of a release already carrying a proof, before anything is logged", rc == 1
                and "already carries a proof" in text and not (d / "r-again/release.proof").exists(), text))
    (unhanded / "manifest.sigsum-proof").unlink()
    shutil.copyfile(w.kd / "release-keys/ed25519.key", unhanded / "notes")
    rc, text = keyhost("log-release", w.kd, "--release", unhanded, "--out", d / "r-unhanded", *w.seams, env=w.env())
    out.append(("deny: log-release of a release the hand-off check refuses, before anything is logged", rc == 1
                and "notes is not admitted" in text and not (d / "r-unhanded/release.proof").exists()
                and "sigsum-submit" not in text, text))
    rc, text = keyhost("log-release", w.kd, "--release", leak_release, "--out", d / "r-leak", *w.seams,
                       env=w.env(KH_PLANT=str(w.kd / "release-keys/ed25519.key")))
    out.append(("deny: log-release's --out holding a planted file", rc == 1 and "planted is not admitted" in text,
                text))
    return out


def snapshot(root: pathlib.Path) -> dict:
    return {p.relative_to(root).as_posix(): (p.read_bytes() if p.is_file() else None, mode(p))
            for p in sorted(root.rglob("*"))}


def plant_shim(d: pathlib.Path) -> pathlib.Path:
    """An `openssl` first on PATH that runs the real one after copying
    KH_PLANT to KH_PLANT_TO, when set: a stand-in for any producer step
    that writes a secret beside its output."""
    shim = d / "plant-bin"
    shim.mkdir(exist_ok=True)
    real = shutil.which("openssl")
    (shim / "openssl").write_text(f'#!/bin/sh\n[ -z "$KH_PLANT" ] || cp "$KH_PLANT" "$KH_PLANT_TO"\nexec {real} "$@"\n')
    (shim / "openssl").chmod(0o755)
    return shim


def head_of(ledger: pathlib.Path) -> tuple:
    """(height, body_sha256, fleet_id) of a test ledger, from its approvals."""
    heights = sorted(int(p.stem) for p in (ledger / "entries").glob("*.bin"))
    a = next((ledger / "approvals" / f"{heights[-1]:010}").glob("*"))
    f = dict(line.split("=", 1) for line in a.read_text().splitlines() if "=" in line)
    return heights[-1], f["body_sha256"], f["fleet_id"]


def operator_cases(w: World) -> list:
    """add-operators, record-keys, peers, genesis, record-sign and sign, on
    a copy of the world's key directory (its own ledger in --work)."""
    out, d, P = [], w.d / "ops", w.policy
    d.mkdir()
    kd = d / "kh"
    shutil.copytree(w.kd, kd)
    seams = ["--policy-bin", P]
    shim = plant_shim(d)

    before = snapshot(kd)
    rc, text = keyhost("add-operators", kd)
    after = snapshot(kd)
    pin = (kd / "public/roster.sha256").read_text().strip()
    new = sorted(set(after) - set(before))
    want = ["operators", *(f"operators/{n}.pem" for n in ("delete-1", "delete-2", "record-1", "record-2")),
            "public/delete-1.pub.pem", "public/delete-2.pub.pem", "public/fleet-id", "public/record-1.pub.pem",
            "public/record-2.pub.pem"]
    kept = all(after[k] == v for k, v in before.items() if k != "sigsum-submit.toml")
    config = after["sigsum-submit.toml"][0] == before["sigsum-submit.toml"][0] + f'genesis_pin = "{pin}"\n'.encode()
    modes = (after["operators"][1] == 0o700 and all(mode(kd / n) == 0o600 for n in want[1:5])
             and all(mode(kd / n) == 0o644 for n in want[5:]))
    curves = [run("openssl", "pkey", "-pubin", "-in", kd / f"public/{n}.pub.pem", "-noout", "-text")[1]
              for n in ("record-1", "delete-1")]
    fid = (kd / "public/fleet-id").read_text()
    ok = (rc == 0 and new == want and kept and config and modes and re.fullmatch(r"[0-9a-f]{32}\n", fid) is not None
          and "ED25519" in curves[0] and "P-256" in curves[1] and fid.strip() in text)
    out.append(("allow: add-operators adds the four keys, the fleet ID and the pin line, nothing else", ok,
                text + f" new={new} kept={kept} config={config} modes={modes}"))
    fid = fid.strip()

    rc, text = keyhost("add-operators", kd)
    out.append(("deny: add-operators twice changes nothing", rc == 1 and "already has operators" in text
                and snapshot(kd) == after, text))

    bare = d / "bare"
    assert keyhost("init", bare, "--domain", "example.org")[0] == 0
    rc, text = keyhost("add-operators", bare)
    out.append(("deny: add-operators without a roster", rc == 1 and "roster.sha256: No such file or directory" in text
                and not (bare / "operators").exists(), text))

    # Round 2 N6: an abbreviated flag is not the flag keyhost-docker guards.
    rc, text = keyhost("record-keys", kd, "--ou", d / "rk-abbrev")
    out.append(("deny: record-keys with an abbreviated --ou", rc == 2 and "--out" in text
                and not (d / "rk-abbrev").exists(), text))
    rc, text = keyhost("record-keys", kd, "--out", d / "rk")
    rk = d / "rk"
    # The sha256 is printed, never handed on beside the file it vouches for.
    ok = rc == 0 and sorted(p.name for p in rk.iterdir()) == ["delete-1.pub.pem", "delete-2.pub.pem", "record-keys"]
    if ok:
        der = [subprocess.run(["openssl", "pkey", "-pubin", "-in", str(kd / f"public/{n}.pub.pem"), "-outform", "DER"],
                              capture_output=True).stdout for n in ("record-1", "record-2")]
        lines = "".join(f"{fid} {x[12:].hex()}\n" for x in der)
        digest = hashlib.sha256(lines.encode()).hexdigest()
        ok = ((rk / "record-keys").read_text() == lines and all(len(x) == 44 for x in der)
              and f"record-keys sha256 = {digest}" in text
              and all((rk / f"delete-{i}.pub.pem").read_bytes() == (kd / f"public/delete-{i}.pub.pem").read_bytes()
                      for i in (1, 2)))
    out.append(("allow: record-keys writes both record keys for the fleet and the delete keys, and prints the digest",
                ok, text))

    rc, text = keyhost("record-keys", w.kd, "--out", d / "rk-nofleet")
    out.append(("deny: record-keys without a fleet ID", rc == 1 and "add-operators first" in text
                and not any((d / "rk-nofleet").iterdir()), text))

    rc, text = keyhost("record-keys", kd, "--out", d / "rk-leak",
                       env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}", KH_PLANT=str(kd / "operators/record-1.pem"),
                                KH_PLANT_TO=str(d / "rk-leak/planted")))
    out.append(("deny: record-keys' --out holding a planted file", rc == 1 and "planted is not admitted" in text, text))

    # A client's keygen entry and its Rosenpass key, and gw1's fleet file.
    rp = d / "client-rp.pub"
    rp.write_bytes(bytes([7]) * 524_160)
    rp_digest = run(P, "rp-digest", rp)[1].strip()
    wg_pub = base64.b64encode(bytes([9]) * 32).decode()

    def entry(name, wg=wg_pub, digest=rp_digest):
        p = d / name
        p.write_text(f"# kzc keygen: ...\n# rp_digest = {digest}\n[[peers]]\nwg_pub = \"{wg}\"\nrp_pub_path = \"rp.pub\"\n")
        return p

    gw = d / "gw1.toml"
    gw.write_text(gateway_config.relocated())
    for name, f in (("fleet.toml", fid), ("other-fleet.toml", FLEET_ID)):
        rc, text = run(P, "fleet", "--out", d / name, "--fleet-id", f, gw)
        assert rc == 0, text

    def peers(out_name, entry_file, fleet="fleet.toml", env=None):
        return keyhost("peers", kd, "--entry", entry_file, "--rp-pub", rp, "--allowed-ip", "10.1.0.0/24",
                       "--rule", "tcp:10.99.0.2/32:8080", "--rule", "icmp:10.99.0.0/24:0", "--fleet", d / fleet,
                       "--out", d / out_name, *seams, env=env)

    rc, text = peers("peers", entry("entry.txt"))
    pe = d / "peers"
    ok = rc == 0 and sorted(p.name for p in pe.iterdir()) == ["peers.toml", "rp.pub"]
    if ok:
        t = tomllib.loads((pe / "peers.toml").read_text())
        ok = (t["fleet_id"] == fid and t["peers"] == [{"wg_pub": wg_pub, "rp_pub_path": "rp.pub",
                                                       "allowed_ips": ["10.1.0.0/24"], "groups": ["peers"]}]
              and t["groups"][0]["rules"] == [{"dst": "10.99.0.2/32", "proto": "tcp", "port_lo": 8080, "port_hi": 8080},
                                               {"dst": "10.99.0.0/24", "proto": "icmp", "port_lo": 0, "port_hi": 0}]
              and (pe / "rp.pub").read_bytes() == rp.read_bytes())
    out.append(("allow: peers composes peers.toml from the entry, rp.pub and the fleet", ok, text))

    rc, text = peers("peers-other", entry("entry.txt"), fleet="other-fleet.toml")
    out.append(("deny: peers for another fleet", rc == 1 and "public/fleet-id is" in text
                and not any((d / "peers-other").iterdir()), text))
    rc, text = peers("peers-digest", entry("entry-digest.txt", digest="0" * 64))
    out.append(("deny: peers whose rp.pub is not the entry's", rc == 1 and "rp_digest is" in text
                and not any((d / "peers-digest").iterdir()), text))
    approver = bytes.fromhex((kd / "approvers/alice/ed25519.key").read_text().strip())
    rc, text = peers("peers-leak", entry("entry-leak.txt", wg=base64.b64encode(approver).decode()))
    out.append(("deny: peers' --out holding a key directory secret in base64", rc == 1
                and "holds a secret's bytes (base64)" in text, text))

    # genesis: the first call stages, the second approves and signs.
    work = d / "work"
    rc, text = keyhost("sign", kd, "--work", work, "--draft", d / "nothing", *seams)
    out.append(("deny: sign before any genesis", rc == 1 and "the first one is keyhost genesis" in text
                and not work.exists(), text))

    def genesis(*extra):
        return keyhost("genesis", kd, "--work", work, *extra, *seams)

    rc, text = genesis("--fleet", d / "fleet.toml", "--peers", pe / "peers.toml")
    m = re.search(r"^diff_sha256=([0-9a-f]{64})$", text, re.M)
    digest = m[1] if m else ""
    _, vout = run(P, "verify", "--ledger", work / "ledger", "--keys-pub", kd / "public/keys-pub")
    ok = (rc == 0 and m is not None and (work / "diff.sha256").read_text() == digest + "\n"
          and (work / "draft.bin").is_file() and vout.strip() == "policy: ledger verifies (genesis, empty)")
    out.append(("allow: genesis' first call stages the draft, prints its digest and leaves the ledger empty", ok,
                text + vout))
    draft = (work / "draft.bin").read_bytes() if ok else b""

    rc, text = genesis("--fleet", d / "fleet.toml", "--peers", pe / "peers.toml")
    out.append(("deny: genesis over an existing --work without --restart", rc == 1 and "--restart" in text
                and (work / "draft.bin").read_bytes() == draft, text))

    rc, text = genesis("--diff-sha256", "f" * 64)
    _, vout = run(P, "verify", "--ledger", work / "ledger", "--keys-pub", kd / "public/keys-pub")
    out.append(("deny: genesis with another diff approves nothing", rc == 1 and "nothing is approved" in text
                and vout.strip() == "policy: ledger verifies (genesis, empty)" and not (work / "heads").exists()
                and not (work / "ledger/approvals/0000000000").exists() and (work / "draft.bin").is_file(), text))

    rc, text = genesis("--fleet", d / "fleet.toml", "--peers", pe / "peers.toml", "--restart")
    m = re.search(r"^diff_sha256=([0-9a-f]{64})$", text, re.M)
    out.append(("allow: genesis --restart stages the draft again", rc == 0 and m is not None and m[1] == digest, text))

    rc, text = genesis("--diff-sha256", digest)
    _, vout = run(P, "verify", "--ledger", work / "ledger", "--keys-pub", kd / "public/keys-pub")
    ok = (rc == 0 and vout.strip() == "policy: ledger verifies up to version 0" and not (work / "draft.bin").exists()
          and sorted(p.name for p in (work / "heads").iterdir()) == ["alice.head", "bob.head"]
          and sorted(p.name for p in (work / "ledger/approvals/0000000000").iterdir())
          == ["alice.approval", "bob.approval"])
    out.append(("allow: genesis with the printed digest approves as each approver and signs v0", ok, text + vout))

    rc, text = genesis("--fleet", d / "fleet.toml", "--peers", pe / "peers.toml", "--restart")
    out.append(("deny: genesis --restart once v0 is signed", rc == 1 and "the genesis is done" in text, text))

    # record-sign: a record for the ledger head, and two that are not.
    height, body, fleet = head_of(work / "ledger")
    fields = {"body_sha256": body, "fleet_id": fleet, "node": "gw1", "reset_at_provision": "1",
              "srk_name": "000b" + "ab" * 32, "v0": str(height)}

    def record(name, **change):
        p = d / name
        p.write_text("".join(f"{k}={change.get(k, v)}\n" for k, v in fields.items()))
        return p

    gw1 = record("gw1.record")
    rc, text = keyhost("record-sign", kd, "--work", work, "--record", gw1, "--out", d / "sigs", *seams)
    sigs = d / "sigs"
    ok = rc == 0 and sorted(p.name for p in sigs.iterdir()) == ["gw1.record.sig1", "gw1.record.sig2"]
    for i in (1, 2):
        if not ok:
            break
        m = re.fullmatch(r"sig=([0-9a-f]+):([0-9a-f]+)\n", (sigs / f"gw1.record.sig{i}").read_text())
        der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(kd / f"public/record-{i}.pub.pem"), "-outform",
                              "DER"], capture_output=True).stdout
        (d / "msg").write_bytes(b"kozane-reprovision-v1\0" + gw1.read_bytes())
        (d / "sig").write_bytes(bytes.fromhex(m[2]) if m else b"")
        v = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(kd / f"public/record-{i}.pub.pem"),
                            "-rawin", "-in", str(d / "msg"), "-sigfile", str(d / "sig")], capture_output=True)
        ok = m is not None and m[1] == der.hex() and v.returncode == 0
    out.append(("allow: record-sign signs the head's record with both record keys", ok, text))

    for name, change in (("v0", {"v0": str(height + 1)}), ("body_sha256", {"body_sha256": "0" * 64}),
                         ("fleet_id", {"fleet_id": "0" * 32})):
        rc, text = keyhost("record-sign", kd, "--work", work, "--record", record(f"bad-{name}.record", **change),
                           "--out", d / f"sigs-{name}", *seams)
        out.append((f"deny: record-sign of a record whose {name} is not the ledger head's", rc == 1
                    and "nothing is signed" in text and not any((d / f"sigs-{name}").iterdir()), text))

    rc, text = keyhost("record-sign", kd, "--work", work, "--record", gw1, "--out", d / "sigs-leak", *seams,
                       env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}", KH_PLANT=str(kd / "operators/record-2.pem"),
                                KH_PLANT_TO=str(d / "sigs-leak/planted")))
    out.append(("deny: record-sign's --out holding a planted file", rc == 1 and "planted is not admitted" in text, text))

    # sign: version 1 from a new draft, staged then approved.
    (pe / "peers.toml").write_text((pe / "peers.toml").read_text().replace("10.1.0.0/24", "10.1.1.0/24"))
    rc, text = run(P, "render", "--input", pe / "peers.toml", "--fleet", d / "fleet.toml", "--ledger", work / "ledger",
                   "--out", d / "v1.draft")
    assert rc == 0, text

    def sign(*extra):
        return keyhost("sign", kd, "--work", work, *extra, *seams)

    rc, text = sign("--draft", d / "v1.draft")
    m = re.search(r"^diff_sha256=([0-9a-f]{64})$", text, re.M)
    out.append(("allow: sign's first call stages the next draft", rc == 0 and m is not None
                and (work / "draft.bin").read_bytes() == (d / "v1.draft").read_bytes(), text))
    rc, text2 = sign("--draft", d / "v1.draft")
    out.append(("deny: sign over a pending draft without --restart", rc == 1 and "--restart replaces it" in text2, text2))
    rc, text2 = sign("--diff-sha256", m[1] if m else "0" * 64)
    _, vout = run(P, "verify", "--ledger", work / "ledger", "--keys-pub", kd / "public/keys-pub")
    out.append(("allow: sign with the printed digest signs version 1", rc == 0
                and vout.strip() == "policy: ledger verifies up to version 1", text2 + vout))
    return out


RELEASE_MAKE = """#!/bin/sh
echo "$@" >> "$KH_MAKE_LOG"
for a; do case "$a" in OUT=*) out=${a#OUT=} ;; esac; done
mkdir "$out" && printf 'manifest\\n' > "$out/manifest"
[ -z "$KH_PLANT" ] || cat "$KH_PLANT" >> "$out/manifest"
"""


def release_cases(w: World) -> list:
    """keyhost release in a throwaway repository (its own `git init`, never
    the shared .git) holding tools/keyhost and tools/handoff.py, with
    `make` shimmed: the commit and clean-tree refusals, and the call."""
    out, d = [], w.d / "rel-repo"
    repo = d / "repo"
    (repo / "tools").mkdir(parents=True)
    for f in ("keyhost", "handoff.py", "pin.py"):
        shutil.copyfile(ROOT / "tools" / f, repo / "tools" / f)
    (repo / "README").write_text("throwaway\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    vcs = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "throwaway"]):
        subprocess.run(vcs + args, env=env, check=True, capture_output=True)
    head = subprocess.run(vcs + ["rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True).stdout.strip()
    shim = d / "bin"
    shim.mkdir()
    (shim / "make").write_text(RELEASE_MAKE)
    (shim / "make").chmod(0o755)
    log = d / "make.log"

    def release(name, commit, **extra):
        pkg = d / f"pkg-{name}"
        pkg.mkdir()
        (pkg / "published.img").write_bytes(b"image")
        if commit is not None:
            (pkg / "commit").write_text(commit)
        log.write_text("")
        r = subprocess.run([sys.executable, "-B", str(repo / "tools/keyhost"), "release", str(w.kd), "--pkg", str(pkg),
                            "--out", str(d / f"out-{name}")], capture_output=True, text=True,
                           env=dict(env, PATH=f"{shim}:{env['PATH']}", KH_MAKE_LOG=str(log), **extra))
        return r.returncode, r.stdout + r.stderr, log.read_text(), pkg

    rc, text, calls, pkg = release("ok", head + "\n")
    o = d / "out-ok"
    want = f"-s -C {repo} release KEYS={w.kd / 'release-keys'} PKG={pkg} OUT={o / 'release'}\n"
    out.append(("allow: release runs make release once the package's commit is HEAD and the tree clean",
                rc == 0 and calls == want and (o / "release/manifest").read_text() == "manifest\n", text + calls))
    for name, commit, needle in (("other", "0" * 40 + "\n", "this checkout is"),
                                 ("dirty-pkg", head + "-dirty\n", "this checkout is"),
                                 ("no-commit", None, "commit is missing")):
        rc, text, calls, _ = release(name, commit)
        out.append((f"deny: release of a package whose commit is {name}", rc == 1 and needle in text and calls == ""
                    and not any((d / f"out-{name}").iterdir()), text))
    (repo / "README").write_text("changed\n")
    rc, text, calls, _ = release("dirty-tree", head + "\n")
    out.append(("deny: release from a checkout with changes", rc == 1 and "has changes" in text and calls == "", text))
    (repo / "README").write_text("throwaway\n")
    rc, text, calls, _ = release("leak", head + "\n", KH_PLANT=str(w.kd / "release-keys/ml-dsa-65.key"))
    out.append(("deny: release's --out holding a key directory secret", rc == 1
                and "holds a secret's bytes" in text and calls != "", text))
    # The config names the key's path and the domain, which the shipped
    # launcher may hold as strings (the owner's first production release).
    rc, text, calls, _ = release("config", head + "\n", KH_PLANT=str(w.kd / "sigsum-submit.toml"))
    out.append(("allow: release's --out holding sigsum-submit.toml's text (no secret)", rc == 0, text))
    return out


def docker_cases(w: World) -> list:
    """tools/keyhost-docker under a `docker` stub that records its argv."""
    out, d = [], w.d / "docker"
    here = d / "here"
    here.mkdir(parents=True)
    shim = d / "bin"
    shim.mkdir()
    log = d / "docker.argv"
    (shim / "docker").write_text('#!/bin/sh\nfor a; do printf "%s\\0" "$a"; done > "$KH_DOCKER_LOG"\n')
    (shim / "docker").chmod(0o755)
    # M11 plan D18: the image by its ID and the verified tag object's id,
    # as `make -C docker verified` prints them (test_deploy_doc has the
    # refusals).
    image, oid = "sha256:" + "5e" * 32, "7a" * 20
    env = dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}", KH_DOCKER_LOG=str(log), KOZANE_IMAGE=image,
               KOZANE_TAG_OID=oid)

    def docker(cwd, *args):
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(ROOT / "tools/keyhost-docker"), *map(str, args)], cwd=cwd, capture_output=True,
                           text=True, env=env)
        return r.returncode, r.stdout + r.stderr, log.read_text().split("\0")[:-1] if log.exists() else None

    def mounts(argv):
        return sorted(argv[i + 1] for i, a in enumerate(argv) if a == "--mount")

    sub_home = w.d  # the world's submitter key lives in its temp dir, outside KEYDIR
    rc, text, argv = docker(here, "log-bundle", w.kd, "--ledger", "l", "--version", "0", "--out", "o")
    pin = w.kd / "public/roster.sha256"
    want = sorted([f"type=bind,src={ROOT},dst=/work", f"type=bind,src={w.kd},dst={w.kd}",
                   f"type=bind,src={here},dst={here}", f"type=bind,src={sub_home},dst={sub_home},readonly",
                   f"type=volume,src=kozane-cargo-{oid},dst=/home/dev/.cargo/registry"])
    ok = rc == 0 and argv is not None and mounts(argv) == want
    if ok:
        i = argv.index("-c")
        ok = (argv[i - 2] == image and argv[i + 2:i + 5] == ["keyhost", str(pin), "log-bundle"] and 'GENESIS_PIN_FILE="$pin"' in argv[i + 1]
              and "tools/pin.py check" in argv[i + 1] and argv[-6:] == ["--ledger", "l", "--version", "0", "--out", "o"])
    out.append(("allow: keyhost-docker mounts the repo, KEYDIR, the cwd and the submitter's directory read-only, "
                "and pins the build to roster.sha256", ok, text + repr(argv)))

    rc, text, argv = docker(here, "init", d / "kh-new", "--domain", "example.org")
    ok = rc == 0 and argv is not None
    if ok:
        i = argv.index("-c")
        ok = argv[i + 2:i + 4] == ["keyhost", ""] and str(d / "kh-new") in argv
    out.append(("allow: keyhost-docker init builds without a pin", ok, text + repr(argv)))

    for name, path in (("an absolute path", d / "elsewhere"), ("a path climbing out", "../elsewhere")):
        rc, text, argv = docker(here, "log-bundle", w.kd, "--ledger", "l", "--version", "0", "--out", path)
        out.append((f"deny: keyhost-docker --out outside KEYDIR and the cwd, {name}", rc == 2
                    and "outside KEYDIR and the current directory" in text and argv is None, text))
    rc, text, argv = docker(here, "genesis", w.kd, "--work", w.kd / "w")
    out.append(("allow: keyhost-docker --work inside KEYDIR", rc == 0 and argv is not None, text))
    # A macOS key host: its realpath has no -m (the owner's z1mn).
    (shim / "realpath").write_text('#!/bin/sh\n[ "$1" = -m ] && { echo "realpath: illegal option -- m" >&2; exit 64; }\n'
                                   f'exec {shutil.which("realpath")} "$@"\n')
    (shim / "realpath").chmod(0o755)
    rc, text, argv = docker(here, "record-keys", w.kd, "--out", "record-keys")
    out.append(("allow: keyhost-docker on a realpath without -m (macOS)", rc == 0 and argv is not None
                and argv[-2:] == ["--out", "record-keys"], text))
    rc, text, argv = docker(here, "record-keys", w.kd, "--out", "new/../../elsewhere")
    out.append(("deny: keyhost-docker --out climbing out below a missing directory", rc == 2
                and ". or .. below a missing directory" in text and argv is None, text))
    (shim / "realpath").unlink()
    # Round 2 N6: `--flag=value` would slip the guard; refused outright.
    rc, text, argv = docker(here, "record-keys", w.kd, f"--out={d / 'elsewhere'}")
    out.append(("deny: keyhost-docker --out=VALUE", rc == 2 and "write --flag value, not --flag=value" in text
                and argv is None, text))

    nopin = d / "kh-nopin"
    shutil.copytree(w.kd, nopin)
    (nopin / "public/roster.sha256").unlink()
    rc, text, argv = docker(here, "genesis", nopin, "--work", "w")
    out.append(("deny: keyhost-docker without KEYDIR's roster.sha256", rc == 2 and "roster.sha256 is missing" in text
                and argv is None, text))

    # Its own directory under build/, removed again: build/keyhost also
    # holds the persistent pinned policy target.
    inside = ROOT / "build/keyhost/docker-cwd"
    shutil.rmtree(inside, ignore_errors=True)
    inside.mkdir(parents=True)
    try:
        rc, text, argv = docker(inside, "log-bundle", w.kd, "--out", "o")
        out.append(("deny: keyhost-docker run from inside the repository", rc == 2 and "outside the repository" in text
                    and argv is None and not any(inside.iterdir()), text))
        # R47: a link outside the repository into it is judged where it leads,
        # not by its spelling ($PWD is what a shell's logical pwd reports).
        alias = w.d / "alias-into-repo"
        alias.symlink_to(inside)
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(ROOT / "tools/keyhost-docker"), "log-bundle", str(w.kd), "--out", "o"], cwd=alias,
                           capture_output=True, text=True, env=dict(env, PWD=str(alias)))
        out.append(("deny: keyhost-docker run through a link into the repository", r.returncode == 2
                    and "outside the repository" in r.stdout + r.stderr and not log.exists()
                    and not any(inside.iterdir()), r.stdout + r.stderr))
    finally:
        shutil.rmtree(inside, ignore_errors=True)
    return out


def main() -> int:
    results = []
    for case in (case_init_layout, case_init_inside_repo, case_init_not_empty, case_init_existing_submitter,
                 case_init_duplicate_approver):
        with tempfile.TemporaryDirectory(prefix="keyhost-") as d:
            ok, text = case(pathlib.Path(d))
            results.append((case.__name__, ok, text))
    with tempfile.TemporaryDirectory(prefix="keyhost-") as d:
        w = World(pathlib.Path(d))
        results += world_cases(w)
        results += operator_cases(w)
        results += release_cases(w)
        results += docker_cases(w)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"KEYHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
