"""`tools/keyhost` (the key custodian's runbook steps) with the real key
tools and the test log: `init` with tools/policy, tools/release, sigsum-key
and ssh-keygen; `log-bundle` and `log-release` with a stand-in
`sigsum-submit` that logs into the test log, a policy build pinned to the
key directory's roster (test-seams), and the seams release build. Each
deny sits beside the allow it differs from in one respect.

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

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gateway_config  # noqa: E402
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
    rc, out = keyhost("init", kd, "--domain", "example.org")
    return rc == 1 and "inside the repository" in out and not kd.exists(), out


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
    out.append(("deny: an --out holding a private key's bytes", rc == 1 and "holds private key bytes" in text
                and "planted" in text, text))

    rc, text = w.bundle(d / "b")
    b = d / "b"
    ok = rc == 0 and sorted(p.name for p in b.iterdir()) == ["keys-pub", "v0.message", "v0.proof", "v0.slot"]
    if ok:
        _, message = run(w.policy, "log-message", "--ledger", w.ledger, "--keys-pub", b / "keys-pub", "--version", "0")
        vrc, vout = run(w.policy, "verify", "--keys-pub", b / "keys-pub", "--slot", b / "v0.slot", "--fleet", d / "fleet.toml")
        ok = ((b / "v0.message").read_text() == message and vrc == 0
              and (w.ledger / "proofs/0000000000.proof").read_bytes() == (b / "v0.proof").read_bytes())
        text += vout
    out.append(("allow: a bundle logged, attached, its slot verifying", ok, text))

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
    return out


def main() -> int:
    results = []
    for case in (case_init_layout, case_init_inside_repo, case_init_not_empty, case_init_existing_submitter,
                 case_init_duplicate_approver):
        with tempfile.TemporaryDirectory(prefix="keyhost-") as d:
            ok, text = case(pathlib.Path(d))
            results.append((case.__name__, ok, text))
    with tempfile.TemporaryDirectory(prefix="keyhost-") as d:
        results += world_cases(World(pathlib.Path(d)))
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"KEYHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
