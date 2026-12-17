"""`tools/keyhost` (the key custodian's runbook steps) with the real key
tools and the test log: `init` with tools/policy, tools/release, sigsum-key
and ssh-keygen; `log-bundle` and `log-release` with a stand-in
`sigsum-submit` that logs into the test log, a policy build pinned to the
key directory's roster (test-seams), and the seams release build. Then
the custodian's M10 deployment steps (deploy plan C5) on a copy of that key
directory: add-operators, record-keys, peers, genesis, record-sign and
sign, each case asserting what changed on disk, not only the exit;
`release` in a throwaway repository (its own `git init`, tools/release.py
a stand-in);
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
import shlex
import shutil
import signal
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
        rc, out = TR.launcher_record(self.d)
        assert rc == 0, out
        rc, out = TR.run(*TR.RELEASE, "make", "--keys", str(self.kd / "release-keys"), "--pkg", str(self.d / "pkg"),
                         "--out", str(self.d / "rel"), "--kozane-vm", str(self.d / "kozane-vm"), "--launcher-record",
                         str(self.d / "kozane-vm.record"), "--allow-dirty", "--release-bin", TR.SEAMS_BIN)
        assert rc == 0, out
        return self.d / "rel"

    def env(self, **extra) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("KOZANE_SIGSUM_SUBMIT", "KOZANE_CHECKED", "KH_"))}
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
    # Untouched copies for the phased runs (M11 D18 split), and a key
    # directory holding only what the submit phase's container shows.
    phased_ledger, phased_release = d / "ledger-phased", d / "rel-phased"
    shutil.copytree(w.ledger, phased_ledger)
    for name in ("ledger-changed", "ledger-late", "ledger-pin", "ledger-attached", "ledger-unattached"):
        shutil.copytree(w.ledger, d / name)
    for name in ("rel-phased", "rel-early", "rel-leak2", "rel-changed", "rel-retry", "rel-late", "rel-swap",
                 "rel-carried", "rel-again", "rel-named"):
        shutil.copytree(w.release, d / name)
    part = d / "kd-part"
    shutil.copytree(w.kd / "public", part / "public")
    shutil.copyfile(w.kd / "sigsum-submit.toml", part / "sigsum-submit.toml")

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
    out.append(("allow: log-release attaches the proof to the copy it hands on and leaves the release it was given as "
                "it was", rc == 0 and not (w.release / "manifest.sigsum-proof").exists()
                and sorted(os.listdir(w.release)) == sorted(os.listdir(d / "rel-phased")), text))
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
    shutil.copytree(r / "release", unhanded)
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

    def carried(o, which, extra) -> dict:
        """`extra` with KOZANE_CHECKED_FILE as keyhost-docker names it to
        the phases after `check`: a copy of --out/checked made after the
        check, beside --out."""
        o = pathlib.Path(o)
        if which == "check" or "KOZANE_CHECKED_FILE" in extra or not (o / "checked").is_file():
            return extra
        copy = o.parent / f".carried-{o.name}"
        if not copy.exists():
            shutil.copyfile(o / "checked", copy)
        return dict(extra, KOZANE_CHECKED_FILE=str(copy))

    def phases(cmd, args, o, submit_kd=part, **extra):
        """cmd's check, submit and finish phases; submit with `submit_kd`."""
        said = []
        for phase, kd in (("check", w.kd), ("submit", submit_kd), ("finish", w.kd)):
            if phase == "submit":
                extra = carried(o, phase, extra)
            rc, text = keyhost(cmd, kd, *args, "--out", o, "--phase", phase, *w.seams, env=w.env(**extra))
            said.append(text)
            if rc:
                return rc, "".join(said)
        return 0, "".join(said)

    rc, text = phases("log-release", ["--release", phased_release], d / "rp")
    out.append(("allow: log-release in three phases, the submit phase with only public/, the config and the "
                "submitter key", rc == 0 and sorted(p.name for p in (d / "rp").iterdir())
                == ["ack.allowed-signers", "ack.sig", "release", "release-pub", "release.proof"], text))
    rc, text = phases("log-bundle", ["--ledger", phased_ledger, "--version", "0"], d / "bp")
    out.append(("allow: log-bundle in three phases, the submit phase with only public/, the config and the "
                "submitter key", rc == 0 and sorted(p.name for p in (d / "bp").iterdir())
                == ["keys-pub", "ledger", "v0.message", "v0.proof", "v0.slot"], text))
    rc, text = keyhost("log-release", w.kd, "--release", d / "rel-early", "--out", d / "rp-early", "--phase", "check",
                       *w.seams, env=w.env())
    rc2, text2 = keyhost("log-release", w.kd, "--release", d / "rel-early", "--out", d / "rp-early", "--phase",
                         "finish", *w.seams, env=w.env(**carried(d / "rp-early", "finish", {})))
    out.append(("deny: log-release's finish phase before its submit phase", rc == 0 and rc2 == 1
                and "run the phases in order" in text2, text + text2))

    def phase(cmd, args, o, which, kd=None, **extra):
        return keyhost(cmd, kd or w.kd, *args, "--out", o, "--phase", which, *w.seams,
                       env=w.env(**carried(o, which, extra)))

    rel_args = ["--release", d / "rel-changed"]
    rc, text = phase("log-release", rel_args, d / "rp-changed", "check")
    with open(d / "rel-changed/published.img", "ab") as f:
        f.write(b"\0")
    rc2, text2 = phase("log-release", rel_args, d / "rp-changed", "submit", part)
    out.append(("deny: log-release's submit phase over a release changed since the check phase, before anything is "
                "logged", rc == 0 and rc2 == 1 and "differ from what the check phase saw" in text2
                and not (d / "rp-changed/release.proof").exists(), text + text2))
    bundle_args = ["--ledger", d / "ledger-changed", "--version", "0"]
    rc, text = phase("log-bundle", bundle_args, d / "bp-changed", "check")
    (d / "ledger-changed/planted").write_text("SYNTHETIC\n")
    rc2, text2 = phase("log-bundle", bundle_args, d / "bp-changed", "submit", part)
    out.append(("deny: log-bundle's submit phase over a ledger changed since the check phase, before anything is "
                "logged", rc == 0 and rc2 == 1 and "differ from what the check phase saw" in text2
                and not (d / "bp-changed/v0.proof").exists(), text + text2))
    rel_args = ["--release", d / "rel-retry"]
    said = [phase("log-release", rel_args, d / "rp-retry", "check"),
            phase("log-release", rel_args, d / "rp-retry", "submit", part, KH_FAIL="1"),
            phase("log-release", rel_args, d / "rp-retry", "submit", part),
            phase("log-release", rel_args, d / "rp-retry", "finish")]
    out.append(("allow: log-release's submit phase run again after it failed, then finished", [rc for rc, _ in said]
                == [0, 1, 0, 0] and not (d / "rp-retry/checked").exists()
                and (d / "rp-retry/ack.sig").is_file(), "".join(t for _, t in said)))
    leak2 = d / "rel-leak2"
    rc, text = phases("log-release", ["--release", leak2], d / "rp-leak", KH_PLANT=str(w.d / "submitter"))
    out.append(("deny: log-release's finish phase over an --out the submit phase planted a file in", rc == 1
                and "run the phases in order" in text and not (d / "rp-leak/ack.sig").exists(), text))

    # The finish side of the binding: inputs changed after the log entry
    # was made are neither attached, acked nor handed on.
    rel_args = ["--release", d / "rel-late"]
    said = [phase("log-release", rel_args, d / "rp-late", "check"),
            phase("log-release", rel_args, d / "rp-late", "submit", part)]
    with open(d / "rel-late/published.img", "ab") as f:
        f.write(b"\0")
    said.append(phase("log-release", rel_args, d / "rp-late", "finish"))
    out.append(("deny: log-release's finish phase over a release changed since the check phase", [rc for rc, _ in said]
                == [0, 0, 1] and "differ from what the check phase saw" in said[-1][1]
                and not (d / "rp-late/ack.sig").exists() and not (d / "rp-late/release").exists(),
                "".join(t for _, t in said)))
    bundle_args = ["--ledger", d / "ledger-late", "--version", "0"]
    said = [phase("log-bundle", bundle_args, d / "bp-late", "check"),
            phase("log-bundle", bundle_args, d / "bp-late", "submit", part)]
    (d / "ledger-late/planted").write_text("SYNTHETIC\n")
    said.append(phase("log-bundle", bundle_args, d / "bp-late", "finish"))
    out.append(("deny: log-bundle's finish phase over a ledger changed since the check phase", [rc for rc, _ in said]
                == [0, 0, 1] and "differ from what the check phase saw" in said[-1][1]
                and not (d / "bp-late/ledger").exists() and not (d / "ledger-late/proofs/0000000000.proof").exists(),
                "".join(t for _, t in said)))
    # The networked phase may rewrite --out/checked along with the inputs:
    # finish judges against the record keyhost-docker read before it ran.
    rel_args = ["--release", d / "rel-swap"]
    said = [phase("log-release", rel_args, d / "rp-swap", "check")]
    said.append(phase("log-release", rel_args, d / "rp-swap", "submit", part))
    with open(d / "rel-swap/published.img", "ab") as f:
        f.write(b"\0")
    said.append(phase("log-release", rel_args, d / "rp-swap-2", "check"))
    shutil.copyfile(d / "rp-swap-2/checked", d / "rp-swap/checked")
    said.append(phase("log-release", rel_args, d / "rp-swap", "finish"))
    out.append(("deny: log-release's finish phase over a release and --out/checked both rewritten after the check "
                "phase, against the record carried apart", [rc for rc, _ in said] == [0, 0, 0, 1]
                and "differ from what the check phase saw" in said[-1][1] and not (d / "rp-swap/ack.sig").exists(),
                "".join(t for _, t in said)))
    rel_args = ["--release", d / "rel-carried"]
    said = [phase("log-release", rel_args, d / "rp-carried", "check")]
    rc, text = keyhost("log-release", part, *rel_args, "--out", d / "rp-carried", "--phase", "submit", *w.seams,
                       env=w.env())
    out.append(("deny: log-release's submit phase without KOZANE_CHECKED_FILE, before anything is logged",
                said[0][0] == 0 and rc == 1 and "KOZANE_CHECKED_FILE" in text
                and not (d / "rp-carried/release.proof").exists(), said[0][1] + text))
    phase("log-release", ["--release", d / "rel-early"], d / "rp-twice", "check")
    rc, text = phase("log-release", ["--release", d / "rel-early"], d / "rp-twice", "check")
    out.append(("deny: log-release's check phase again over an --out an earlier check made: a new --out", rc == 1
                and "starts again from check with a new --out" in text, text))
    rel_args = ["--release", d / "rel-again"]
    said = [phase("log-release", rel_args, d / "rp-again-1", "check"),
            phase("log-release", rel_args, d / "rp-again-1", "submit", part, KH_FAIL="1"),
            phase("log-release", rel_args, d / "rp-again-2", "check"),
            phase("log-release", rel_args, d / "rp-again-2", "submit", part),
            phase("log-release", rel_args, d / "rp-again-2", "finish")]
    out.append(("allow: a log-release that failed starts again from the check phase with a new --out",
                [rc for rc, _ in said] == [1 if i == 1 else 0 for i in range(5)]
                and (d / "rp-again-2/ack.sig").is_file(), "".join(t for _, t in said)))
    # A real check's --out, named through a link with its true record
    # carried: only the link guard stands between it and the log.
    target = d / "rp-phased-target"
    rc0, text0 = phase("log-release", ["--release", d / "rel-early"], target, "check")
    link = d / "rp-link"
    link.symlink_to(target, target_is_directory=True)
    rc, text = phase("log-release", ["--release", d / "rel-early"], link, "submit", part,
                     KOZANE_CHECKED_FILE=carried(target, "submit", {})["KOZANE_CHECKED_FILE"])
    out.append(("deny: log-release's submit phase over an --out that is a link", rc0 == 0 and rc == 1
                and "is not the directory the check phase made" in text and os.listdir(target) == ["checked"],
                text0 + text))
    # log-bundle's finish attaches into the ledger it is given: a ledger
    # already holding that version's proof is not logged again.
    attached = d / "ledger-attached"
    (attached / "proofs").mkdir(exist_ok=True)
    (attached / "proofs/0000000000.proof").write_text("SYNTHETIC\n")
    rc, text = phase("log-bundle", ["--ledger", attached, "--version", "0"], d / "bp-attached", "check")
    out.append(("deny: log-bundle's check phase over a ledger already carrying the version's proof, before anything "
                "is logged", rc == 1 and "was logged and attached" in text
                and not (d / "bp-attached/checked").exists(), text))
    rc, text = keyhost("log-bundle", w.kd, "--ledger", attached, "--version", "0", "--out", d / "bp-attached-all",
                       *w.seams, env=w.env())
    out.append(("deny: log-bundle in one run over a ledger already carrying the version's proof, before anything is "
                "logged", rc == 1 and "was logged and attached" in text
                and not (d / "bp-attached-all/v0.proof").exists(), text))
    # Only that version's proof refuses: the next version over it checks.
    rc, text = phase("log-bundle", ["--ledger", attached, "--version", "1"], d / "bp-next", "check")
    out.append(("allow: log-bundle's check phase for version 1 over a ledger carrying version 0's proof", rc == 0
                and (d / "bp-next/checked").is_file(), text))
    # KOZANE_CHECKED_FILE names the copy itself: not a link to it, not a
    # directory.
    rel_args = ["--release", d / "rel-named"]
    rc0, text0 = phase("log-release", rel_args, d / "rp-named", "check")
    copy = pathlib.Path(carried(d / "rp-named", "submit", {})["KOZANE_CHECKED_FILE"])
    (d / "named-link").symlink_to(copy)
    (d / "named-dir").mkdir()
    for named, name in (
            (d / "named-link", "deny: log-release's submit phase with KOZANE_CHECKED_FILE a link to the record"),
            (d / "named-dir", "deny: log-release's submit phase with KOZANE_CHECKED_FILE a directory")):
        rc, text = phase("log-release", rel_args, d / "rp-named", "submit", part, KOZANE_CHECKED_FILE=str(named))
        out.append((name, rc0 == 0 and rc == 1 and "names no file" in text
                    and not (d / "rp-named/release.proof").exists(), text0 + text))
    # log-bundle's check phase judges the policy build's pin before the
    # entry is made: the shipped build here carries none of this fleet's.
    rc, text = keyhost("log-bundle", w.kd, "--ledger", d / "ledger-pin", "--version", "0", "--out", d / "bp-pin",
                       "--phase", "check", env=w.env())
    out.append(("deny: log-bundle's check phase with a policy build not pinned to the roster, before anything is "
                "logged", rc == 1 and "(D6)" in text and not (d / "bp-pin/v0.proof").exists(), text))

    # finish-from-ledger (M11 C10): version 0 logged and attached to
    # w.ledger above, its --out made again from the ledger alone. A
    # sigsum-submit that counts its calls: any call is a leaf.
    counting = d / "counting-submit"
    counting.write_text(f"#!/bin/sh\necho called >> {d / 'submit-calls'}\nexit 3\n")
    counting.chmod(0o755)
    before = snapshot(w.ledger)

    def finish(ledger, o, *extra):
        return keyhost("finish-from-ledger", w.kd, "--ledger", ledger, "--version", "0", "--out", o, *extra, *w.seams,
                       env=dict(w.env(), KOZANE_SIGSUM_SUBMIT=str(counting)))

    rc, text = finish(w.ledger, d / "ffl")
    o = d / "ffl"
    ok = rc == 0 and sorted(p.name for p in o.iterdir()) == ["keys-pub", "ledger", "v0.message", "v0.proof", "v0.slot"]
    if ok:
        vrc, vout = run(w.policy, "verify", "--keys-pub", o / "keys-pub", "--slot", o / "v0.slot", "--fleet",
                        d / "fleet.toml")
        ok = (vrc == 0 and (o / "v0.message").read_bytes() == (b / "v0.message").read_bytes()
              and (o / "v0.proof").read_bytes() == (w.ledger / "proofs/0000000000.proof").read_bytes()
              and snapshot(o / "ledger") == before)
        text += vout
    out.append(("allow: finish-from-ledger writes log-bundle's outputs from the attached proof, the slot verifying",
                ok, text))
    out.append(("allow: finish-from-ledger logs nothing (sigsum-submit never runs) and leaves the ledger as it was",
                rc == 0 and not (d / "submit-calls").exists() and snapshot(w.ledger) == before, text))
    rc, text = finish(d / "ledger-unattached", d / "ffl-unattached")
    out.append(("deny: finish-from-ledger over a ledger with no attached proof of the version", rc == 1
                and "has no attached proof" in text and not (d / "ffl-unattached").exists()
                and not (d / "submit-calls").exists(), text))
    bad = d / "ledger-ffl-bad"
    shutil.copytree(w.ledger, bad)
    (bad / "proofs/0000000001.proof").write_text("SYNTHETIC\n")
    rc, text = finish(bad, d / "ffl-bad")
    out.append(("deny: finish-from-ledger over a ledger policy verify --ledger refuses", rc == 1
                and "policy verify" in text and not (d / "ffl-bad").exists(), text))
    rc, text = finish(w.ledger, d / "ffl-phase", "--phase", "check")
    out.append(("deny: finish-from-ledger given --phase: never one of log-bundle's phases", rc == 2
                and "--phase" in text and not (d / "ffl-phase").exists(), text))
    # log-bundle's own finish is unchanged: an --out holding a proof and no
    # check record is still refused.
    (d / "bp-norecord").mkdir()
    shutil.copyfile(w.ledger / "proofs/0000000000.proof", d / "bp-norecord/v0.proof")
    rc, text = phase("log-bundle", ["--ledger", w.ledger, "--version", "0"], d / "bp-norecord", "finish")
    out.append(("deny: log-bundle's finish phase over an --out with a proof and no check record", rc == 1
                and "run the phases in order" in text and sorted(os.listdir(d / "bp-norecord")) == ["v0.proof"], text))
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

    # render (M11 C6): peers.toml's one `min_release = 0` line set on a
    # copy beside it, rendered over --work's ledger.
    peers_text = (pe / "peers.toml").read_text()

    def render(name, *extra, peers=pe / "peers.toml", policy=seams):
        return keyhost("render", kd, "--work", work, "--peers", peers, "--fleet", d / "fleet.toml", "--min-release",
                       "3", "--out", d / name, *extra, *policy)

    (pe / "by-hand.toml").write_text(peers_text.replace("min_release = 0\n", "min_release = 3\n"))
    rc, text = run(P, "render", "--input", pe / "by-hand.toml", "--fleet", d / "fleet.toml", "--ledger",
                   work / "ledger", "--out", d / "by-hand.draft")
    assert rc == 0, text
    (pe / "by-hand.toml").unlink()
    rc, text = render("v2.draft")
    out.append(("allow: render sets the one min_release = 0 line and renders the draft, the copy removed", rc == 0
                and (d / "v2.draft").read_bytes() == (d / "by-hand.draft").read_bytes()
                and (pe / "peers.toml").read_text() == peers_text
                and sorted(p.name for p in pe.iterdir()) == ["peers.toml", "rp.pub"], text))
    rc, text = sign("--draft", d / "v2.draft")
    m = re.search(r"^diff_sha256=([0-9a-f]{64})$", text, re.M)
    rc2, text2 = sign("--diff-sha256", m[1] if m else "0" * 64)
    _, vout = run(P, "verify", "--ledger", work / "ledger", "--keys-pub", kd / "public/keys-pub")
    out.append(("allow: sign --draft takes render's draft and signs version 2 with min_release 3", rc == 0
                and re.search(r"min_release.*3", text) is not None and rc2 == 0
                and vout.strip() == "policy: ledger verifies up to version 2", text + text2 + vout))
    for name, peers_change, needle in (
            ("no min_release = 0 line", peers_text.replace("min_release = 0\n", "min_release = 2\n"),
             "holds 0 `min_release = 0` lines"),
            ("two min_release = 0 lines", peers_text + "min_release = 0\n", "holds 2 `min_release = 0` lines")):
        f, draft = pe.parent / f"peers-{len(out)}.toml", f"draft-{len(out)}"
        f.write_text(peers_change)
        rc, text = render(draft, peers=f)
        out.append((f"deny: render over a peers.toml with {name}", rc == 1 and needle in text
                    and not (d / draft).exists() and not list(pe.parent.glob(".peers-*")), text))
    rc, text = render("draft-pin", policy=[])
    out.append(("deny: render with a policy build pinned to another roster than KEYDIR's", rc == 1 and "(D6)" in text
                and not (d / "draft-pin").exists(), text))
    (d / "draft-there").write_text("SYNTHETIC\n")
    rc, text = render("draft-there")
    out.append(("deny: render over an existing --out", rc == 1 and "nothing is overwritten" in text
                and (d / "draft-there").read_text() == "SYNTHETIC\n", text))
    return out


# tools/release.py's stand-in: its arguments logged, a manifest made.
RELEASE_STUB = """import os, sys
args = sys.argv[1:]
with open(os.environ["KH_MAKE_LOG"], "a") as f:
    f.write(" ".join(args) + "\\n")
out = args[args.index("--out") + 1]
os.mkdir(out)
with open(os.path.join(out, "manifest"), "wb") as f:
    f.write(b"manifest\\n")
    if os.environ.get("KH_PLANT"):
        f.write(open(os.environ["KH_PLANT"], "rb").read())
"""


def release_cases(w: World) -> list:
    """keyhost release in a throwaway repository (its own `git init`, never
    the shared .git) holding tools/keyhost and tools/handoff.py, with a
    stand-in tools/release.py: the commit and clean-tree refusals, and the
    call, which builds nothing (M11 D18 split)."""
    out, d = [], w.d / "rel-repo"
    repo = d / "repo"
    (repo / "tools").mkdir(parents=True)
    for f in ("keyhost", "handoff.py", "pin.py"):
        shutil.copyfile(ROOT / "tools" / f, repo / "tools" / f)
    (repo / "tools/release.py").write_text(RELEASE_STUB)
    (repo / "README").write_text("throwaway\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    vcs = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.org"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "throwaway"]):
        subprocess.run(vcs + args, env=env, check=True, capture_output=True)
    head = subprocess.run(vcs + ["rev-parse", "HEAD"], env=env, check=True, capture_output=True, text=True).stdout.strip()
    log = d / "make.log"

    def release(name, commit, *args, **extra):
        pkg = d / f"pkg-{name}"
        pkg.mkdir()
        (pkg / "published.img").write_bytes(b"image")
        if commit is not None:
            (pkg / "commit").write_text(commit)
        log.write_text("")
        r = subprocess.run([sys.executable, "-B", str(repo / "tools/keyhost"), "release", str(w.kd), "--pkg", str(pkg),
                            "--out", str(d / f"out-{name}"), *args], capture_output=True, text=True,
                           env=dict(env, KH_MAKE_LOG=str(log), **extra))
        return r.returncode, r.stdout + r.stderr, log.read_text(), pkg

    launcher = ["--kozane-vm", "/l/kozane-vm", "--launcher-record", "/l/rec"]
    rc, text, calls, pkg = release("ok", head + "\n", *launcher)
    o = d / "out-ok"
    want = (f"make --keys {w.kd / 'release-keys'} --pkg {pkg} --out {o / 'release'} --kozane-vm /l/kozane-vm "
            f"--launcher-record /l/rec\n")
    out.append(("allow: release runs release.py make on the built launcher's record once the package's commit is "
                "HEAD and the tree clean", rc == 0 and calls == want
                and (o / "release/manifest").read_text() == "manifest\n", text + calls))
    # Named by the launcher stage, never defaulted (round 12, S12-2).
    for args, name in (([], "deny: release without --kozane-vm and --launcher-record"),
                       (launcher[:2], "deny: release with --kozane-vm alone"),
                       (launcher[2:], "deny: release with --launcher-record alone")):
        rc, text, calls, _ = release(f"pair-{len(args)}-{(args or ['none'])[0].strip('-')}", head + "\n", *args)
        out.append((name, rc == 2 and "required" in text and calls == "", text + calls))
    rc, text, calls, _ = release("pair-empty", head + "\n", "--kozane-vm", "", "--launcher-record", "")
    out.append(("deny: release with --kozane-vm and --launcher-record empty", rc == 1
                and "named, neither empty" in text and calls == "" and not (d / "out-pair-empty").exists(), text + calls))
    for args, slug, name in ((["--kozane-vm", "", *launcher[2:]], "vm", "deny: release with --kozane-vm empty"),
                             ([*launcher[:2], "--launcher-record", ""], "record",
                              "deny: release with --launcher-record empty")):
        rc, text, calls, _ = release(f"empty-{slug}", head + "\n", *args)
        out.append((name, rc == 1 and "named, neither empty" in text and calls == ""
                    and not (d / f"out-empty-{slug}").exists(), text + calls))
    for name, commit, needle in (("other", "0" * 40 + "\n", "this checkout is"),
                                 ("dirty-pkg", head + "-dirty\n", "this checkout is"),
                                 ("no-commit", None, "commit is missing")):
        rc, text, calls, _ = release(name, commit, *launcher)
        out.append((f"deny: release of a package whose commit is {name}", rc == 1 and needle in text and calls == ""
                    and not any((d / f"out-{name}").iterdir()), text))
    (repo / "README").write_text("changed\n")
    rc, text, calls, _ = release("dirty-tree", head + "\n", *launcher)
    out.append(("deny: release from a checkout with changes", rc == 1 and "has changes" in text and calls == "", text))
    (repo / "README").write_text("throwaway\n")
    rc, text, calls, _ = release("leak", head + "\n", *launcher, KH_PLANT=str(w.kd / "release-keys/ml-dsa-65.key"))
    out.append(("deny: release's --out holding a key directory secret", rc == 1
                and "holds a secret's bytes" in text and calls != "", text))
    # The config names the key's path and the domain, which the shipped
    # launcher may hold as strings (the owner's first production release).
    rc, text, calls, _ = release("config", head + "\n", *launcher, KH_PLANT=str(w.kd / "sigsum-submit.toml"))
    out.append(("allow: release's --out holding sigsum-submit.toml's text (no secret)", rc == 0, text))
    return out


# `docker` for keyhost-docker: every call logged, \037-ended words ended by
# \036 (a word may hold a newline: the stages' scripts); `volume ls` lists
# KH_DOCKER_VOLUMES; `image inspect` of kozane-dev:<KOZANE_TAG_OID>, and
# of nothing else, prints KH_DOCKER_IMAGE_ID (none: it fails); kozane-st
# is no container unless KH_DOCKER_WORKER is `up` (or another value: the
# daemon cannot be asked). A `--phase
# check` run leaves --out/checked, as keyhost's does (KH_DOCKER_NO_CHECKED:
# it does not; KH_DOCKER_CHECKED_LINK: a link); a run naming
# KOZANE_CHECKED_FILE appends that file to KH_DOCKER_LOG.carried. The
# KH_DOCKER_FAIL_AT-th `run` fails; at the KH_DOCKER_SIGNAL_AT-th the script
# is sent KH_DOCKER_SIGNAL (INT by default).
DOCKER_STUB = r"""#!/bin/sh
{ for a; do printf '%s\037' "$a"; done; printf '\036'; } >> "$KH_DOCKER_LOG"
case "$1 ${2:-}" in
"volume ls") cat "$KH_DOCKER_VOLUMES" ;;
"image inspect")
	[ "$*" = "image inspect --format {{.Id}} kozane-dev:$KOZANE_TAG_OID" ] && [ -n "${KH_DOCKER_IMAGE_ID:-}" ] || exit 1
	echo "$KH_DOCKER_IMAGE_ID" ;;
"container inspect")
	[ "$*" = "container inspect --format {{.Name}} kozane-st" ] || exit 125
	case "${KH_DOCKER_WORKER:-}" in
	"") echo "Error: No such container: kozane-st" >&2; exit 1 ;;
	up) echo /kozane-st ;;
	*) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;;
	esac ;;
"run "*)
	n=$(($(cat "$KH_DOCKER_LOG.runs" 2>/dev/null || echo 0) + 1))
	echo "$n" > "$KH_DOCKER_LOG.runs"
	[ "$n" != "${KH_DOCKER_SIGNAL_AT:-}" ] || { kill -"${KH_DOCKER_SIGNAL:-INT}" "$PPID"; sleep 1; }
	[ "$n" != "${KH_DOCKER_FAIL_AT:-}" ] || exit 1
	w= o= phase= prev=
	for a; do
		case "$prev" in -w) w=$a ;; --out) o=$a ;; --phase) phase=$a ;; esac
		case "$a" in KOZANE_CHECKED_FILE=*) cat "${a#KOZANE_CHECKED_FILE=}" >> "$KH_DOCKER_LOG.carried" ;; esac
		prev=$a
	done
	if [ "$phase" = check ] && [ -z "${KH_DOCKER_NO_CHECKED:-}" ]; then
		case "$o" in /*) ;; *) o=$w/$o ;; esac
		mkdir -p "$o"
		if [ -n "${KH_DOCKER_CHECKED_LINK:-}" ]; then
			echo "release SYNTHETIC published.img" > "$o.elsewhere" && ln -s "$o.elsewhere" "$o/checked"
		else
			echo "release SYNTHETIC published.img" > "$o/checked"
		fi
	fi ;;
esac
"""


# keyhost-docker's checkout guard reads its checkout's .git/config as a
# file, then asks git about the checkout (`-C __REPO__`), with a cleared
# environment. __REPO__ is a checkout of the test's own, made by `git
# init`: the guard judges its .git and .git/config for real. The stub reads
# __CONF__ and answers a clean checkout at the tag, unless its
# STUB_GIT_HEAD / STUB_GIT_TAGGED (`none`: no answer, and no such tag
# object), STUB_GIT_CONFIG (`none`: no answer, `values`: none for a
# value), STUB_GIT_DIR / STUB_GIT_TREE (`none`: no answer),
# STUB_GIT_STATUS / STUB_GIT_REFS (`none`: no answer, else the answer) say
# otherwise; with STUB_GIT_SIGNAL the status sends that signal
# to the keyhost-docker shell that asked, the child of the test
# (STUB_TEST_PID) it runs in, and to nothing at or above the test. Every
# other git call is the real one.
# git_tree_cases runs the guard against real git.
GIT_STUB = r"""#!/bin/sh
[ ! -f "__CONF__" ] || . "__CONF__"
case " $* " in
*" config --file __REPO__/.git/config "*)
	[ "${STUB_GIT_CONFIG:-}" != none ] || exit 1
	case " $* " in *" --get-all "*) [ "${STUB_GIT_CONFIG:-}" != values ] || exit 1 ;; esac ;;
esac
if [ "${1:-}" = -C ] && [ "${2:-}" = "__REPO__" ]; then
	at=c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0
	case " $* " in
	*" rev-parse --verify -q HEAD "*) [ "${STUB_GIT_HEAD:-}" != none ] || exit 1; echo "${STUB_GIT_HEAD:-$at}" ;;
	*" cat-file -t "*) [ "${STUB_GIT_TAGGED:-}" != none ] || exit 1; echo tag ;;
	*"^{commit} "*) [ "${STUB_GIT_TAGGED:-}" != none ] || exit 1; echo "${STUB_GIT_TAGGED:-$at}" ;;
	*" --absolute-git-dir "*) [ "${STUB_GIT_DIR:-}" != none ] || exit 1; echo "__REPO__/.git" ;;
	*" read-tree HEAD "*) [ "${STUB_GIT_TREE:-}" != none ] || exit 1 ;;
	*" status "*)
		[ "${STUB_GIT_STATUS:-}" != none ] || exit 1
		if [ -n "${STUB_GIT_SIGNAL:-}" ]; then
			# The status runs in a subshell of keyhost-docker, which the test
			# ran: up from here to the test's child, and only that.
			p=$PPID
			while :; do
				pp=$(sed 's/.*) [^ ]* \([0-9]*\) .*/\1/' "/proc/$p/stat")
				[ "$pp" != "$STUB_TEST_PID" ] || break
				[ "$pp" -gt 1 ] || { echo "stub git: no child of the test ($STUB_TEST_PID) above $$" >&2; exit 125; }
				p=$pp
			done
			case "$(tr '\0' ' ' < "/proc/$p/cmdline")" in
			*tools/keyhost-docker*) kill -"$STUB_GIT_SIGNAL" "$p" ;;
			*) echo "stub git: the test's child $p runs no tools/keyhost-docker" >&2; exit 125 ;;
			esac
		fi
		printf '%s' "${STUB_GIT_STATUS:-}" ;;
	*" for-each-ref "*) [ "${STUB_GIT_REFS:-}" != none ] || exit 1; printf '%s' "${STUB_GIT_REFS:-}" ;;
	*) echo "stub git: $*" >&2; exit 125 ;;
	esac
	exit
fi
exec __GIT__ "$@"
"""


def docker_cases(w: World) -> list:
    """tools/keyhost-docker under a `docker` stub that records its calls:
    which container sees what (M11 D18 split), and the path guards."""
    out, d = [], w.d / "docker"
    here = d / "here"
    here.mkdir(parents=True)
    shim = d / "bin"
    shim.mkdir()
    log, volumes = d / "docker.log", d / "docker.volumes"
    (shim / "docker").write_text(DOCKER_STUB)
    (shim / "docker").chmod(0o755)
    git_conf = d / "git-stub.conf"
    # The checkout keyhost-docker runs from: its own, as `git init` makes
    # it (a self-test copy of the repository has no .git).
    repo = d / "checkout"
    (repo / "tools").mkdir(parents=True)
    shutil.copy2(ROOT / "tools/keyhost-docker", repo / "tools/keyhost-docker")
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True,
                   env=dict({k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, HOME=str(d),
                            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"))
    (shim / "git").write_text(GIT_STUB.replace("__GIT__", shutil.which("git")).replace("__REPO__", str(repo))
                              .replace("__CONF__", str(git_conf)))
    (shim / "git").chmod(0o755)
    # M11 plan D18: the image by its ID and the verified tag object's id,
    # as `make -C docker verified` prints them (test_deploy_doc has the
    # refusals), and the two volumes it made.
    image, oid = "sha256:" + "5e" * 32, "7a" * 20
    registry, tools = f"kozane-cargo-{oid}", f"kozane-tools-{oid}"
    env = dict({k: v for k, v in os.environ.items() if not k.startswith(("KH_", "KOZANE_"))},
               PATH=f"{shim}:{os.environ['PATH']}", KH_DOCKER_LOG=str(log),
               KH_DOCKER_VOLUMES=str(volumes),
               KH_DOCKER_IMAGE_ID=image, KOZANE_IMAGE=image, KOZANE_TAG_OID=oid)
    checkout = f"type=bind,src={repo},dst=/work,readonly"
    cargo = f"type=volume,src={registry},dst=/home/dev/.cargo/registry"
    pin = w.kd / "public/roster.sha256"
    key = pathlib.Path(tomllib.loads((w.kd / "sigsum-submit.toml").read_text())["key"])

    def docker(cwd, *args, listed=(registry, tools), **extra):
        git_conf.write_text(f"STUB_TEST_PID={os.getpid()}\n"
                            + "".join(f"{k}={shlex.quote(v)}\n" for k, v in extra.items() if k.startswith("STUB_GIT_")))
        extra = {k: v for k, v in extra.items() if not k.startswith("STUB_GIT_")}
        log.unlink(missing_ok=True)
        pathlib.Path(f"{log}.runs").unlink(missing_ok=True)
        pathlib.Path(f"{log}.carried").unlink(missing_ok=True)
        volumes.write_text("".join(f"{v}\n" for v in listed))
        # A runner started under nohup hands its children SIGHUP ignored,
        # which no trap of theirs can undo: keyhost-docker gets the default.
        r = subprocess.run(["sh", str(repo / "tools/keyhost-docker"), *map(str, args)], cwd=cwd, capture_output=True,
                           text=True, env={k: v for k, v in dict(env, **extra).items() if v is not None},
                           preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_DFL))
        calls = [c.split("\037")[:-1] for c in log.read_text().split("\036")[:-1]] if log.exists() else []
        # The runs that hand a build volume to the dev user are judged by
        # owned(); the others are the steps.
        return (r.returncode, r.stdout + r.stderr, [c for c in calls if c[:1] == ["run"] and "--user" not in c],
                calls)

    def owned(calls) -> list:
        """The volumes handed to the dev user, each by root in a container
        that sees that volume alone, with no network; None if any differs."""
        names = []
        for c in calls:
            if c[:1] == ["run"] and "--user" in c:
                m = re.fullmatch(r"type=volume,src=([^,]+),dst=/v", c[c.index("--mount") + 1])
                if not (c[1:13] == ["--rm", "--user", "0", "--network", "none", "--cap-drop", "ALL", "--cap-add",
                                    "CHOWN", "--security-opt", "no-new-privileges", "--mount"] and m
                        and c[14:] == [image, "chown", "dev:dev", "/v"]):
                    return None
                names.append(m[1])
        return names

    def split(run):
        """(its options but the mounts, in order; the mounts, sorted; the
        command after the image) of a `docker run`."""
        i = run.index(image)
        opts, plain, mounts, j = run[1:i], [], [], 0
        while j < len(opts):
            if opts[j] == "--mount" and j + 1 < len(opts):
                mounts.append(opts[j + 1])
                j += 2
            else:
                plain.append(opts[j])
                j += 1
        return plain, sorted(mounts), run[i + 1:]

    # Each step's options but its mounts, whole and in order: nothing else
    # (no --privileged, --pid, --device, --cap-add, --network host) passes.
    # Every dev container drops every capability, with no-new-privileges.
    env_pins = ["-e", f"KOZANE_IMAGE={image}", "-e", f"KOZANE_TAG_OID={oid}"]
    HARD = ["--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    FETCH = ["--rm", *HARD, "-w", "/work"]
    TOOLS = ["--rm", *HARD, "--network", "none", "-e", "CARGO_NET_OFFLINE=true", "-w", "/work"]
    LFETCH = ["--rm", *HARD, "-w", "/work/host"]
    LBUILD = ["--rm", *HARD, "--network", "none", "-e", "CARGO_NET_OFFLINE=true", *env_pins, "-w", "/work"]
    KEY = ["--rm", "-i", *HARD, *env_pins, "-w", str(here), "--network", "none"]
    # After the check phase, a copy of its record beside --out is named
    # (KOZANE_CHECKED_FILE, its directory's name random: matched apart).
    CARRIED = ["--rm", "-i", *HARD, *env_pins, "-e", "KOZANE_CHECKED_FILE=<copy>", "-w", str(here)]
    SUBMIT, FINISH = CARRIED, [*CARRIED, "--network", "none"]

    def carried_opts(opts):
        """opts with the copy's path, if it is one keyhost-docker makes in
        the cwd, as <copy>."""
        return [re.sub(rf"^KOZANE_CHECKED_FILE={re.escape(str(here))}/\.keyhost-checked\.[A-Za-z0-9]{{6}}/checked$",
                       "KOZANE_CHECKED_FILE=<copy>", o) for o in opts]

    def fetch_and_tools(runs, with_pin=True):
        """The first two runs: the tools' crates fetched with network and no
        key, then built with --network none, no key, only the pin."""
        if len(runs) < 2:
            return False
        (fo, fm, fc), (to, tm, tc) = split(runs[0]), split(runs[1])
        want = sorted([checkout, cargo, f"type=volume,src={tools},dst=/work/build"]
                      + ([f"type=bind,src={pin},dst={pin},readonly"] if with_pin else []))
        return (fo == FETCH and fm == sorted([checkout, cargo]) and "cargo fetch --locked" in fc[-1]
                and to == TOOLS and tm == want and "make -s -C /work policy-tool release-tool" in tc[2]
                and 'GENESIS_PIN_FILE="$pin" make' in tc[2] and "tools/pin.py check" in tc[2]
                and tc[4] == (str(pin) if with_pin else ""))

    tools_ro = f"type=volume,src={tools},dst=/work/build,readonly"
    rc, text, runs, calls = docker(here, "record-keys", w.kd, "--out", "o")
    ok = (rc == 0 and len(runs) == 3 and fetch_and_tools(runs) and owned(calls) == [tools]
          and ["image", "inspect", "--format", "{{.Id}}", f"kozane-dev:{oid}"] in calls)
    if ok:
        opts, mounts, cmd = split(runs[2])
        ok = (opts == KEY and mounts == sorted([checkout, tools_ro, f"type=bind,src={w.kd},dst={w.kd}",
                                                  f"type=bind,src={here},dst={here}",
                                                  f"type=bind,src={key.parent},dst={key.parent},readonly"])
              and cmd == ["python3", "-B", "/work/tools/keyhost", "record-keys", str(w.kd), "--out", "o"])
    out.append(("allow: keyhost-docker fetches with network and no key, builds with neither, then runs keyhost "
                "offline with KEYDIR, the cwd, the submitter's directory read-only and the tools read-only",
                ok, text + repr(runs)))

    rc, text, runs, _ = docker(here, "init", d / "kh-new", "--domain", "example.org")
    out.append(("allow: keyhost-docker init builds without a pin", rc == 0 and len(runs) == 3
                and fetch_and_tools(runs, with_pin=False) and str(d / "kh-new") in runs[2], text + repr(runs)))

    rc, text, runs, calls = docker(here, "release", w.kd, "--pkg", "p", "--out", "o")
    ok = rc == 0 and len(runs) == 5 and fetch_and_tools(runs)
    if ok:
        (fo, fm, fc), (bo, bm, bc), (ko, km, kc) = split(runs[2]), split(runs[3]), split(runs[4])
        lcargo = re.fullmatch(f"type=volume,src=(kozane-launcher-cargo-{oid}-[0-9a-f]{{16}}),"
                              r"dst=/home/dev/\.cargo/registry", fm[1] if len(fm) == 2 else "")
        lbuild = [m for m in bm if m.startswith(f"type=volume,src=kozane-launcher-build-{oid}-")]
        ok = bool(lcargo) and len(lbuild) == 1 \
            and owned(calls) == [tools, lbuild[0].split(",")[1].removeprefix("src=")]
    if ok:
        lbuild_name = lbuild[0].split(",")[1].removeprefix("src=")
        # What the build stage writes under /work/build is what the key
        # stage names under /home/dev/launcher.
        ok = (fo == LFETCH and fm == sorted([checkout, lcargo[0]]) and fc == ["cargo", "fetch", "--locked"]
              and bo == LBUILD and bm == sorted([checkout, lcargo[0], f"type=volume,src={lbuild_name},dst=/work/build"])
              and "make -s -C /work host-launcher &&" in bc[-1]
              and "release.py launcher-record --out /work/build/launcher.record &&" in bc[-1]
              and "cp /work/build/host/target/release/kozane-vm /work/build/kozane-vm" in bc[-1]
              and ko == KEY and km == sorted([checkout, tools_ro, f"type=bind,src={w.kd},dst={w.kd}",
                                              f"type=bind,src={here},dst={here}",
                                              f"type=bind,src={key.parent},dst={key.parent},readonly",
                                              f"type=volume,src={lbuild_name},dst=/home/dev/launcher,readonly"])
              and kc[-4:] == ["--kozane-vm", "/home/dev/launcher/kozane-vm",
                              "--launcher-record", "/home/dev/launcher/launcher.record"]
              and calls[-1] == ["volume", "rm", "-f", lcargo[1], lbuild_name])
    out.append(("allow: keyhost-docker release builds the launcher apart, with no key, no tools and --network none, "
                "into this run's volumes, which the offline keyhost sees read-only and which go after", ok,
                text + repr(calls)))
    if ok:
        rc, text, runs2, _ = docker(here, "release", w.kd, "--pkg", "p", "--out", "o")
        out.append(("allow: keyhost-docker release makes new launcher volumes each run", rc == 0 and len(runs2) == 5
                    and split(runs2[3])[1] != split(runs[3])[1], text))

    full = sorted([checkout, tools_ro, f"type=bind,src={w.kd},dst={w.kd}", f"type=bind,src={here},dst={here}",
                   f"type=bind,src={key.parent},dst={key.parent},readonly"])
    for cmd, extra, name in (
            ("log-bundle", ["--ledger", "l", "--version", "0"],
             "allow: keyhost-docker log-bundle checks and finishes offline with all of KEYDIR, and reaches the log "
             "seeing only public/, the config and the submitter key and its .pub, the cwd read-only and --out alone "
             "writable, the check's record carried to submit and finish"),
            ("log-release", ["--release", "r"],
             "allow: keyhost-docker log-release checks and finishes offline with all of KEYDIR, and reaches the log "
             "seeing only public/, the config and the submitter key and its .pub, the cwd read-only and --out alone "
             "writable, the check's record carried to submit and finish")):
        shutil.rmtree(here / "o", ignore_errors=True)
        rc, text, runs, _ = docker(here, cmd, w.kd, *extra, "--out", "o")
        ok = rc == 0 and len(runs) == 5 and fetch_and_tools(runs)
        if ok:
            (co, cm, cc), (so, sm, sc), (eo, em, ec) = split(runs[2]), split(runs[3]), split(runs[4])
            ro = [w.kd / "public", w.kd / "sigsum-submit.toml", key, pathlib.Path(f"{key}.pub"), here]
            carried = pathlib.Path(f"{log}.carried")
            ok = (co == KEY and cm == full and cc[-2:] == ["--phase", "check"]
                  and carried_opts(so) == SUBMIT
                  and sm == sorted([checkout, tools_ro, f"type=bind,src={here / 'o'},dst={here / 'o'}",
                                    *(f"type=bind,src={p},dst={p},readonly" for p in ro)])
                  and sc[3:5] == [cmd, str(w.kd)] and sc[-2:] == ["--phase", "submit"]
                  and carried_opts(eo) == FINISH and em == full and ec[-2:] == ["--phase", "finish"]
                  # Both phases read what check left, and the copy goes.
                  and carried.is_file() and carried.read_text() == 2 * (here / "o/checked").read_text()
                  and not list(here.glob(".keyhost-checked.*")))
        out.append((name, ok, text + repr(runs)))
    # render (M11 C6) sees KEYDIR's public/ alone, read-only, offline; no
    # other KEYDIR path is mounted.
    public_ro = f"type=bind,src={w.kd / 'public'},dst={w.kd / 'public'},readonly"
    render_args = ["--work", "w", "--peers", "p/peers.toml", "--fleet", "f.toml", "--min-release", "3", "--out", "o"]
    rc, text, runs, _ = docker(here, "render", w.kd, *render_args)
    ok = rc == 0 and len(runs) == 3 and fetch_and_tools(runs)
    if ok:
        opts, mounts, cmd = split(runs[2])
        ok = (opts == KEY and mounts == sorted([checkout, tools_ro, public_ro, f"type=bind,src={here},dst={here}"])
              and [m for m in mounts if str(w.kd) in m] == [public_ro]
              and cmd == ["python3", "-B", "/work/tools/keyhost", "render", str(w.kd), *render_args])
    out.append(("allow: keyhost-docker render runs offline with KEYDIR's public/ read-only and the cwd, no key "
                "mounted", ok, text + repr(runs)))
    rc, text, runs, _ = docker(here, "render", w.kd, *render_args[:2], "--peers", w.kd / "peers.toml",
                               *render_args[4:])
    out.append(("deny: keyhost-docker render with an input inside KEYDIR", rc == 2
                and "sees only the keys it uses" in text and runs == [], text))
    rc, text, runs, _ = docker(w.kd, "render", w.kd, *render_args)
    out.append(("deny: keyhost-docker render run from KEYDIR", rc == 2 and "run it from outside KEYDIR" in text
                and runs == [], text))
    rc, text, runs, _ = docker(here, "finish-from-ledger", w.kd, "--ledger", "l", "--version", "0", "--out", "o")
    out.append(("allow: keyhost-docker finish-from-ledger runs one offline container with all of KEYDIR, no phase",
                rc == 0 and len(runs) == 3 and split(runs[2])[0] == KEY and split(runs[2])[1] == full
                and "--phase" not in runs[2], text + repr(runs)))
    # The record keyhost-docker hands on is the one check left, read before
    # submit runs; a check that left none stops the run there.
    shutil.rmtree(here / "o", ignore_errors=True)
    rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", KH_DOCKER_NO_CHECKED="1")
    out.append(("deny: keyhost-docker log-release whose check phase left no record: no submit", rc == 1
                and "left no" in text and len(runs) == 3, text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", KH_DOCKER_CHECKED_LINK="1")
    out.append(("deny: keyhost-docker log-release whose check record is a link: no submit", rc == 1
                and "left no" in text and len(runs) == 3, text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    # Whatever is mounted by its own name is no link, for every subcommand.
    for f, cmd, name in (
            ("public", "log-release", "deny: keyhost-docker log-release with public/ a link"),
            ("sigsum-submit.toml", "log-release", "deny: keyhost-docker log-release with sigsum-submit.toml a link"),
            ("public", "record-keys", "deny: keyhost-docker record-keys with public/ a link"),
            ("public/roster.sha256", "record-keys", "deny: keyhost-docker record-keys with the roster pin a link")):
        linked = d / f"kd-link-{cmd}-{f.replace('/', '-')}"
        shutil.copytree(w.kd, linked, symlinks=True)
        target = linked / f"{f.replace('/', '-')}.real"
        (linked / f).rename(target)
        (linked / f).symlink_to(target)
        args = ["--release", "r"] if cmd == "log-release" else []
        rc, text, runs, _ = docker(here, cmd, linked, *args, "--out", "o")
        out.append((name, rc == 2 and "is a link; it is mounted by its own name" in text and runs == [], text))
    # keyhost reads the config with tomllib, keyhost-docker with sed: only
    # init's and add-operators' lines, each name once, are read at all.
    for slug, change, name in (
            ("quoted", lambda t: re.sub(r'(?m)^key = "(.*)"$', r"key = '\1'", t),
             "deny: keyhost-docker with the config's key line not as init writes it"),
            ("table", lambda t: t + '[t]\nkey = "/elsewhere"\n', "deny: keyhost-docker with a table in the config"),
            ("escape", lambda t: re.sub(r'(?m)^key = "(.*)"$', r'key = "\1\\x"', t),
             "deny: keyhost-docker with an escape in the config's key"),
            ("triple", lambda t: re.sub(r'(?m)^key = "(.*)"$', r'key = """\1"""', t),
             "deny: keyhost-docker with a triple-quoted key in the config"),
            ("twice", lambda t: t + re.search(r'(?m)^key = ".*"$', t)[0] + "\n",
             "deny: keyhost-docker with the config's key given twice"),
            ("domain-twice", lambda t: t + 'domain = "example.net"\n',
             "deny: keyhost-docker with the config's domain given twice"),
            ("pin-twice", lambda t: t + 2 * f'genesis_pin = "{"ab" * 32}"\n',
             "deny: keyhost-docker with the config's genesis_pin given twice")):
        shaped = d / f"kd-config-{slug}"
        shutil.copytree(w.kd, shaped)
        toml = shaped / "sigsum-submit.toml"
        toml.write_text(change(toml.read_text()))
        rc, text, runs, _ = docker(here, "record-keys", shaped, "--out", "o")
        out.append((name, rc == 2 and "is not as init and add-operators write it" in text and runs == [], text))
    # The config as `keyhost add-operators` leaves it, with genesis_pin: what
    # every later command of the ceremony runs over.
    pinned = d / "kd-config-pinned"
    shutil.copytree(w.kd, pinned)
    toml = pinned / "sigsum-submit.toml"
    toml.write_text(toml.read_text() + f'genesis_pin = "{"ab" * 32}"\n')
    for cmd, args, name in (("record-keys", [], "allow: keyhost-docker record-keys over a config with its genesis_pin"),
                            ("log-release", ["--release", "r"],
                             "allow: keyhost-docker log-release over a config with its genesis_pin")):
        shutil.rmtree(here / "o", ignore_errors=True)
        rc, text, runs, _ = docker(here, cmd, pinned, *args, "--out", "o")
        out.append((name, rc == 0 and len(runs) == (3 if cmd == "record-keys" else 5), text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    unread = d / "kd-config-dir"
    shutil.copytree(w.kd, unread)
    (unread / "sigsum-submit.toml").unlink()
    (unread / "sigsum-submit.toml").mkdir()
    rc, text, runs, _ = docker(here, "record-keys", unread, "--out", "o")
    out.append(("deny: keyhost-docker with a config it cannot read", rc == 2
                and "is not as init and add-operators write it" in text and runs == [], text))
    # S11-2: a key host is never a self-test worker.
    for state, name, needle in (("up", "deny: keyhost-docker on a host running the self-test worker's container",
                                 "a key host is never a worker"),
                                ("down", "deny: keyhost-docker when docker cannot say whether kozane-st exists",
                                 "cannot tell whether kozane-st exists")):
        rc, text, runs, _ = docker(here, "record-keys", w.kd, "--out", "o", KH_DOCKER_WORKER=state)
        out.append((name, rc == 2 and needle in text and runs == [], text))
    for value, name in (("a,b", "deny: keyhost-docker --out whose name holds a comma"),
                        ("a\nb", "deny: keyhost-docker --out whose name holds a newline")):
        rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", value)
        out.append((name, rc == 2 and "holds a comma or a newline" in text and runs == [], text))
    # What the networked phase is shown must be there, and --out named.
    rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r")
    out.append(("deny: keyhost-docker log-release without --out", rc == 2 and "log-release needs --out" in text
                and runs == [], text))
    absent = d / "kd-config-absent"
    shutil.copytree(w.kd, absent)
    (absent / "sigsum-submit.toml").unlink()
    keyless = d / "kd-key-absent"
    shutil.copytree(w.kd, keyless)
    toml = keyless / "sigsum-submit.toml"
    toml.write_text(re.sub(r'(?m)^key = ".*"$', f'key = "{d / "no-such-submitter"}"', toml.read_text()))
    for kd, name in ((absent, "deny: keyhost-docker log-bundle without sigsum-submit.toml"),
                     (keyless, "deny: keyhost-docker log-bundle whose config names a submitter key that is absent")):
        rc, text, runs, _ = docker(here, "log-bundle", kd, "--ledger", "l", "--version", "0", "--out", "o")
        out.append((name, rc == 2 and "log-bundle needs public/, sigsum-submit.toml and the submitter key it names" in text
                    and runs == [], text))
    rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", ".")
    out.append(("deny: keyhost-docker log-release with --out the current directory", rc == 2
                and "below the current one" in text and runs == [], text))
    # A directory of its own holding a KEYDIR: the one holding w.kd holds
    # the checkout too.
    holder = d / "holder"
    shutil.copytree(w.kd, holder / "kh")
    rc, text, runs, _ = docker(holder, "log-release", holder / "kh", "--release", "r", "--out", "o")
    out.append(("deny: keyhost-docker log-release run from the directory holding KEYDIR", rc == 2
                and "run it from a directory that does not hold KEYDIR" in text and runs == [], text))
    rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", "--phase", "submit")
    out.append(("deny: keyhost-docker log-release given --phase", rc == 2 and "--phase is this script's" in text
                and runs == [], text))
    rc, text, runs, _ = docker(here, "log-bundle", w.kd, "--ledger", w.kd / "w/ledger", "--version", "0", "--out", "o")
    out.append(("deny: keyhost-docker log-bundle with its ledger inside KEYDIR", rc == 2
                and "sees only the keys it uses" in text and runs == [], text))
    rc, text, runs, _ = docker(w.kd, "log-release", w.kd, "--release", "r", "--out", "o")
    out.append(("deny: keyhost-docker log-release run from KEYDIR", rc == 2 and "run it from outside KEYDIR" in text
                and runs == [], text))
    rc, text, runs, _ = docker(w.kd, "genesis", w.kd, "--work", "w")
    out.append(("allow: keyhost-docker genesis run from KEYDIR (offline)", rc == 0 and len(runs) == 3, text))
    for flag, name in (("--kozane-vm", "deny: keyhost-docker release given --kozane-vm"),
                       ("--launcher-record", "deny: keyhost-docker release given --launcher-record")):
        rc, text, runs, _ = docker(here, "release", w.kd, "--pkg", "p", "--out", "o", flag, "x")
        out.append((name, rc == 2 and "the launcher stage's, not given" in text and runs == [], text))
    for flag, name in (("--policy-bin", "deny: keyhost-docker given --policy-bin"),
                       ("--release-bin", "deny: keyhost-docker given --release-bin")):
        rc, text, runs, _ = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", flag, "x")
        out.append((name, rc == 2 and "names a fixture's stand-in" in text and runs == [], text))
    # The hints name the signed-source steps, not a bare `make verified`,
    # which skips them (FS13-4).
    steps = "the signed-source steps (deploy.md, D18)"
    for got, name, needle in (
            ("sha256:" + "6f" * 32, "deny: keyhost-docker with KOZANE_IMAGE not the oid's verified image",
             f"KOZANE_IMAGE is not kozane-dev:{oid}"),
            (None, "deny: keyhost-docker with no image kozane-dev:<oid>", f"no image kozane-dev:{oid}; {steps} build it")):
        rc, text, runs, _ = docker(here, "record-keys", w.kd, "--out", "o", KH_DOCKER_IMAGE_ID=got)
        out.append((name, rc == 2 and needle in text and runs == [], text))
    rc, text, runs, _ = docker(here, "init", d / "kh-noimage", "--domain", "example.org", KH_DOCKER_IMAGE_ID=None)
    out.append(("deny: keyhost-docker init with no image kozane-dev:<oid>, before KEYDIR is made", rc == 2
                and f"{steps} build it" in text and runs == [] and not (d / "kh-noimage").exists(), text))
    rc, text, runs, _ = docker(here, "init", d / "kh-novolume", "--domain", "example.org", listed=[registry])
    out.append(("deny: keyhost-docker init without the tools volume, before KEYDIR is made", rc == 2
                and f"{steps} make it" in text and runs == [] and not (d / "kh-novolume").exists(), text))
    # The checkout is the tag's, unchanged (FS13-5, an accident guard).
    for extra, name, needle in (
            ({"STUB_GIT_HEAD": "d1" * 20}, "deny: keyhost-docker in a checkout at another commit than the tag's",
             "not c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0, the commit of the tag object"),
            ({"STUB_GIT_TAGGED": "none"}, "deny: keyhost-docker in a checkout that holds no such tag object",
             "holds no tag object"),
            ({"STUB_GIT_CONFIG": "none"}, "deny: keyhost-docker in a checkout whose .git/config cannot be read",
             "this checkout's .git/config cannot be read"),
            ({"STUB_GIT_CONFIG": "values"}, "deny: keyhost-docker in a checkout whose .git/config values cannot be "
             "read", "holds what a D18 clone does not: core.bare (unread) core.filemode (unread)"),
            ({"STUB_GIT_DIR": "none"}, "deny: keyhost-docker in a checkout whose git directory cannot be read",
             "this checkout's git directory cannot be read"),
            ({"STUB_GIT_STATUS": " M tools/keyhost\n"}, "deny: keyhost-docker in a checkout with changes",
             "this checkout has changes"),
            ({"STUB_GIT_STATUS": "none"}, "deny: keyhost-docker in a checkout whose status cannot be read",
             "this checkout's status cannot be read"),
            ({"STUB_GIT_TREE": "none"}, "deny: keyhost-docker in a checkout whose tree cannot be read into a fresh "
             "index", "this checkout's tree cannot be read"),
            ({"STUB_GIT_REFS": "none"}, "deny: keyhost-docker in a checkout whose replace refs cannot be read",
             "this checkout's replace refs cannot be read")):
        rc, text, runs, calls = docker(here, "record-keys", w.kd, "--out", "o", **extra)
        out.append((name, rc == 2 and needle in text and calls == [] and not list(here.glob(".keyhost-index.*")),
                    text + repr(calls)))
    nomktemp = d / "no-mktemp"
    nomktemp.mkdir()
    (nomktemp / "mktemp").write_text("#!/bin/sh\nexit 1\n")
    (nomktemp / "mktemp").chmod(0o755)
    rc, text, runs, calls = docker(here, "record-keys", w.kd, "--out", "o", PATH=f"{nomktemp}:{env['PATH']}")
    out.append(("deny: keyhost-docker where no fresh index can be made", rc == 2
                and f"cannot make a fresh index in {here}" in text and calls == [], text + repr(calls)))
    # The fresh index goes on a signal too.
    for sig, code in (("INT", 130), ("TERM", 143), ("HUP", 129)):
        rc, text, runs, calls = docker(here, "record-keys", w.kd, "--out", "o", STUB_GIT_SIGNAL=sig)
        out.append((f"deny: keyhost-docker after SIG{sig} during the checkout's status: no container, the fresh "
                    "index gone", rc == code and calls == [] and not list(here.glob(".keyhost-index.*")), text))
    # A stage that fails stops every later one; the launcher's volumes go
    # on failure and on Ctrl-C too.
    rc, text, runs, calls = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", KH_DOCKER_FAIL_AT="4")
    out.append(("deny: keyhost-docker log-release whose check container fails runs no submit or finish", rc != 0
                and len(runs) == 3, text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    rc, text, runs, calls = docker(here, "log-release", w.kd, "--release", "r", "--out", "o", KH_DOCKER_FAIL_AT="5")
    out.append(("deny: keyhost-docker log-release whose submit container fails runs no finish", rc != 0
                and len(runs) == 4 and not list(here.glob(".keyhost-checked.*")), text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    for sig, code, name in (("INT", 130, "deny: keyhost-docker log-release after SIGINT during submit: no finish, the "
                                         "copy of the record gone"),
                            ("TERM", 143, "deny: keyhost-docker log-release after SIGTERM during submit: no finish, the "
                                          "copy of the record gone"),
                            ("HUP", 129, "deny: keyhost-docker log-release after SIGHUP during submit: no finish, the "
                                         "copy of the record gone")):
        rc, text, runs, calls = docker(here, "log-release", w.kd, "--release", "r", "--out", "o",
                                       KH_DOCKER_SIGNAL_AT="5", KH_DOCKER_SIGNAL=sig)
        out.append((name, rc == code and len(runs) == 4 and not list(here.glob(".keyhost-checked.*")),
                    text + repr(runs)))
        shutil.rmtree(here / "o", ignore_errors=True)
    # The runs, the ownership ones counted: 1 tools chown, 2 fetch, 3 tools
    # build, 4 launcher chown, 5 launcher fetch, 6 launcher build.
    for at, name, extra in (
            ("3", "deny: keyhost-docker release after a failed tools build: no key container, the launcher volumes "
             "removed", {"KH_DOCKER_FAIL_AT": "3"}),
            ("6", "deny: keyhost-docker release after a failed launcher build: no key container, the launcher volumes "
             "removed", {"KH_DOCKER_FAIL_AT": "6"}),
            ("6", "deny: keyhost-docker release after SIGINT during the launcher build: no key container, the launcher "
             "volumes removed", {"KH_DOCKER_SIGNAL_AT": "6"}),
            ("6", "deny: keyhost-docker release after SIGTERM during the launcher build: no key container, the "
             "launcher volumes removed", {"KH_DOCKER_SIGNAL_AT": "6", "KH_DOCKER_SIGNAL": "TERM"}),
            ("6", "deny: keyhost-docker release after SIGHUP during the launcher build: no key container, the "
             "launcher volumes removed", {"KH_DOCKER_SIGNAL_AT": "6", "KH_DOCKER_SIGNAL": "HUP"})):
        rc, text, runs, calls = docker(here, "release", w.kd, "--pkg", "p", "--out", "o", **extra)
        made = [c for c in calls if c[:1] == ["run"] and "--user" in c]
        gone = calls[-1][:3] == ["volume", "rm", "-f"] and len(calls[-1]) == 5 if calls else False
        keyed = [c for c in runs if split(c)[2][:4] == ["python3", "-B", "/work/tools/keyhost", "release"]]
        ok = rc != 0 and keyed == []
        ok = ok and (len(runs) == 2 and len(made) == 1 if at == "3" else gone and len(made) == 2 and len(runs) == 4)
        out.append((name, ok, text + repr(calls)))
    for volume, name in ((registry, "deny: keyhost-docker without the cargo volume"),
                         (tools, "deny: keyhost-docker without the tools volume")):
        rc, text, runs, _ = docker(here, "record-keys", w.kd, "--out", "o",
                                   listed=[v for v in (registry, tools) if v != volume])
        out.append((name, rc == 2 and f"the volume {volume} is missing; {steps} make it" in text and runs == [], text))

    for name, path in (("an absolute path", d / "elsewhere"), ("a path climbing out", "../elsewhere")):
        rc, text, runs, _ = docker(here, "log-bundle", w.kd, "--ledger", "l", "--version", "0", "--out", path)
        out.append((f"deny: keyhost-docker --out outside KEYDIR and the cwd, {name}", rc == 2
                    and "outside KEYDIR and the current directory" in text and runs == [], text))
    rc, text, runs, _ = docker(here, "genesis", w.kd, "--work", w.kd / "w")
    out.append(("allow: keyhost-docker --work inside KEYDIR", rc == 0 and len(runs) == 3, text))
    # A macOS key host: its realpath has no -m (the owner's z1mn).
    (shim / "realpath").write_text('#!/bin/sh\n[ "$1" = -m ] && { echo "realpath: illegal option -- m" >&2; exit 64; }\n'
                                   f'exec {shutil.which("realpath")} "$@"\n')
    (shim / "realpath").chmod(0o755)
    rc, text, runs, _ = docker(here, "record-keys", w.kd, "--out", "record-keys")
    out.append(("allow: keyhost-docker on a realpath without -m (macOS)", rc == 0 and len(runs) == 3
                and runs[2][-2:] == ["--out", "record-keys"], text))
    rc, text, runs, _ = docker(here, "record-keys", w.kd, "--out", "new/../../elsewhere")
    out.append(("deny: keyhost-docker --out climbing out below a missing directory", rc == 2
                and ". or .. below a missing directory" in text and runs == [], text))
    (shim / "realpath").unlink()
    # Round 2 N6: `--flag=value` would slip the guard; refused outright.
    rc, text, runs, _ = docker(here, "record-keys", w.kd, f"--out={d / 'elsewhere'}")
    out.append(("deny: keyhost-docker --out=VALUE", rc == 2 and "write --flag value, not --flag=value" in text
                and runs == [], text))

    nopin = d / "kh-nopin"
    shutil.copytree(w.kd, nopin)
    (nopin / "public/roster.sha256").unlink()
    rc, text, runs, _ = docker(here, "genesis", nopin, "--work", "w")
    out.append(("deny: keyhost-docker without KEYDIR's roster.sha256", rc == 2 and "roster.sha256 is missing" in text
                and runs == [], text))

    # Nothing that reaches a key lies in the checkout or holds it: the
    # launcher's build sees the checkout (M11 D18 split review).
    in_repo = repo / "build/keyhost/kd-inside"
    shutil.rmtree(in_repo, ignore_errors=True)
    rc, text, runs, _ = docker(here, "init", in_repo, "--domain", "example.org")
    out.append(("deny: keyhost-docker init with KEYDIR inside the repository, before it is made", rc == 2
                and "is inside the repository" in text and runs == [] and not in_repo.exists(), text))
    # A checkout of its own below d (the real one may sit at / in a
    # container): d holds it.
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    shutil.copy2(ROOT / "tools/keyhost-docker", tree / "tools/keyhost-docker")

    def docker_in(tree_cwd, *args):
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(tree / "tools/keyhost-docker"), *map(str, args)], cwd=tree_cwd,
                           capture_output=True, text=True, env=env)
        return r.returncode, r.stdout + r.stderr, log.exists()

    rc, text, called = docker_in(here, "init", d, "--domain", "example.org")
    out.append(("deny: keyhost-docker with KEYDIR holding the repository", rc == 2 and "holds the repository" in text
                and not called, text))
    rc, text, runs, _ = docker(here, "init", d / "kh-sub", "--domain", "example.org", "--submitter-key",
                               repo / "build/keyhost/submitter")
    out.append(("deny: keyhost-docker init with the submitter key inside the repository", rc == 2
                and "is inside the repository" in text and runs == [] and not (d / "kh-sub").exists(), text))
    # init's own layout: the submitter key inside KEYDIR, which submit
    # sees as that one file and its .pub.
    inside = d / "kh-default"
    shutil.copytree(w.kd, inside)
    shutil.copyfile(key, inside / "sigsum-submitter")
    shutil.copyfile(f"{key}.pub", inside / "sigsum-submitter.pub")
    toml = inside / "sigsum-submit.toml"
    toml.write_text(re.sub(r'(?m)^key = ".*"$', f'key = "{inside / "sigsum-submitter"}"', toml.read_text()))
    shutil.rmtree(here / "o", ignore_errors=True)
    rc, text, runs, _ = docker(here, "log-release", inside, "--release", "r", "--out", "o")
    ok = rc == 0 and len(runs) == 5
    if ok:
        ro = [inside / "public", inside / "sigsum-submit.toml", inside / "sigsum-submitter",
              inside / "sigsum-submitter.pub", here]
        ok = split(runs[3])[1] == sorted([checkout, tools_ro, f"type=bind,src={here / 'o'},dst={here / 'o'}",
                                          *(f"type=bind,src={p},dst={p},readonly" for p in ro)])
    out.append(("allow: keyhost-docker log-release with the submitter key in KEYDIR, as init makes it: submit sees "
                "that key and its .pub alone", ok, text + repr(runs)))
    shutil.rmtree(here / "o", ignore_errors=True)
    inkey = d / "kh-inkey"
    shutil.copytree(w.kd, inkey)
    toml = inkey / "sigsum-submit.toml"
    toml.write_text(re.sub(r'(?m)^key = ".*"$', f'key = "{repo}/build/keyhost/submitter"', toml.read_text()))
    rc, text, runs, _ = docker(here, "record-keys", inkey, "--out", "o")
    out.append(("deny: keyhost-docker with the config's submitter key inside the repository", rc == 2
                and "is inside the repository" in text and runs == [], text))
    rc, text, called = docker_in(d, "record-keys", w.kd, "--out", "o")
    out.append(("deny: keyhost-docker run from a directory holding the repository", rc == 2
                and "holds the repository" in text and not called, text))
    rc, text, runs, _ = docker("/", "record-keys", w.kd, "--out", w.d / "o")
    out.append(("deny: keyhost-docker run from /", rc == 2 and "not /" in text and runs == [], text))
    comma = d / "a,src=x"
    comma.mkdir()
    rc, text, runs, _ = docker(comma, "record-keys", w.kd, "--out", "o")
    out.append(("deny: keyhost-docker run from a directory whose name holds a comma", rc == 2
                and "holds a comma or a newline" in text and runs == [], text))
    keylink = d / "kh-keylink"
    shutil.copytree(w.kd, keylink)
    (d / "submitter-link").symlink_to(key)
    toml = keylink / "sigsum-submit.toml"
    toml.write_text(re.sub(r'(?m)^key = ".*"$', f'key = "{d / "submitter-link"}"', toml.read_text()))
    rc, text, runs, _ = docker(here, "record-keys", keylink, "--out", "o")
    out.append(("deny: keyhost-docker with the config's submitter key a link", rc == 2
                and "or its .pub is a link" in text and runs == [], text))
    publink = d / "kh-publink"
    shutil.copytree(w.kd, publink)
    (d / "submitter-pub-real").mkdir()
    shutil.copyfile(key, d / "submitter-pub-real/submitter")
    shutil.copyfile(f"{key}.pub", d / "submitter-pub-real/submitter.pub.real")
    (d / "submitter-pub-real/submitter.pub").symlink_to(d / "submitter-pub-real/submitter.pub.real")
    toml = publink / "sigsum-submit.toml"
    toml.write_text(re.sub(r'(?m)^key = ".*"$', f'key = "{d / "submitter-pub-real/submitter"}"', toml.read_text()))
    rc, text, runs, _ = docker(here, "record-keys", publink, "--out", "o")
    out.append(("deny: keyhost-docker with the submitter key's .pub a link", rc == 2
                and "or its .pub is a link" in text and runs == [], text))

    # Its own directory under build/, removed again: build/keyhost also
    # holds the persistent pinned policy target.
    inside = repo / "build/keyhost/docker-cwd"
    shutil.rmtree(inside, ignore_errors=True)
    inside.mkdir(parents=True)
    try:
        rc, text, runs, _ = docker(inside, "log-bundle", w.kd, "--out", "o")
        out.append(("deny: keyhost-docker run from inside the repository", rc == 2 and "outside the repository" in text
                    and runs == [] and not any(inside.iterdir()), text))
        # R47: a link outside the repository into it is judged where it leads,
        # not by its spelling ($PWD is what a shell's logical pwd reports).
        alias = w.d / "alias-into-repo"
        alias.symlink_to(inside)
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(repo / "tools/keyhost-docker"), "log-bundle", str(w.kd), "--out", "o"], cwd=alias,
                           capture_output=True, text=True, env=dict(env, PWD=str(alias)))
        out.append(("deny: keyhost-docker run through a link into the repository", r.returncode == 2
                    and "outside the repository" in r.stdout + r.stderr and not log.exists()
                    and not any(inside.iterdir()), r.stdout + r.stderr))
    finally:
        shutil.rmtree(inside, ignore_errors=True)
    # Every run above, the log phases' and release's with their own EXIT
    # traps among them, removed its fresh index.
    out.append(("allow: keyhost-docker leaves no fresh index in the directory it ran from",
                not list(here.glob(".keyhost-index.*")), repr(list(here.glob(".keyhost-index.*")))))
    return out


def git_tree_cases(w: World) -> list:
    """keyhost-docker's checkout guard against real git (T14-1), in a
    throwaway repository (its own `git init`, never the shared .git) that
    holds tools/keyhost-docker and the repository's .gitignore at an
    annotated tag, under the docker stub alone."""
    out, d = [], w.d / "git-tree"
    repo, other, here, shim, bare = d / "repo", d / "other", d / "here", d / "bin", d / "bare"
    for p in (repo / "tools", here, shim, bare, d / "home"):
        p.mkdir(parents=True)
    shutil.copy2(ROOT / "tools/keyhost-docker", repo / "tools/keyhost-docker")
    shutil.copyfile(ROOT / ".gitignore", repo / ".gitignore")
    (repo / "README").write_text("throwaway\n")
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "KH_", "KOZANE_"))}
    # The fixture's own git reads none of the runner's configuration
    # (T15-4): what it writes in .git/config is git's alone.
    git_env = dict(clean, HOME=str(d / "home"), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.org")

    def git(*args, at=repo) -> str:
        return subprocess.run(["git", "-C", str(at), *args], env=git_env, check=True, capture_output=True,
                              text=True).stdout.strip()

    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "throwaway"], ["tag", "-a", "-m", "t", "t"],
                 ["tag", "-a", "-m", "tree", "tree", "HEAD^{tree}"]):
        git(*args)
    oid, tagged, tree_tag = git("rev-parse", "refs/tags/t"), git("rev-parse", "HEAD"), git("rev-parse", "refs/tags/tree")
    # A second repository at the tag's commit, for an exported GIT_DIR.
    subprocess.run(["git", "clone", "-q", str(repo), str(other)], env=git_env, check=True, capture_output=True)
    # A clone made as deploy.md's D18 steps make it: no checkout, then the
    # tag's commit, detached.
    d18 = d / "d18"
    git("clone", "--quiet", "--no-checkout", "--", str(repo), str(d18), at=d)
    git("-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", "-c", "core.attributesFile=/dev/null",
        "checkout", "--quiet", "--detach", tagged, at=d18)
    (shim / "docker").write_text(DOCKER_STUB)
    (shim / "docker").chmod(0o755)
    # Every command on PATH but git.
    for p in os.environ["PATH"].split(":"):
        for f in sorted(os.listdir(p)) if os.path.isdir(p) else ():
            if f not in ("git", "docker") and not os.path.lexists(bare / f):
                (bare / f).symlink_to(os.path.join(p, f))
    log, volumes = d / "docker.log", d / "docker.volumes"
    volumes.write_text(f"kozane-cargo-{oid}\nkozane-tools-{oid}\n")
    image = "sha256:" + "5e" * 32
    env = dict(clean, PATH=f"{shim}:{os.environ['PATH']}", KH_DOCKER_LOG=str(log), KH_DOCKER_VOLUMES=str(volumes),
               KH_DOCKER_IMAGE_ID=image, KOZANE_IMAGE=image, KOZANE_TAG_OID=oid)

    def run(at=repo, **extra):
        """(rc, output, whether a container ran)."""
        log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(at / "tools/keyhost-docker"), "record-keys", str(w.kd), "--out", "o"], cwd=here,
                           capture_output=True, text=True, env=dict(env, **extra))
        calls = [c.split("\037")[:-1] for c in log.read_text().split("\036")[:-1]] if log.exists() else []
        return r.returncode, r.stdout + r.stderr, any(c[:1] == ["run"] for c in calls), calls

    rc, text, ran, _ = run()
    out.append(("allow: keyhost-docker in a clean checkout at the tag, under real git", rc == 0 and ran, text))
    rc, text, ran, _ = run()
    out.append(("allow: keyhost-docker again, with the empty build/ it made", rc == 0 and ran
                and (repo / "build").is_dir(), text))
    rc, text, ran, _ = run(at=d18)
    out.append(("allow: keyhost-docker in a clone made as D18 makes it, at the tag, under real git", rc == 0 and ran,
                text))
    # A commondir sends git to another directory's configuration, objects
    # and info/attributes (S17-1): there `* text` hides a CRLF edit from
    # status, while .git/info/attributes stays empty.
    redirected, common = d / "commondir", d / "common.git"
    shutil.copytree(repo, redirected, symlinks=True)
    shutil.copytree(repo / ".git", common, symlinks=True)
    (common / "info/attributes").write_text("* text\n")
    (redirected / ".git/commondir").write_text(f"{common}\n")
    (redirected / "README").write_bytes(b"throwaway\r\n")
    rc, text, ran, calls = run(at=redirected)
    out.append(("deny: keyhost-docker in a checkout whose .git has a commondir", rc == 2
                and f"{redirected.resolve()}/.git/commondir names another git directory" in text and calls == [], text))
    # A partial clone fetches an object it lacks from its promisor remote,
    # running what the configuration names (S17-2): the tag object gone
    # from the store, the guard's own git would fetch it.
    partial, marker = d / "partial", d / "lazy-fetch-ran"
    shutil.copytree(repo, partial, symlinks=True)
    (d / "ssh").write_text(f"#!/bin/sh\n: > {shlex.quote(str(marker))}\nexit 1\n")
    (d / "ssh").chmod(0o755)
    for key, value in (("core.repositoryformatversion", "1"), ("extensions.partialclone", "origin"),
                       ("remote.origin.url", "ssh://example.invalid/kozane"), ("remote.origin.promisor", "true"),
                       ("core.sshCommand", str(d / "ssh"))):
        git("config", key, value, at=partial)
    (partial / ".git/objects" / oid[:2] / oid[2:]).unlink()
    rc, text, ran, calls = run(at=partial)
    out.append(("deny: keyhost-docker in a partial clone, naming its promisor configuration", rc == 2
                and all(f" {k}" in text for k in ("extensions.partialclone", "remote.origin.promisor", "core.sshcommand"))
                and calls == [], text))
    out.append(("deny: keyhost-docker in a partial clone that lacks the tag object fetches nothing", rc == 2
                and not marker.exists() and calls == [], text))
    # A .git that is a link, or that git does not take for a repository
    # (then it finds the one above).
    (repo / ".git").rename(d / "real.git")
    (repo / ".git").symlink_to(d / "real.git")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout whose .git is a link", rc == 2
                and f"{repo.resolve()}/.git is a link or no directory" in text and calls == [], text))
    (repo / ".git").unlink()
    (d / "real.git").rename(repo / ".git")
    outer = d / "outer"
    inner = outer / "inner"
    (inner / "tools").mkdir(parents=True)
    shutil.copy2(ROOT / "tools/keyhost-docker", inner / "tools/keyhost-docker")
    git("init", "-q", str(outer), at=d)
    (inner / ".git").mkdir()
    shutil.copyfile(repo / ".git/config", inner / ".git/config")
    rc, text, ran, calls = run(at=inner)
    out.append(("deny: keyhost-docker in a checkout whose .git is no repository, below another", rc == 2
                and f"git directory is {outer.resolve()}/.git, not {inner.resolve()}/.git" in text and calls == [],
                text))
    # Each name judged whole (F17-1): a subsection may hold `=`. Values a
    # Linux D18 clone does not write, and one split over lines (T17-4).
    config = (repo / ".git/config").read_text()
    for change, said, name in (
            ('[remote "origin.url=x"]\n\tuploadpack = /p\n', "remote.origin.url=x.uploadpack",
             "deny: keyhost-docker in a checkout whose .git/config has a subsection holding ="),
            ("[core]\n\tsymlinks = false\n", "core.symlinks=false",
             "deny: keyhost-docker in a checkout whose .git/config sets core.symlinks false"),
            ("[core]\n\tlogallrefupdates = false\n", "core.logallrefupdates=false",
             "deny: keyhost-docker in a checkout whose .git/config sets core.logallrefupdates false"),
            ("[core]\n\trepositoryformatversion = 2\n", "core.repositoryformatversion=2",
             "deny: keyhost-docker in a checkout whose .git/config sets core.repositoryformatversion 2"),
            ('[remote "origin"]\n\turl = "x\\ncore.fsmonitor=/p"\n', "remote.origin.url (a value over lines)",
             "deny: keyhost-docker in a checkout whose .git/config holds a value over lines")):
        (repo / ".git/config").write_text(config + change)
        rc, text, ran, calls = run()
        out.append((name, rc == 2 and f"holds what a D18 clone does not: {said};" in text and calls == [], text))
    (repo / ".git/config").write_text(config)
    for rel, name in (("tools/__pycache__/x.pyc", "deny: keyhost-docker in a checkout with an ignored .pyc under tools/"),
                      ("build/stale", "deny: keyhost-docker in a checkout with an ignored file in build/"),
                      ("extra", "deny: keyhost-docker in a checkout with an untracked file")):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text("x\n")
        rc, text, ran, calls = run()
        out.append((name, rc == 2 and "this checkout has changes or ignored files" in text and f" {rel}\n" in text
                    and calls == [], text))
        (repo / rel).unlink()
    shutil.rmtree(repo / "tools/__pycache__")
    (repo / "README").write_text("changed\n")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout with a modified tracked file", rc == 2
                and " M README\n" in text and calls == [], text))
    (repo / "README").write_text("throwaway\n")
    # The checkout's own index can hide an edit from status (S16-2): the
    # guard reads a fresh one.
    for flag, name in (("--skip-worktree", "deny: keyhost-docker in a checkout with a skip-worktree edit"),
                       ("--assume-unchanged", "deny: keyhost-docker in a checkout with an assume-unchanged edit")):
        git("update-index", flag, "README")
        (repo / "README").write_text("changed\n")
        hidden = git("status", "--porcelain") == ""
        index = (repo / ".git/index").read_bytes()
        rc, text, ran, calls = run()
        # The checkout's own index is read by nothing and left as it was.
        out.append((name, hidden and rc == 2 and " M README\n" in text and calls == []
                    and (repo / ".git/index").read_bytes() == index, text))
        (repo / "README").write_text("throwaway\n")
        git("update-index", flag.replace("--", "--no-", 1), "README")
    # An edit of the same size with the times put back, within the second
    # of the index's stat data (git compares whole seconds of ctime): the
    # index's cached stat hides it. Tried until it does.
    for _ in range(5):
        then = (repo / "README").stat().st_mtime_ns - 100 * 10 ** 9
        os.utime(repo / "README", ns=(then, then))
        git("update-index", "-q", "--refresh")
        (repo / "README").write_text("throwawaz\n")
        os.utime(repo / "README", ns=(then, then))
        hidden = git("status", "--porcelain") == ""
        if hidden:
            break
        (repo / "README").write_text("throwaway\n")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout with an edit that kept its size and times", hidden and rc == 2
                and " M README\n" in text and calls == [], text))
    (repo / "README").write_text("throwaway\n")
    git("update-index", "-q", "--refresh")
    # refs/replace/ (S16-1): HEAD names the tag's commit while git reads
    # another in its place. One whose files the checkout followed is a
    # change against the tag's own tree; one with the same files is refused
    # by name.
    branch = git("symbolic-ref", "HEAD")
    git("checkout", "-q", "-b", "alt")
    (repo / "README").write_text("replaced\n")
    git("commit", "-qam", "replaced")
    alt = git("rev-parse", "HEAD")
    git("checkout", "-q", branch.removeprefix("refs/heads/"))
    git("branch", "-q", "-D", "alt")
    git("replace", tagged, alt)
    git("reset", "-q", "--hard")
    followed = git("status", "--porcelain") == "" and (repo / "README").read_text() == "replaced\n"
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout that follows a replace ref of the tag's commit", followed
                and rc == 2 and "this checkout has changes" in text and " M README\n" in text and calls == [], text))
    git("replace", "-d", tagged)
    git("reset", "-q", "--hard")
    same = git("commit-tree", "-p", tagged, "-m", "same files", f"{tagged}^{{tree}}")
    git("replace", tagged, same)
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout that holds a replace ref", rc == 2
                and f"holds replace refs, which a D18 clone does not fetch; run from the clone D18 made, as it is:\n"
                    f"refs/replace/{tagged}\n" in text and calls == [], text))
    git("replace", "-d", tagged)
    for got, name, needle in (
            ("0" * 40, "deny: keyhost-docker with KOZANE_TAG_OID naming no object", f"holds no tag object {'0' * 40}"),
            (tagged, "deny: keyhost-docker with KOZANE_TAG_OID a commit's id", f"holds no tag object {tagged}"),
            (tree_tag, "deny: keyhost-docker with KOZANE_TAG_OID a tag object of no commit",
             f"the tag object {tree_tag} names no commit")):
        rc, text, ran, calls = run(KOZANE_TAG_OID=got)
        out.append((name, rc == 2 and needle in text and calls == [], text))
    # The key container's git runs with the checkout's .git/config and
    # info/attributes (S15-1): a program they name would run beside the
    # keys, and the guard's own status would run an fsmonitor on the host.
    marker = d / "fsmonitor-ran"
    (d / "fsmonitor").write_text(f"#!/bin/sh\n: > {shlex.quote(str(marker))}\nexit 1\n")
    (d / "fsmonitor").chmod(0o755)
    git("config", "core.fsmonitor", str(d / "fsmonitor"))
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker refuses a repo-local core.fsmonitor and runs it nowhere", rc == 2
                and " core.fsmonitor;" in text and calls == [] and not marker.exists(), text))
    git("config", "--unset", "core.fsmonitor")
    (d / "included").write_text("[core]\n\tfsmonitor = true\n")
    for key, value, name in (("filter.x.clean", "false", "deny: keyhost-docker in a checkout whose .git/config "
                                                         "defines a filter"),
                             ("include.path", str(d / "included"), "deny: keyhost-docker in a checkout whose "
                                                                  ".git/config includes another file")):
        git("config", key, value)
        rc, text, ran, calls = run()
        out.append((name, rc == 2 and f"holds what a D18 clone does not: {key};" in text and calls == [], text))
        git("config", "--unset", key)
    # Values a Linux D18 clone does not write (F16-1): the name alone is not
    # enough.
    for key, value, said, name in (
            ("core.filemode", "false", "core.filemode=false", "deny: keyhost-docker in a checkout whose .git/config "
                                                              "sets core.filemode false"),
            ("core.bare", "true", "core.bare=true", "deny: keyhost-docker in a checkout whose .git/config sets "
                                                    "core.bare true"),
            ("core.ignorecase", "true", "core.ignorecase", "deny: keyhost-docker in a checkout whose .git/config sets "
                                                          "core.ignorecase")):
        before = git("config", "--local", "--get", key) if key != "core.ignorecase" else None
        git("config", key, value)
        rc, text, ran, calls = run()
        out.append((name, rc == 2 and f"holds what a D18 clone does not: {said};" in text and calls == [], text))
        if before is None:
            git("config", "--unset", key)
        else:
            git("config", key, before)
    (repo / ".git/info/attributes").write_text("* filter=x\n")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout with a non-empty .git/info/attributes", rc == 2
                and "info/attributes is not empty" in text and calls == [], text))
    (repo / ".git/info/attributes").unlink()
    branch = git("symbolic-ref", "HEAD")
    git("symbolic-ref", "HEAD", "refs/heads/unborn")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout whose HEAD names no commit", rc == 2
                and "this checkout's HEAD cannot be read" in text and calls == [], text))
    git("symbolic-ref", "HEAD", branch)
    rc, text, ran, calls = run(PATH=f"{shim}:{bare}")
    out.append(("deny: keyhost-docker without git refuses, never passes", rc == 2
                and "git is not on PATH; the checkout guard cannot run" in text and calls == [], text))
    git("commit", "-q", "--allow-empty", "-m", "past")
    past = git("rev-parse", "HEAD")
    rc, text, ran, calls = run()
    out.append(("deny: keyhost-docker in a checkout one commit past the tag", rc == 2
                and f"this checkout is at {past}, not {tagged}" in text and calls == [], text))
    rc, text, ran, calls = run(GIT_DIR=str(other / ".git"))
    out.append(("deny: keyhost-docker past the tag with GIT_DIR naming a repository at it", rc == 2
                and f"this checkout is at {past}, not {tagged}" in text and calls == [], text))
    # A linked worktree at the tag: its .git is a `gitdir:` file, and the
    # key container would read another directory's configuration (S16-3).
    wt = d / "worktree"
    git("worktree", "add", "-q", "--detach", str(wt), tagged)
    rc, text, ran, calls = run(at=wt)
    out.append(("deny: keyhost-docker in a linked worktree at the tag", rc == 2
                and f"{wt.resolve()}/.git is a link or no directory (a linked worktree" in text and calls == [], text))
    git("worktree", "remove", "--force", str(wt))
    return out


def main() -> int:
    # A runner started in the background by a non-interactive shell hands
    # its children SIGINT ignored, which no trap of theirs can undo; the
    # signal rows need keyhost-docker's traps (T17-2).
    if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
        signal.signal(signal.SIGINT, signal.default_int_handler)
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
        results += git_tree_cases(w)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"KEYHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
