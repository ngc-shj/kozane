"""tools/sigsum-monitor (M10 plan C6, M11 plan C3): logs served from
directories tools/sigsum-testlog writes (`file://` base URLs), a ledger
from test_policy's fixture under its genesis-pinned test-seams `policy`,
releases from test_release's fixture under the seams verifier, an owner
ack key made with ssh-keygen, and gateway consoles from test_audit_verify's
device model, shipped as tools/capture-ship's segments into an inbox owned
by the test's uid (--inbox-uid), with provisioning records signed by
`tools/provision record-sign` under record keys made for the run, and
rebuild attestations (D17) written here, signed by rebuilder keys made for
the run, with test-log proofs under their own submitter keys, checked by
the seams `release` and sigsum-go's `sigsum-verify` (a stand-in where one
verifier must refuse alone). The
genesis pin (M10 Phase 4 D6) is the fixture roster's digest, which the real
pinned `policy` carries. The spool child's hooks (--test-hook) and a stub
audit-verify (--audit-verify) stand in for a hung, crashed or truncated
verification; those cases run under a timeout, so a monitor that waits
for ever fails them instead of hanging the suite.

Usage: python3 -B tests/tools/test_sigsum_monitor.py
  (after `make release-tool release-seams policy-tool policy-seams`)
Prints "MONITOR-CASES <n>" and exits non-zero on any mismatch.
"""

import argparse
import base64
import fcntl
import hashlib
import http.server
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
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gate_fixture as GF  # noqa: E402  (the owner's evidence signer, as the gate's suites make it)
import test_audit_verify as AV  # noqa: E402  (its signed-capture builder)
import test_policy  # noqa: E402  (its pinned tools/policy build and ledger fixture)
import test_release  # noqa: E402  (its release fixture and the seams verifier)
sys.path.insert(0, str(ROOT / "tools"))
import hostspec  # noqa: E402  (crates/layout's numbers, read as the monitor reads them)

_loader = importlib.machinery.SourceFileLoader("sigsum_testlog", str(ROOT / "tools/sigsum-testlog"))
_spec = importlib.util.spec_from_loader("sigsum_testlog", _loader)
TL = importlib.util.module_from_spec(_spec)
_loader.exec_module(TL)

MONITOR = [sys.executable, "-B", str(ROOT / "tools/sigsum-monitor")]
NOW = TL.TIME + 3600
DAY = 24 * 3600
LOG2 = TL.Key("log-2")
OTHER = TL.Key("unwatched-submitter")
FLEET, OTHER_FLEET = "cd" * 16, "ef" * 16
NEW_SRK = bytes.fromhex("000b") + hashlib.sha256(b"srk after a clear").digest()
HOUR = 3600
ZERO = "0" * 32
# The launcher's generation header, as kozane-vm's own unit test pins it.
FIXTURE = ROOT / "tests/fixtures/generation"
FIXTURE_NONCE = bytes(range(16)).hex()
NONCE1, NONCE2 = "1" * 32, "2" * 32
# D6: four checkpoint intervals of an idle node.
WAIT = 4 * hostspec.audit_const("HEARTBEAT_S") * hostspec.audit_const("CHECKPOINT_EVERY")
HEARTBEAT_S = hostspec.audit_const("HEARTBEAT_S")
# D17: rebuilders, each a signing key and its own submitter key.
COMMIT = "0123456789" * 4
REBUILD_GRACE = 7 * DAY
RB_A, RB_A_SUB = TL.Key("rebuilder-a"), TL.Key("rebuilder-a-submitter")
RB_B, RB_B_SUB = TL.Key("rebuilder-b"), TL.Key("rebuilder-b-submitter")



def header_bytes(gen: int, nonce: str) -> bytes:
    return (FIXTURE / "header").read_bytes().replace(b"gen=7 ", f"gen={gen} ".encode()) \
        .replace(FIXTURE_NONCE.encode(), nonce.encode())


class World:
    """Built once: the ledger (v0, v1), two releases, the owner ack key."""

    def __init__(self, d: pathlib.Path):
        base = test_policy.build_binary()
        session = d / "approvers"
        session.mkdir(parents=True)
        for a in ("alice", "bob", "carol", "dave"):
            rc, out = test_policy.run(base, "approver-keygen", "--dir", session / a, "--forbid", ROOT)
            assert rc == 0, out
        roster = session / "roster.toml"
        roster.write_text(test_policy.roster_toml({a: test_policy.pubkey(session, a) for a in ("alice", "bob", "carol")}))
        test_policy.APPROVERS = session
        self.pin = test_policy._digest(base, roster)
        self.roster_sha256 = d / "roster.sha256"
        self.roster_sha256.write_text(self.pin + "\n")
        self.policy_bin = test_policy.build_binary(self.pin)
        test_policy.BIN = self.policy_bin
        (d / "fixture").mkdir()
        ctx = test_policy.Ctx(d / "fixture")
        # The ingest's ledgers (ops automation plan C9): v0 alone, v0-v1 (every
        # case's), v0-v2 (the next bundle), and a fork of v0: v1', v2'.
        shutil.copytree(ctx.ledger, d / "ledger-v0")
        self.ledger_v0 = d / "ledger-v0"
        rc, out = ctx.sign(ctx.draft1, [ctx.a1, ctx.b1], d / "slot1.bin")
        assert rc == 0, out
        shutil.copytree(ctx.ledger, d / "ledger-v1")
        self.ledger, self.keys_pub = d / "ledger-v1", ctx.keys
        self.bundles = [bytes.fromhex(test_policy.run(self.policy_bin, "log-message", "--ledger", self.ledger,
                                                      "--keys-pub", self.keys_pub, "--version", v)[1].strip())
                        for v in (0, 1)]
        extend_ledger(ctx, ctx.ledger, d / "v2", 2)
        self.ledger_v2 = ctx.ledger
        shutil.copytree(self.ledger_v0, d / "ledger-fork")
        self.ledger_fork = d / "ledger-fork"
        extend_ledger(ctx, self.ledger_fork, d / "fork1", 3)
        extend_ledger(ctx, self.ledger_fork, d / "fork2", 4)
        self.fleet_id = test_policy.FLEET_ID
        # A retired submitter key beside the current one (C4's rotation).
        (d / "keys-retired").mkdir()
        shutil.copytree(self.keys_pub, d / "keys-retired/keys-pub")
        (d / "keys-retired/keys-pub/sigsum-submitter.retired-1.pub").write_text(TL.submitter_key(1).ssh())
        self.keys_retired = d / "keys-retired/keys-pub"

        self.rel_dir = d / "releases"
        self.rel_dir.mkdir()
        test_release.setup(self.rel_dir)
        rc, out = test_release.make(self.rel_dir)
        assert rc == 0, out
        pkg2 = self.rel_dir / "pkg2"
        shutil.copytree(self.rel_dir / "pkg", pkg2)
        (pkg2 / "u-boot.bin").write_bytes(b"another u-boot stand-in " * 32)
        rc, out = test_release.run(*test_release.RELEASE, "make", "--keys", str(self.rel_dir / "keys"), "--pkg", str(pkg2),
                                   "--out", str(self.rel_dir / "rel2"), "--kozane-vm", str(self.rel_dir / "kozane-vm"),
                                   "--launcher-record", str(self.rel_dir / "kozane-vm.record"), "--allow-dirty", "--release-bin", test_release.SEAMS_BIN)
        assert rc == 0, out
        rc, out = test_release.attach_proof(self.rel_dir, "rel2")
        assert rc == 0, out
        # rel's manifest signed again: ML-DSA's signature is hedged, so the
        # same manifest under another checksum (FB12-4).
        rc, out = test_release.run(*test_release.make_args(self.rel_dir, "rel-again"))
        assert rc == 0, out
        rc, out = test_release.attach_proof(self.rel_dir, "rel-again")
        assert rc == 0, out
        assert (self.rel_dir / "rel-again/manifest").read_bytes() == (self.rel_dir / "rel/manifest").read_bytes()
        # A release at a 40-hex commit, as a rebuild attestation names one
        # (D16): `make` names this tree's, which may be dirty.
        rebuilt = self.rel_dir / "rebuilt"
        rebuilt.mkdir()
        for name in ("keys", "pkg"):
            (rebuilt / name).symlink_to(self.rel_dir / name)
        assert test_release.signed_release(rebuilt, COMMIT)
        self.releases = {name: self.rel_dir / name for name in ("rel", "rel2", "rel-again")}
        self.releases["rb"] = rebuilt / "rel"
        self.release_msgs = {name: hashlib.sha256(b"kozane-release-v1\0" + (p / "manifest").read_bytes()
                                                  + (p / "manifest.sig").read_bytes()).digest()
                             for name, p in self.releases.items()}

        self.owner = d / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", str(self.owner)], check=True)
        self.stranger = d / "stranger"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "stranger", "-f", str(self.stranger)], check=True)
        self.signers = d / "allowed-signers"
        self.signers.write_text("owner " + (d / "owner.pub").read_text())

        # Record keys: two for FLEET, two for OTHER_FLEET.
        self.record_pems, lines = [], []
        for i, fleet in enumerate((FLEET, FLEET, OTHER_FLEET, OTHER_FLEET)):
            pem = d / f"record-{i}.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True)
            der = subprocess.run(["openssl", "pkey", "-in", str(pem), "-pubout", "-outform", "DER"], check=True,
                                 capture_output=True).stdout
            self.record_pems.append(pem)
            lines.append(f"{fleet} {der[-32:].hex()}")
        self.record_keys = d / "record-keys"
        self.record_keys.write_text("\n".join(lines) + "\n")


W: World = None  # set in main()


def extend_ledger(ctx, ledger: pathlib.Path, d: pathlib.Path, min_release: int):
    """The next version of `ledger`, rendered, approved by alice and bob and
    signed, as test_policy's fixture signs its own."""
    d.mkdir()
    peers = test_policy.default_peers_toml(d, min_release=min_release)
    draft = d / "draft.bin"
    rc, out = test_policy.run(test_policy.BIN, "render", "--input", peers, "--fleet", ctx.fleet, "--ledger", ledger,
                              "--out", draft)
    assert rc == 0, out
    approvals = []
    for who in ("alice", "bob"):
        approvals.append(d / f"{who}.approval")
        rc, out = test_policy.run(test_policy.BIN, "approve", "--ledger", ledger, "--draft", draft, "--diff-sha256",
                                  test_policy.reviewed(ledger, draft), "--approver-key", ctx.approver_key[who],
                                  "--approver-id", who, "--head", d / f"{who}.head", "--out", approvals[-1])
        assert rc == 0, out
    rc, out = test_policy.run(test_policy.BIN, "sign", "--ledger", ledger, "--draft", draft, "--approvals", *approvals,
                              "--keys", ctx.keys, "--out", d / "slot.bin")
    assert rc == 0, out


def checksum(message: bytes) -> str:
    return hashlib.sha256(message).hexdigest()


def ack_sig(d: pathlib.Path, rel: str, key=None, namespace="kozane-release-ack", name="ack.sig") -> pathlib.Path:
    data = hashlib.sha256(W.release_msgs[rel]).digest()
    r = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key or W.owner), "-n", namespace],
                       input=data, capture_output=True, check=True)
    (d / name).write_bytes(r.stdout)
    return d / name


class Case:
    """A monitor state over one fleet and a log directory."""

    tool = None  # MONITOR, as it is when the command runs

    def __init__(self, d: pathlib.Path, entries: list, keys_pub=None, policy=None, log=TL.LOG, release_keys=None,
                 checkpoint=None, cosigners=(0, 1, 2), time=TL.TIME, record_keys=None):
        self.d = d
        self.log_dir = d / "log"
        self.policy = policy
        self.urls = {log.pub.hex(): self.log_dir}
        TL.write_log_dir(self.log_dir, entries, cosigners, time, log)
        self.ledger = d / "ledger"
        shutil.copytree(W.ledger, self.ledger)
        self.state = d / "state"
        extra = ["--checkpoint", checkpoint] if checkpoint else []
        rc, out = self.monitor("init", "--release-keys", release_keys or W.rel_dir / "keys", "--ack-signers", W.signers,
                               "--record-keys", record_keys or W.record_keys, "--roster-sha256", W.roster_sha256,
                               "--fleet", "f1", keys_pub or W.keys_pub, self.ledger, *extra)
        assert rc == 0, out

    def monitor(self, *args, env=None, now=NOW, seams=True, timeout=None, inbox_uid=None, release_bin=None) -> tuple:
        flags = []
        if seams:
            flags = ["--release-bin", release_bin or test_release.SEAMS_BIN, "--policy-bin", W.policy_bin, "--now", now,
                     "--inbox-uid", os.getuid() if inbox_uid is None else inbox_uid]
            flags += [x for log, path in self.urls.items() for x in ("--log-url", f"{log}=file://{path}")]
            flags += ["--policy", self.policy] if self.policy else []
        try:
            r = subprocess.run([str(x) for x in (*(self.tool or MONITOR), args[0], "--state", self.state, *args[1:], *flags)],
                               cwd=ROOT, capture_output=True, text=True, env=env, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, f"TIMEOUT after {timeout} s"
        return r.returncode, r.stdout + r.stderr

    def run(self, **kw) -> tuple:
        return self.monitor("run", **kw)

    def snapshot(self) -> bytes:
        return (self.state / "state.json").read_bytes()

    def gateway(self, name: str) -> dict:
        return json.loads(self.snapshot())["gateways"][name]

    def spool(self) -> dict:
        """Every spooled file of the state, by name, with its bytes."""
        return {str(p.relative_to(self.state)): p.read_bytes() for p in sorted((self.state / "spool").rglob("*"))
                if p.is_file()}

    def regrow(self, entries: list, **kw):
        shutil.rmtree(self.log_dir)
        TL.write_log_dir(self.log_dir, entries, **kw)


def bundles(submitter=TL.SUBMITTER) -> list:
    return [(m, submitter) for m in W.bundles]


def unchanged(c: Case, before: bytes, rc: int, out: str, needle: str) -> tuple:
    ok = rc == 2 and needle in out and c.snapshot() == before
    return ok, out + ("" if c.snapshot() == before else "\nstate changed")


def two_logs(d: pathlib.Path) -> pathlib.Path:
    p = d / "two-logs.policy"
    p.write_text(TL.policy_text().replace(f"log {TL.LOG.pub.hex()}\n", f"log {TL.LOG.pub.hex()}\nlog {LOG2.pub.hex()}\n"))
    return p


def group(entries: list, size: int = None, root: bytes = None, log: int = 0) -> list:
    """The `policy logged` lines for the tree of `entries`' first `size`
    leaves (all by default)."""
    leaves = [TL.leaf_hash(m, key=k) for m, k in entries]
    size = len(leaves) if size is None else size
    return AV.logged_lines(size, log, TL.mth(leaves[:size]) if root is None else root)


def boot(key, n: int, reset: int, lines: list = None, release: int = 2, tail: int = 2, srk: bytes = AV.SRK):
    """One boot: `policy`'s acceptance, release_seq and `lines` (a logged
    group), then the ready checkpoint and `tail` unsigned events."""
    dev = AV.Device(key, AV.boot_id(n), reset, srk=srk)
    dev.line("audit: ready")
    dev.line("policy: accepted version=0 slot=A lost=0")
    dev.line(f"policy: release_seq={release} lost=0")
    for text in lines or []:
        dev.line(text)
    dev.line("policy: ready")
    dev.checkpoint()
    dev.events(tail)
    return dev


def record(srk: bytes = AV.SRK, reset: int = AV.RESET_AT_PROVISION, fleet: str = FLEET, node: str = "n1") -> str:
    return (f"body_sha256={'ab' * 32}\nfleet_id={fleet}\nnode={node}\nreset_at_provision={reset}\n"
            f"srk_name={srk.hex()}\nv0=0\n")


class Gw:
    """One gateway of a Case: its audit key, its console as the shipper
    sends it (generation, nonce, offset), and its records."""

    def __init__(self, c: Case, name: str = "gw1"):
        self.c, self.name, self.key, self.n = c, name, AV.Key(), 0
        self.gen, self.nonce, self.offset = 0, ZERO, 0

    def file(self, data, suffix: str) -> pathlib.Path:
        self.n += 1
        path = self.c.d / f"{self.name}-{self.n}.{suffix}"
        (path.write_bytes if isinstance(data, bytes) else path.write_text)(data)
        return path

    def enrol(self, *flags, key=None, now=NOW) -> tuple:
        return self.c.monitor("enrol", self.name, "--pub", self.file((key or self.key).pub, "pub"), *flags, now=now)

    def enrol_new(self, now=NOW, text: str = None, signers=(0, 1), anchor: str = None) -> tuple:
        rec, *sigs = self.sign(text or record(), *signers)
        extra = ["--from-anchor", anchor] if anchor is not None else []
        return self.enrol("--from-provisioning", rec, *(sigs if signers else []), *extra, now=now)

    def segment(self, data: bytes, gen: int = None, nonce: str = None, offset: int = None, name: str = None) -> bytes:
        """tools/capture-ship's segment: its header line, then the bytes."""
        gen, nonce = self.gen if gen is None else gen, self.nonce if nonce is None else nonce
        offset = self.offset if offset is None else offset
        return (f"kozane-segment v1 gateway={name or self.name} gen={gen} nonce={nonce} offset={offset} "
                f"length={len(data)}\n").encode() + data

    def send(self, data: bytes, now=NOW, extra=(), **at) -> tuple:
        """One segment into the inbox and `receive`; at the console's end
        unless `at` (gen, nonce, offset) says otherwise."""
        rc, out = self.c.monitor("receive", self.name, self.file(self.segment(data, **at), "seg"), *extra, now=now)
        if rc == 0 and not at:
            self.offset += len(data)
        return rc, out

    def rotate(self, nonce: str) -> bytes:
        """The launcher's next generation: its header line."""
        self.gen, self.nonce, self.offset = self.gen + 1, nonce, 0
        return header_bytes(self.gen, nonce)

    def receive(self, *boots, raw: bytes = None, now=NOW) -> tuple:
        return self.send(raw if raw is not None else AV.capture(*boots), now=now)

    def sign(self, text: str, *signers: int) -> list:
        rec = self.file(text, "rec")
        sigs = []
        for i in signers:
            out = self.c.d / f"{self.name}-{self.n}-sig{i}"
            r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/provision"), "record-sign", "--record", str(rec),
                                "--key", str(W.record_pems[i]), "--out", str(out)], capture_output=True, text=True)
            assert r.returncode == 0, r.stdout + r.stderr
            sigs.append(out)
        return [rec, "--record-sigs", *sigs]

    def reprovision(self, text: str = None, signers=(0, 1), key=None, extra=()) -> tuple:
        rec, *sigs = self.sign(text or record(srk=NEW_SRK, reset=0), *signers)
        return self.enrol("--reprovision", rec, *sigs, *extra, key=key)


def tail_key(n: int, reset: int, gw: str = "gw1") -> str:
    """The standing unverified-tail cause boot `n` leaves when it follows
    another (D2): keyed by the new boot."""
    return f"{gw}:{AV.boot_id(n).hex()}:{reset}:0"


def restart_cleared(c: Case, n: int, reset: int, gw: str = "gw1") -> tuple:
    """The custodian's clear of the cause boot `n`'s start left, and the
    run after it: (its exit code, both outputs); -1 when no such cause
    stood."""
    rc, out = c.monitor("clear", tail_key(n, reset, gw), "--reason", "the restart was the test's")
    rc2, out2 = c.run()
    return (rc2 if rc == 0 else -1), out + out2


def anchored(d, entries=None) -> tuple:
    """A case whose gateway gw1 is enrolled and anchored by one examined
    capture (reset 5): (case, gateway, the first boot)."""
    entries = entries or bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    first = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=0)
    g.receive(first)
    rc, out = c.run()
    assert rc == 0, out
    return c, g, first


# --- exit 0 ----------------------------------------------------------------


def case_bundles_accounted(d):
    c = Case(d, bundles() + [(TL.sha256(b"unwatched"), OTHER)])
    rc, out = c.run()
    return rc == 0 and '"size": 3' in c.snapshot().decode(), out


def case_head_unchanged(d):
    c = Case(d, bundles())
    c.run()
    before = c.snapshot()
    rc, out = c.run()
    return rc == 0 and c.snapshot() == before, out


def case_growth_consistent(d):
    c = Case(d, bundles()[:1])
    rc1, out1 = c.run()
    c.regrow(bundles())
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 0 and '"size": 2' in c.snapshot().decode(), out1 + out2


def case_cosignatures_exactly_a_day_old(d):
    c = Case(d, bundles())
    rc, out = c.run(now=TL.TIME + DAY)
    return rc == 0, out


def case_recorded_checkpoint(d):
    leaves = [TL.leaf_hash(m, key=k) for m, k in bundles()]
    c = Case(d, bundles() + [(TL.sha256(b"later"), OTHER)], checkpoint=f"{TL.LOG.pub.hex()}=2:{TL.mth(leaves).hex()}")
    rc, out = c.run()
    return rc == 0 and '"size": 3' in c.snapshot().decode(), out


def case_release_logged_monitored_then_acked(d):
    """Logged in both logs, monitored (exit 1), then acked: exit 0 with no
    clear, the checksum's findings in both logs gone."""
    entries = bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)]
    c = Case(d, entries, policy=two_logs(d))
    c.urls[LOG2.pub.hex()] = d / "log2"
    TL.write_log_dir(d / "log2", entries, log=LOG2)
    rc1, out1 = c.run()
    two = out1.count(f"checksum={checksum(W.release_msgs['rel'])}") == 2
    rc2, out2 = c.monitor("ack", W.releases["rel"], ack_sig(d, "rel"))
    rc3, out3 = c.run()
    return rc1 == 1 and two and rc2 == 0 and rc3 == 0 and "FINDING" not in out3, out1 + out2 + out3


def case_release_acked_before_it_is_logged(d):
    """The ack list accounts for a leaf the run has not seen yet."""
    c = Case(d, bundles())
    rc1, out1 = c.monitor("ack", W.releases["rel"], ack_sig(d, "rel"))
    c.regrow(bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)])
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 0 and "FINDING" not in out2, out1 + out2


def case_clear_with_reason(d):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    c.run()
    ident = c.run()[1].split("FINDING ", 1)[1].split()[0]
    rc1, out1 = c.monitor("clear", ident, "--reason", "test entry, logged by hand")
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 0 and f"cleared {ident} at {NOW}: test entry, logged by hand" in out2, out1 + out2


def case_per_log_advance(d):
    """Log A unreachable: log B still advances; exit 2 names A alone."""
    c = Case(d, bundles(), policy=two_logs(d))
    c.urls[LOG2.pub.hex()] = d / "log2-absent"
    rc, out = c.run()
    state = c.snapshot().decode()
    return rc == 2 and f"log {LOG2.pub.hex()}:" in out and f"log {TL.LOG.pub.hex()}:" not in out \
        and '"size": 2' in state and LOG2.pub.hex() not in state, out


def case_gateway_first_capture(d):
    c = Case(d, bundles())
    g = Gw(c)
    rc1, out1 = g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles())))
    rc2, out2 = c.run()
    gw = c.gateway("gw1")
    return rc1 == 0 and rc2 == 0 and gw["anchor"] is not None and gw["record"] is None, out1 + out2


def case_gateway_old_size_root(d):
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles(), size=1)))
    rc, out = c.run()
    return rc == 0 and c.gateway("gw1")["anchor"] is not None, out


def case_gateway_above_the_head_then_within(d):
    """The gateway saw a newer head than the monitor's, cosigned before the
    receipt: an honest race, exit 2; once the log has grown, exit 0."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries)))
    rc1, out1 = c.run()
    c.regrow(entries)
    rc2, out2 = c.run()
    return rc1 == 2 and "not yet examinable" in out1 and rc2 == 0, out1 + out2


def case_gateway_rotation(d):
    c, g, _ = anchored(d)
    new = AV.Key()
    rc1, out1 = g.enrol("--rotate", key=new)
    g.key = new
    g.receive(boot(new, 2, AV.RESET_AT_PROVISION + 2, group(bundles())))
    rc2, out2 = c.run()
    rc3, out3 = restart_cleared(c, 2, AV.RESET_AT_PROVISION + 2)
    gw = c.gateway("gw1")
    return rc1 == 0 and rc2 == 2 and rc3 == 0 and gw["anchor_pub"] is None, out1 + out2 + out3


def case_gateway_reprovision(d):
    """A two-signature record: exit 1 with only the discontinuity finding,
    then 0 once it is cleared."""
    c, g, _ = anchored(d)
    rc1, out1 = g.reprovision()
    rc2, out2 = c.run()
    found = [line for line in out2.splitlines() if line.startswith("FINDING")]
    ident = found[0].split()[1] if found else "-"
    c.monitor("clear", ident, "--reason", "the TPM was cleared and re-provisioned by the operators")
    rc3, out3 = c.run()
    return (rc1 == 0 and rc2 == 1 and len(found) == 1 and "discontinuity" in found[0] and rc3 == 0,
            out1 + out2 + out3)


def case_gateway_reprovision_after_a_failed_capture(d):
    c, g, first = anchored(d)
    edited = list(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())).lines)
    edited[0] = edited[0].replace(b"audit: ready", b"audit: Ready")
    g.receive(raw=AV.capture(edited))
    rc1, out1 = c.run()
    rc2, out2 = g.reprovision()
    rc3, out3 = c.run()
    return (rc1 == 2 and rc2 == 0 and rc3 == 1 and "discontinuity" in out3 and "failed-spool" in out3,
            out1 + out2 + out3)


def case_gateway_per_log_advance(d):
    """Log 1 unreachable: the gateway naming only log 0 advances; the one
    naming log 1 does not."""
    c = Case(d, bundles(), policy=two_logs(d))
    c.urls[LOG2.pub.hex()] = d / "log2-absent"
    a, b = Gw(c, "gwa"), Gw(c, "gwb")
    for g, log in ((a, 0), (b, 1)):
        g.enrol_new()
        g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles(), log=log)))
    rc, out = c.run()
    return (rc == 2 and not c.gateway("gwa")["pending"] and c.gateway("gwb")["pending"]
            and f"gateway gwb: boot" in out and "gateway gwa" not in out, out)


def case_enrol_leaves_the_rest(d):
    """`enrol` changes its own gateway only: the logs, acks and other
    gateways are byte-identical."""
    c, g, _ = anchored(d)
    before = json.loads(c.snapshot())
    rc, out = Gw(c, "gw2").enrol_new()
    after = json.loads(c.snapshot())
    del after["gateways"]["gw2"]
    return rc == 0 and after == before, out


# --- exit 1 ----------------------------------------------------------------


def case_unaccounted(d):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    rc, out = c.run()
    return rc == 1 and f"unaccounted: leaf 2 under a watched submitter key" in out, out


def case_retired_key_watched(d):
    c = Case(d, bundles() + [(TL.sha256(b"old key"), TL.submitter_key(1))], keys_pub=W.keys_retired)
    rc, out = c.run()
    return rc == 1 and "unaccounted: leaf 2" in out, out


def case_unacked_release(d):
    c = Case(d, bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)])
    rc, out = c.run()
    return rc == 1 and f"checksum={checksum(W.release_msgs['rel'])}" in out, out


def case_split_view_at_the_checkpoint(d):
    c = Case(d, bundles())
    c.run()
    c.regrow([(TL.sha256(b"fork"), OTHER), (TL.sha256(b"fork 2"), OTHER)])
    rc, out = c.run()
    return rc == 1 and "split-view: the log's head at the checkpoint's size 2 has another root" in out, out


def case_finding_reported_until_cleared(d):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    c.run()
    rc, out = c.run()
    return rc == 1 and "unaccounted: leaf 2" in out, out


def case_ack_of_another_release_leaves_the_finding(d):
    c = Case(d, bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)])
    c.run()
    rc1, out1 = c.monitor("ack", W.releases["rel2"], ack_sig(d, "rel2"))
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 1 and f"checksum={checksum(W.release_msgs['rel'])}" in out2, out1 + out2


def case_gateway_downgrade(d):
    """The M9 shape: release_seq 1, accepted, no group."""
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, release=1))
    rc, out = c.run()
    return rc == 1 and "downgrade: boot boot=" in out and "release_seq=1 (below 2)" in out, out


def case_gateway_downgrade_inside_a_failed_capture(d):
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, release=1),
              boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles())))
    rc, out = c.run()
    return rc == 1 and "release_seq=1 (below 2)" in out and "audit-verify FAILED" in out, out


def split_view(d, lines, needle, received=NOW):
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new(now=min(received, NOW))
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, lines), now=received)
    rc, out = c.run()
    return rc == 1 and needle in out, out


def case_gateway_fork_at_the_head(d):
    return split_view(d, group(bundles(), root=bytes(32)), "split-view: boot boot=")


def case_gateway_fork_at_an_old_size(d):
    return split_view(d, group(bundles(), size=1, root=bytes(32)), "at size 1 is not in log")


def case_gateway_fork_above_the_head(d):
    """Size 5 above a head of 2 cosigned after the capture was received."""
    return split_view(d, group(bundles(), size=5, root=bytes(32)), "is above log", received=TL.TIME - 60)


# --- exit 2 ----------------------------------------------------------------


def case_missing_state(d):
    c = Case(d, bundles())
    shutil.rmtree(c.state)
    rc, out = c.run()
    return rc == 2 and "state.json" in out, out


def case_unreadable_findings(d):
    c = Case(d, bundles())
    text = c.snapshot().decode().replace('"findings": []', '"findings": [17]')
    (c.state / "state.json").write_text(text)
    rc, out = c.run()
    return rc == 2 and "not the monitor's shape" in out and c.snapshot().decode() == text, out


def head_refused(d, needle, **kw):
    c = Case(d, bundles(), **{k: v for k, v in kw.items() if k in ("cosigners", "time")})
    before = c.snapshot()
    rc, out = c.run(**{k: v for k, v in kw.items() if k == "now"})
    return unchanged(c, before, rc, out, needle)


def case_cosignatures_a_day_and_a_second_old(d):
    return head_refused(d, "lacks a quorum", now=TL.TIME + DAY + 1)


def case_cosignatures_from_the_future(d):
    return head_refused(d, "lacks a quorum", now=TL.TIME - 5 * 60 - 1)


def case_quorum_short(d):
    return head_refused(d, "lacks a quorum", cosigners=(1,))


def case_tampered_consistency(d):
    c = Case(d, bundles()[:1])
    c.run()
    before = c.snapshot()
    c.regrow(bundles())
    # Another hex digit, never a non-hex byte: the ledger's keys, and so
    # the proof, differ per run.
    proof = c.log_dir / "get-consistency-proof/1/2"
    text = proof.read_text()
    proof.write_text(text[:12] + ("1" if text[12] == "0" else "0") + text[13:])
    rc, out = c.run()
    return unchanged(c, before, rc, out, "the consistency proof from 1 to 2 does not verify")


def case_empty_response(d):
    c = Case(d, bundles())
    before = c.snapshot()
    (c.log_dir / "get-tree-head").write_text("")
    return unchanged(c, before, *c.run(), "empty response")


def case_truncated_response(d):
    c = Case(d, bundles())
    before = c.snapshot()
    text = (c.log_dir / "get-leaves/0/2").read_text()
    (c.log_dir / "get-leaves/0/2").write_text(text[:-40])
    return unchanged(c, before, *c.run(), "truncated")


def case_leaves_disagree_with_the_head(d):
    c = Case(d, bundles())
    before = c.snapshot()
    rows = (c.log_dir / "get-leaves/0/2").read_text().splitlines()
    rows[1] = rows[1].replace(rows[1][5:9], "0000", 1)
    (c.log_dir / "get-leaves/0/2").write_text("\n".join(rows) + "\n")
    return unchanged(c, before, *c.run(), "the leaves give root")


def case_ledger_forged_approval(d):
    c = Case(d, bundles())
    before = c.snapshot()
    approval = sorted((c.ledger / "approvals" / f"{1:010}").glob("*"))[0]
    test_release.flip(approval, 40)
    return unchanged(c, before, *c.run(), "accounting: policy verify")


def case_ledger_under_other_bundle_keys(d):
    other = d / "other-keys"
    rc, out = test_policy.run(W.policy_bin, "keygen", "--dir", other, "--forbid", ROOT)
    assert rc == 0, out
    shutil.copyfile(W.keys_pub / "sigsum-submitter.pub", other / "sigsum-submitter.pub")
    c = Case(d, bundles(), keys_pub=other)
    before = c.snapshot()
    return unchanged(c, before, *c.run(), "accounting: policy verify")


def gateway_refused(d, needle, *boots, raw=None, case=None):
    c, g = case or (lambda c: (c, Gw(c)))(Case(d, bundles()))
    if not case:
        g.enrol_new()
    g.receive(*boots, raw=raw)
    rc, out = c.run()
    return rc == 2 and needle in out, out


def case_gateway_missing_root_record_7(d):
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new()
    return gateway_refused(d, "its policy logged group is incomplete",
                           boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles())[:-1]), case=(c, g))


def case_gateway_failed_capture(d):
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new()
    lines = list(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles())).lines)
    lines[0] = lines[0].replace(b"audit: ready", b"audit: Ready")
    ok, out = gateway_refused(d, "audit-verify FAILED", raw=AV.capture(lines), case=(c, g))
    return ok and "FINDING" not in out, out


def case_gateway_gap(d):
    c, g, _ = anchored(d)
    return gateway_refused(d, "gap after the anchor", boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles())),
                           case=(c, g))


def case_gateway_old_key_after_rotation(d):
    c, g, _ = anchored(d)
    g.enrol("--rotate", key=AV.Key())
    return gateway_refused(d, "does not verify under the device key",
                           boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())), case=(c, g))


def case_gateway_rotation_reset_jump(d):
    c, g, _ = anchored(d)
    new = AV.Key()
    g.enrol("--rotate", key=new)
    return gateway_refused(d, "gap after the anchor", boot(new, 2, AV.RESET_AT_PROVISION + 3, group(bundles())),
                           case=(c, g))


def case_gateway_resume_across_rotation(d):
    """The anchor's boot continued under the new key: same boot ID, seq + 1,
    the chain resumed."""
    entries = bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=0)
    g.receive(dev)
    c.run()
    new = AV.Key()
    g.enrol("--rotate", key=new)
    start = len(dev.lines)
    dev.key = new
    dev.events(2)
    dev.checkpoint()
    return gateway_refused(d, "across a key change", raw=AV.capture(dev.lines[start:]), case=(c, g))


def tamper_gateway(c: Case, **fields):
    state = json.loads(c.snapshot())
    state["gateways"]["gw1"].update(fields)
    (c.state / "state.json").write_text(json.dumps(state))


def case_gateway_anchor_not_under_the_old_key(d):
    c, g, _ = anchored(d)
    new = AV.Key()
    g.enrol("--rotate", key=new)
    tamper_gateway(c, anchor_pub=AV.Key().pub.strip())
    return gateway_refused(d, "does not verify under the old key", boot(new, 2, AV.RESET_AT_PROVISION + 2,
                                                                         group(bundles())), case=(c, g))


def case_gateway_audit_key_changed(d):
    c, g, _ = anchored(d)
    tamper_gateway(c, pub=AV.Key().pub.strip())
    return gateway_refused(d, "audit key changed; enrol", boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())),
                           case=(c, g))


def enrol_refused(d, needle, act, setup=None) -> tuple:
    c, g, first = anchored(d)
    if setup:
        setup(c, g)
    before = c.snapshot()
    return unchanged(c, before, *act(c, g), needle)


def case_reprovision_one_signature(d):
    return enrol_refused(d, "needs two signatures, has 1", lambda c, g: g.reprovision(signers=(0,)))


def case_reprovision_same_srk(d):
    return enrol_refused(d, "srk_name is the anchor's", lambda c, g: g.reprovision(record(reset=0)))


def case_reprovision_reset_one(d):
    return enrol_refused(d, "reset_at_provision=1, want 0", lambda c, g: g.reprovision(record(srk=NEW_SRK, reset=1)))


def case_reprovision_another_node(d):
    return enrol_refused(d, "node n2", lambda c, g: g.reprovision(record(srk=NEW_SRK, reset=0, node="n2")))


def case_reprovision_another_fleet(d):
    return enrol_refused(d, f"fleet {OTHER_FLEET}",
                         lambda c, g: g.reprovision(record(srk=NEW_SRK, reset=0, fleet=OTHER_FLEET), signers=(2, 3)))


def case_reprovision_unpinned_signer(d):
    """FLEET's record signed by OTHER_FLEET's keys."""
    return enrol_refused(d, "not a pinned record key", lambda c, g: g.reprovision(signers=(2, 3)))


def case_enrol_new_for_an_enrolled_gateway(d):
    return enrol_refused(d, "already enrolled", lambda c, g: g.enrol_new())


def failed_capture(c, g):
    lines = list(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())).lines)
    lines[0] = lines[0].replace(b"audit: ready", b"audit: Ready")
    g.receive(raw=AV.capture(lines))
    c.run()


def case_rotate_with_the_anchor_not_current(d):
    return enrol_refused(d, "the spool holds a signed checkpoint past the anchor", lambda c, g: g.enrol("--rotate", key=AV.Key()),
                         setup=failed_capture)


def case_rotate_with_no_anchor(d):
    c, g = enrolled(d)
    before = c.snapshot()
    return unchanged(c, before, *g.enrol("--rotate", key=AV.Key()), "enrol --rotate: gateway gw1 has no anchor line yet")


def case_reprovision_with_an_unexamined_capture(d):
    return enrol_refused(d, "not examined; run first", lambda c, g: g.reprovision(),
                         setup=lambda c, g: g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()))))


def ack_refused(d, needle, rel="rel", sig=None, release_keys=None, env=None):
    c = Case(d, bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)], release_keys=release_keys)
    c.run()
    before = c.snapshot()
    sig = sig if sig is not None else ack_sig(d, rel)
    rc, out = c.monitor("ack", W.releases["rel"], sig, env=env)
    return unchanged(c, before, rc, out, needle)


def case_ack_wrong_release_key(d):
    return ack_refused(d, "release verify", release_keys=W.rel_dir / "other")


def case_ack_without_signature(d):
    return ack_refused(d, "is not a file", sig=d / "absent.sig")


def case_ack_signature_over_another_release(d):
    return ack_refused(d, "is not the owner ack key's", rel="rel2")


def case_ack_signed_by_another_key(d):
    return ack_refused(d, "is not the owner ack key's", sig=ack_sig(d, "rel", key=W.stranger))


def case_ack_another_namespace(d):
    return ack_refused(d, "is not the owner ack key's", sig=ack_sig(d, "rel", namespace="file"))


def case_ack_without_ssh_keygen(d):
    empty = d / "empty-path"
    empty.mkdir()
    return ack_refused(d, "ssh-keygen is not on PATH", env=dict(os.environ, PATH=str(empty)))


def case_clear_unknown(d):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    c.run()
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("clear", "0123456789abcdef", "--reason", "no such"), "no finding 0123456789abcdef")


def clear_reason_refused(d, *reason):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    ident = c.run()[1].split("FINDING ", 1)[1].split()[0]
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("clear", ident, *reason), "non-empty --reason")


def case_clear_without_reason(d):
    return clear_reason_refused(d)


def case_clear_empty_reason(d):
    return clear_reason_refused(d, "--reason", "  ")


def case_seams_flags_need_seams_binaries(d):
    c = Case(d, bundles())
    before = c.snapshot()
    rc, out = c.monitor("run", "--release-bin", test_release.BIN, "--policy-bin", W.policy_bin, "--now", NOW, seams=False)
    return unchanged(c, before, rc, out, "reports SEAMS=0, want SEAMS=1")


def case_seams_binary_at_the_default_path(d):
    """A copy of the tool whose shipped paths hold the seams builds."""
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    shutil.copyfile(MONITOR[-1], tree / "tools/sigsum-monitor")
    for rel in ("tools/pin.py", "tools/hostspec.py", "tools/safecopy.py", "crates/layout/src/lib.rs"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tree / rel)
    for rel, src in (("build/release/target/release/release", test_release.SEAMS_BIN),
                     ("build/policy/target/release/policy", W.policy_bin)):
        (tree / rel).parent.mkdir(parents=True)
        shutil.copyfile(src, tree / rel)
        (tree / rel).chmod(0o755)
    c = Case(d, bundles())
    before = c.snapshot()
    r = subprocess.run([sys.executable, "-B", str(tree / "tools/sigsum-monitor"), "run", "--state", str(c.state)],
                       capture_output=True, text=True)
    return unchanged(c, before, r.returncode, r.stdout + r.stderr, "reports SEAMS=1, want SEAMS=0 (the shipped build)")


# --- M10 review: the chain anchor, pending acceptances, enrolment, errors ---


def tail_accepted(dev, entries, version=1, release=2):
    """`policy`'s acceptance of another version after the boot's last
    checkpoint: lines nothing has signed yet."""
    dev.line(f"policy: accepted version={version} slot=B lost=0")
    dev.line(f"policy: release_seq={release} lost=0")
    for text in group(entries):
        dev.line(text)


def more(dev, events: int = 1) -> bytes:
    """The console's next bytes of `dev`'s boot: `events` lines, then a
    signed checkpoint."""
    start = len(dev.lines)
    dev.events(events)
    dev.checkpoint()
    return AV.capture(raw=dev.lines[start:])


def held_then_resumed(d, regrow: bool):
    """An acceptance held by the honest race (exit 2); the boot goes on and
    its next checkpoint is verified from the chain anchor the cut before
    it left."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries[:1]), tail=0))
    c.run()
    dev = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(entries))
    g.receive(dev)
    rc1, out1 = c.run()
    c.monitor("clear", tail_key(2, AV.RESET_AT_PROVISION + 2), "--reason", "the restart was the test's")
    if regrow:
        c.regrow(entries)
    g.receive(raw=more(dev))
    rc2, out2 = c.run()
    return c, dev, rc1, rc2, out1 + out2


def case_gateway_overlapping_capture_after_a_hold(d):
    c, dev, rc1, rc2, out = held_then_resumed(d, regrow=True)
    gw = c.gateway("gw1")
    return (rc1 == 2 and "not yet examinable" in out and rc2 == 0 and not gw["pending"]
            and gw["anchor"] == dev.lines[-1].decode(), out)


def case_gateway_overlapping_capture_still_held(d):
    """The same, the log not grown: the chain anchor moves past the cut,
    the acceptance stays pending."""
    c, dev, rc1, rc2, out = held_then_resumed(d, regrow=False)
    gw = c.gateway("gw1")
    return (rc2 == 2 and gw["anchor"] == dev.lines[-1].decode() and len(gw["pending"]) == 1
            and "not yet examinable" in out, out)


def not_resuming(d):
    """An anchored gateway whose console skips the line after the anchor,
    then a good next boot: (case, gateway, the next boot's position)."""
    c, g, first = anchored(d)
    raw = more(first, 2)
    g.receive(raw=raw[raw.index(b"\n") + 1:])
    at = f"{g.gen}:{g.offset}"
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0))
    return c, g, at


def case_gateway_capture_not_resuming_is_refused(d):
    c, g, at = not_resuming(d)
    before = c.gateway("gw1")
    rc, out = c.run()
    after = c.gateway("gw1")
    return (rc == 2 and "CAUSE gap - gateway gw1: the spool from 0:" in out and "does not resume at the chain anchor"
            in out and after["anchor"] == before["anchor"] and after["spool"]["streams"] == before["spool"]["streams"],
            out)


def case_drop_spool_then_the_next_resumes(d):
    """The custodian moves the read position to the next boot with a
    reason; the cleared log keeps it and the boot is verified from the same
    anchor."""
    c, g, at = not_resuming(d)
    c.run()
    rc1, out1 = c.monitor("drop-spool", "gw1", "--to", at, "--reason", "a console line lost before the shipper")
    c.run()
    rc2, out2 = restart_cleared(c, 2, AV.RESET_AT_PROVISION + 2)
    return (rc1 == 0 and rc2 == 0 and f"cleared gw1@{at} at {NOW}: a console line lost before the shipper" in out2
            and c.gateway("gw1")["spool"]["streams"][0]["read"] == [g.gen, g.offset], out1 + out2)


def case_drop_spool_without_a_reason(d):
    c, g, at = not_resuming(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("drop-spool", "gw1", "--to", at, "--reason", " "), "non-empty --reason")


def case_drop_spool_past_the_end(d):
    c, g, at = not_resuming(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("drop-spool", "gw1", "--to", f"0:{g.offset + 1}", "--reason", "too far"),
                     f"--to 0:{g.offset + 1} is not in gateway gw1's spool")


def case_drop_spool_inside_a_line(d):
    c, g, at = not_resuming(d)
    before = c.snapshot()
    inside = f"0:{int(at.split(':')[1]) + 3}"
    return unchanged(c, before, *c.monitor("drop-spool", "gw1", "--to", inside, "--reason", "mid-line"),
                     "is not at the start of a line")


def line_below_read(c: Case, first) -> str:
    """The start of the anchor line, one line start below the read
    position an anchored gateway's first boot leaves."""
    raw = AV.capture(first)
    read = c.gateway("gw1")["spool"]["streams"][0]["read"]
    assert read == [0, len(raw)], read
    start = raw.rindex(b"\n", 0, len(raw) - 1) + 1
    return f"0:{start}"


def spool_position_refused(d, command: str, to) -> tuple:
    """`command --to` a position spool_position refuses (T11-1): the
    refusal names the read position, the state as it was."""
    c, g, first = anchored(d)
    at = f"{g.gen}:{g.offset}"
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))
    c.run()
    to = to(c, first)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor(command, "gw1", "--to", to, "--reason", "r"),
                     f"--to {to} is not in gateway gw1's spool at or past its read position {at}")


def case_drop_spool_below_the_read_position(d):
    return spool_position_refused(d, "drop-spool", line_below_read)


def case_drop_spool_an_absent_generation(d):
    return spool_position_refused(d, "drop-spool", lambda c, first: "1:0")


def case_reanchor_below_the_read_position(d):
    return spool_position_refused(d, "reanchor", line_below_read)


def case_reanchor_an_absent_generation(d):
    return spool_position_refused(d, "reanchor", lambda c, first: "1:0")


def case_reanchor_past_the_read_position(d):
    """--to a line start past the read position: a line the gateway
    shipped between the boots is passed over, the gap recovered."""
    c, g, first = anchored(d)
    g.receive(raw=b"a line between the boots\n")
    at = f"{g.gen}:{g.offset}"
    dev = boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0)
    g.receive(dev)
    c.run()
    rc1, out1 = c.monitor("reanchor", "gw1", "--to", at, "--reason", "recovery")
    rc2, out2 = c.run()
    return (rc1 == 0 and f"re-anchored at {at}" in out1 and rc2 == 1 and "CAUSE" not in out2
            and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(), out1 + out2)


def case_drop_spool_at_the_read_position(d):
    """--to exactly the read position: taken, the cleared log keeps it,
    nothing dropped, and the gap stands."""
    c, g, at = not_resuming(d)
    c.run()
    read = c.gateway("gw1")["spool"]["streams"][0]["read"]
    to = f"{read[0]}:{read[1]}"
    rc1, out1 = c.monitor("drop-spool", "gw1", "--to", to, "--reason", "at the read position")
    rc2, out2 = c.run()
    return (rc1 == 0 and f"is read from {to} (was {to})" in out1 and rc2 == 2 and "CAUSE gap - gateway gw1" in out2
            and c.gateway("gw1")["spool"]["streams"][0]["read"] == read
            and json.loads(c.snapshot())["cleared"][-1]["drop-spool"]["to"] == read, out1 + out2)


def case_spool_file_shorter_than_its_piece(d):
    """A spool file cut by one byte (T11-6): the run says so, the
    gateway's spool and the file as they were."""
    c, g = enrolled(d)
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()), tail=0))
    (f,) = (c.state / "spool").rglob("*.seg")
    f.write_bytes(f.read_bytes()[:-1])
    before, cut = c.gateway("gw1"), f.read_bytes()
    rc, out = c.run()
    after = c.gateway("gw1")
    return (rc == 2 and f"CAUSE other - gateway gw1: the spool file {f.name} is shorter than its piece" in out
            and after["anchor"] is None and after["spool"]["streams"] == before["spool"]["streams"]
            and f.read_bytes() == cut, out)


def case_gateway_above_the_head_then_a_new_capture(d):
    """The honest race again, a new boot's capture in between: exit 0."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=0))
    rc1, out1 = c.run()
    c.regrow(entries)
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(entries)))
    c.run()
    rc2, out2 = restart_cleared(c, 2, AV.RESET_AT_PROVISION + 2)
    return rc1 == 2 and rc2 == 0 and not c.gateway("gw1")["pending"], out1 + out2


def case_gateway_pending_judged_into_a_split_view(d):
    """A held acceptance is judged again with no new capture: the log grew
    to its size with another root, a split view."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries)))
    rc1, out1 = c.run()
    c.regrow(entries[:1] + [(TL.sha256(b"fork"), OTHER)])
    rc2, out2 = c.run()
    return rc1 == 2 and rc2 == 1 and "split-view: boot boot=" in out2, out1 + out2


def tail_case(d, release: int = 2):
    """An anchored gateway whose console ends with an acceptance after its
    last checkpoint: (case, gateway, its device). The cut leaves it out."""
    entries = bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=1)
    tail_accepted(dev, entries, release=release)
    g.receive(dev)
    rc, out = c.run()
    assert rc == 0 and not c.gateway("gw1")["pending"], out
    return c, g, dev


def case_gateway_tail_acceptance_signed_next(d):
    c, g, dev = tail_case(d)
    g.receive(raw=more(dev))
    rc, out = c.run()
    gw = c.gateway("gw1")
    return rc == 0 and not gw["pending"] and gw["last_accepted"]["version"] == 1, out


def ended_boot(d):
    """The tail case, then a new boot: the cut starts at its seq 0 and its
    first signed checkpoint keys the standing cause (D2)."""
    c, g, dev = tail_case(d)
    nxt = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0)
    g.receive(nxt)
    rc, out = c.run()
    key = f"gw1:{AV.boot_id(2).hex()}:{AV.RESET_AT_PROVISION + 2}:0"
    return c, g, nxt, key, rc, out


def case_cut_without_a_signed_continuation(d):
    c, g, nxt, key, rc, out = ended_boot(d)
    rc2, out2 = c.run()
    return (rc == 2 and f"CAUSE unverified-tail {key} gateway gw1: the anchor's boot ended" in out and rc2 == 2
            and f"CAUSE unverified-tail {key}" in out2 and c.gateway("gw1")["anchor"] == nxt.lines[-1].decode(),
            out + out2)


def signed_continuation(d, tail: int) -> tuple:
    """The anchor boot's continuation holds a signed checkpoint and `tail`
    lines after it, then the next boot, all in one cut."""
    c, g, dev = tail_case(d)
    nxt = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0)
    rest = more(dev)
    dev.events(tail)
    g.receive(raw=rest + AV.capture(raw=dev.lines[len(dev.lines) - tail:] if tail else []) + AV.capture(nxt))
    rc, out = c.run()
    return c, nxt, rc, out


def case_cut_with_a_signed_continuation(d):
    """The cut includes the continuation's signed checkpoint and the next
    boot. The old boot's end is signed by nothing all the same: the new
    boot's cause stands (D2, review 1 F11)."""
    c, nxt, rc, out = signed_continuation(d, 0)
    gw, key = c.gateway("gw1"), tail_key(2, AV.RESET_AT_PROVISION + 2)
    return (rc == 2 and gw["anchor"] == nxt.lines[-1].decode() and [x["key"] for x in gw["causes"]] == [key]
            and f"CAUSE unverified-tail {key} gateway gw1: a boot ended, and no signed checkpoint covers its end" in out,
            out)


def case_cut_with_a_signed_continuation_and_a_tail(d):
    """The same with two lines after the old boot's last checkpoint, in the
    same cut as the new boot: the cause says how many."""
    c, nxt, rc, out = signed_continuation(d, 2)
    key = tail_key(2, AV.RESET_AT_PROVISION + 2)
    rc2, out2 = restart_cleared(c, 2, AV.RESET_AT_PROVISION + 2)
    return (rc == 2 and f"CAUSE unverified-tail {key} gateway gw1: a boot ended with 2 line(s) no signed checkpoint "
            "covers" in out and rc2 == 0 and c.gateway("gw1")["anchor"] == nxt.lines[-1].decode(), out + out2)


def case_first_boot_leaves_no_tail_cause(d):
    """The boot a provisioning record starts the chain at follows no boot:
    no cause (paired with the restarts above)."""
    c, g, first = anchored(d)
    return not c.gateway("gw1")["causes"], json.dumps(c.gateway("gw1")["causes"])


def case_clear_a_standing_cause_by_its_exact_key(d):
    c, g, nxt, key, rc, out = ended_boot(d)
    rc1, out1 = c.monitor("clear", key, "--reason", "the node rebooted before its next checkpoint")
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 0 and f"cleared {key} at {NOW}: the node rebooted" in out2, out1 + out2


def clear_leaves(d, mutate) -> tuple:
    c, g, nxt, key, rc, out = ended_boot(d)
    before = c.snapshot()
    ok, out1 = unchanged(c, before, *c.monitor("clear", mutate(key), "--reason", "not this one"), "clear: no finding")
    rc2, out2 = c.run()
    return ok and rc2 == 2 and f"CAUSE unverified-tail {key}" in out2, out1 + out2


def case_clear_a_partial_key_leaves_the_cause(d):
    return clear_leaves(d, lambda key: key.rsplit(":", 1)[0])


def case_clear_another_key_leaves_the_cause(d):
    return clear_leaves(d, lambda key: key[:-1] + "1")


def case_clear_another_gateways_key_leaves_the_cause(d):
    return clear_leaves(d, lambda key: key.replace("gw1:", "gw2:", 1))


def case_clear_one_of_two_standing_causes(d):
    c, g, nxt, key, rc, out = ended_boot(d)
    nxt.events(2)
    third = boot(g.key, 3, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0)
    g.receive(raw=AV.capture(raw=nxt.lines[-2:]) + AV.capture(third))
    c.run()
    other = f"gw1:{AV.boot_id(3).hex()}:{AV.RESET_AT_PROVISION + 3}:0"
    rc1, out1 = c.monitor("clear", key, "--reason", "reviewed")
    rc2, out2 = c.run()
    return (rc1 == 0 and rc2 == 2 and f"CAUSE unverified-tail {other}" in out2 and f"CAUSE unverified-tail {key}"
            not in out2, out1 + out2)


def running_node(c: Case, g: Gw) -> tuple:
    """A node's boot as the SIEM has it: (device, its anchor line, the index
    after it)."""
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 3, group(bundles()))
    return dev, dev.lines[-3].decode(), len(dev.lines) - 2


def case_enrol_from_anchor(d):
    """A node already running: enrolled from the SIEM's anchor line; the
    shipper sends its console from the start, which is read from just past
    that line (D5's alignment)."""
    c = Case(d, bundles())
    g = Gw(c)
    dev, line, start = running_node(c, g)
    rc1, out1 = g.enrol_new(anchor=line)
    g.receive(raw=AV.capture(dev) + more(dev))
    rc2, out2 = c.run()
    gw = c.gateway("gw1")
    return (rc1 == 0 and rc2 == 0 and gw["record"] is None and gw["align"] is None
            and gw["anchor"] == dev.lines[-1].decode(), out1 + out2)


def case_enrol_from_anchor_the_line_absent(d):
    """The spool lacks the exact anchor line: a cause, nothing read."""
    c = Case(d, bundles())
    g = Gw(c)
    dev, line, start = running_node(c, g)
    g.enrol_new(anchor=line)
    lines = list(dev.lines)
    del lines[-3]
    g.receive(raw=AV.capture(lines))
    rc, out = c.run()
    gw = c.gateway("gw1")
    return (rc == 2 and "CAUSE unaligned - gateway gw1: its anchor line is not in the spool from 0:0" in out
            and gw["align"] == line and gw["anchor"] == line, out)


def from_anchor_refused(d, needle, mutate=lambda g, line: line, enrolled=False, text=None):
    c = Case(d, bundles())
    g = Gw(c)
    if enrolled:
        g.enrol_new()
    dev, line, _ = running_node(c, g)
    line = mutate(g, line)
    before = c.snapshot()
    return unchanged(c, before, *g.enrol_new(anchor=line, text=text), needle)


def case_enrol_from_anchor_already_enrolled(d):
    return from_anchor_refused(d, "already enrolled", enrolled=True)


def case_enrol_from_anchor_malformed(d):
    return from_anchor_refused(d, "not a signed checkpoint line", lambda g, line: line.rsplit(" seq=", 1)[0])


def case_enrol_from_anchor_under_another_key(d):
    def other(g, line):
        g.key = AV.Key()
        return line
    return from_anchor_refused(d, "does not verify under --pub", other)


def case_enrol_from_anchor_another_tpm(d):
    return from_anchor_refused(d, "is not the record's", text=record(srk=NEW_SRK))


def case_enrol_unsigned_record(d):
    c = Case(d, bundles())
    before = c.snapshot()
    return unchanged(c, before, *Gw(c).enrol_new(signers=()), "--from-provisioning needs --record-sigs")


def case_enrol_record_of_a_forged_fleet(d):
    """FLEET's keys sign a record naming OTHER_FLEET: not that fleet's."""
    c = Case(d, bundles())
    before = c.snapshot()
    return unchanged(c, before, *Gw(c).enrol_new(text=record(fleet=OTHER_FLEET)), "not a pinned record key")


def case_internal_error_exits_2(d):
    c, g, _ = anchored(d)
    state = json.loads(c.snapshot())
    state["gateways"]["gw1"]["clock"] = {}
    (c.state / "state.json").write_text(json.dumps(state))
    rc, out = c.run()
    return rc == 2 and "sigsum-monitor: internal error: KeyError" in out, out


def monitor_module():
    loader = importlib.machinery.SourceFileLoader("sigsum_monitor", MONITOR[-1])
    spec = importlib.util.spec_from_loader("sigsum_monitor", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def case_tool_timeout_is_unexaminable(d):
    m = monitor_module()
    m.TOOL_TIMEOUT = 0.2
    try:
        m.run_tool("sleep", ["5"])
    except m.Unexaminable as e:
        return "timed out" in str(e), str(e)
    return False, "no Unexaminable"


def case_tool_within_its_timeout(d):
    m = monitor_module()
    m.TOOL_TIMEOUT = 5
    out = m.run_tool("echo", ["within"])
    return out == "within\n", out


def served(c: Case, truncate: bool, delay: float = 0, drops: int = 0):
    """Serves the case's log directory over HTTP, each body cut short when
    `truncate`, each answer `delay` seconds late, the first `drops` requests
    closed before a status line: (server, its base URL). server.requests
    counts the requests."""
    root = c.log_dir

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            server.requests += 1
            if server.requests <= drops:
                self.close_connection = True
                return
            time.sleep(delay)
            path = root / self.path.lstrip("/")
            if not path.is_file():
                self.send_error(404)
                return
            body = path.read_bytes()
            self.send_response(200)
            if truncate:
                # One chunk announced whole, half of it sent: http.client's
                # IncompleteRead, not an OSError.
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(f"{len(body):x}\r\n".encode() + body[:len(body) // 2])
            else:
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            self.close_connection = True

        def log_message(self, *args):
            pass

    server = (http.server.ThreadingHTTPServer if delay else http.server.HTTPServer)(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.requests = 0
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def over_http(d, truncate: bool, drops: int = 0):
    c = Case(d, bundles())
    server, url = served(c, truncate, drops=drops)
    try:
        c.urls = {}
        before = c.snapshot()
        rc, out = c.monitor("run", "--log-url", f"{TL.LOG.pub.hex()}={url}")
    finally:
        server.shutdown()
    return c, before, rc, out, server.requests


def case_log_over_http(d):
    c, before, rc, out, _ = over_http(d, truncate=False)
    return rc == 0 and '"size": 2' in c.snapshot().decode(), out


def case_log_body_cut_short_over_http(d):
    c, before, rc, out, requests = over_http(d, truncate=True)
    ok, why = unchanged(c, before, rc, out, f"CAUSE log - log {TL.LOG.pub.hex()}: http://")
    return ok and requests == 1, f"{requests} request(s)\n{why}"


def case_log_dropped_connections_asked_again(d):
    """C9: a log that drops FETCH_TRIES - 1 connections in a row is examined."""
    c, before, rc, out, requests = over_http(d, truncate=False, drops=2)
    return rc == 0 and '"size": 2' in c.snapshot().decode() and requests > 2, f"{requests} request(s)\n{out}"


def case_recovered_retry_logs_one_line(d):
    """C1: a fetch that succeeds after two dropped connections logs one
    `retried <url> after 2` line, the P observable."""
    c, before, rc, out, requests = over_http(d, truncate=False, drops=2)
    lines = [x for x in out.splitlines() if x.startswith("retried ")]
    return rc == 0 and len(lines) == 1 and re.fullmatch(r"retried http://\S+/get-tree-head after 2", lines[0]), out


def case_first_try_success_logs_no_retried_line(d):
    c, before, rc, out, _ = over_http(d, truncate=False)
    return rc == 0 and "retried " not in out, out


def case_file_log_not_asked_again(d):
    """`replay` reads a record through file://: a missing answer is final."""
    m = monitor_module()
    m.FETCH_WAIT = 30
    t = time.monotonic()
    try:
        m.fetch(f"file://{d}/absent", "get-tree-head", m.HEAD_MAX)
    except m.Unexaminable as e:
        t = time.monotonic() - t
        return t < 10 and "(try" not in str(e), f"{t:.1f} s: {e}"
    return False, "fetched"


def case_log_dropping_every_connection_is_a_cause(d):
    """The retries are bounded: FETCH_TRIES requests, then the log's cause."""
    c, before, rc, out, requests = over_http(d, truncate=False, drops=1000)
    ok, why = unchanged(c, before, rc, out, f"CAUSE log - log {TL.LOG.pub.hex()}: http://")
    return ok and "(try 3 of 3)" in out and requests == 3, f"{requests} request(s)\n{why}"


def case_log_side_past_its_deadline(d):
    """A log that answers late: the log side stops at ACCOUNT_DEADLINE, and
    the gateway's spool is still verified."""
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g)))
    server, url = served(c, truncate=False, delay=120)
    try:
        c.urls = {}
        t = time.monotonic()
        rc, out = c.monitor("run", "--log-url", f"{TL.LOG.pub.hex()}={url}", "--account-deadline", "2", timeout=60)
        t = time.monotonic() - t
    finally:
        server.shutdown()
    return (rc == 2 and "CAUSE accounting - accounting: past ACCOUNT_DEADLINE (2.0 s)" in out and t < 60
            and c.gateway("gw1")["anchor"] is not None, out)


def retired_release_key(d) -> pathlib.Path:
    keys = d / "release-keys"
    shutil.copytree(W.rel_dir / "keys", keys)
    (keys / "sigsum-submitter.retired-1.pub").write_text(TL.submitter_key(2).ssh())
    return keys


def case_retired_release_key_watched(d):
    c = Case(d, bundles() + [(TL.sha256(b"old release"), TL.submitter_key(2))], release_keys=retired_release_key(d))
    rc, out = c.run()
    return rc == 1 and "unaccounted: leaf 2" in out, out


def case_unwatched_key_beside_a_retired_release_key(d):
    c = Case(d, bundles() + [(TL.sha256(b"old release"), OTHER)], release_keys=retired_release_key(d))
    rc, out = c.run()
    return rc == 0, out


def case_ack_acks_the_bytes_it_verified(d):
    """The release directory changes once `release verify` has run: the
    ack is of the copy verified, not of what the directory then holds."""
    c = Case(d, bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)])
    c.run()
    rel = d / "rel"
    shutil.copytree(W.releases["rel"], rel)
    swap = d / "release-swap"
    swap.write_text(f"#!/bin/sh\n{test_release.SEAMS_BIN} \"$@\"\nrc=$?\nif [ \"$1\" = verify ]; then\n"
                    + "".join(f"  cp {W.releases['rel2'] / n} {rel / n}\n" for n in ("manifest", "manifest.sig"))
                    + "fi\nexit $rc\n")
    swap.chmod(0o755)
    r = subprocess.run([str(x) for x in (*MONITOR, "ack", "--state", c.state, rel, ack_sig(d, "rel"), "--release-bin",
                                         swap, "--policy-bin", W.policy_bin, "--now", NOW)],
                       cwd=ROOT, capture_output=True, text=True)
    swapped = (rel / "manifest").read_bytes() == (W.releases["rel2"] / "manifest").read_bytes()
    acks = json.loads(c.snapshot())["acks"]
    return r.returncode == 0 and swapped and acks == [checksum(W.release_msgs["rel"])], r.stdout + r.stderr


def case_cosignatures_exactly_5_min_ahead(d):
    c = Case(d, bundles())
    rc, out = c.run(now=TL.TIME - 5 * 60)
    return rc == 0, out


def case_shipped_binaries_at_the_default_paths(d):
    """The SEAMS=0 builds at the shipped paths pass the build check; the
    run then stops at a named step (the test ledger is not under the
    shipped genesis pin)."""
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    shutil.copyfile(MONITOR[-1], tree / "tools/sigsum-monitor")
    for rel in ("tools/pin.py", "tools/hostspec.py", "tools/safecopy.py", "crates/layout/src/lib.rs"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tree / rel)
    for rel in ("build/release/target/release/release", "build/policy/target/release/policy",
                "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy"):
        (tree / rel).parent.mkdir(parents=True)
        shutil.copy(ROOT / rel, tree / rel)
    c = Case(d, bundles())
    # A state initialised for the shipped build: its pin, the tracked zero.
    with_pin(c, "0" * 64)
    before = c.snapshot()
    r = subprocess.run([sys.executable, "-B", str(tree / "tools/sigsum-monitor"), "run", "--state", str(c.state)],
                       capture_output=True, text=True)
    ok, out = unchanged(c, before, r.returncode, r.stdout + r.stderr, "CAUSE accounting - accounting: policy verify")
    return ok and "SEAMS" not in out and "genesis pin" not in out, out


def case_shipped_build_refuses_a_spool_seam(d):
    """The shipped builds at the default paths: a spool seam is refused
    before anything is read."""
    tree = d / "tree"
    for rel in ("tools/pin.py", "tools/hostspec.py", "tools/safecopy.py", "crates/layout/src/lib.rs",
                "build/release/target/release/release",
                "build/policy/target/release/policy", "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tree / rel)
    shutil.copyfile(MONITOR[-1], tree / "tools/sigsum-monitor")
    c = Case(d, bundles())
    before = c.snapshot()
    r = subprocess.run([sys.executable, "-B", str(tree / "tools/sigsum-monitor"), "run", "--state", str(c.state),
                        "--spool-deadline", "1"], capture_output=True, text=True)
    return unchanged(c, before, r.returncode, r.stdout + r.stderr, "--test-hook are test seams; they need the "
                                                                   "test-seams binaries")


# --- M10 Phase 4 D6: the genesis pin ---------------------------------------


def with_pin(c: Case, pin: str):
    state = json.loads(c.snapshot())
    state["genesis_pin"] = pin
    # In save_state's own format, so a run that changes nothing leaves the
    # same bytes.
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")


def init_again(d, *roster) -> tuple:
    """A Case's init repeated in a fresh state directory, with `roster` as
    the --roster-sha256 arguments (none: the option left out)."""
    c = Case(d, bundles())
    shutil.rmtree(c.state)
    rc, out = c.monitor("init", "--release-keys", W.rel_dir / "keys", "--ack-signers", W.signers,
                        "--record-keys", W.record_keys, *roster, "--fleet", "f1", W.keys_pub, c.ledger)
    return c, rc, out


def init_refused(d, needle, *roster) -> tuple:
    c, rc, out = init_again(d, *roster)
    return rc == 2 and needle in out and not os.path.lexists(c.state) and not os.path.lexists(c.d / "state.init"), out


def case_init_keeps_the_pin(d):
    c = Case(d, bundles())
    return json.loads(c.snapshot())["genesis_pin"] == W.pin, c.snapshot().decode()


def case_init_refuses_another_pin(d):
    other = d / "other.sha256"
    other.write_text("11" * 32 + "\n")
    return init_refused(d, f"carries genesis pin {W.pin}, the monitor's roster.sha256 is {'11' * 32}",
                        "--roster-sha256", other)


def case_init_needs_the_pin(d):
    return init_refused(d, "init needs --release-keys, --ack-signers, --record-keys and --roster-sha256")


def case_init_refuses_a_malformed_pin(d):
    bad = d / "bad.sha256"
    bad.write_text(W.pin)
    return init_refused(d, "is not 64 lowercase hex digits and LF", "--roster-sha256", bad)


def case_run_refuses_a_pin_mismatch(d):
    c = Case(d, bundles())
    with_pin(c, "22" * 32)
    before = c.snapshot()
    rc, out = c.run()
    return unchanged(c, before, rc, out, f"carries genesis pin {W.pin}, the monitor's roster.sha256 is {'22' * 32}")


def case_run_refuses_a_build_without_a_pin(d):
    c = Case(d, bundles())
    stub = d / "policy-no-pin"
    stub.write_text(f"#!/bin/sh\ncase \"$1\" in --genesis-pin) echo nope;; *) exec {W.policy_bin} \"$@\";; esac\n")
    stub.chmod(0o755)
    before = c.snapshot()
    rc, out = c.monitor("run", "--release-bin", test_release.SEAMS_BIN, "--policy-bin", stub, "--now", NOW, seams=False)
    return unchanged(c, before, rc, out, "--genesis-pin's output is not 64 lowercase hex digits and LF")


def case_shipped_build_with_another_pin(d):
    """The real shipped build at the default path, under a state pinned to
    the fixture roster: refused before any ledger is read."""
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    shutil.copyfile(MONITOR[-1], tree / "tools/sigsum-monitor")
    for rel in ("tools/pin.py", "tools/hostspec.py", "tools/safecopy.py", "crates/layout/src/lib.rs"):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tree / rel)
    for rel in ("build/release/target/release/release", "build/policy/target/release/policy",
                "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy"):
        (tree / rel).parent.mkdir(parents=True)
        shutil.copy(ROOT / rel, tree / rel)
    c = Case(d, bundles())
    before = c.snapshot()
    r = subprocess.run([sys.executable, "-B", str(tree / "tools/sigsum-monitor"), "run", "--state", str(c.state)],
                       capture_output=True, text=True)
    ok, out = unchanged(c, before, r.returncode, r.stdout + r.stderr, f"carries genesis pin {'0' * 64}")
    return ok and "accounting" not in out, out


# --- M11 plan C3: the spool ------------------------------------------------


def enrolled(d, entries=None) -> tuple:
    entries = entries or bundles()
    c = Case(d, entries)
    g = Gw(c)
    rc, out = g.enrol_new()
    assert rc == 0, out
    return c, g


def first_boot(g: Gw, **kw):
    return boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()), **{"tail": 0, **kw})


def streams(c: Case, gw: str = "gw1") -> list:
    return c.gateway(gw)["spool"]["streams"]


def case_spool_continuation_across_rotation(d):
    """Gen 0 (nonce 0, release 2's log), then gen 1 under its header line:
    the boot continues across the rotation and verifies."""
    c, g = enrolled(d)
    dev = first_boot(g, tail=3)
    data = AV.capture(dev)
    half = data.index(b"policy: ready")
    rc1, out1 = g.send(data[:half])
    head = g.rotate(NONCE1)
    rc2, out2 = g.send(head + data[half:] + more(dev))
    rc3, out3 = c.run()
    return (rc1 == 0 and rc2 == 0 and rc3 == 0 and c.gateway("gw1")["anchor"] == dev.lines[-1].decode()
            and streams(c)[0]["read"] == [1, g.offset], out1 + out2 + out3)


def case_spool_cut_line_across_rotation(d):
    """A generation closed mid-line by the launcher's cut marker: the rest
    of the line opens the next generation, and audit-verify FAILs it."""
    c, g = enrolled(d)
    dev = first_boot(g, tail=3)
    data = AV.capture(dev) + more(dev)
    mid = data.index(b"policy: ready") + 5
    g.send(data[:mid] + b" kozane-vm: cut\n")
    g.send(g.rotate(NONCE1) + data[mid:])
    rc, out = c.run()
    return rc == 2 and "CAUSE failed - gateway gw1: the spool from 0:0: audit-verify FAILED" in out, out


def case_spool_generation_without_its_header(d):
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g)))
    g.rotate(NONCE1)
    before = c.snapshot()
    return unchanged(c, before, *g.send(b"audit: x seq=0\n"), "does not begin with its header line")


def forged(data: bytes, old=b"audit: ready", new=b"audit: Ready") -> bytes:
    return data.replace(old, new, 1)


def case_spool_equal_overlap(d):
    c, g = enrolled(d)
    data = AV.capture(first_boot(g))
    half = data.index(b"policy: ready")
    g.send(data[:half])
    rc1, out1 = g.send(data, offset=0)
    rc2, out2 = c.run()
    return rc1 == 0 and "stored" in out1 and len(streams(c)) == 1 and rc2 == 0, out1 + out2


def case_spool_conflicting_overlap(d):
    c, g = enrolled(d)
    genuine = AV.capture(first_boot(g))
    g.send(genuine)
    rc, out = g.send(forged(genuine), offset=0)
    return rc == 0 and "candidate stream" in out and len(streams(c)) == 2, out


def gen_case(d) -> tuple:
    """A console at gen 1 (nonce NONCE1) after gen 0's rotation."""
    c, g = enrolled(d)
    dev = first_boot(g, tail=2)
    data = AV.capture(dev)
    g.send(g.rotate(NONCE1) + data)
    return c, g, dev


def case_spool_next_generation(d):
    c, g, dev = gen_case(d)
    rc1, out1 = g.send(g.rotate(NONCE2) + more(dev))
    rc2, out2 = c.run()
    return rc1 == 0 and "stored" in out1 and len(streams(c)) == 1 and rc2 == 0, out1 + out2


def case_spool_lower_generation(d):
    c, g, dev = gen_case(d)
    rc, out = g.send(b"audit: older seq=1\n", gen=0, nonce=ZERO, offset=0)
    return rc == 0 and "candidate stream" in out and len(streams(c)) == 2, out


def case_spool_same_nonce_continues(d):
    c, g, dev = gen_case(d)
    rc, out = g.send(more(dev))
    return rc == 0 and "stored" in out and len(streams(c)) == 1, out


def case_spool_nonce_changed_within_a_generation(d):
    c, g, dev = gen_case(d)
    rc, out = g.send(more(dev), nonce=NONCE2)
    return rc == 0 and "candidate stream" in out and len(streams(c)) == 2, out


def kept_genuine(c: Case, dev, rc, out) -> tuple:
    gw = c.gateway("gw1")
    return rc == 0 and len(gw["spool"]["streams"]) == 1 and gw["anchor"] == dev.lines[-1].decode(), out


def case_run_keeps_the_genuine_stream_genuine_first(d):
    c, g = enrolled(d)
    dev = first_boot(g)
    genuine = AV.capture(dev)
    g.send(genuine)
    g.send(forged(genuine), offset=0)
    return kept_genuine(c, dev, *c.run())


def case_run_keeps_the_genuine_stream_forged_first(d):
    """T52: the forged copy arrived first; a first-wins monitor keeps it."""
    c, g = enrolled(d)
    dev = first_boot(g)
    genuine = AV.capture(dev)
    g.send(forged(genuine))
    g.send(genuine, offset=0)
    return kept_genuine(c, dev, *c.run())


def case_conflict_neither_verifies(d):
    c, g = enrolled(d)
    genuine = AV.capture(first_boot(g))
    g.send(forged(genuine))
    g.send(forged(genuine, new=b"audit: READY"), offset=0)
    rc1, out1 = c.run()
    rc2, out2 = c.run()
    key = streams(c)[1]["id"]
    return rc1 == 2 and f"CAUSE conflict {key} gateway gw1: streams" in out1 and rc2 == 2 and key in out2, out1 + out2


def case_conflict_both_verify(d):
    """Two boots at the same place, both signed by the audit key: an
    equivocation."""
    c, g = enrolled(d)
    one = AV.capture(first_boot(g))
    two = AV.capture(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()) + ["audit: src=ingress x lost=0"],
                          tail=0))
    g.send(one)
    g.send(two, offset=0)
    rc, out = c.run()
    return rc == 1 and "equivocation: gateway gw1: streams" in out and len(streams(c)) == 1, out


def case_further_copies_are_counted(d):
    c, g = enrolled(d)
    genuine = AV.capture(first_boot(g))
    g.send(genuine)
    g.send(forged(genuine), offset=0)
    rc, out = g.send(forged(genuine), offset=0)
    sp = c.gateway("gw1")["spool"]
    return rc == 0 and "a copy of bytes held (counted: 1)" in out and sp["copies"] == 1 and len(sp["streams"]) == 2, out


def case_conflict_flood(d):
    """One conflicting copy past the cap: refused and counted, and the run
    raises the standing conflict-flood cause."""
    c, g = enrolled(d)
    genuine = AV.capture(first_boot(g))
    g.send(genuine)
    g.send(forged(genuine), offset=0)
    rc1, out1 = g.send(forged(genuine, new=b"audit: READY"), offset=0)
    rc2, out2 = g.send(forged(genuine, new=b"audit: rEADY"), offset=0)
    sp = c.gateway("gw1")["spool"]
    rc3, out3 = c.run()
    return (rc1 == 2 and rc2 == 2 and "conflict-flood" in out1 and sp["refused"] == 2 and len(sp["streams"]) == 2
            and "CAUSE conflict-flood gw1:conflict-flood gateway gw1: 2 streams held" in out3, out1 + out2 + out3)


def open_conflict(d) -> tuple:
    """A conflict in the boot's unsigned tail; then the genuine boot signs
    past it, the candidate never does."""
    c, g = enrolled(d)
    dev = first_boot(g, tail=2)
    g.send(AV.capture(dev))
    c.run()
    at = g.offset - sum(len(line) + 3 for line in dev.lines[-2:])
    g.send(AV.capture(raw=[dev.lines[-2].replace(b"total=1", b"total=7")]), offset=at)
    rc1, out1 = c.run()
    g.send(more(dev))
    rc2, out2 = c.run()
    return c, g, rc1, rc2, out1 + out2


def case_clear_an_unverified_stream(d):
    c, g, rc1, rc2, out = open_conflict(d)
    first, cand = streams(c)
    rc3, out3 = c.monitor("clear", cand["id"], "--reason", "a stray copy of the console")
    rc4, out4 = c.run()
    return (rc1 == 2 and rc2 == 2 and "CAUSE conflict" in out and first["verified"] and not cand["verified"]
            and rc3 == 0 and rc4 == 0 and len(streams(c)) == 1, out + out3 + out4)


def case_clear_a_verified_stream_is_refused(d):
    c, g, rc1, rc2, out = open_conflict(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("clear", streams(c)[0]["id"], "--reason", "the wrong one"),
                     "verified past the conflict")


# --- the child, its deadline and its result (T68, T81, T89, T96, T107-T109,
# T121) ---


def spool_hook(d, *flags, timeout=60) -> tuple:
    """A stray leaf under a watched key (the log side's finding) and one
    gateway's boot in the spool across a rotation, so a cut retires
    generation 0's file; the run with `flags`: (case, the spool and
    gateways before, rc, output, seconds)."""
    c, g = enrolled(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    data = AV.capture(first_boot(g))
    half = data.index(b"policy: ready")
    g.send(data[:half])
    g.send(g.rotate(NONCE1) + data[half:])
    before = (c.spool(), json.loads(c.snapshot())["gateways"])
    t = time.monotonic()
    rc, out = c.monitor("run", *flags, timeout=timeout)
    return c, before, rc, out, time.monotonic() - t


def untouched(c: Case, before) -> bool:
    return (c.spool(), json.loads(c.snapshot())["gateways"]) == before


def case_spool_hung_past_its_deadline(d):
    """T68, T81, T89, T96: the log side's finding is reported, the alert
    carries spool-timeout, and the spool and its state are as before."""
    c, before, rc, out, t = spool_hook(d, "--test-hook", "hang", "--spool-deadline", "2")
    return (rc == 1 and "unaccounted: leaf 2" in out and "CAUSE spool-timeout - gateway gw1: spool verification: "
            "past its share of SPOOL_DEADLINE" in out and untouched(c, before) and t < 30, out)


def case_spool_within_its_deadline(d):
    c, before, rc, out, t = spool_hook(d, "--spool-deadline", "60")
    return (rc == 1 and "unaccounted: leaf 2" in out and "CAUSE" not in out and len(c.spool()) == 1
            and not untouched(c, before), out)


def case_spool_child_crashes(d):
    c, before, rc, out, t = spool_hook(d, "--test-hook", "crash")
    return (rc == 1 and "unaccounted: leaf 2" in out and "CAUSE other - gateway gw1: spool verification: the child exited 3"
            in out
            and untouched(c, before), out)


def case_spool_child_empty_result(d):
    """T109: exit 0 with nothing written is not "nothing to verify"."""
    c, before, rc, out, t = spool_hook(d, "--test-hook", "empty")
    return (rc == 1 and "CAUSE other - gateway gw1: spool verification: the child exited 0 with an empty result" in out
            and untouched(c, before), out)


def case_spool_child_truncated_result(d):
    c, before, rc, out, t = spool_hook(d, "--test-hook", "truncated")
    return (rc == 1 and "CAUSE other - gateway gw1: spool verification: the child's result is truncated" in out
            and untouched(c, before), out)


def case_spool_child_zero_items(d):
    """T121: no gateway, a whole result with no entry: no cause, exit 0."""
    c = Case(d, bundles())
    rc, out = c.run()
    return rc == 0 and "CAUSE" not in out and json.loads((c.state / "status.json").read_text())["gateways"] == {}, out


def case_spool_child_group_killed(d):
    """T107: a stub audit-verify (the child's child) sleeps holding the
    result pipe; the tick ends within the budget and no process of the
    group survives."""
    pidfile = d / "stub.pid"
    stub = d / "audit-verify-stub"
    stub.write_text(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 300 >/proc/$PPID/fd/1\n")
    stub.chmod(0o755)
    c, before, rc, out, t = spool_hook(d, "--audit-verify", stub, "--spool-deadline", "15", timeout=120)
    pid = int(pidfile.read_text()) if pidfile.exists() else None
    try:
        state = pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] if pid else "-"
    except OSError:
        state = "gone"
    alive = state not in ("gone", "Z", "X")
    if alive:
        os.kill(pid, 9)
    return (pid is not None and not alive and rc == 1 and "CAUSE spool-timeout" in out and t < 45
            and untouched(c, before), f"{out}\nstub {pid}: {state}, {t:.1f} s")


def quota_case(d, slack: int) -> tuple:
    c, g = enrolled(d)
    data = AV.capture(first_boot(g))
    rc1, out1 = g.send(data, extra=("--spool-quota", len(data) + slack))
    rc2, out2 = c.run()
    return c, rc1, rc2, out1 + out2


def case_spool_quota_exactly(d):
    c, rc1, rc2, out = quota_case(d, 0)
    return rc1 == 0 and rc2 == 0, out


def case_spool_quota_one_byte_over(d):
    c, rc1, rc2, out = quota_case(d, -1)
    return (rc1 == 2 and "spool-quota" in out and not streams(c) and rc2 == 2
            and "CAUSE spool-quota gw1:spool-quota gateway gw1: a segment of" in out, out)


def receive_refused(d, needle, make) -> tuple:
    c, g = enrolled(d)
    path = make(c, g, g.file(g.segment(AV.capture(first_boot(g))), "seg"))
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive", "gw1", path), needle)


def case_receive_a_symlink(d):
    def link(c, g, path):
        (d / "link.seg").symlink_to(path)
        return d / "link.seg"
    return receive_refused(d, "receive: " + str(d / "link.seg"), link)


def case_receive_a_hard_link(d):
    def hard(c, g, path):
        os.link(path, d / "hard.seg")
        return path
    return receive_refused(d, "has 2 links, not 1", hard)


def case_receive_another_owner(d):
    c, g = enrolled(d)
    path = g.file(g.segment(AV.capture(first_boot(g))), "seg")
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive", "gw1", path, inbox_uid=os.getuid() + 1),
                     f"is owned by uid {os.getuid()}")


def case_receive_another_gateways_segment(d):
    return receive_refused(d, "the segment is gateway gw2's, received as gateway gw1's",
                           lambda c, g, path: g.file(g.segment(b"x seq=0\n", name="gw2"), "seg"))


# --- the clock (D6) ---------------------------------------------------------


def clock_case(d, enrolled_at: int, received_at: int, lines: int) -> tuple:
    """A gateway enrolled at `enrolled_at` whose first boot, received at
    `received_at`, has `lines` verified lines; one run at NOW."""
    c = Case(d, bundles())
    g = Gw(c)
    g.enrol_new(now=enrolled_at)
    extra = ["audit: src=ingress Heartbeat lost=0"] * (lines - 14)
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()) + extra, tail=0)
    assert len(dev.lines) - 1 == lines
    g.receive(dev, now=received_at)
    return c.run()


def case_waiting_a_second_before(d):
    rc, out = clock_case(d, NOW - WAIT - 60, NOW - WAIT + 1, 200)
    return rc == 0 and "CAUSE" not in out, out


def case_waiting_a_second_after(d):
    rc, out = clock_case(d, NOW - WAIT - 60, NOW - WAIT - 1, 200)
    return rc == 2 and f"CAUSE waiting - gateway gw1: no signed checkpoint verified for {WAIT + 1} s" in out, out


def case_lagging_at_its_threshold(d):
    rc, out = clock_case(d, NOW - DAY - 600, NOW - 60, DAY // (2 * HEARTBEAT_S))
    return rc == 0 and "CAUSE" not in out, out


def case_lagging_a_line_under(d):
    need = DAY // (2 * HEARTBEAT_S)
    rc, out = clock_case(d, NOW - DAY - 600, NOW - 60, need - 1)
    return rc == 2 and f"CAUSE lagging - gateway gw1: {need - 1} lines verified in the last {DAY} s" in out, out


def case_lagging_warm_up_at_its_threshold(d):
    rc, out = clock_case(d, NOW - 6 * HOUR, NOW - 60, 6 * HOUR // (2 * HEARTBEAT_S))
    return rc == 0 and "CAUSE" not in out, out


def case_lagging_warm_up_a_line_under(d):
    need = 6 * HOUR // (2 * HEARTBEAT_S)
    rc, out = clock_case(d, NOW - 6 * HOUR, NOW - 60, need - 1)
    return rc == 2 and f"CAUSE lagging - gateway gw1: {need - 1} lines verified in the last {6 * HOUR} s" in out, out


# --- reanchor, rotation, reprovision (T38, T39, T58, F55) -------------------


def gapped(d, nxt=None) -> tuple:
    """An anchored gateway, then a boot two resets on (a boot missing): a
    gap. (case, gateway, the boot's position, the boot)."""
    c, g, first = anchored(d)
    nxt = nxt or (lambda key: boot(key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))
    at = f"{g.gen}:{g.offset}"
    dev = nxt(g.key)
    g.receive(raw=dev if isinstance(dev, bytes) else AV.capture(dev))
    rc, out = c.run()
    assert rc == 2, out
    return c, g, at, dev


def case_reanchor_recovers_a_gap(d):
    c, g, at, dev = gapped(d)
    rc1, out1 = c.monitor("reanchor", "gw1", "--to", at, "--reason", "a boot outside the launcher")
    rc2, out2 = c.run()
    return (rc1 == 0 and rc2 == 1 and "discontinuity: gateway gw1 re-anchored at" in out2 and "a boot outside the "
            "launcher" in out2 and "CAUSE" not in out2 and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(),
            out1 + out2)


def reanchor_refused(d, needle, nxt=None, to=None, reason=("--reason", "recovery")) -> tuple:
    c, g, at, dev = gapped(d, nxt)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("reanchor", "gw1", "--to", to(at, dev) if to else at, *reason), needle)


def case_reanchor_forged_line_before_the_checkpoint(d):
    return reanchor_refused(d, "the chain does not match", lambda key: forged(AV.capture(
        boot(key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))))


def case_reanchor_checkpoint_under_another_key(d):
    return reanchor_refused(d, "the signature does not verify under the device key", lambda key: boot(
        AV.Key(), 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))


def case_reanchor_one_flipped_byte(d):
    def flipped(key):
        raw = AV.capture(boot(key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))
        i = raw.rindex(b" sig=") + 10
        return raw[:i] + (b"0" if raw[i:i + 1] != b"0" else b"1") + raw[i + 1:]
    return reanchor_refused(d, "the signature does not verify", flipped)


def case_reanchor_another_srk(d):
    return reanchor_refused(d, "the fresh boot is on another TPM", lambda key: boot(
        key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0, srk=NEW_SRK))


def case_reanchor_reset_not_above(d):
    return reanchor_refused(d, "is not above the anchor's", lambda key: boot(
        key, 2, AV.RESET_AT_PROVISION + 1, group(bundles()), tail=0))


def case_reanchor_not_a_seq_0_boot(d):
    def second_line(at, dev):
        gen, off = at.split(":")
        raw = AV.capture(dev)
        return f"{gen}:{int(off) + raw.index(dev.lines[1])}"
    return reanchor_refused(d, "the fresh boot does not start at seq 0", to=second_line)


def case_reanchor_without_a_reason(d):
    return reanchor_refused(d, "reanchor needs a non-empty --reason", reason=())


def case_reanchor_an_unenrolled_gateway(d):
    c, g, first = anchored(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("reanchor", "gw2", "--to", f"{g.gen}:{g.offset}", "--reason", "recovery"),
                     "reanchor: gateway gw2 is not enrolled")


def case_reanchor_with_no_anchor(d):
    c, g = enrolled(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("reanchor", "gw1", "--to", "0:0", "--reason", "recovery"),
                     "reanchor: gateway gw1 has no anchor line yet")


def case_reanchor_a_gap_before_the_first_anchor(d):
    """FB11-3: the first boot after provisioning never captured. drop-spool
    past it leaves the gap; reanchor's refusal names re-provisioning."""
    c, g = enrolled(d)
    g.receive(raw=b"noise\n")
    at = f"{g.gen}:{g.offset}"
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0))
    c.run()
    rc1, out1 = c.monitor("drop-spool", "gw1", "--to", at, "--reason", "past the noise")
    rc2, out2 = c.run()
    before = c.snapshot()
    ok, out3 = unchanged(c, before, *c.monitor("reanchor", "gw1", "--to", at, "--reason", "recovery"),
                         "reanchor: gateway gw1 has no anchor line yet (nothing verified since its record); a gap "
                         "before the first anchor is recovered by re-provisioning the node and enrol --reprovision")
    return (ok and rc1 == 0 and rc2 == 2 and "CAUSE gap - gateway gw1" in out2 and "the first boot after "
            "provisioning" in out2, out1 + out2 + out3)


def case_reanchor_no_signed_checkpoint(d):
    def unsigned(key):
        dev = AV.Device(key, AV.boot_id(2), AV.RESET_AT_PROVISION + 3)
        dev.line("audit: ready")
        dev.events(3)
        return AV.capture(dev)
    c, g, first = anchored(d)
    at = f"{g.gen}:{g.offset}"
    g.receive(raw=unsigned(g.key))
    c.run()
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("reanchor", "gw1", "--to", at, "--reason", "too soon"),
                     "holds no signed checkpoint yet")


def case_reanchor_feeds_status(d):
    """F55: the boot's acceptance (release_seq 3) updates the status."""
    c, g, at, dev = gapped(d, lambda key: boot(key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0,
                                               release=3))
    rc1, out1 = c.monitor("reanchor", "gw1", "--to", at, "--reason", "recovery")
    rc2, out2 = c.monitor("status", "gw1")
    return (rc1 == 0 and rc2 == 0 and "gateway gw1: floor=3" in out2 and "release_seq=3" in out2
            and f"boot={AV.boot_id(2).hex()}" in out2, out1 + out2)


def case_reanchor_below_floor_is_raised(d):
    c, g, at, dev = gapped(d, lambda key: boot(key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()) + [
        "policy: unavailable reason=BelowFloor current=1 lost=0"], tail=0))
    rc1, out1 = c.monitor("reanchor", "gw1", "--to", at, "--reason", "recovery")
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 1 and "below-floor: boot boot=" in out2, out1 + out2


def case_rotate_with_only_unsigned_lines(d):
    c, g, first = anchored(d)
    first.events(3)
    g.receive(raw=AV.capture(raw=first.lines[-3:]))
    c.run()
    new = AV.Key()
    rc1, out1 = g.enrol("--rotate", key=new)
    g.key = new
    g.receive(boot(new, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0))
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 2 and "CAUSE unverified-tail gw1:" in out2 and "CAUSE" not in out2.replace(
        "CAUSE unverified-tail", ""), out1 + out2


def case_reprovision_discards_the_spool(d):
    c, g, first = anchored(d)
    first.events(2)
    g.receive(raw=AV.capture(raw=first.lines[-2:]))
    c.run()
    held = c.spool()
    rc, out = g.reprovision()
    return rc == 0 and held and not c.spool() and not streams(c), out


# --- floor and status (D8) -------------------------------------------------


def floor_case(d, *releases, runs=False) -> tuple:
    c, g = enrolled(d)
    devs = [boot(g.key, i + 1, AV.RESET_AT_PROVISION + 1 + i, group(bundles()), tail=0, release=r)
            for i, r in enumerate(releases)]
    out = ""
    if runs:
        for dev in devs:
            g.receive(dev)
            rc, o = c.run()
            out += o
    else:
        g.receive(*devs)
        rc, out = c.run()
    # Each boot after the first is a restart, with its cause (D2).
    for i in range(1, len(devs)):
        rc, o = restart_cleared(c, i + 1, AV.RESET_AT_PROVISION + 1 + i)
        out += o
    return c, rc, out


def case_floor_two_then_three(d):
    c, rc, out = floor_case(d, 2, 3)
    status = json.loads((c.state / "status.json").read_text())["gateways"]["gw1"]
    return rc == 0 and status["floor"] == 3 and status["last_accepted"]["release_seq"] == 3, out


def case_floor_three_then_two_in_one_capture(d):
    c, rc, out = floor_case(d, 3, 2)
    return rc == 1 and "downgrade: boot boot=" in out and "release_seq=2 (below 3)" in out, out


def case_floor_three_then_two_across_runs(d):
    c, rc, out = floor_case(d, 3, 2, runs=True)
    return rc == 1 and "release_seq=2 (below 3)" in out, out


def case_floor_of_one_gateway_leaves_another(d):
    c = Case(d, bundles())
    a, b = Gw(c, "gwa"), Gw(c, "gwb")
    for g, release in ((a, 3), (b, 2)):
        g.enrol_new()
        g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()), tail=0, release=release))
    rc, out = c.run()
    rc2, out2 = c.monitor("status", "gwb")
    return rc == 0 and rc2 == 0 and "gateway gwb: floor=2" in out2, out + out2


def case_status_ignores_unverified_bytes(d):
    c, g, dev = tail_case(d, release=3)
    rc, out = c.monitor("status", "gw1")
    return (rc == 0 and "gateway gw1: floor=2" in out and "version=0 slot=A release_seq=2" in out
            and "group=consistent" in out, out)


def case_status_release_without_a_match(d):
    c = Case(d, bundles() + [(W.release_msgs["rel"], TL.SUBMITTER)])
    c.monitor("ack", W.releases["rel"], ack_sig(d, "rel"))
    Gw(c).enrol_new()
    rc, out = c.monitor("status", "gw1")
    manifest = hashlib.sha256((W.releases["rel"] / "manifest").read_bytes()).hexdigest()
    return rc == 0 and f"release {checksum(W.release_msgs['rel'])}: manifest_sha256={manifest} match=no" in out, out


def case_below_floor_is_a_finding(d):
    c, g = enrolled(d)
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()) + [
        "policy: unavailable reason=BelowFloor current=1 lost=0"], tail=0))
    rc, out = c.run()
    return rc == 1 and "below-floor: boot boot=" in out and "CAUSE" not in out, out


def case_other_unavailable_reason_is_a_cause(d):
    c, g = enrolled(d)
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(bundles()) + [
        "policy: unavailable reason=RolledBack current=2 lost=0"], tail=0))
    rc, out = c.run()
    return (rc == 2 and "CAUSE policy-unavailable gw1:policy-unavailable:" in out and "reason=RolledBack" in out
            and "FINDING" not in out, out)


# --- migrate (D9) ----------------------------------------------------------


def m10_case(d, captures=(), pending=None) -> tuple:
    """A state in M10's shape (an independent fixture: written here, not by
    the monitor): one gateway anchored by a running node's line, the
    release `rel` acked. (case, gateway, its device, the anchor line)."""
    c = Case(d, bundles())
    g = Gw(c)
    dev, line, _ = running_node(c, g)
    state = json.loads(c.snapshot())
    for k in ("version", "releases", "rebuilders", "attestations"):
        del state[k]
    state["acks"] = [checksum(W.release_msgs["rel"])]
    state["gateways"] = {"gw1": {"pub": g.key.pub.strip(), "anchor_pub": None, "fleet_id": FLEET, "node": "n1",
                                 "anchor": line, "record": None, "last_received": NOW - 100,
                                 "captures": [{"file": f, "received": NOW - 100, "examined": "held"} for f in captures]}}
    if pending is not None:
        state["gateways"]["gw1"]["pending"] = pending
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    return c, g, dev, line


def case_m10_state_refuses_run(d):
    c, g, dev, line = m10_case(d)
    before = c.snapshot()
    return unchanged(c, before, *c.run(), "is M10-shaped; run `sigsum-monitor migrate` first")


def case_migrate_preserves_and_seeds_every_member(d):
    c, g, dev, line = m10_case(d)
    m10 = json.loads(c.snapshot())
    rc, out = c.monitor("migrate", "--release", W.releases["rel"])
    manifest = (W.releases["rel"] / "manifest").read_bytes()
    commit = next(l.split("=", 1)[1] for l in manifest.decode().splitlines() if l.startswith("commit="))
    want = {**m10, "version": 2, "rebuilders": {}, "attestations": [],
            "releases": {checksum(W.release_msgs["rel"]): {"manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                                                            "commit": commit, "time": NOW}},
            "gateways": {"gw1": {"pub": g.key.pub.strip(), "anchor_pub": None, "fleet_id": FLEET, "node": "n1",
                                 "anchor": line, "record": None, "pending": [], "floor": 2, "last_accepted": None,
                                 "causes": [], "receipts": 0, "clock": {"base": NOW, "since": NOW}, "history": [],
                                 "align": line, "spool": {"streams": [], "copies": 0, "refused": 0, "failed": False,
                                                          "examined": 0}}}}
    got = json.loads(c.snapshot())
    return rc == 0 and got == want, out + "\n" + json.dumps(got, sort_keys=True)


def case_migrated_gateway_aligns_at_its_anchor(d):
    c, g, dev, line = m10_case(d)
    c.monitor("migrate", "--release", W.releases["rel"])
    g.receive(raw=AV.capture(dev) + more(dev))
    rc, out = c.run()
    return rc == 0 and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(), out


def case_migrate_an_ack_without_its_directory(d):
    c, g, dev, line = m10_case(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("migrate"), f"acked checksum(s) {checksum(W.release_msgs['rel'])} have no "
                                                       "--release directory")


def case_migrate_a_directory_of_no_ack(d):
    c, g, dev, line = m10_case(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("migrate", "--release", W.releases["rel"], W.releases["rel2"]),
                     f"(checksum {checksum(W.release_msgs['rel2'])}) matches no ack")


def case_migrate_twice_is_a_no_op(d):
    c, g, dev, line = m10_case(d)
    c.monitor("migrate", "--release", W.releases["rel"])
    before = c.snapshot()
    rc, out = c.monitor("migrate")
    return rc == 0 and "already migrated" in out and c.snapshot() == before, out


def case_migrate_refuses_held_captures(d):
    c, g, dev, line = m10_case(d, captures=["ab" * 32 + ".cap"])
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("migrate", "--release", W.releases["rel"]), "M10 captures are held")


def case_migrate_a_gateway_not_in_m10s_shape(d):
    c, g, dev, line = m10_case(d)
    state = json.loads(c.snapshot())
    state["gateways"]["gw1"]["seen"] = []
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("migrate", "--release", W.releases["rel"]),
                     "migrate: gateway gw1 is not in M10's shape")


def case_migrate_after_drop_capture(d):
    name = "ab" * 32 + ".cap"
    c, g, dev, line = m10_case(d, captures=[name])
    rc1, out1 = c.monitor("drop-capture", "gw1", name, "--reason", "read by M10's monitor")
    rc2, out2 = c.monitor("migrate", "--release", W.releases["rel"])
    state = json.loads(c.snapshot())
    return (rc1 == 0 and rc2 == 0 and state["version"] == 2
            and [x["id"] for x in state["cleared"]] == [name], out1 + out2)


def case_drop_capture_without_a_reason(d):
    name = "ab" * 32 + ".cap"
    c, g, dev, line = m10_case(d, captures=[name])
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("drop-capture", "gw1", name, "--reason", " "), "non-empty --reason")


def case_migrated_acceptance_of_an_ended_boot(d):
    """An M10 pending acceptance after its boot's last checkpoint, the
    anchor now in another boot: it can never be signed; exit 2 on every
    run until cleared by its id."""
    ident = "ab" * 8
    acc = {"id": ident, "boot": AV.boot_id(9).hex(), "seq": 40, "where": "boot boot=... seq=40", "release_seq": 2,
           "group": None, "verified": False, "receipt": NOW - 100}
    c, g, dev, line = m10_case(d, pending=[acc])
    c.monitor("migrate", "--release", W.releases["rel"])
    rc1, out1 = c.run()
    rc2, out2 = c.run()
    rc3, out3 = c.monitor("clear", ident, "--reason", "the node rebooted before its next checkpoint")
    rc4, out4 = c.run()
    return (rc1 == 2 and rc2 == 2 and f"CAUSE pending {ident} gateway gw1: boot boot=... seq=40: an acceptance after "
            "its boot's last signed checkpoint, and that boot ended unsigned" in out2 and rc3 == 0 and rc4 == 0
            and f"cleared {ident}" in out4, out1 + out2 + out3 + out4)


# --- rebuilders (D17) ------------------------------------------------------


def fingerprint(key) -> str:
    blob = base64.b64decode(key.ssh().split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def enrol_rebuilder(c: Case, name: str, key, submitter, pub_fp=None) -> tuple:
    (c.d / f"{name}.pub").write_text(key.ssh())
    (c.d / f"{name}-submitter.pub").write_text(submitter.ssh())
    return c.monitor("enrol-rebuilder", name, "--pub", c.d / f"{name}.pub", "--pub-fingerprint", pub_fp or fingerprint(key),
                     "--submitter", c.d / f"{name}-submitter.pub", "--submitter-fingerprint", fingerprint(submitter))


def manifest_of(rel: str) -> str:
    return hashlib.sha256((W.releases[rel] / "manifest").read_bytes()).hexdigest()


def attestation(rel: str = "rb", domain: str = "kozane-rebuild-v1", **fields) -> bytes:
    """D16's text, written here (not by tools/rebuild_attestation.py); a
    field given as None is left out."""
    fields = {"manifest_sha256": manifest_of(rel), "commit": COMMIT, "result": "match", "image": "sha256:" + "ee" * 32,
              "ct": "pass", **fields}
    return (domain + "\n" + "".join(f"{k}={v}\n" for k, v in fields.items() if v is not None)).encode()


def rebuild_message(att: bytes, signer=RB_A) -> bytes:
    return hashlib.sha256(b"kozane-rebuild-v1\0" + att + signer.sign(att)).digest()


def rebuild_files(c: Case, att: bytes, signer=RB_A, submitter=RB_A_SUB, message: bytes = None,
                  cosigners=(0, 1, 2)) -> list:
    """The attestation, its signature and a test-log proof of its rebuild
    message (or `message`), as files."""
    sig = signer.sign(att)
    proof = TL.render(TL.make(message or rebuild_message(att, signer), submitter=submitter, cosigners=cosigners))
    n = len(list(c.d.glob("attestation-*")))
    paths = [c.d / f"attestation-{n}", c.d / f"attestation-{n}.sig", c.d / f"attestation-{n}.proof"]
    for path, data in zip(paths, (att, sig, proof)):
        path.write_bytes(data)
    return paths


def go_stub(c: Case, verdict: str) -> list:
    """`--sigsum-verify` to a sigsum-go stand-in and its version record."""
    tool = c.d / "go/bin/sigsum-verify"
    tool.parent.mkdir(parents=True)
    tool.write_text("#!/bin/sh\ncat > /dev/null\n" + verdict + "\n")
    tool.chmod(0o755)
    (c.d / "go/SOURCE").write_text("v1.0.0\n")
    return ["--sigsum-verify", tool]


def rebuild_case(d, entries=(), rebuilders=(("a", RB_A, RB_A_SUB),), time=TL.TIME, now=NOW) -> Case:
    """Release rb acked at `now`, the rebuilders enrolled."""
    c = Case(d, bundles() + list(entries), time=time)
    rc, out = c.monitor("ack", W.releases["rb"], ack_sig(d, "rb"), now=now)
    assert rc == 0, out
    for name, key, submitter in rebuilders:
        rc, out = enrol_rebuilder(c, name, key, submitter)
        assert rc == 0, out
    return c


def match_state(c: Case) -> str:
    Gw(c).enrol_new()
    rc, out = c.monitor("status", "gw1")
    return out


def case_rebuild_match_counted(d):
    c = rebuild_case(d)
    rc, out = c.monitor("receive-attestation", *rebuild_files(c, attestation()))
    status = match_state(c)
    return (rc == 0 and "counted" in out and f"release {checksum(W.release_msgs['rb'])}: manifest_sha256="
            f"{manifest_of('rb')} match=yes" in status, out + status)


def attestation_refused(d, needle, att=None, extra=(), rebuilders=(("a", RB_A, RB_A_SUB),), **kw) -> tuple:
    c = rebuild_case(d, rebuilders=rebuilders)
    files = rebuild_files(c, att or attestation(), **kw)
    flags = go_stub(c, extra) if isinstance(extra, str) else list(extra)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive-attestation", *files, *flags), needle)


def case_rebuild_unenrolled_signing_key(d):
    return attestation_refused(d, "verifies under no enrolled rebuilder's signing key", signer=TL.Key("stranger-rebuilder"))


def case_rebuild_manifest_of_no_acked_release(d):
    return attestation_refused(d, f"manifest_sha256={manifest_of('rel')} is no acked release's",
                               attestation(manifest_sha256=manifest_of("rel")))


def case_rebuild_commit_not_the_manifests(d):
    return attestation_refused(d, f"commit={'f' * 40} is not release", attestation(commit="f" * 40))


def case_rebuild_proof_under_another_rebuilders_key(d):
    return attestation_refused(d, "release check-rebuild-proof:", rebuilders=(("a", RB_A, RB_A_SUB), ("b", RB_B, RB_B_SUB)),
                               submitter=RB_B_SUB)


def case_rebuild_domain_line_not_first(d):
    return attestation_refused(d, "does not begin with the kozane-rebuild-v1 line", attestation(domain="kozane-rebuild-v2"))


def case_rebuild_ct_fail(d):
    """T84, T95: ct=fail is a ct-fail finding at once, not counted."""
    c = rebuild_case(d)
    rc, out = c.monitor("receive-attestation", *rebuild_files(c, attestation(ct="fail")))
    status = match_state(c)
    return rc == 1 and "ct-fail: rebuilder a's attestation" in out and "match=no" in status, out + status


def case_rebuild_ct_missing(d):
    return attestation_refused(d, "field lines, not 5", attestation(ct=None))


def case_rebuild_ct_unknown(d):
    return attestation_refused(d, "ct='garbage' is not a value", attestation(ct="garbage"))


def case_rebuild_proof_for_another_leaf(d):
    return attestation_refused(d, "release check-rebuild-proof:", message=hashlib.sha256(b"another leaf").digest())


def case_rebuild_check_rebuild_proof_refusing_alone(d):
    """T53: sigsum-go accepts (a stand-in), release refuses (quorum short)."""
    return attestation_refused(d, "release check-rebuild-proof:", extra="exit 0", cosigners=(1,))


def case_rebuild_sigsum_verify_refusing_alone(d):
    """T53: release accepts, sigsum-go refuses (a stand-in)."""
    return attestation_refused(d, "the verifiers disagree", extra="echo 'Sigsum proof failed to verify: stub' >&2; exit 1")


def case_rebuild_sigsum_verify_usage_error(d):
    """sigsum-go's exit 2 (a usage error) is no verdict, never a refusal."""
    return attestation_refused(d, "sigsum-verify did not examine the proof (exit 2)", extra="exit 2")


def case_rebuild_sigsum_verify_exit_1_of_no_proof(d):
    """Exit 1 without a proof failure's message is no verdict either."""
    return attestation_refused(d, "sigsum-verify did not examine the proof (exit 1): other",
                               extra="echo other >&2; exit 1")


def case_rebuild_mismatch_is_a_finding(d):
    """A mismatch: a finding at once, its leaf accounted, the release's
    match state never "yes" (T72): "mismatch" while the finding stands
    (S10-5), "no" once it is cleared."""
    att = attestation(result="mismatch:pcrs")
    c = rebuild_case(d, entries=[(rebuild_message(att), RB_A_SUB)])
    rc1, out1 = c.monitor("receive-attestation", *rebuild_files(c, att))
    rc2, out2 = c.run()
    status = match_state(c)
    found = [line.split()[1] for line in out2.splitlines() if line.startswith("FINDING ") and " mismatch: " in line]
    rc3, out3 = c.monitor("clear", found[0], "--reason", "investigated") if found else (1, "no finding")
    rc4, cleared = c.monitor("status", "gw1")
    return (rc1 == 1 and "mismatch: rebuilder a rebuilt release" in out1 and "result=mismatch:pcrs" in out1 and rc2 == 1
            and "mismatch: rebuilder a" in out2 and "unaccounted" not in out2 and "match=mismatch" in status
            and rc3 == 0 and rc4 == 0 and "match=no" in cleared, out1 + out2 + status + out3 + cleared)


def case_status_mismatch_beside_a_match(d):
    """S10-5: rebuilder a matches, rebuilder b's mismatch stands: the
    release is exported match=mismatch, not yes, until b's finding is
    cleared."""
    att_a, att_b = attestation(), attestation(result="mismatch:pcrs")
    c = rebuild_case(d, entries=[(rebuild_message(att_a), RB_A_SUB), (rebuild_message(att_b, RB_B), RB_B_SUB)],
                     rebuilders=(("a", RB_A, RB_A_SUB), ("b", RB_B, RB_B_SUB)))
    rc1, out1 = c.monitor("receive-attestation", *rebuild_files(c, att_a))
    rc2, out2 = c.monitor("receive-attestation", *rebuild_files(c, att_b, signer=RB_B, submitter=RB_B_SUB))
    disputed = match_state(c)
    found = [line.split()[1] for line in out2.splitlines()
             if line.startswith("FINDING ") and " mismatch: rebuilder b" in line]
    rc3, out3 = c.monitor("clear", found[0], "--reason", "b's build host was broken") if found else (1, "no finding")
    rc4, out4 = c.monitor("status", "gw1")
    return (rc1 == 0 and rc2 == 1 and "match=mismatch" in disputed and "match=yes" not in disputed and rc3 == 0
            and rc4 == 0 and "match=yes" in out4, out1 + out2 + disputed + out3 + out4)


def unrebuilt_case(d, after: int) -> tuple:
    """A release acked at NOW, no attestation, run at NOW + `after`."""
    c = rebuild_case(d, time=NOW + after - HOUR)
    return c.run(now=NOW + after)


def case_unrebuilt_absent_a_second_before_the_grace(d):
    rc, out = unrebuilt_case(d, REBUILD_GRACE - 1)
    return rc == 0 and "unrebuilt" not in out, out


def case_unrebuilt_raised_a_second_after_the_grace(d):
    rc, out = unrebuilt_case(d, REBUILD_GRACE + 1)
    return rc == 1 and f"unrebuilt: release {checksum(W.release_msgs['rb'])}" in out, out


def case_unrebuilt_migrated_ack(d):
    """T48: a migrated ack's time is the migrate time."""
    c, g, dev, line = m10_case(d)
    c.monitor("migrate", "--release", W.releases["rel"], now=NOW)
    c.regrow(bundles(), time=NOW + REBUILD_GRACE - HOUR)
    rc1, out1 = c.run(now=NOW + REBUILD_GRACE - 1)
    rc2, out2 = c.run(now=NOW + REBUILD_GRACE + 1)
    return ("unrebuilt" not in out1 and rc2 == 1 and f"unrebuilt: release {checksum(W.release_msgs['rel'])}" in out2,
            out1 + out2)


def case_rebuild_attestation_before_its_leaf(d):
    att = attestation()
    c = rebuild_case(d)
    rc1, out1 = c.monitor("receive-attestation", *rebuild_files(c, att))
    c.regrow(bundles() + [(rebuild_message(att), RB_A_SUB)])
    rc2, out2 = c.run()
    return rc1 == 0 and rc2 == 0 and "FINDING" not in out2, out1 + out2


def case_rebuild_leaf_before_its_attestation(d):
    """The rebuilder's submitter key is watched: its leaf is unaccounted
    until the attestation arrives."""
    att = attestation()
    c = rebuild_case(d, entries=[(rebuild_message(att), RB_A_SUB)])
    rc1, out1 = c.run()
    rc2, out2 = c.monitor("receive-attestation", *rebuild_files(c, att))
    rc3, out3 = c.run()
    return (rc1 == 1 and "unaccounted: leaf 2" in out1 and rc2 == 0 and rc3 == 0 and "FINDING" not in out3,
            out1 + out2 + out3)


def case_enrol_rebuilder_another_fingerprint(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", RB_A, RB_A_SUB, pub_fp=fingerprint(RB_B)), "not the compared")


# --- review 1: the state's lock (F1, S12) ----------------------------------


class Held:
    """The state's lock held as another command would hold it."""

    def __init__(self, c: Case, holder: str = "clear 4242"):
        self.fd = os.open(c.state / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        os.ftruncate(self.fd, 0)
        os.pwrite(self.fd, f"{holder}\n".encode(), 0)

    def release(self):
        os.close(self.fd)


def during_a_run(d) -> tuple:
    """A `clear` of a standing finding while a run's spool child hangs, and
    again once the run has ended: (case, the finding, the clear during
    the run, the state before and after it, the run's end, the clear
    after)."""
    c, g = enrolled(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    g.send(AV.capture(first_boot(g)))
    ident = c.run()[1].split("FINDING ", 1)[1].split()[0]
    flags = ["--release-bin", test_release.SEAMS_BIN, "--policy-bin", W.policy_bin, "--now", NOW, "--inbox-uid",
             os.getuid(), "--log-url", f"{TL.LOG.pub.hex()}=file://{c.log_dir}", "--test-hook", "hang",
             "--spool-deadline", "30"]
    ino = (c.state / "state.json").stat().st_ino
    p = subprocess.Popen([str(x) for x in (*MONITOR, "run", "--state", c.state, *flags)], cwd=ROOT,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        # The log side's write: the run has read the state and is in its spool work.
        t = time.monotonic()
        while (c.state / "state.json").stat().st_ino == ino and time.monotonic() - t < 30:
            time.sleep(0.05)
        assert (c.state / "state.json").stat().st_ino != ino, "the run wrote no state within 30 s"
        before = c.snapshot()
        during = c.monitor("clear", ident, "--reason", "reviewed while the tick ran")
        after = c.snapshot()
        out = p.communicate(timeout=60)[0]
    finally:
        p.kill()
    return c, ident, during, before == after, (p.returncode, out), c.monitor("clear", ident, "--reason", "reviewed")


def case_lock_custodian_during_a_run(d):
    c, ident, (rc, out), same, (run_rc, run_out), _ = during_a_run(d)
    return (rc == 2 and "`run` (pid " in out and "holds the monitor state's lock" in out and same and run_rc == 1
            and f"FINDING {ident}" in run_out, out + run_out)


def case_lock_custodian_after_the_run(d):
    c, ident, _, _, _, (rc, out) = during_a_run(d)
    rc2, out2 = c.run()
    return (rc == 0 and f"cleared {ident} at {NOW}: reviewed" in out2 and f"FINDING {ident}" not in out2,
            out + out2)


def case_lock_run_meets_a_custodian(d):
    c = Case(d, bundles())
    before = c.snapshot()
    held = Held(c)
    rc, out = c.run()
    same = c.snapshot() == before
    held.release()
    rc2, out2 = c.run()
    return (rc == 2 and "CAUSE busy - run: `clear` (pid 4242) holds the monitor state's lock" in out and same
            and rc2 == 0 and "CAUSE" not in out2, out + out2)


def case_lock_every_writer_refuses(d):
    """Each command that writes the state, with the lock held elsewhere:
    refused by the lock, the state and the spool as they were. drop-spool
    is given a position it would take."""
    c, g, at = not_resuming(d)
    c.run()
    seg = g.file(g.segment(b"audit: later seq=9\n"), "seg")
    before, held, bad = (c.snapshot(), c.spool()), Held(c), []
    try:
        for args in (("drop-spool", "gw1", "--to", at, "--reason", "r"), ("reanchor", "gw1", "--to", at, "--reason", "r"),
                     ("clear", "gw1:nothing", "--reason", "r"), ("receive", "gw1", seg),
                     ("ack", W.releases["rel"], ack_sig(d, "rel")), ("enrol", "gw1", "--pub", d / "x.pub", "--rotate"),
                     ("enrol-rebuilder", "a", "--pub", d / "a", "--pub-fingerprint", "f", "--submitter", d / "b",
                      "--submitter-fingerprint", "f"), ("receive-attestation", d / "a", d / "b", d / "c"),
                     ("migrate",), ("drop-capture", "gw1", "x", "--reason", "r"),
                     ("drop-segment", seg, "--reason", "r"), ("ledger", "f1", c.ledger, "--reason", "r")):
            rc, out = c.monitor(*args)
            if rc != 2 or f"{args[0]}: `clear` (pid 4242) holds the monitor state's lock" not in out \
                    or (c.snapshot(), c.spool()) != before or not seg.exists():
                bad.append(f"{args[0]}: exit {rc}: {out.strip()[-200:]}")
        rc, out = c.monitor("status", "gw1")
    finally:
        held.release()
    return not bad and rc == 0 and "gateway gw1: floor=" in out, "\n".join(bad) + out


def case_lock_that_cannot_be_opened(d):
    c = Case(d, bundles() + [(TL.sha256(b"stray"), TL.SUBMITTER)])
    ident = c.run()[1].split("FINDING ", 1)[1].split()[0]
    (c.state / "lock").unlink()
    (c.state / "lock").symlink_to(d / "elsewhere")
    before = c.snapshot()
    ok, out = unchanged(c, before, *c.monitor("clear", ident, "--reason", "r"), "its lock cannot be opened")
    return ok and not (d / "elsewhere").exists(), out


# --- review 1: an inbox entry that is never accepted (F3) --------------------


def case_conflict_flood_counts_a_segment_once(d):
    c, g = enrolled(d)
    genuine = AV.capture(first_boot(g))
    g.send(genuine)
    g.send(forged(genuine), offset=0)
    again = forged(genuine, new=b"audit: READY")
    rcs = [g.send(again, offset=0)[0] for _ in range(3)]
    one = c.gateway("gw1")
    g.send(forged(genuine, new=b"audit: rEADY"), offset=0)
    two = c.gateway("gw1")
    return (rcs == [2, 2, 2] and one["spool"]["refused"] == 1 and [x["count"] for x in one["causes"]] == [1]
            and two["spool"]["refused"] == 2 and [x["count"] for x in two["causes"]] == [2],
            json.dumps([one["spool"]["refused"], one["causes"], two["spool"]["refused"], two["causes"]]))


def case_spool_quota_counts_a_segment_once(d):
    c, g = enrolled(d)
    data = AV.capture(first_boot(g))
    rcs = [g.send(data, extra=("--spool-quota", len(data) - 1))[0] for _ in range(3)]
    causes = c.gateway("gw1")["causes"]
    return rcs == [2, 2, 2] and [x["count"] for x in causes] == [1], json.dumps(causes)


def stuck_entry(d) -> tuple:
    """A gateway whose spool holds generation 0, and an inbox entry for
    generation 2, a hole `receive` refuses on every tick: (case, gateway,
    the inbox directory, the entry, the gateway's next good segment)."""
    c, g = enrolled(d)
    dev = first_boot(g, tail=2)
    g.send(AV.capture(dev))
    inbox = d / "inbox"
    inbox.mkdir()
    entry = inbox / "00000000000000000007.gw1.seg"
    entry.write_bytes(g.segment(b"kozane-vm: generation gen=2 nonce=" + NONCE2.encode() + b"\n", gen=2, nonce=NONCE2,
                                offset=0))
    return c, g, inbox, entry, more(dev)


def case_drop_segment(d):
    c, g, inbox, entry, nxt = stuck_entry(d)
    data = entry.read_bytes()
    rc1, out1 = c.monitor("receive", "gw1", entry)
    rc2, out2 = c.monitor("receive", "gw1", entry)
    rc3, out3 = c.monitor("drop-segment", entry, "--reason", "a generation the gateway host lost")
    kept = c.state / "quarantine" / entry.name
    rc4, out4 = g.send(nxt)
    rc5, out5 = c.run()
    return (rc1 == 2 and rc2 == 2 and "does not continue the spool" in out2 and rc3 == 0 and not entry.exists()
            and kept.read_bytes() == data and f"dropped inbox entry {entry.name} (sha256 {checksum(data)}" in out3
            and rc4 == 0 and "stored" in out4 and rc5 == 0
            and f"cleared {entry.name} at {NOW}: a generation the gateway host lost" in out5, out1 + out3 + out4 + out5)


def drop_refused(d, needle, args=lambda entry: (entry, "--reason", "r"), setup=lambda c, inbox, entry: None) -> tuple:
    c, g, inbox, entry, nxt = stuck_entry(d)
    setup(c, inbox, entry)
    before, listing = c.snapshot(), sorted(os.listdir(inbox))
    ok, out = unchanged(c, before, *c.monitor("drop-segment", *args(entry)), needle)
    kept = sorted(os.listdir(c.state / "quarantine")) if (c.state / "quarantine").is_dir() else []
    return ok and sorted(os.listdir(inbox)) == listing and entry.name not in kept, out + repr(kept)


def case_drop_segment_without_a_reason(d):
    return drop_refused(d, "drop-segment needs a non-empty --reason", lambda entry: (entry, "--reason", " "))


def case_drop_segment_another_name(d):
    return drop_refused(d, "nothing moved", lambda entry: (entry.with_name("00000000000000000008.gw1.seg"), "--reason", "r"))


def case_drop_segment_a_symlink(d):
    def link(c, inbox, entry):
        (inbox / "target").write_bytes(entry.read_bytes())
        entry.unlink()
        entry.symlink_to(inbox / "target")

    return drop_refused(d, "nothing moved", setup=link)


def quarantine_holding(n: int):
    def fill(c, inbox, entry):
        (c.state / "quarantine").mkdir()
        for i in range(n):
            (c.state / "quarantine" / f"old-{i}").write_bytes(b"x")

    return fill


def case_drop_segment_quarantine_full(d):
    return drop_refused(d, "the most it keeps", setup=quarantine_holding(8))


def case_drop_segment_quarantine_one_under(d):
    c, g, inbox, entry, nxt = stuck_entry(d)
    quarantine_holding(7)(c, inbox, entry)
    rc, out = c.monitor("drop-segment", entry, "--reason", "r")
    return rc == 0 and not entry.exists() and len(os.listdir(c.state / "quarantine")) == 8, out


# --- review 1: clear of a conflict's first stream (F4) -----------------------


def case_clear_the_first_stream_of_a_regressed_conflict(d):
    """The gateway host's log directory was reset: its console starts
    again at generation 0 while the spool reads generation 1. The custodian
    clears the old stream; the new one is read from where it begins, the
    run names the gap, and reanchor recovers at the new boot."""
    c, g, dev = gen_case(d)
    c.run()
    old = streams(c)[0]
    new = boot(g.key, 2, AV.RESET_AT_PROVISION + 3, group(bundles()), tail=0)
    data = AV.capture(new)
    half = data.index(b"policy: ready")
    rc1, out1 = g.send(data[:half], gen=0, nonce=ZERO, offset=0)
    behind = streams(c)[1]["behind"]
    rc2, out2 = c.monitor("clear", old["id"], "--reason", "the gateway host's log directory was reset")
    kept = streams(c)
    rc3, out3 = g.send(data[half:], gen=0, nonce=ZERO, offset=half)
    rc4, out4 = c.run()
    rc5, out5 = c.monitor("reanchor", "gw1", "--to", "0:0", "--reason", "the log directory was reset")
    return (rc1 == 0 and behind and old["read"][0] == 1 and rc2 == 0 and len(kept) == 1 and kept[0]["read"] == [0, 0]
            and rc3 == 0 and "stored" in out3 and rc4 == 2 and "CAUSE gap - gateway gw1: the spool from 0:0" in out4
            and rc5 == 0 and c.gateway("gw1")["anchor"] == new.lines[-1].decode(), out1 + out2 + out3 + out4 + out5)


def case_clear_in_an_ordinary_conflict_keeps_the_read_position(d):
    """A conflict past the read position: whichever stream the custodian
    clears, the one kept is read from where it was."""
    out, ok = "", True
    for i, which in enumerate((1, 0)):
        c, g = enrolled(d / f"clear-{which}")
        genuine = AV.capture(first_boot(g, tail=2))
        g.send(genuine)
        at = genuine.index(b"audit: ready")
        g.send(forged(genuine)[at:], offset=at)
        first, cand = streams(c)
        rc, text = c.monitor("clear", (first, cand)[which]["id"], "--reason", "a stray copy")
        kept, want = streams(c), (cand, first)[which]
        ok = ok and rc == 0 and not cand["behind"] and cand["fork"] > first["read"] and len(kept) == 1 \
            and kept[0] == {**want, "fork": None, "behind": False, "verified": False}
        out += text + json.dumps(kept)
    return ok, out


# --- review 1: leftovers (F13), the status of a downgrade (F15) ---------------


def case_run_sweeps_unreferenced_spool_files(d):
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g, tail=2)))
    spool = c.state / "spool/gw1"
    (spool / ("ab" * 32 + ".seg")).write_bytes(b"stored before a save that never happened")
    (spool / ("cd" * 32 + ".new")).write_bytes(b"half written")
    (spool / "notes").write_bytes(b"not the spool's")
    held = set(c.spool())
    rc, out = c.run()
    left = sorted(p.name for p in spool.iterdir())
    return (rc == 0 and len(held) == 4 and left == sorted(["notes", streams(c)[0]["gens"][0]["pieces"][0]["file"]]),
            out + repr(left))


def case_downgrade_shows_in_status(d):
    c, rc, out = floor_case(d, 3, 2)
    last = json.loads((c.state / "status.json").read_text())["gateways"]["gw1"]["last_accepted"]
    rc2, out2 = c.monitor("status", "gw1")
    return (rc == 1 and last["release_seq"] == 2 and last["group"] == "downgrade" and rc2 == 0
            and "release_seq=2" in out2 and "group=downgrade" in out2, out + out2)


# --- review 1: one gateway's bytes and another's verification (S5) ------------


def two_gateways(d) -> tuple:
    """gw1 and gw2 enrolled, each with a first boot in its spool."""
    c = Case(d, bundles())
    gws = []
    for name in ("gw1", "gw2"):
        g = Gw(c, name)
        rc, out = g.enrol_new()
        assert rc == 0, out
        g.send(AV.capture(first_boot(g)))
        gws.append(g)
    return (c, *gws)


def case_one_gateways_broken_spool_entry_leaves_the_other_verified(d):
    """gw1's stream holds a piece without its receipt: its child dies,
    which is gw1's `other`; gw2 is verified."""
    c, g1, g2 = two_gateways(d)
    state = json.loads(c.snapshot())
    del state["gateways"]["gw1"]["spool"]["streams"][0]["gens"][0]["pieces"][0]["receipt"]
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    rc, out = c.run()
    return (rc == 2 and "CAUSE other - gateway gw1: spool verification: the child exited 2" in out
            and out.count("CAUSE") == 1 and c.gateway("gw2")["anchor"] is not None
            and c.gateway("gw1")["anchor"] is None, out)


def case_one_gateways_piece_without_its_file_stops_the_state(d):
    """Review 3 T303: a piece without its file is a name the state cannot
    check (S201), so the whole state is refused by every command, gw2's
    verification included, and nothing under DIR is removed."""
    c, g1, g2 = two_gateways(d)
    state = json.loads(c.snapshot())
    del state["gateways"]["gw1"]["spool"]["streams"][0]["gens"][0]["pieces"][0]["file"]
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    before = (c.snapshot(), sorted(str(p.relative_to(c.state)) for p in c.state.rglob("*")))
    outs = [c.run(), c.monitor("status", "gw2"), g2.send(b"audit: x seq=9\n")]
    after = (c.snapshot(), sorted(str(p.relative_to(c.state)) for p in c.state.rglob("*")))
    needle = "gateway gw1: its spool is not streams of generations of pieces; nothing was read or changed"
    return (all(rc == 2 and needle in out for rc, out in outs) and after == before
            and c.gateway("gw2")["anchor"] is None, "".join(out for _, out in outs))

def case_one_gateways_hung_verification_leaves_the_other_verified(d):
    """A stub audit-verify that hangs on gw1's key alone: gw1 spends its
    share of the deadline, gw2 is verified on its own. gw2's verification
    is real: its share is 20 s (4 s took longer on the monitor host, C8
    leg 8). It stays real because the run takes gw2's anchor, status and
    floor from audit-verify's whole report, which a stub exiting at once
    would have to forge. So the case assumes a host that verifies one
    boot within 20 s: under heavier load (a full self-test beside it) a
    spool-timeout for gw2 is the load's, not a regression."""
    c, g1, g2 = two_gateways(d)
    stub = d / "audit-verify-stub"
    stub.write_text("#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in */audit.pub) grep -q " + g1.key.pub.strip()
                    + " \"$a\" && exec sleep 300;; esac; done\nexec " + sys.executable + " -I -B "
                    + str(ROOT / "tools/audit-verify") + " \"$@\"\n")
    stub.chmod(0o755)
    t = time.monotonic()
    rc, out = c.monitor("run", "--audit-verify", stub, "--spool-deadline", "40", timeout=120)
    t = time.monotonic() - t
    return (rc == 2 and "CAUSE spool-timeout - gateway gw1: spool verification: past its share of SPOOL_DEADLINE (20 of "
            "40 s)" in out and out.count("CAUSE") == 1 and c.gateway("gw2")["anchor"] is not None
            and c.gateway("gw1")["anchor"] is None and t < 60, f"{out}\n{t:.1f} s")


# --- review 1: a rebuilder's keys are its own (S7); audit-verify isolated (S11) ---


class ReleaseKey:
    """The release signing key of the fixture, as an OpenSSH key line."""

    def ssh(self) -> str:
        raw = bytes.fromhex((W.rel_dir / "keys/ed25519.pub").read_text().strip())
        blob = b"".join(len(x).to_bytes(4, "big") + x for x in (b"ssh-ed25519", raw))
        return "ssh-ed25519 " + base64.b64encode(blob).decode() + " release\n"


def case_enrol_rebuilder_the_release_signing_key(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", ReleaseKey(), RB_A_SUB), "is the release signing key")


def case_enrol_rebuilder_a_watched_submitter_key(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", RB_A, TL.SUBMITTER), "is a submitter key the monitor already "
                                                                            "watches")


def case_enrol_rebuilder_a_fleets_submitter_as_signing_key(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", TL.SUBMITTER, RB_A_SUB), "is a submitter key the monitor "
                                                                                "already watches")


def case_generation_header_is_the_launchers(d):
    """The header the monitor expects at a generation's start is the
    launcher's, byte for byte (the fixture kozane-vm's unit test pins)."""
    loader = importlib.machinery.SourceFileLoader("sigsum_monitor", str(ROOT / "tools/sigsum-monitor"))
    spec = importlib.util.spec_from_loader("sigsum_monitor", loader)
    monitor = importlib.util.module_from_spec(spec)
    loader.exec_module(monitor)
    got, want = monitor.gen_header(7, FIXTURE_NONCE), (FIXTURE / "header").read_bytes()
    return got == want, f"{got!r} != {want!r}"


def case_audit_verify_runs_isolated(d):
    """PYTHONPATH names a directory with a sitecustomize: audit-verify,
    started -I, never imports it, and the run is what it would be."""
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g)))
    planted, mark = d / "planted", d / "imported-by"
    planted.mkdir()
    (planted / "sitecustomize.py").write_text(
        f"import sys\nwith open({str(mark)!r}, 'a') as f:\n    f.write(open('/proc/self/cmdline').read().replace('\\0', ' ') + '\\n')\n")
    rc, out = c.run(env={**os.environ, "PYTHONPATH": str(planted)})
    seen = mark.read_text() if mark.exists() else ""
    return (rc == 0 and c.gateway("gw1")["anchor"] is not None and "sigsum-monitor run" in seen
            and "audit-verify" not in seen, out + seen)


# --- review 1: the record of a run and its replay (F10, plan C3 "Replay") ------


def recorded(d) -> tuple:
    """A run over HTTP with --record: a gateway whose acceptance names an
    older tree size, so the spool child asks the log for a consistency
    proof. The server is gone when this returns: (case, the record, the
    run's exit and output, the log's base URL)."""
    entries = bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries, size=1), tail=0))
    server, url = served(c, truncate=False)
    rec = d / "record"
    try:
        c.urls = {}
        rc, out = c.monitor("run", "--log-url", f"{TL.LOG.pub.hex()}={url}", "--record", rec)
    finally:
        server.shutdown()
        server.server_close()
    return c, rec, rc, out, url


def replay(c: Case, rec: pathlib.Path, into: pathlib.Path) -> tuple:
    """`replay` under the seams builds (their trust policy is the test
    log's), with no --now and no --log-url, and a proxy nothing answers."""
    r = subprocess.run([str(x) for x in (*MONITOR, "replay", "--state", into, rec, "--release-bin",
                                         test_release.SEAMS_BIN, "--policy-bin", W.policy_bin)], cwd=ROOT,
                       capture_output=True, text=True,
                       env={**os.environ, "http_proxy": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"})
    return r.returncode, r.stdout + r.stderr


def case_record_and_replay(d):
    """T56: the recorded run replays to the recorded state and status, byte
    for byte, with the log's server gone; the live state is not touched."""
    c, rec, rc, out, url = recorded(d)
    log = rec / "log" / TL.LOG.pub.hex()
    files = sorted(str(p.relative_to(log)) for p in log.rglob("*") if p.is_file())
    live = c.snapshot()
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc == 0 and files == ["get-consistency-proof/1/2", "get-leaves/0/2", "get-tree-head"]
            and (rec / "exit").read_text() == "0\n" and (rec / "stdout").read_text() == out
            and (rec / "after/state.json").read_bytes() == live
            and json.loads((rec / "meta.json").read_text()) == {"version": 1, "now": NOW,
                                                                "urls": {TL.LOG.pub.hex(): url}}
            and rc2 == 0 and "state.json and status.json" in out2
            and (d / "replayed/status.json").read_bytes() == (c.state / "status.json").read_bytes()
            and c.snapshot() == live, out + out2 + repr(files))


def tampered_replay(d, rel: str, change) -> tuple:
    c, rec, rc, out, url = recorded(d)
    path = rec / rel
    data = bytearray(path.read_bytes())
    change(data)
    path.write_bytes(bytes(data))
    rc2, out2 = replay(c, rec, d / "replayed")
    return rc == 0 and rc2 == 2 and "does not reproduce" in out2, out + out2


def flip_hex(at: bytes):
    """One byte changed: the hex digit after the first `at`."""
    def change(data: bytearray):
        i = data.index(at) + len(at)
        data[i] = ord("0") if data[i] != ord("0") else ord("1")

    return change


def case_replay_a_changed_tree_head(d):
    return tampered_replay(d, f"log/{TL.LOG.pub.hex()}/get-tree-head", flip_hex(b"root_hash="))


def case_replay_a_changed_leaf(d):
    return tampered_replay(d, f"log/{TL.LOG.pub.hex()}/get-leaves/0/2", flip_hex(b"leaf="))


def case_replay_a_changed_consistency_proof(d):
    return tampered_replay(d, f"log/{TL.LOG.pub.hex()}/get-consistency-proof/1/2", flip_hex(b"node_hash="))


def case_replay_a_changed_spool_byte(d):
    def change(data: bytearray):
        i = data.index(b"policy: ready")
        data[i] = ord("P")

    c, rec, rc, out, url = recorded(d)
    piece = next((rec / "before/spool/gw1").iterdir())
    # The record links the spool's file: write a changed copy, not through the link.
    data = bytearray(piece.read_bytes())
    change(data)
    piece.unlink()
    piece.write_bytes(bytes(data))
    rc2, out2 = replay(c, rec, d / "replayed")
    return rc == 0 and rc2 == 2 and "does not reproduce" in out2, out + out2


def replay_with_another_outcome(d, rel: str, data: bytes, named: str) -> tuple:
    """The record's inputs are whole and one recorded outcome is another:
    replay refuses, naming that outcome alone."""
    c, rec, rc, out, url = recorded(d)
    (rec / rel).write_bytes(data((rec / rel).read_bytes()))
    rc2, out2 = replay(c, rec, d / "replayed")
    return rc == 0 and rc2 == 2 and f"does not reproduce: {named} differ from the record" in out2, out + out2


def case_replay_another_recorded_state(d):
    return replay_with_another_outcome(d, "after/state.json", lambda b: b + b"\n", "state.json")


def case_replay_another_recorded_status(d):
    return replay_with_another_outcome(d, "after/status.json", lambda b: b + b"\n", "status.json")


def case_replay_another_recorded_exit(d):
    return replay_with_another_outcome(d, "exit", lambda b: b"1\n", "the exit code (0, recorded 1)")


def case_replay_another_recorded_finding(d):
    return replay_with_another_outcome(d, "stdout", lambda b: b + b"FINDING 0000000000000000 unaccounted: x\n",
                                       "the findings and causes printed")


def case_replay_into_an_existing_directory(d):
    c, rec, rc, out, url = recorded(d)
    before = c.snapshot()
    rc2, out2 = replay(c, rec, c.state)
    return rc2 == 2 and "exists; a record is replayed in a new directory" in out2 and c.snapshot() == before, out2


def case_replay_under_another_trust_policy(d):
    c, rec, rc, out, url = recorded(d)
    (rec / "trust.policy").write_text((rec / "trust.policy").read_text() + "# another\n")
    rc2, out2 = replay(c, rec, d / "replayed")
    return rc2 == 2 and "recorded under another trust policy" in out2 and not (d / "replayed").exists(), out2


def case_record_into_an_existing_directory(d):
    c = Case(d, bundles())
    (d / "record").mkdir()
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("run", "--record", d / "record"), "a run's record is a new directory")


def case_record_bound(d):
    """Responses up to RECORD_MAX are kept; one byte past it the record is
    marked incomplete, and replay refuses it."""
    m = monitor_module()
    m.RECORD_MAX = 10
    out = []
    for size in (10, 11):
        rec = d / f"rec-{size}"
        rec.mkdir()
        m.RECORDING = {"dir": str(rec), "urls": {"ab" * 32: "http://log.example"}, "held": 0, "problem": None}
        m.record_response("http://log.example", "get-tree-head", b"x" * size)
        out.append(((rec / "log" / ("ab" * 32) / "get-tree-head").exists(), (rec / "incomplete").exists()))
    c, rec, rc, text, url = recorded(d)
    (rec / "incomplete").write_text("its log responses pass RECORD_MAX (10 bytes)\n")
    rc2, out2 = replay(c, rec, d / "replayed")
    return out == [(True, False), (False, True)] and rc2 == 2 and "is marked incomplete" in out2, repr(out) + out2


def case_record_that_cannot_be_written(d):
    """A record directory that cannot be made: the run does its work and
    says so as a cause."""
    c = Case(d, bundles())
    (d / "ro").mkdir()
    (d / "ro").chmod(0o500)
    try:
        rc, out = c.monitor("run", "--record", d / "ro/record")
    finally:
        (d / "ro").chmod(0o700)
    return rc == 2 and "CAUSE other - the run's record" in out and '"size": 2' in c.snapshot().decode(), out


# --- the ledger copy's path --------------------------------------------------


def case_ledger_repointed(d):
    c = Case(d, bundles())
    moved = d / "ledger-moved"
    c.ledger.rename(moved)
    rc1, out1 = c.run()
    rc2, out2 = c.monitor("ledger", "f1", moved, "--reason", "the copy moved out of /home")
    rc3, out3 = c.run()
    return (rc1 == 2 and "CAUSE accounting" in out1 and rc2 == 0 and f"is read from {moved}" in out2 and rc3 == 0
            and f"cleared ledger:f1 at {NOW}: the copy moved out of /home" in out3, out1 + out2 + out3)


def ledger_refused(d, needle, path=None, reason=("--reason", "r"), fleet="f1") -> tuple:
    c = Case(d, bundles())
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("ledger", fleet, path or c.ledger, *reason), needle)


def case_ledger_that_does_not_verify(d):
    empty = d / "not-a-ledger"
    empty.mkdir()
    return ledger_refused(d, "policy verify", empty)


def case_ledger_whose_verify_says_nothing(d):
    """A `policy verify` that exits 0 without its `policy: ledger verifies`
    line: its exit status alone repoints nothing."""
    stub, real = d / "policy-stub", W.policy_bin
    stub.write_text(f'#!/bin/sh\n[ "$1" = verify ] && {{ echo "policy: nothing to say"; exit 0; }}\nexec {real} "$@"\n')
    stub.chmod(0o755)
    W.policy_bin = stub
    try:
        return ledger_refused(d, "ledger: policy verify --ledger", d / "anywhere")
    finally:
        W.policy_bin = real


def case_ledger_without_a_reason(d):
    return ledger_refused(d, "ledger needs a non-empty --reason", reason=())


def case_ledger_of_no_fleet(d):
    return ledger_refused(d, "the state has no fleet f2", fleet="f2")


# --- review 1 (testing): each guard's own deny (T4), the export (T7), T68, T11 ---


def segment_refused(d, needle: str, make, **at) -> tuple:
    """A file handed to `receive` that is no segment the spool takes:
    refused with its own text, the state and the spool as they were."""
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g, tail=2)))
    path = g.file(make(g), "seg")
    before = (c.snapshot(), c.spool())
    rc, out = c.monitor("receive", "gw1", path)
    return rc == 2 and needle in out and (c.snapshot(), c.spool()) == before, out


def case_receive_over_capture_max(d):
    return segment_refused(d, "is more than CAPTURE_MAX", lambda g: b"x" * (hostspec.capture_const("CAPTURE_MAX") + 1))


def case_receive_without_a_header(d):
    return segment_refused(d, "does not begin with a kozane-segment v1 header line", lambda g: b"audit: x seq=9\n")


def case_receive_length_mismatch(d):
    return segment_refused(d, "the segment says length=11 and holds 10 bytes",
                           lambda g: g.segment(b"0123456789").replace(b"length=10", b"length=11"))


def case_receive_nonce_zero_past_generation_zero(d):
    return segment_refused(d, "generation 1 under nonce 0", lambda g: g.segment(b"audit: x seq=9\n", gen=1, nonce=ZERO,
                                                                                offset=0))


def case_receive_a_hole_in_the_generation(d):
    return segment_refused(d, "is past the", lambda g: g.segment(b"audit: x seq=9\n", offset=g.offset + 1))


def case_receive_a_skipped_generation(d):
    return segment_refused(d, "generation 2 follows generation 0; the segment does not continue the spool",
                           lambda g: g.segment(b"kozane-vm: generation gen=2 nonce=" + NONCE2.encode() + b"\n", gen=2,
                                               nonce=NONCE2, offset=0))


def header_offset(d, back: int) -> tuple:
    """A first segment of generation 1 that begins `back` bytes before
    the end of its header line."""
    c, g = enrolled(d)
    header = f"kozane-vm: generation gen=1 nonce={NONCE1}\n".encode()
    before = c.snapshot()
    rc, out = g.send((header + b"audit: x seq=0\n")[len(header) - back:], gen=1, nonce=NONCE1, offset=len(header) - back)
    return c, before, rc, out


def case_receive_an_offset_inside_the_header(d):
    c, before, rc, out = header_offset(d, 1)
    return unchanged(c, before, rc, out, "is inside generation 1's header line")


def case_receive_an_offset_just_past_the_header(d):
    c, before, rc, out = header_offset(d, 0)
    return rc == 0 and "begins" in out and len(streams(c)) == 1, out


def case_spool_hole_is_a_gap(d):
    """A stream whose first piece is gone from the state: the run names
    the hole as a gap and changes nothing of the gateway."""
    c, g = enrolled(d)
    data = AV.capture(first_boot(g))
    half = data.index(b"policy: ready")
    g.send(data[:half])
    g.send(data[half:])
    state = json.loads(c.snapshot())
    gen = state["gateways"]["gw1"]["spool"]["streams"][0]["gens"][0]
    gen["pieces"], gen["start"] = gen["pieces"][1:], half
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    before = c.gateway("gw1")
    rc, out = c.run()
    after = c.gateway("gw1")
    return (rc == 2 and f"CAUSE gap - gateway gw1: the spool has a hole before generation 0 offset {half}" in out
            and after["anchor"] is None and after["spool"]["streams"] == before["spool"]["streams"], out)


def case_anchor_that_is_not_the_cuts_last_line(d):
    """An audit-verify that passes the cut and names another anchor line:
    not taken."""
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g)))
    stub = d / "audit-verify-stub"
    stub.write_text("#!/bin/sh\nout=$(" + sys.executable + " -I -B " + str(ROOT / "tools/audit-verify")
                    + ' "$@"); rc=$?\nprintf \'%s\\n\' "$out" | sed \'s/^anchor: .* seq=\\([0-9]*\\)$/&0/\'\nexit $rc\n')
    stub.chmod(0o755)
    before = c.gateway("gw1")
    rc, out = c.monitor("run", "--audit-verify", stub)
    after = c.gateway("gw1")
    rc2, out2 = c.run()
    return (rc == 2 and "CAUSE other - gateway gw1: audit-verify passed the cut, but its anchor is not the cut's last "
            "line" in out and after["anchor"] is None and after["spool"]["streams"] == before["spool"]["streams"]
            and rc2 == 0 and c.gateway("gw1")["anchor"] is not None, out + out2)


def state_refused(d, change, needle: str = "not the monitor's shape (version 2)") -> tuple:
    c, g = enrolled(d)
    state = json.loads(c.snapshot())
    change(state)
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    before = c.snapshot()
    return unchanged(c, before, *c.run(), needle)


def case_state_of_another_version(d):
    return state_refused(d, lambda s: s.update(version=3))


def case_state_gateway_with_an_unknown_member(d):
    return state_refused(d, lambda s: s["gateways"]["gw1"].update(last_received=0))


def case_state_gateway_lacking_a_member(d):
    return state_refused(d, lambda s: s["gateways"]["gw1"].pop("floor"))


def case_spool_child_partial_result(d):
    """A well-formed result that lacks the gateway's entry is not "nothing
    to verify" (T109's sibling)."""
    c, before, rc, out, t = spool_hook(d, "--test-hook", "partial")
    return (rc == 1 and "CAUSE other - gateway gw1: spool verification: the child's result is not the gateway's one "
            "whole entry" in out and untouched(c, before), out)


def case_enrol_rebuilder_one_key_in_both_roles(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", RB_A, RB_A), "must be two keys, neither enrolled before")


def case_enrol_rebuilder_a_key_enrolled_before(d):
    c = rebuild_case(d)
    before = c.snapshot()
    ok1, out1 = unchanged(c, before, *enrol_rebuilder(c, "b", RB_A, RB_B_SUB), "must be two keys, neither enrolled before")
    ok2, out2 = unchanged(c, before, *enrol_rebuilder(c, "b", RB_B, RB_A_SUB), "must be two keys, neither enrolled before")
    rc, out3 = enrol_rebuilder(c, "b", RB_B, RB_B_SUB)
    return ok1 and ok2 and rc == 0, out1 + out2 + out3


def case_rebuild_sigsum_go_of_another_version(d):
    c = rebuild_case(d)
    flags = go_stub(c, "exit 0")
    (c.d / "go/SOURCE").write_text("v0.9.0\n")
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive-attestation", *rebuild_files(c, attestation()), *flags),
                     "sigsum-go is 'v0.9.0'")


def case_status_export_through_the_gates_reader(d):
    """T7: a status.json this monitor wrote, with an acceptance and a
    counted match, signed as the owner signs it, read by the reader
    write-slot and retire-package use (hostspec.verified_status)."""
    att = attestation()
    entries = bundles() + [(rebuild_message(att), RB_A_SUB)]
    c = rebuild_case(d, entries=entries[2:])
    rc1, out1 = c.monitor("receive-attestation", *rebuild_files(c, att))
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=0))
    rc2, out2 = c.run()
    signer = GF.Signer(d / "signer", "owner-evidence")
    export = d / "status-export.json"
    shutil.copyfile(c.state / "status.json", export)
    signer.sign(export)
    try:
        got = hostspec.verified_status(export, signer.allowed, "gw1", None, "test")
    except hostspec.GateError as e:
        return False, out1 + out2 + str(e)
    last = got["last_accepted"]
    matched = [x for x in got["releases"].values() if isinstance(x, dict) and x.get("commit") == COMMIT
               and x.get("match") == "yes"]
    return (rc1 == 0 and rc2 == 0 and (last["slot"], last["version"], last["release_seq"]) == ("A", 0, 2)
            and got["time"] == NOW and len(matched) == 1
            and matched[0]["manifest_sha256"] == manifest_of("rb"), out1 + out2 + json.dumps(got))


def log_side_with_rebuilds(d, hook: str) -> tuple:
    """T68: an acked release past its grace with no match, and a mismatch
    attestation, beside a stray leaf; then a run whose spool child hangs or
    crashes."""
    att = attestation(result="mismatch:pcrs")
    c = rebuild_case(d, entries=[(rebuild_message(att), RB_A_SUB), (TL.sha256(b"stray"), TL.SUBMITTER)],
                     now=NOW - REBUILD_GRACE - 1)
    c.monitor("receive-attestation", *rebuild_files(c, att))
    g = Gw(c)
    g.enrol_new()
    g.send(AV.capture(first_boot(g)))
    before = (c.spool(), c.gateway("gw1"))
    rc, out = c.monitor("run", "--test-hook", hook, "--spool-deadline", "3", timeout=120)
    return (rc == 1 and "unaccounted: leaf 3" in out and f"unrebuilt: release {checksum(W.release_msgs['rb'])}" in out
            and "mismatch: rebuilder a rebuilt release" in out and (c.spool(), c.gateway("gw1")) == before, out)


def case_log_side_findings_while_the_spool_hangs(d):
    ok, out = log_side_with_rebuilds(d, "hang")
    return ok and "CAUSE spool-timeout - gateway gw1" in out, out


def case_log_side_findings_while_the_spool_child_crashes(d):
    ok, out = log_side_with_rebuilds(d, "crash")
    return ok and "CAUSE other - gateway gw1: spool verification: the child exited 3" in out, out


def case_unrebuilt_raised_at_exactly_the_grace(d):
    rc, out = unrebuilt_case(d, REBUILD_GRACE)
    return rc == 1 and f"unrebuilt: release {checksum(W.release_msgs['rb'])}" in out, out


# --- review 2: the way past bytes that never reached the spool (F202) ----------


def lost_generation(d) -> tuple:
    """Generation 0 spooled and verified; generation 1 lost whole on the
    gateway host (skipped there); generation 2 begins with a new boot:
    (case, gateway, the inbox entry of its first segment, the boot, the
    lengths of the generation's header line and of that segment)."""
    c, g = enrolled(d)
    g.send(AV.capture(first_boot(g, tail=2)))
    rc, out = c.run()
    assert rc == 0, out
    g.rotate(NONCE1)
    head = g.rotate(NONCE2)
    dev = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0)
    first = head + AV.capture(dev)
    (d / "inbox").mkdir()
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    entry.write_bytes(g.segment(first, gen=2, nonce=NONCE2, offset=0))
    return c, g, entry, dev, len(head), len(first)


def case_drop_spool_from_entry_after_a_lost_generation(d):
    """The reviewer's case A. `receive` refuses the hole and `drop-segment`
    would leave the next segment a hole too; `drop-spool --from-entry`
    restarts the stream at the entry, the next genuine segment is stored,
    and the boot verifies from the anchor (the boot after the anchor's,
    whose end nothing signed: `unverified-tail`, cleared)."""
    c, g, entry, dev, head, first = lost_generation(d)
    anchor = c.gateway("gw1")["anchor"]
    rc1, out1 = c.monitor("receive", "gw1", entry)
    rc2, out2 = c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason",
                          "generation 1 was lost on the gateway host")
    kept = c.gateway("gw1")
    rc3, out3 = g.send(more(dev), gen=2, nonce=NONCE2, offset=first)
    rc4, out4 = c.run()
    rc5, out5 = restart_cleared(c, 2, AV.RESET_AT_PROVISION + 2)
    return (rc1 == 2 and "generation 2 follows generation 0; the segment does not continue the spool" in out1
            and rc2 == 0 and "gateway gw1's spool begins again at 2:0" in out2 and not entry.exists()
            and kept["anchor"] == anchor and [s["read"] for s in kept["spool"]["streams"]] == [[2, 0]]
            and rc3 == 0 and "stored" in out3 and rc4 == 2 and "CAUSE unverified-tail" in out4
            and "CAUSE gap" not in out4
            and rc5 == 0 and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(), out1 + out2 + out3 + out4 + out5)


def case_drop_spool_from_entry_after_a_lost_entry(d):
    """The reviewer's case B: one segment of the running boot never
    reached the spool. The stream restarts at the next one; the run says
    `gap` (the boot does not resume at the anchor), and `reanchor` at the
    next boot the stream holds recovers, with its discontinuity finding."""
    c, g, first = anchored(d)
    lost = more(first)
    at = g.offset + len(lost)
    nxt = more(first)
    (d / "inbox").mkdir()
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    entry.write_bytes(g.segment(nxt, offset=at))
    rc1, out1 = c.monitor("receive", "gw1", entry)
    rc2, out2 = c.monitor("drop-spool", "gw1", "--to", f"0:{at}", "--from-entry", entry, "--reason", "an entry lost")
    rc3, out3 = c.run()
    dev = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0)
    rc4, out4 = g.send(AV.capture(dev), offset=at + len(nxt))
    rc5, out5 = c.monitor("reanchor", "gw1", "--to", f"0:{at + len(nxt)}", "--reason", "an entry lost")
    rc6, out6 = c.run()
    return (rc1 == 2 and f"offset {at} of generation 0 is past the {at - len(lost)} bytes held" in out1
            and rc2 == 0 and not entry.exists() and rc3 == 2 and "CAUSE gap - gateway gw1: the spool from "
            f"0:{at} does not resume at the chain anchor" in out3 and rc4 == 0 and "stored" in out4 and rc5 == 0
            and rc6 == 1 and "discontinuity: gateway gw1 re-anchored at" in out6 and "CAUSE" not in out6
            and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(), out1 + out2 + out3 + out4 + out5 + out6)


def case_drop_spool_from_entry_records_what_is_given_up(d):
    c, g, entry, dev, head, first = lost_generation(d)
    was = streams(c)[0]
    data = entry.read_bytes()
    rc, out = c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason", " generation 1 lost ")
    rc2, out2 = c.run()
    return (rc == 0 and json.loads(c.snapshot())["cleared"][-1] == {
        "id": "gw1@2:0", "time": NOW, "reason": "generation 1 lost", "drop-spool": {
            "gateway": "gw1", "from": was["read"], "held": [0, g_end(was)], "to": [2, 0], "entry": entry.name,
            "sha256": checksum(data)}} and f"cleared gw1@2:0 at {NOW}: generation 1 lost" in out2
            and f"it was read from {was['read'][0]}:{was['read'][1]} and held up to 0:{g_end(was)}" in out, out + out2)


def g_end(stream: dict) -> int:
    last = stream["gens"][-1]["pieces"][-1]
    return last["offset"] + last["length"]


def from_entry(d, make, to: str = None, setup=lambda c, g, data: None, flags=("--reason", "r")) -> tuple:
    """A gateway whose spool holds generation 0 unread, the inbox entry
    `make` gives with its position, and `drop-spool --from-entry` on it:
    (case, exit, output, whether state, spool and entry are as they were)."""
    c, g = enrolled(d)
    data = AV.capture(first_boot(g, tail=2))
    g.send(data)
    setup(c, g, data)
    (d / "inbox").mkdir()
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    seg, at = make(g, data)
    entry.write_bytes(seg)
    before = (c.snapshot(), c.spool(), seg)
    rc, out = c.monitor("drop-spool", "gw1", *(("--to", to or at) if to != "" else ()), "--from-entry", entry, *flags)
    return c, rc, out, entry.exists() and (c.snapshot(), c.spool(), entry.read_bytes()) == before


def from_entry_refused(d, needle: str, make, **kw) -> tuple:
    c, rc, out, same = from_entry(d, make, **kw)
    return rc == 2 and needle in out and same, out + ("" if same else "\nsomething changed")


def hole(g, data) -> tuple:
    return g.segment(gen_line(2, NONCE2), gen=2, nonce=NONCE2, offset=0), "2:0"


def gen_line(gen: int, nonce: str) -> bytes:
    return f"kozane-vm: generation gen={gen} nonce={nonce}\n".encode()


def case_from_entry_at_the_held_end(d):
    return from_entry_refused(d, "continues the spool: it is no hole, and the tick takes it",
                              lambda g, data: (g.segment(b"audit: x seq=9\n"), f"0:{g.offset}"))


def case_from_entry_a_byte_past_the_held_end(d):
    at = []
    c, rc, out, same = from_entry(d, lambda g, data: (g.segment(b"audit: x seq=9\n", offset=g.offset + 1),
                                                    at.append(g.offset + 1) or f"0:{at[0]}"))
    return rc == 0 and not same and [s["read"] for s in streams(c)] == [[0, at[0]]], out


def case_from_entry_the_next_generations_first_byte(d):
    return from_entry_refused(d, "continues the spool: it is no hole, and the tick takes it",
                              lambda g, data: (g.segment(gen_line(1, NONCE1), gen=1, nonce=NONCE1, offset=0), "1:0"))


def case_from_entry_the_next_generation_past_its_first_byte(d):
    c, rc, out, same = from_entry(d, lambda g, data: (g.segment(b"audit: x seq=9\n", gen=1, nonce=NONCE1, offset=80),
                                                    "1:80"))
    return rc == 0 and not same and [s["read"] for s in streams(c)] == [[1, 80]], out


def case_from_entry_a_copy(d):
    return from_entry_refused(d, "is a copy of bytes the spool holds: it is no hole",
                              lambda g, data: (g.segment(data[:40], offset=0), "0:0"))


def case_from_entry_a_conflicting_copy(d):
    return from_entry_refused(d, "disagrees with bytes the spool holds",
                              lambda g, data: (g.segment(forged(data), offset=0), "0:0"))


def case_from_entry_into_an_empty_spool(d):
    c, g = enrolled(d)
    (d / "inbox").mkdir()
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    entry.write_bytes(hole(g, b"")[0])
    before = c.snapshot()
    ok, out = unchanged(c, before, *c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason",
                                              "r"), "begins the gateway's spool: it is no hole")
    return ok and entry.exists(), out


def case_from_entry_with_two_streams(d):
    return from_entry_refused(d, "gateway gw1 has 2 spool streams, not one (clear a conflict first)", hole,
                              setup=lambda c, g, data: g.send(forged(data), offset=0))


def case_from_entry_without_a_header(d):
    return from_entry_refused(d, "is no inbox entry of gateway gw1's (receive: ", lambda g, data: (
        b"audit: x seq=9\n", "2:0"))


def case_from_entry_of_another_gateway(d):
    return from_entry_refused(d, "is no inbox entry of gateway gw1's (receive: the segment is gateway gw2's",
                              lambda g, data: (g.segment(gen_line(2, NONCE2), gen=2, nonce=NONCE2, offset=0,
                                                         name="gw2"), "2:0"))


def case_from_entry_at_another_position(d):
    return from_entry_refused(d, "--to 2:1 is not the position of --from-entry", hole, to="2:1")


def case_from_entry_without_its_position(d):
    return from_entry_refused(d, "drop-spool needs --to GEN:OFFSET, the entry's own position", hole, to="")


def case_from_entry_without_a_reason(d):
    return from_entry_refused(d, "drop-spool needs a non-empty --reason", hole, flags=("--reason", " "))


def case_from_entry_not_the_earliest(d):
    """Review 3 F302: an earlier entry of the gateway the spool does not
    hold would be deleted as a copy once the stream began past it."""
    c, g = enrolled(d)
    data = AV.capture(first_boot(g, tail=2))
    g.send(data)
    (d / "inbox").mkdir()
    early = d / "inbox" / "00000000000000000007.gw1.seg"
    early.write_bytes(hole(g, data)[0])
    entry = d / "inbox" / "00000000000000000008.gw1.seg"
    entry.write_bytes(g.segment(b"audit: x seq=9\n", gen=2, nonce=NONCE2, offset=len(gen_line(2, NONCE2))))
    before = (c.snapshot(), c.spool())
    rc, out = c.monitor("drop-spool", "gw1", "--to", f"2:{len(gen_line(2, NONCE2))}", "--from-entry", entry,
                        "--reason", "r")
    return (rc == 2 and f"--from-entry {entry.name} is not gateway gw1's earliest entry; {early.name} comes before it"
            in out and (c.snapshot(), c.spool()) == before and early.exists() and entry.exists(), out)


def case_from_entry_after_an_earlier_copy(d):
    """An earlier entry the spool holds as a copy does not stand in the
    way (the tick takes it either way)."""
    at = []

    def setup(c, g, data):
        (d / "inbox").mkdir()
        (d / "inbox" / "00000000000000000006.gw1.seg").write_bytes(g.segment(data[:40], offset=0))
        (d / "inbox" / "00000000000000000006.gw2.seg").write_bytes(b"another gateway's")

    def make(g, data):
        at.append(g.offset + 1)
        return g.segment(b"audit: x seq=9\n", offset=at[0]), f"0:{at[0]}"
    c, g = enrolled(d)
    data = AV.capture(first_boot(g, tail=2))
    g.send(data)
    setup(c, g, data)
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    seg, to = make(g, data)
    entry.write_bytes(seg)
    rc, out = c.monitor("drop-spool", "gw1", "--to", to, "--from-entry", entry, "--reason", "r")
    return rc == 0 and [s["read"] for s in streams(c)] == [[0, at[0]]] and not entry.exists(), out


def case_from_entry_after_an_earlier_copy_of_an_older_generation(d):
    """Review 4 R4-1: an earlier entry the old stream holds as a copy, of a
    generation older than the entry's, the restarted stream would take as
    a conflict that stands until `clear`; it is refused, and the tick takes
    it first."""
    c, g, entry, dev, head, first = lost_generation(d)
    early = d / "inbox" / "00000000000000000006.gw1.seg"
    early.write_bytes(g.segment(spool_bytes(c, streams(c)[0]["gens"][0]["pieces"]), gen=0, nonce=ZERO, offset=0))
    before = (c.snapshot(), c.spool(), early.read_bytes(), entry.read_bytes())
    rc, out = c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason", "r")
    return (rc == 2 and f"--from-entry {entry.name} is not gateway gw1's earliest entry; {early.name} comes before it, "
            "a copy the new stream would not hold; let the tick take it first; nothing changed" in out
            and (c.snapshot(), c.spool(), early.read_bytes(), entry.read_bytes()) == before, out)


def case_from_entry_after_an_earlier_copy_up_to_the_held_end(d):
    """The boundary of R4-1's guard: an earlier copy of the entry's own
    generation that ends exactly where the old stream's bytes end, the
    nearest a copy comes to the entry, is a copy of both streams."""
    c, g = enrolled(d)
    data = AV.capture(first_boot(g, tail=2))
    g.send(data)
    (d / "inbox").mkdir()
    early = d / "inbox" / "00000000000000000006.gw1.seg"
    early.write_bytes(g.segment(data[-40:], offset=g.offset - 40))
    entry = d / "inbox" / "00000000000000000007.gw1.seg"
    entry.write_bytes(g.segment(b"audit: x seq=9\n", offset=g.offset + 1))
    rc, out = c.monitor("drop-spool", "gw1", "--to", f"0:{g.offset + 1}", "--from-entry", entry, "--reason", "r")
    return rc == 0 and [s["read"] for s in streams(c)] == [[0, g.offset + 1]] and not entry.exists(), out


def case_from_entry_not_named_as_an_entry(d):
    c, g = enrolled(d)
    data = AV.capture(first_boot(g, tail=2))
    g.send(data)
    (d / "inbox").mkdir()
    entry = d / "inbox" / "7.gw1.seg"
    entry.write_bytes(hole(g, data)[0])
    before = c.snapshot()
    ok, out = unchanged(c, before, *c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason",
                                              "r"), "is not named as an inbox entry of gateway gw1's")
    return ok and entry.exists(), out


def case_from_entry_leaves_an_entry_replaced_after_its_read(d):
    """Review 3 T301: another file renamed over the entry between
    remove_entry's read and its unlink stays for the tick; the stream
    begins again and the cleared log has the bytes read."""
    c, g, entry, dev, head, first = lost_generation(d)
    data = entry.read_bytes()
    rc, out = c.monitor("drop-spool", "gw1", "--to", "2:0", "--from-entry", entry, "--reason", "r", "--test-hook",
                        "replace")
    return (rc == 0 and f"; {entry} was not removed (the tick counts it as a copy)" in out and entry.exists()
            and entry.read_bytes() == b"" and [s["read"] for s in streams(c)] == [[2, 0]]
            and json.loads(c.snapshot())["cleared"][-1]["drop-spool"]["sha256"] == checksum(data), out)

def case_from_entry_removes_only_the_entry_it_read(d):
    """The entry leaves the inbox only while it is the file that was read:
    other bytes under its name, or a link there, stay for the tick."""
    m = monitor_module()
    entry, other = d / "00000000000000000007.gw1.seg", d / "other"
    entry.write_bytes(b"one")
    other.write_bytes(b"one")
    out = [m.remove_entry(entry, b"two"), entry.exists()]
    entry.unlink()
    entry.symlink_to(other)
    out += [m.remove_entry(entry, b"one"), entry.is_symlink() and other.exists()]
    entry.unlink()
    entry.write_bytes(b"one")
    out += [m.remove_entry(entry, b"one"), entry.exists()]
    return out == [False, True, False, True, True, False], repr(out)


# --- review 3: the spool's pieces below the read position are merged (F301) ---


def shipped_minutes(d, n: int = 3) -> tuple:
    """An anchored gateway that then shipped `n` segments, one a signed
    checkpoint each, as the shipper's minutes leave them: (case, gateway,
    the boot, [(offset, bytes)] of each segment, the pieces before the
    next run)."""
    c, g, first = anchored(d)
    sent = []
    for _ in range(n):
        raw = more(first)
        sent.append((g.offset, raw))
        rc, out = g.receive(raw=raw)
        assert rc == 0, out
    return c, g, first, sent, streams(c)[0]["gens"][0]["pieces"]


def spool_bytes(c: Case, pieces: list) -> bytes:
    files = c.spool()
    return b"".join(files[f"spool/gw1/{p['file']}"][p["at"]:p["at"] + p["length"]] for p in pieces)


def case_merged_bytes_sent_again_are_a_copy(d):
    c, g, first, sent, before = shipped_minutes(d)
    rc, out = c.run()
    off, raw = sent[1]
    rc2, out2 = g.send(raw, offset=off)
    return (rc == 0 and len(streams(c)[0]["gens"][0]["pieces"]) == 1 and rc2 == 0
            and f"gen=0 offset={off} length={len(raw)} is a copy of bytes held" in out2, out + out2)


def case_merged_bytes_sent_again_altered_conflict(d):
    c, g, first, sent, before = shipped_minutes(d)
    rc, out = c.run()
    off, raw = sent[1]
    rc2, out2 = g.send(raw[:7] + bytes([raw[7] ^ 1]) + raw[8:], offset=off)
    return (rc == 0 and len(streams(c)[0]["gens"][0]["pieces"]) == 1 and rc2 == 0
            and f"a conflicting copy from 0:{off + 7}" in out2, out + out2)


def case_run_merges_the_pieces_below_the_read_position(d):
    """Four pieces wholly below the read position become one spool file of
    the same bytes, with the last piece's receipt; the old files go."""
    c, g, first, sent, before = shipped_minutes(d)
    held = spool_bytes(c, before)
    rc, out = c.run()
    after = streams(c)[0]
    name = checksum(held) + ".seg"
    return (rc == 0 and len(before) == 4 and after["read"] == [0, g.offset] and after["gens"][0]["pieces"] == [
        {"file": name, "at": 0, "offset": 0, "length": len(held), "receipt": before[-1]["receipt"],
         "received": before[-1]["received"]}] and list(c.spool()) == [f"spool/gw1/{name}"]
            and c.spool()[f"spool/gw1/{name}"] == held, out + json.dumps(after))


def case_merge_keeps_a_piece_across_the_read_position(d):
    c, g, first, sent, before = shipped_minutes(d, 2)
    start = len(first.lines)
    first.events(1)
    first.checkpoint()
    first.events(2)
    rc0, out0 = g.receive(raw=AV.capture(raw=first.lines[start:]))
    before = streams(c)[0]["gens"][0]["pieces"]
    held = spool_bytes(c, before)
    c.run()
    after = streams(c)[0]
    pieces = after["gens"][0]["pieces"]
    return (rc0 == 0 and len(before) == 4 and before[-1]["offset"] < after["read"][1] < g.offset
            and len(pieces) == 2 and pieces[-1] == before[-1] and spool_bytes(c, pieces) == held, json.dumps(after))


def case_merge_that_cannot_be_written_keeps_the_pieces(d):
    """The new file cannot be written: the run says so (`other`), and the
    pieces and their files stay; the next run merges them."""
    c, g, first, sent, before = shipped_minutes(d)
    spool = c.state / "spool" / "gw1"
    files = c.spool()
    spool.chmod(0o500)
    try:
        rc, out = c.run()
    finally:
        spool.chmod(0o700)
    kept, left = streams(c)[0]["gens"][0]["pieces"], c.spool()
    rc2, out2 = c.run()
    return (rc == 2 and "CAUSE other - gateway gw1: its spool's pieces below the read position 0:" in out
            and kept == before and left == files and rc2 == 0
            and len(streams(c)[0]["gens"][0]["pieces"]) == 1, out + out2)


def case_merge_after_a_crash_before_the_save(d):
    """A merge whose files were written and whose state was never saved
    (a crash between them), a temporary file half written: the next run
    takes the state as it is, merges, and leaves only what it names."""
    c, g, first, sent, before = shipped_minutes(d)
    held = spool_bytes(c, before)
    spool = c.state / "spool" / "gw1"
    (spool / (checksum(held) + ".seg")).write_bytes(held)
    (spool / (checksum(held) + ".new")).write_bytes(held[:10])
    rc, out = c.run()
    return (rc == 0 and list(c.spool()) == [f"spool/gw1/{checksum(held)}.seg"]
            and spool_bytes(c, streams(c)[0]["gens"][0]["pieces"]) == held, out)


def case_merged_run_replays(d):
    """A run that merges, recorded, replays byte for byte."""
    c, g, first, sent, before = shipped_minutes(d)
    rec = d / "record"
    rc, out = c.monitor("run", "--record", rec)
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc == 0 and len(streams(c)[0]["gens"][0]["pieces"]) == 1 and rc2 == 0
            and "state.json and status.json" in out2, out + out2)


def minute_pieces(d, n: int, read_back: int) -> tuple:
    """A gateway entry whose generation holds `n` one-line pieces, a
    shipped minute each, read up to all but the last `read_back`: (the
    entry, every byte)."""
    spool = d / "state" / "spool" / "gw1"
    spool.mkdir(parents=True, exist_ok=True)
    pieces, data = [], b""
    for i in range(n):
        line = f"audit: src=ingress Heartbeat lost=0 seq={i}\n".encode()
        name = checksum(line) + ".seg"
        (spool / name).write_bytes(line)
        pieces.append({"file": name, "at": 0, "offset": len(data), "length": len(line), "receipt": i + 1,
                       "received": NOW + 60 * i})
        data += line
    read = pieces[n - read_back - 1]
    s = {"id": "0" * 16, "gens": [{"gen": 0, "nonce": ZERO, "start": 0, "pieces": pieces}],
         "read": [0, read["offset"] + read["length"]], "fork": None, "behind": False, "verified": False}
    return {"spool": {"streams": [s]}}, data


def case_a_day_of_minutes_merges_to_chunks(d):
    """1440 one-line pieces (a day of the shipper's minutes), all but ten
    below the read position: whole COMPACT_CHUNKs, one partial one, then
    the ten, holding the same bytes. An hour more leaves the whole chunks'
    files as they were, not even read (one made unreadable is no matter)."""
    m = monitor_module()
    m.COMPACT_CHUNK = 4096
    state = d / "state"
    g, data = minute_pieces(d, 1440, 10)
    s = g["spool"]["streams"][0]
    e = s["gens"][0]
    why = m.compact(state, "gw1", g)
    chunks = -(-s["read"][1] // 4096)
    count = len(e["pieces"])
    whole = [p["file"] for p in e["pieces"][:chunks - 1]]
    sizes = {p["length"] for p in e["pieces"][:chunks - 1]}
    same = m.held(state, "gw1", e, 0, len(data)) == data
    later, data2 = minute_pieces(d, 1500, 10)
    e["pieces"] += later["spool"]["streams"][0]["gens"][0]["pieces"][1440:]
    s["read"] = later["spool"]["streams"][0]["read"]
    (state / "spool" / "gw1" / whole[0]).chmod(0)
    try:
        why2 = m.compact(state, "gw1", g)
    finally:
        (state / "spool" / "gw1" / whole[0]).chmod(0o600)
    return (why is None and count == chunks + 10 and sizes == {4096} and same and why2 is None
            and [p["file"] for p in e["pieces"][:chunks - 1]] == whole
            and len(e["pieces"]) == -(-s["read"][1] // 4096) + 10
            and m.held(state, "gw1", e, 0, len(data2)) == data2, f"{why} {why2} {count} {chunks}")


def case_merge_refuses_pieces_that_do_not_follow(d):
    m = monitor_module()
    g, data = minute_pieces(d, 6, 1)
    e = g["spool"]["streams"][0]["gens"][0]
    e["pieces"][2]["offset"] += 1
    before = json.dumps(g)
    why = m.compact(d / "state", "gw1", g)
    return (why is not None and "does not follow the one before it" in why and json.dumps(g) == before, str(why))


# --- review 2: the names of a state are paths (S201), replay outside a state (S12) ---


def edited_record(d, change) -> tuple:
    """A whole record whose state `change` has edited, and its replay:
    (case, the replay's exit, its output, whether nothing was made)."""
    c, rec, rc, out, url = recorded(d)
    assert rc == 0, out
    path = rec / "before/state.json"
    state = json.loads(path.read_text())
    edited = change(state)
    path.write_text(edited if isinstance(edited, str) else json.dumps(state, indent=1, sort_keys=True) + "\n")
    rc2, out2 = replay(c, rec, d / "replayed")
    return c, rc2, out2, not (d / "replayed").exists() and not list(d.glob("replayed.record-*"))


def replay_refuses_a_name(d, change, name: str) -> tuple:
    """The record is refused whole, naming `name`; nothing is made, and a
    spool file planted where the name points is still there."""
    victim = d / "victim"
    victim.mkdir()
    planted = victim / ("ab" * 32 + ".seg")
    planted.write_bytes(b"unverified console bytes\n")
    c, rc, out, clean = edited_record(d, change)
    return (rc == 2 and "is not a whole record of a run" in out and name in out and planted.exists() and clean,
            out + ("" if planted.exists() else "\nthe planted spool file is gone"))


def renamed(table: str, old: str, new: str):
    def change(state: dict):
        state[table][new] = state[table].pop(old)

    return change


def first_piece(**members):
    def change(state: dict):
        state["gateways"]["gw1"]["spool"]["streams"][0]["gens"][0]["pieces"][0].update(members)

    return change


def case_replay_a_gateway_named_by_an_absolute_path(d):
    return replay_refuses_a_name(d, renamed("gateways", "gw1", str(d / "victim")),
                                 f"'{d / 'victim'}' is not a gateway's name")


def case_replay_a_gateway_named_upwards(d):
    return replay_refuses_a_name(d, renamed("gateways", "gw1", "../../victim"),
                                 "'../../victim' is not a gateway's name")


def case_replay_a_gateway_named_with_a_slash(d):
    return replay_refuses_a_name(d, renamed("gateways", "gw1", "a/b"), "'a/b' is not a gateway's name")


def case_replay_a_piece_file_named_upwards(d):
    return replay_refuses_a_name(d, first_piece(file="../x.seg"), "'../x.seg' is not a spool file's name")


def case_replay_a_fleet_named_upwards(d):
    return replay_refuses_a_name(d, renamed("fleets", "f1", "../x"), "'../x' is not a fleet's name")


def case_replay_a_piece_at_a_negative_offset(d):
    return replay_refuses_a_name(d, first_piece(at=-1), "at=-1 is not a count of bytes")


def case_replay_a_state_of_other_types(d):
    return replay_refuses_a_name(d, lambda state: state.update(gateways=["gw1"]), "its gateways are not a table")


def case_replay_a_state_that_is_not_json(d):
    return replay_refuses_a_name(d, lambda state: "{", "state.json")


def case_replay_a_linked_file_of_the_record(d):
    """The record's stdout is a link to the same bytes elsewhere: the
    record is read through a copy that follows no link, and refused."""
    c, rec, rc, out, url = recorded(d)
    (d / "elsewhere").write_bytes((rec / "stdout").read_bytes())
    (rec / "stdout").unlink()
    (rec / "stdout").symlink_to(d / "elsewhere")
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc == 0 and rc2 == 2 and "is not a whole record of a run" in out2 and "/stdout: " in out2
            and not (d / "replayed").exists() and not list(d.glob("replayed.record-*")), out + out2)


def case_replay_a_record_with_another_top_level_name(d):
    """Review 3 S301: a name no run records, at the record's top level, is
    refused before anything is copied."""
    c, rec, rc, out, url = recorded(d)
    with open(rec / "extra", "wb") as f:
        f.truncate(hostspec.capture_const("CAPTURE_MAX"))
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc == 0 and rc2 == 2 and "is not a whole record of a run (it holds 'extra', which no run records)" in out2
            and not (d / "replayed").exists() and not list(d.glob("replayed.record-*")), out + out2)

def budget_replay(d, short: int) -> tuple:
    """A recorded run replayed by the module's cmd_replay under a
    REPLAY_MAX `short` bytes under the record's own size, and a policy
    other than the record's (refused past the copy): (what it raised, whether the
    private copy is gone)."""
    m = monitor_module()
    c, rec, rc, out, url = recorded(d)
    m.REPLAY_MAX = sum(p.stat().st_size for p in rec.rglob("*") if p.is_file()) - short
    try:
        m.cmd_replay(argparse.Namespace(args=[str(rec)], policy_text="another"), d / "replayed")
        said = "replayed"
    except m.Unexaminable as e:
        said = str(e)
    return said, not list(d.glob("replayed.record-*")) and not (d / "replayed").exists()


def case_replay_a_record_one_byte_past_its_budget(d):
    said, gone = budget_replay(d, 1)
    return "is not a whole record of a run (" in said and "bytes the whole may hold)" in said and gone, said


def case_replay_a_record_of_exactly_its_budget(d):
    said, gone = budget_replay(d, 0)
    return "was recorded under another trust policy" in said and gone, said


def case_replay_a_record_deeper_than_a_record_goes(d):
    c, rec, rc, out, url = recorded(d)
    deep = rec / "log" / "a" / "b" / "c" / "d" / "e"
    deep.mkdir(parents=True)
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc2 == 2 and "/log/a/b/c/d/e is a directory deeper than the tree may go" in out2
            and not list(d.glob("replayed.record-*")), out + out2)


def case_replay_inside_a_monitor_state(d):
    c, rec, rc, out, url = recorded(d)
    before, listing = c.snapshot(), sorted(os.listdir(c.state))
    rc2, out2 = replay(c, rec, c.state / "spool" / "replayed")
    return (rc2 == 2 and f"is inside the monitor state {c.state}" in out2 and c.snapshot() == before
            and sorted(os.listdir(c.state)) == listing and sorted(os.listdir(c.state / "spool")) == ["gw1"], out2)


def case_state_gateway_named_by_a_path(d):
    """A live state edited by hand: every command refuses it, and the
    directory its gateway's name points at is not swept."""
    victim = d / "victim"
    victim.mkdir()
    planted = victim / ("ab" * 32 + ".seg")
    planted.write_bytes(b"unverified console bytes\n")
    ok, out = state_refused(d, renamed("gateways", "gw1", str(victim)), "is not a gateway's name")
    return ok and planted.exists(), out


def gateway_named(d, name: str) -> tuple:
    c, g = enrolled(d)
    state = json.loads(c.snapshot())
    renamed("gateways", "gw1", name)(state)
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    return c.run()


def case_state_gateway_name_of_63_characters(d):
    rc, out = gateway_named(d, "g" * 63)
    return rc == 0, out


def case_state_gateway_name_of_64_characters(d):
    rc, out = gateway_named(d, "g" * 64)
    return rc == 2 and f"'{'g' * 64}' is not a gateway's name" in out, out


# --- review 2: RECORD_MAX is the record's, not each process's (F207) ------------


def changed_monitor(d, old: str, new: str) -> list:
    """The monitor's command with `old` of its source changed to `new`: a
    tree of links to this one around the changed copy, which finds its
    tools, and starts its spool children, as the tool itself does."""
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    for top, into in ((ROOT, tree), (ROOT / "tools", tree / "tools")):
        for p in top.iterdir():
            if p.name not in ("tools", "sigsum-monitor"):
                (into / p.name).symlink_to(p)
    text = (ROOT / "tools/sigsum-monitor").read_text()
    assert text.count(old) == 1, old
    (tree / "tools/sigsum-monitor").write_text(text.replace(old, new))
    return [sys.executable, "-B", str(tree / "tools/sigsum-monitor")]


def case_record_bound_is_the_whole_records(d):
    """Two gateways whose acceptances name two older tree sizes: each
    spool child asks the log for a consistency proof of its own. With
    RECORD_MAX at exactly what the run and both children are answered, the
    record is whole; one byte under, the second child's answer is not kept
    and the record is marked."""
    global MONITOR
    entries = bundles() + [(hashlib.sha256(b"a third leaf").digest(), OTHER)]
    c = Case(d, entries)
    for name, size in (("gw1", 1), ("gw2", 2)):
        g = Gw(c, name)
        rc, out = g.enrol_new()
        assert rc == 0, out
        g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries, size=size), tail=0))
    shutil.copytree(c.state, d / "state-before")

    def held(rec: pathlib.Path) -> dict:
        log = rec / "log" / TL.LOG.pub.hex()
        return {str(p.relative_to(log)): p.stat().st_size for p in sorted(log.rglob("*")) if p.is_file()}

    rc, out = c.monitor("run", "--record", d / "rec")
    whole = held(d / "rec")
    total, real, got = sum(whole.values()), MONITOR, []
    try:
        for bound in (total, total - 1):
            shutil.rmtree(c.state)
            shutil.copytree(d / "state-before", c.state)
            shutil.rmtree(d / "tree", ignore_errors=True)
            MONITOR = changed_monitor(d, "\nRECORD_MAX = 256 << 20\n", f"\nRECORD_MAX = {bound}\n")
            rc2, out2 = c.monitor("run", "--record", d / f"rec-{bound}")
            got.append((rc2, held(d / f"rec-{bound}"), (d / f"rec-{bound}" / "incomplete").exists()))
            out += out2
    finally:
        MONITOR = real
    less = {k: v for k, v in whole.items() if k != "get-consistency-proof/2/3"}
    return (rc == 0 and sorted(whole) == ["get-consistency-proof/1/3", "get-consistency-proof/2/3", "get-leaves/0/3",
                                          "get-tree-head"]
            and got == [(0, whole, False), (0, less, True)], out + repr(whole) + repr(got))


# --- review 2 (testing): drop-segment's refusals, replay's meta.json (T201) ----


def case_drop_segment_a_spool_piece(d):
    """A path under DIR is no inbox entry: the spool's own file stays."""
    return drop_refused(d, "is not an inbox entry's path",
                        lambda entry: (next((entry.parent.parent / "state/spool/gw1").iterdir()), "--reason", "r"))


def case_drop_segment_a_dot_name(d):
    def hide(c, inbox, entry):
        (inbox / ".00000000000000000008.tmp").write_bytes(entry.read_bytes())

    return drop_refused(d, "is not an inbox entry's path",
                        lambda entry: (entry.with_name(".00000000000000000008.tmp"), "--reason", "r"), hide)


def case_drop_segment_a_directory(d):
    def swap(c, inbox, entry):
        entry.unlink()
        entry.mkdir()

    return drop_refused(d, "is not a regular file, so the inbox did not store it; nothing moved", setup=swap)


def case_drop_segment_a_fifo(d):
    def swap(c, inbox, entry):
        entry.unlink()
        os.mkfifo(entry)

    return drop_refused(d, "is not a regular file, so the inbox did not store it; nothing moved", setup=swap)


def case_drop_segment_over_capture_max(d):
    return drop_refused(d, "is more than CAPTURE_MAX", setup=lambda c, inbox, entry: entry.write_bytes(
        b"x" * (hostspec.capture_const("CAPTURE_MAX") + 1)))


def case_drop_segment_at_capture_max(d):
    c, g, inbox, entry, nxt = stuck_entry(d)
    data = b"x" * hostspec.capture_const("CAPTURE_MAX")
    entry.write_bytes(data)
    rc, out = c.monitor("drop-segment", entry, "--reason", "r")
    return (rc == 0 and not entry.exists()
            and (c.state / "quarantine" / entry.name).stat().st_size == len(data), out)


def case_drop_segment_quarantine_holds_other_bytes(d):
    c, g, inbox, entry, nxt = stuck_entry(d)
    (c.state / "quarantine").mkdir()
    (c.state / "quarantine" / entry.name).write_bytes(b"another entry's bytes")
    before, data = c.snapshot(), entry.read_bytes()
    ok, out = unchanged(c, before, *c.monitor("drop-segment", entry, "--reason", "r"), "exists with other bytes; "
                        "nothing moved")
    return (ok and entry.read_bytes() == data
            and (c.state / "quarantine" / entry.name).read_bytes() == b"another entry's bytes", out)


def case_drop_segment_completes_an_interrupted_drop(d):
    """The copy is there already, with the entry's bytes: the drop goes on."""
    c, g, inbox, entry, nxt = stuck_entry(d)
    (c.state / "quarantine").mkdir()
    (c.state / "quarantine" / entry.name).write_bytes(entry.read_bytes())
    rc, out = c.monitor("drop-segment", entry, "--reason", "r")
    return rc == 0 and not entry.exists() and os.listdir(c.state / "quarantine") == [entry.name], out


def case_drop_segment_entry_replaced_while_read(d):
    """Another file takes the entry's name after the read (the seam): it
    stays; the copy and the cleared log have the bytes that were read."""
    c, g, inbox, entry, nxt = stuck_entry(d)
    data = entry.read_bytes()
    rc, out = c.monitor("drop-segment", entry, "--reason", "r", "--test-hook", "replace")
    cleared = json.loads(c.snapshot())["cleared"]
    return (rc == 2 and "was replaced while it was read" in out and entry.exists() and entry.read_bytes() == b""
            and (c.state / "quarantine" / entry.name).read_bytes() == data
            and [x["segment"]["sha256"] for x in cleared] == [checksum(data)], out)


def meta_refused(d, change) -> tuple:
    c, rec, rc, out, url = recorded(d)
    meta = json.loads((rec / "meta.json").read_text())
    change(meta)
    (rec / "meta.json").write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")
    rc2, out2 = replay(c, rec, d / "replayed")
    return (rc == 0 and rc2 == 2 and "meta.json is not a record's (version 1)" in out2
            and not (d / "replayed").exists(), out2)


def case_replay_a_record_of_another_version(d):
    return meta_refused(d, lambda meta: meta.update(version=2))


def case_replay_a_record_with_another_member(d):
    return meta_refused(d, lambda meta: meta.update(audit_verify="/bin/true"))


def case_replay_a_record_whose_url_is_of_no_log(d):
    return meta_refused(d, lambda meta: meta.update(urls={"../../x": "http://log.example"}))


# --- review 12: enrol --reprovision keeps the new TPM's first boot (FB12-1) --


def new_tpm(g: Gw, n: int = 2, reset: int = 1, key=None):
    """A boot of the re-provisioned TPM: record(srk=NEW_SRK, reset=0)'s
    first at reset 1."""
    return boot(key or g.key, n, reset, group(bundles()), tail=0, srk=NEW_SRK)


def reprovisioned_after(d, make, tail: int = 0, firmware: bool = True) -> dict:
    """An anchored gateway whose old TPM printed `tail` unsigned lines past
    the anchor, then the new TPM's boots `make(g)`, received and run before
    `enrol --reprovision`, and a run after it."""
    c, g, first = anchored(d)
    devs = make(g)
    first.events(tail)
    raw = AV.capture(raw=first.lines[len(first.lines) - tail:]) if tail else b""
    raw += AV.capture(*devs) if firmware else AV.capture(raw=[line for dev in devs for line in dev.lines])
    seq0 = [0, g.offset + raw.index(devs[0].lines[0] + b"\r")]
    g.receive(raw=raw)
    rc1, out1 = c.run()
    read, held = streams(c)[0]["read"], c.spool()
    rc2, out2 = g.reprovision()
    kept, spool = streams(c), c.spool()
    rc3, out3 = c.run()
    return {"c": c, "devs": devs, "read": read, "seq0": seq0, "held": held, "kept": kept, "spool": spool,
            "rcs": (rc1, rc2, rc3), "gap": "CAUSE gap - gateway gw1" in out1, "out": out1 + out2 + out3, "after": out3}


def verified_from_the_record(r: dict, causes: str = "") -> tuple:
    """The run after the enrol verified the new TPM's boots from the record:
    its anchor is their last line, the discontinuity its only finding."""
    gw = r["c"].gateway("gw1")
    found = [line for line in r["after"].splitlines() if line.startswith("FINDING")]
    return (r["rcs"] == (2, 0, 1) and r["gap"] and len(found) == 1 and "discontinuity" in found[0]
            and [line for line in r["after"].splitlines() if line.startswith("CAUSE")] == ([causes] if causes else [])
            and gw["record"] is None and gw["anchor"] == r["devs"][-1].lines[-1].decode(), r["out"])


def case_reprovision_keeps_the_first_boot_received_before_it(d):
    """FB12-1: the first boot was received, and a run said gap, before the
    enrol: the spool is kept from its seq 0 (T13-4: past the old read
    position, which held the old TPM's lines), and the next run verifies it
    from the record."""
    r = reprovisioned_after(d, lambda g: [new_tpm(g)], tail=2)
    ok, out = verified_from_the_record(r)
    return ok and r["kept"][0]["read"] == r["seq0"] and r["seq0"] > r["read"], out + json.dumps(r["kept"])


def case_reprovision_keeps_a_first_boot_at_the_read_position(d):
    r = reprovisioned_after(d, lambda g: [new_tpm(g)], firmware=False)
    ok, out = verified_from_the_record(r)
    return ok and r["kept"][0]["read"] == r["read"], out


def case_reprovision_keeps_the_first_of_two_new_boots(d):
    r = reprovisioned_after(d, lambda g: [new_tpm(g), new_tpm(g, 3, 2)])
    return verified_from_the_record(r, f"CAUSE unverified-tail {tail_key(3, 2)} gateway gw1: a boot ended, and no signed "
                                       f"checkpoint covers its end; the next boot is {tail_key(3, 2)}")


def case_reprovision_discards_a_first_boot_under_another_key(d):
    r = reprovisioned_after(d, lambda g: [new_tpm(g, key=AV.Key())])
    return r["rcs"][:2] == (2, 0) and not r["kept"] and not r["spool"], r["out"]


def unreadable(d) -> tuple:
    """An anchored gateway whose spool lost the file of its last piece."""
    c, g, first = anchored(d)
    g.receive(new_tpm(g))
    c.run()
    (c.state / "spool/gw1" / streams(c)[0]["gens"][-1]["pieces"][-1]["file"]).unlink()
    return c, g


def case_reprovision_with_an_unreadable_spool(d):
    c, g = unreadable(d)
    before, held = c.snapshot(), c.spool()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: the spool cannot be read to find the new "
                                                     "TPM's first boot (the spool: ")
    return ok and c.spool() == held and "(--discard-spool --reason TEXT gives it up)" in out, out


def case_reprovision_with_a_conflict_holding_the_first_boot(d):
    c, g, first = anchored(d)
    at, raw = g.offset, AV.capture(new_tpm(g))
    g.receive(raw=raw)
    c.run()
    g.send(forged(raw), offset=at)
    c.run()
    before = c.snapshot()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: gateway gw1 has 2 spool streams, and one "
                                                     "holds the new TPM's first boot; clear the conflict first")
    return ok and len(streams(c)) == 2, out


# --- review 13: enrol --reprovision's ways out (F13-2, F13-3, T13-3, T13-4) --


def case_reprovision_discards_an_unreadable_spool_given_up(d):
    """F13-2: `--discard-spool --reason` gives up a spool that cannot be
    read: discarded as before the keep, the reason in the cleared log."""
    c, g = unreadable(d)
    was = streams(c)
    rc, out = g.reprovision(extra=("--discard-spool", "--reason", "the spool disk lost a file"))
    gone = json.loads(c.snapshot())["cleared"][-1:]
    want = [{"id": f"gw1@reprovision:{NEW_SRK.hex()}", "time": NOW, "reason": "the spool disk lost a file",
             "discard-spool": {"gateway": "gw1", "unreadable": gone[0]["discard-spool"]["unreadable"] if gone else None,
                               "streams": [{"id": s["id"], "read": s["read"]} for s in was]}}]
    return (rc == 0 and "discontinuity" in out and streams(c) == [] and c.spool() == {} and gone == want
            and gone[0]["discard-spool"]["unreadable"].startswith("the spool: "), out + json.dumps(gone))


def case_reprovision_discard_spool_of_a_readable_spool(d):
    c, g, first = anchored(d)
    before = c.snapshot()
    return unchanged(c, before, *g.reprovision(extra=("--discard-spool", "--reason", "x")),
                     "enrol --reprovision --discard-spool: the spool can be read; it is not given up by hand")


def case_reprovision_discard_spool_without_a_reason(d):
    c, g = unreadable(d)
    before = c.snapshot()
    return unchanged(c, before, *g.reprovision(extra=("--discard-spool", "--reason", " ")),
                     "enrol --discard-spool needs a non-empty --reason")


def case_discard_spool_without_reprovision(d):
    c, g = unreadable(d)
    before = c.snapshot()
    return unchanged(c, before, *g.enrol("--rotate", "--discard-spool", "--reason", "x"),
                     "enrol --discard-spool goes with --reprovision")


def case_reprovision_with_a_conflict_begun_behind_the_read_position(d):
    """F13-2: a candidate of another nonce, past the read position, holds
    nothing there: the conflict is named, not an unreadable spool."""
    c, g, dev = gen_case(d)
    c.run()
    g.send(b"audit: x seq=9\n", gen=1, nonce=NONCE2, offset=streams(c)[0]["read"][1] + 50)
    c.run()
    before = c.snapshot()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: gateway gw1 has 2 spool streams, and one "
                                                     "cannot be read from the read position (the spool has a hole")
    return ok and "clear the conflict first" in out and streams(c)[1]["behind"], out


def case_reprovision_discards_a_conflict_without_the_first_boot(d):
    """T13-3: two streams, neither holding the record's first boot: the
    spool goes, as before the keep."""
    c, g, first = anchored(d)
    g.send(forged(AV.capture(first)), offset=0)
    c.run()
    was = streams(c)
    rc, out = g.reprovision()
    return len(was) == 2 and rc == 0 and "discontinuity" in out and streams(c) == [] and c.spool() == {}, out


def waiting_first_boot(d) -> tuple:
    """The new TPM's first boot received up to its ready checkpoint, not
    including it, and run: (case, gateway, its device, the rest)."""
    c, g, first = anchored(d)
    dev = new_tpm(g)
    at = next(i for i, line in enumerate(dev.lines) if line.startswith(b"audit: checkpoint srk="))
    raw = AV.capture(dev)
    cut = raw.index(dev.lines[at])
    g.receive(raw=raw[:cut])
    c.run()
    return c, g, dev, raw[cut:]


def case_reprovision_before_the_first_checkpoint_arrived(d):
    """F13-3: a boot whose seq 0 arrived but no signed checkpoint after it
    may be the record's first: refused, nothing discarded."""
    c, g, dev, rest = waiting_first_boot(d)
    before, held = c.snapshot(), c.spool()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: gateway gw1: a boot began whose first "
                                                     "checkpoint has not arrived (nothing was discarded); if it may be "
                                                     "the new TPM's first boot, run again once that checkpoint has")
    return ok and c.spool() == held, out


def case_reprovision_once_the_first_checkpoint_arrived(d):
    c, g, dev, rest = waiting_first_boot(d)
    g.receive(raw=rest)
    rc1, out1 = c.run()
    rc2, out2 = g.reprovision()
    kept = streams(c)
    rc3, out3 = c.run()
    return (rc2 == 0 and len(kept) == 1 and rc3 == 1 and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(),
            out1 + out2 + out3)


def case_reprovision_keeps_a_first_boot_of_a_later_generation(d):
    """T13-4: the old TPM's lines in generation 0, the new TPM's first boot
    in generation 1: kept from its seq 0, generation 0's pieces gone."""
    c, g, first = anchored(d)
    first.events(2)
    g.receive(raw=AV.capture(raw=first.lines[-2:]))
    old = set(c.spool())
    dev = new_tpm(g)
    header, raw = g.rotate(NONCE1), AV.capture(dev)
    g.send(header + raw)
    c.run()
    read = streams(c)[0]["read"]
    rc, out = g.reprovision()
    kept = streams(c)
    rc2, out2 = c.run()
    want = [1, len(header) + raw.index(dev.lines[0] + b"\r")]
    return (rc == 0 and len(kept) == 1 and kept[0]["read"] == want and want > read
            and [e["gen"] for e in kept[0]["gens"]] == [1] and not old & set(c.spool()) and rc2 == 1
            and c.gateway("gw1")["anchor"] == dev.lines[-1].decode(), out + out2 + json.dumps(kept))


def case_reprovision_discards_an_old_srk_boot_otherwise_the_first(d):
    """T13-4: a boot on the old TPM with the record's reset + 1 and restart
    0, signed under --pub, is not the new TPM's first boot."""
    r = reprovisioned_after(d, lambda g: [boot(g.key, 2, 1, group(bundles()), tail=0, srk=AV.SRK)])
    return r["rcs"][1] == 0 and not r["kept"] and not r["spool"], r["out"]


# --- review 14: a boot that cannot sign; an unreadable stream (F14-1, F14-2) --


# auditkey's boot errors, from CODE_BASE up, sign nothing that boot;
# audit-core's reasons below it may still be followed by a signed
# checkpoint.
CODE_BASE = int(re.search(r"^pub const CODE_BASE: u32 = (0x[0-9a-f]+);$",
                          (ROOT / "crates/auditkey-core/src/lib.rs").read_text(), re.M)[1], 16)
BAD_MAGIC = CODE_BASE | 1
PENDING, REFUSED, BAD_REPLY = (int(re.search(rf"^pub const REASON_{name}: u32 = (\d+);$",
                                             (ROOT / "crates/audit-core/src/lib.rs").read_text(), re.M)[1])
                               for name in ("PENDING", "REFUSED", "BAD_REPLY"))


def old_boot(d, checkpoint) -> tuple:
    """An anchored gateway, then a boot on the old TPM (its auditkey the
    reason to re-provision) whose lines end with `checkpoint(dev)`, if
    any, received and run: (case, gateway)."""
    c, g, first = anchored(d)
    dev = AV.Device(g.key, AV.boot_id(2), AV.RESET_AT_PROVISION + 2)
    dev.line("audit: ready")
    dev.events(2)
    if checkpoint:
        checkpoint(dev)
        dev.events(2)
    g.receive(dev)
    c.run()
    return c, g


def case_reprovision_after_an_old_boot_whose_auditkey_could_not_sign(d):
    """F14-1: its unsigned checkpoint says it never signs, so it is not the
    new TPM's first boot: the spool goes."""
    c, g = old_boot(d, lambda dev: dev.unsigned(BAD_MAGIC))
    rc, out = g.reprovision()
    return rc == 0 and "discontinuity" in out and streams(c) == [] and c.spool() == {}, out


def case_reprovision_after_an_old_boot_unsigned_at_code_base(d):
    c, g = old_boot(d, lambda dev: dev.unsigned(CODE_BASE))
    rc, out = g.reprovision()
    return rc == 0 and streams(c) == [] and c.spool() == {}, out


def old_boot_waiting(d, checkpoint) -> tuple:
    """`old_boot`'s boot may still be the new TPM's: refused, naming both
    ways on."""
    c, g = old_boot(d, checkpoint)
    before, held = c.snapshot(), c.spool()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: gateway gw1: a boot began whose first "
                                                     "checkpoint has not arrived (nothing was discarded); if it may be "
                                                     "the new TPM's first boot, run again once that checkpoint has; "
                                                     "otherwise start the node on the new TPM, receive and run its "
                                                     "capture, then enrol again")
    return ok and c.spool() == held, out


def case_reprovision_after_an_old_boot_with_no_checkpoint(d):
    """F14-1: a boot with no checkpoint line yet may still be the new
    TPM's."""
    return old_boot_waiting(d, None)


def case_reprovision_after_an_old_boot_unsigned_refused(d):
    """F15-2: `tpm` refused a quote; auditkey may sign the next one."""
    return old_boot_waiting(d, lambda dev: dev.unsigned(REFUSED))


def case_reprovision_after_an_old_boot_unsigned_bad_reply(d):
    return old_boot_waiting(d, lambda dev: dev.unsigned(BAD_REPLY))


def case_reprovision_after_an_old_boot_unsigned_below_code_base(d):
    return old_boot_waiting(d, lambda dev: dev.unsigned(CODE_BASE - 1))


def case_reprovision_without_auditkey_core_source(d):
    """F15-2: CODE_BASE is read from crates/auditkey-core, not copied; a
    tree without it refuses enrol --reprovision by name, and nothing
    else needs it."""
    tree = d / "tree"
    (tree / "tools").mkdir(parents=True)
    for p in (ROOT / "tools").iterdir():
        if p.is_file():
            shutil.copyfile(p, tree / "tools" / p.name)
    shutil.copytree(ROOT / "crates", tree / "crates",
                    ignore=lambda at, names: [n for n in names if n in ("auditkey-core", "__fuzz__", "target")])
    c, g = old_boot(d, lambda dev: dev.unsigned(BAD_MAGIC))
    c.tool = [sys.executable, "-B", str(tree / "tools/sigsum-monitor")]
    rc0, out0 = c.run()
    before, held = c.snapshot(), c.spool()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: auditkey-core's CODE_BASE cannot be read")
    return rc0 == 0 and ok and c.spool() == held, out0 + out


def case_reprovision_after_a_first_boot_whose_checkpoint_is_pending(d):
    """A checkpoint due before auditkey's notification is unsigned, and
    the boot signs later: the new TPM's first boot may be that one."""
    c, g, first = anchored(d)
    dev = AV.Device(g.key, AV.boot_id(2), AV.RESET_AT_PROVISION + 1, srk=NEW_SRK)
    dev.line("audit: ready")
    dev.unsigned(PENDING)
    dev.events(2)
    g.receive(dev)
    c.run()
    before, held = c.snapshot(), c.spool()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: gateway gw1: a boot began whose first "
                                                     "checkpoint has not arrived")
    return ok and c.spool() == held, out


def gapped_at_the_read_position(d) -> tuple:
    """An anchored gateway whose one stream begins past its read position:
    a hole no command leaves, so the state is given it by hand."""
    c, g, first = anchored(d)
    g.receive(new_tpm(g))
    c.run()
    state = json.loads(c.snapshot())
    s = state["gateways"]["gw1"]["spool"]["streams"][0]
    s["gens"][0]["start"] = s["read"][1] + 1
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    return c, g


def case_reprovision_with_one_stream_gapped_at_the_read_position(d):
    """F14-2: one stream has no conflict to clear: --discard-spool is named."""
    c, g = gapped_at_the_read_position(d)
    before = c.snapshot()
    ok, out = unchanged(c, before, *g.reprovision(), "enrol --reprovision: the spool cannot be read to find the new "
                                                     "TPM's first boot (the spool has a hole")
    return ok and "(--discard-spool --reason TEXT gives it up)" in out, out


def case_reprovision_gives_up_one_stream_gapped_at_the_read_position(d):
    c, g = gapped_at_the_read_position(d)
    rc, out = g.reprovision(extra=("--discard-spool", "--reason", "a hole at the read position"))
    gone = json.loads(c.snapshot())["cleared"][-1:]
    return (rc == 0 and streams(c) == [] and c.spool() == {} and len(gone) == 1
            and gone[0]["reason"] == "a hole at the read position"
            and gone[0]["discard-spool"]["unreadable"].startswith("the spool has a hole"), out + json.dumps(gone))


def case_reprovision_with_a_conflict_one_stream_of_which_lost_a_piece(d):
    """F14-2: with two streams, a stream unreadable for a lost piece (no
    gap) is the conflict's to clear: --discard-spool gives up nothing."""
    c, g, first = anchored(d)
    at, raw = g.offset, AV.capture(new_tpm(g))
    g.receive(raw=raw)
    c.run()
    g.send(forged(raw), offset=at)
    c.run()
    (c.state / "spool/gw1" / streams(c)[1]["gens"][-1]["pieces"][-1]["file"]).unlink()
    before = c.snapshot()
    ok, out = unchanged(c, before, *g.reprovision(extra=("--discard-spool", "--reason", "x")),
                        "enrol --reprovision: gateway gw1 has 2 spool streams, and one cannot be read from the read "
                        "position (the spool: ")
    return ok and "clear the conflict first" in out and len(streams(c)) == 2, out


# --- review 13: migrate keeps one checksum per manifest (S13-2) -------------


def migrate_acks(d, rels: tuple) -> tuple:
    """migrate of an M10 state that acked `rels`, each given --release."""
    c, g, dev, line = m10_case(d)
    state = json.loads(c.snapshot())
    state["acks"] = [checksum(W.release_msgs[rel]) for rel in rels]
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    before = c.snapshot()
    return c, before, c.monitor("migrate", "--release", *(W.releases[rel] for rel in rels))


def case_migrate_two_acks_of_one_manifest(d):
    c, before, (rc, out) = migrate_acks(d, ("rel", "rel-again"))
    return unchanged(c, before, rc, out, f"migrate: acked checksums {checksum(W.release_msgs['rel'])} and "
                                         f"{checksum(W.release_msgs['rel-again'])} are one manifest "
                                         f"(manifest_sha256={manifest_of('rel')}) signed twice")


def case_migrate_two_acks_of_two_manifests(d):
    c, before, (rc, out) = migrate_acks(d, ("rel", "rel2"))
    return rc == 0 and sorted(json.loads(c.snapshot())["releases"]) == sorted(
        checksum(W.release_msgs[rel]) for rel in ("rel", "rel2")), out


# --- review 12: init's refusals (FB12-2, TB12-4) ----------------------------


EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


def init_with(d, *extra, release_keys=None, fleets=None) -> tuple:
    """init_again with every option given: `fleets` as (NAME, KEYS_PUB)
    pairs, then `extra`."""
    c = Case(d, bundles())
    shutil.rmtree(c.state)
    given = [x for name, keys in fleets or [("f1", W.keys_pub)] for x in ("--fleet", name, keys, c.ledger)]
    rc, out = c.monitor("init", "--release-keys", release_keys or W.rel_dir / "keys", "--ack-signers", W.signers,
                        "--record-keys", W.record_keys, "--roster-sha256", W.roster_sha256, *given, *extra)
    return c, rc, out


def init_with_refused(d, needle, *extra, **kw) -> tuple:
    c, rc, out = init_with(d, *extra, **kw)
    return rc == 2 and needle in out and not os.path.lexists(c.state) and not os.path.lexists(c.d / "state.init"), out


def keys_without(d, keys: pathlib.Path, name: str) -> pathlib.Path:
    copy = d / f"keys-without-{name}"
    shutil.copytree(keys, copy)
    (copy / name).unlink()
    return copy


def case_init_refuses_a_checkpoint_of_no_policy_log(d):
    return init_with_refused(d, f"--checkpoint: log {LOG2.pub.hex()} is not a log of the trust policy",
                             "--checkpoint", f"{LOG2.pub.hex()}=0:{EMPTY_ROOT}")


def case_init_refuses_a_log_checkpointed_twice(d):
    return init_with_refused(d, f"--checkpoint: log {TL.LOG.pub.hex()} is given twice",
                             "--checkpoint", f"{TL.LOG.pub.hex()}=0:{EMPTY_ROOT}",
                             "--checkpoint", f"{TL.LOG.pub.hex()}=0:{EMPTY_ROOT}")


def case_init_refuses_size_0_with_another_root(d):
    return init_with_refused(d, f"--checkpoint: log {TL.LOG.pub.hex()}: size 0 is the empty tree, whose root is "
                                f"{EMPTY_ROOT}", "--checkpoint", f"{TL.LOG.pub.hex()}=0:{'11' * 32}")


def case_init_takes_size_0_with_the_empty_root(d):
    c, rc, out = init_with(d, "--checkpoint", f"{TL.LOG.pub.hex()}=0:{EMPTY_ROOT}")
    rc2, out2 = c.run() if rc == 0 else (rc, "")
    return rc == 0 and rc2 == 0 and '"size": 2' in c.snapshot().decode(), out + out2


def case_init_refuses_release_keys_without_the_submitter_key(d):
    return init_with_refused(d, "--release-keys has no sigsum-submitter.pub",
                             release_keys=keys_without(d, W.rel_dir / "keys", "sigsum-submitter.pub"))


def case_init_refuses_fleet_keys_without_the_submitter_key(d):
    keys = keys_without(d, W.keys_pub, "sigsum-submitter.pub")
    return init_with_refused(d, f"--fleet f1: {keys} has no sigsum-submitter.pub", fleets=[("f1", keys)])


def case_init_refuses_release_keys_without_ed25519(d):
    return init_with_refused(d, "--release-keys has no ed25519.pub",
                             release_keys=keys_without(d, W.rel_dir / "keys", "ed25519.pub"))


def case_init_refuses_release_keys_without_ml_dsa(d):
    return init_with_refused(d, "--release-keys has no ml-dsa-65.pub",
                             release_keys=keys_without(d, W.rel_dir / "keys", "ml-dsa-65.pub"))


def case_init_refuses_duplicate_fleet_names(d):
    return init_with_refused(d, "init needs --fleet NAME KEYS_PUB LEDGER, names distinct identifiers",
                             fleets=[("f1", W.keys_pub), ("f1", W.keys_retired)])


def case_init_refuses_a_fleet_name_not_an_identifier(d):
    return init_with_refused(d, "init needs --fleet NAME KEYS_PUB LEDGER, names distinct identifiers",
                             fleets=[("f-1", W.keys_pub)])


def case_init_refuses_an_existing_state(d):
    c = Case(d, bundles())
    before = c.snapshot()
    rc, out = c.monitor("init", "--release-keys", W.rel_dir / "keys", "--ack-signers", W.signers, "--record-keys",
                        W.record_keys, "--roster-sha256", W.roster_sha256, "--fleet", "f1", W.keys_pub, c.ledger)
    ok, out = unchanged(c, before, rc, out, f"the monitor state {c.state} already exists")
    return ok and not os.path.lexists(c.d / "state.init"), out


def case_init_refuses_after_an_interrupted_init(d):
    c = Case(d, bundles())
    shutil.rmtree(c.state)
    (c.d / "state.init").mkdir()
    (c.d / "state.init/left").write_text("by the interrupted init\n")
    rc, out = c.monitor("init", "--release-keys", W.rel_dir / "keys", "--ack-signers", W.signers, "--record-keys",
                        W.record_keys, "--roster-sha256", W.roster_sha256, "--fleet", "f1", W.keys_pub, c.ledger)
    return (rc == 2 and f"{c.d / 'state.init'} exists (an interrupted init); remove it" in out
            and not os.path.lexists(c.state) and (c.d / "state.init/left").exists(), out)


# --- review 12: ack, enrol-rebuilder, receive-attestation (FB12-4, FS12-1,
# TB12-2, TB12-4) ---


def case_ack_a_manifest_acked_under_another_checksum(d):
    """FB12-4: rel-again is rel's manifest signed again: another checksum
    of one manifest would leave an attestation's release ambiguous."""
    c = Case(d, bundles())
    rc1, out1 = c.monitor("ack", W.releases["rel"], ack_sig(d, "rel"))
    before = c.snapshot()
    ok, out2 = unchanged(c, before, *c.monitor("ack", W.releases["rel-again"], ack_sig(d, "rel-again", name="again.sig")),
                         f"ack: manifest_sha256={manifest_of('rel')} is acked already, as release "
                         f"{checksum(W.release_msgs['rel'])}")
    return ok and rc1 == 0, out1 + out2


def case_ack_the_same_release_again_and_another_manifest(d):
    c = Case(d, bundles())
    runs = [c.monitor("ack", W.releases[rel], ack_sig(d, rel, name=f"{i}.sig")) for i, rel in enumerate(("rel", "rel", "rel2"))]
    acks = json.loads(c.snapshot())["acks"]
    return (all(rc == 0 for rc, _ in runs) and acks == [checksum(W.release_msgs[rel]) for rel in ("rel", "rel2")],
            "".join(out for _, out in runs))


def case_enrol_rebuilder_a_bad_name(d):
    c = rebuild_case(d, rebuilders=())
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "Bad.Name", RB_A, RB_A_SUB),
                     "enrol-rebuilder: name 'Bad.Name' is not [a-z0-9_-]+")


def case_enrol_rebuilder_a_name_enrolled_before(d):
    """Fresh keys under a name enrolled once: refused, the first kept."""
    c = rebuild_case(d)
    before = c.snapshot()
    return unchanged(c, before, *enrol_rebuilder(c, "a", RB_B, RB_B_SUB), "enrol-rebuilder: rebuilder a is already enrolled")


def release_stub(c: Case, then: str) -> pathlib.Path:
    """`--release-bin` to the seams build, its check-rebuild-sig replaced."""
    stub = c.d / "release-stub"
    stub.write_text(f'#!/bin/sh\ncase "$1" in check-rebuild-sig) {then};; *) exec {test_release.SEAMS_BIN} "$@";; esac\n')
    stub.chmod(0o755)
    return stub


def rebuild_sig_unexamined(d, then: str, needle: str) -> tuple:
    """FS12-1: check-rebuild-sig ending otherwise than in its own does-not-
    verify outcome examined nothing: refused, never `no key verifies`."""
    c = rebuild_case(d)
    files = rebuild_files(c, attestation())
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive-attestation", *files, "--release-bin", release_stub(c, then),
                                           "--policy-bin", W.policy_bin, "--now", NOW, seams=False), needle)


def case_rebuild_check_rebuild_sig_usage_error(d):
    return rebuild_sig_unexamined(d, "echo usage >&2; exit 2",
                                  "receive-attestation: check-rebuild-sig did not examine the attestation (exit 2: usage)")


def case_rebuild_check_rebuild_sig_exit_1_of_no_verdict(d):
    return rebuild_sig_unexamined(d, "echo 'release: the attestation signature is 63 bytes, not 64' >&2; exit 1",
                                  "receive-attestation: check-rebuild-sig did not examine the attestation (exit 1: "
                                  "release: the attestation signature is 63 bytes, not 64)")


def case_rebuild_check_rebuild_sig_not_run(d):
    """T13-6: check-rebuild-sig that cannot be run (the release binary lost
    its exec bit after --build-info) examined nothing."""
    c = rebuild_case(d)
    files = rebuild_files(c, attestation())
    stub = c.d / "release-once"
    stub.write_text(f'#!/bin/sh\ncase "$1" in --build-info) chmod -x "$0";; esac\nexec {test_release.SEAMS_BIN} "$@"\n')
    stub.chmod(0o755)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("receive-attestation", *files, "--release-bin", stub, "--policy-bin",
                                           W.policy_bin, "--now", NOW, seams=False),
                     "receive-attestation: check-rebuild-sig did not examine the attestation ([Errno 13]")


def case_rebuild_attributed_to_the_second_rebuilder(d):
    """T13-6: an attestation signed by the second enrolled rebuilder: the
    first's key refuses it, and it is b's."""
    att = attestation()
    c = rebuild_case(d, entries=[(rebuild_message(att, RB_B), RB_B_SUB)],
                     rebuilders=(("a", RB_A, RB_A_SUB), ("b", RB_B, RB_B_SUB)))
    rc, out = c.monitor("receive-attestation", *rebuild_files(c, att, signer=RB_B, submitter=RB_B_SUB))
    return (rc == 0 and "from rebuilder b for release" in out
            and [x["rebuilder"] for x in json.loads(c.snapshot())["attestations"]] == ["b"], out)


def case_rebuild_attestation_received_again_after_a_clear(d):
    """TB12-2: an attestation received again, its finding cleared: nothing
    changes, and the finding is not raised again."""
    c = rebuild_case(d)
    files = rebuild_files(c, attestation(ct="fail"))
    rc1, out1 = c.monitor("receive-attestation", *files)
    found = [line.split()[1] for line in out1.splitlines() if line.startswith("FINDING ")]
    rc2, out2 = c.monitor("clear", found[0], "--reason", "its ct host was broken") if found else (1, "no finding")
    before = c.snapshot()
    rc3, out3 = c.monitor("receive-attestation", *files)
    return (rc1 == 1 and rc2 == 0 and rc3 == 0 and "was received before; nothing changed" in out3 and "FINDING" not in out3
            and c.snapshot() == before, out1 + out2 + out3)


READ_BOUNDS = (4096, 64, 64 << 10)


def bounded(d, which: int, extra: int) -> tuple:
    """receive-attestation with file `which` (the attestation, its
    signature, its proof) grown to its bound plus `extra` bytes: (whether
    the state is unchanged, the read refusal's text for that file, the
    output)."""
    c = rebuild_case(d)
    files = rebuild_files(c, attestation())
    data = files[which].read_bytes()
    files[which].write_bytes(data + b"\n" * (READ_BOUNDS[which] + extra - len(data)))
    before = c.snapshot()
    rc, out = c.monitor("receive-attestation", *files)
    return rc == 2 and c.snapshot() == before, f"receive-attestation: {files[which]} is more than {READ_BOUNDS[which]} bytes", out


def case_rebuild_attestation_of_exactly_its_bound_is_read(d):
    kept, refusal, out = bounded(d, 0, 0)
    return kept and refusal not in out and "field lines, not 5" in out, out


def case_rebuild_attestation_a_byte_past_its_bound(d):
    kept, refusal, out = bounded(d, 0, 1)
    return kept and refusal in out, out


def case_rebuild_signature_a_byte_past_its_bound(d):
    kept, refusal, out = bounded(d, 1, 1)
    return kept and refusal in out, out


def case_rebuild_proof_of_exactly_its_bound_is_read(d):
    kept, refusal, out = bounded(d, 2, 0)
    return kept and refusal not in out and "release check-rebuild-proof:" in out, out


def case_rebuild_proof_a_byte_past_its_bound(d):
    kept, refusal, out = bounded(d, 2, 1)
    return kept and refusal in out, out


# --- review 12: the log side's refusals (TB12-1) ----------------------------


def flip_last_word(path: pathlib.Path, prefix: str):
    """One hex digit of the last word of the first line of `path` that
    begins with `prefix` changed."""
    lines = path.read_text().splitlines()
    i = next(i for i, line in enumerate(lines) if line.startswith(prefix))
    j = len(lines[i]) - 10
    lines[i] = lines[i][:j] + ("1" if lines[i][j] == "0" else "0") + lines[i][j + 1:]
    path.write_text("\n".join(lines) + "\n")


def case_log_signature_one_byte_flipped(d):
    """The head's log signature changed, its cosignatures intact."""
    c = Case(d, bundles())
    before = c.snapshot()
    flip_last_word(c.log_dir / "get-tree-head", "signature=")
    return unchanged(c, before, *c.run(), "the tree head's log signature does not verify")


def case_cosigners_exactly_the_quorum(d):
    c = Case(d, bundles(), cosigners=(0, 1))
    rc, out = c.run()
    return rc == 0 and '"size": 2' in c.snapshot().decode(), out


def case_cosignature_one_byte_flipped_at_the_quorum(d):
    c = Case(d, bundles(), cosigners=(0, 1))
    before = c.snapshot()
    flip_last_word(c.log_dir / "get-tree-head", "cosignature=")
    return unchanged(c, before, *c.run(), "the tree head lacks a quorum of cosignatures")


def case_head_below_the_checkpoint(d):
    """A head smaller than the stored checkpoint: a rollback."""
    c = Case(d, bundles())
    c.run()
    before = c.snapshot()
    c.regrow(bundles()[:1])
    return unchanged(c, before, *c.run(), "the tree head's size 1 is below the checkpoint's 2")


def case_leaves_below_the_recorded_checkpoint_give_another_root(d):
    """The head and its consistency proof genuine, a leaf below the owner-
    recorded checkpoint changed."""
    root = TL.mth([TL.leaf_hash(m, key=k) for m, k in bundles()]).hex()
    c = Case(d, bundles() + [(TL.sha256(b"later"), OTHER)], checkpoint=f"{TL.LOG.pub.hex()}=2:{root}")
    before = c.snapshot()
    page = c.log_dir / "get-leaves/0/3"
    rows = page.read_text().splitlines()
    rows[0] = rows[0][:5] + ("1" if rows[0][5] == "0" else "0") + rows[0][6:]
    page.write_text("\n".join(rows) + "\n")
    return unchanged(c, before, *c.run(), f"the leaves up to the recorded checkpoint give another root than its {root}")


def case_recorded_checkpoint_of_another_root(d):
    c = Case(d, bundles() + [(TL.sha256(b"later"), OTHER)], checkpoint=f"{TL.LOG.pub.hex()}=2:{'11' * 32}")
    before = c.snapshot()
    return unchanged(c, before, *c.run(), "the consistency proof from 2 to 3 does not verify")


# --- review 12: boundaries (TB12-3, TR12-7) ---------------------------------


def case_waiting_at_exactly_wait(d):
    rc, out = clock_case(d, NOW - WAIT - 60, NOW - WAIT, 200)
    return rc == 0 and "CAUSE" not in out, out


def case_reanchor_at_exactly_the_read_position(d):
    """--to the read position itself, where the gap's boot begins: the boot
    verifies from seq 0 and the read position moves to its end."""
    c, g, at, dev = gapped(d)
    read = streams(c)[0]["read"]
    rc, out = c.monitor("reanchor", "gw1", "--to", f"{read[0]}:{read[1]}", "--reason", "recovery")
    gw = c.gateway("gw1")
    return (rc == 0 and at == f"{read[0]}:{read[1]}" and gw["anchor"] == dev.lines[-1].decode()
            and gw["spool"]["streams"][0]["read"] == [g.gen, g.offset], out)


# --- the ingest (ops automation plan C9) -------------------------------------

_vt_loader = importlib.machinery.SourceFileLoader("verify_tag", str(ROOT / "tools/verify-tag"))
VT = importlib.util.module_from_spec(importlib.util.spec_from_loader("verify_tag", _vt_loader))
_vt_loader.exec_module(VT)
X_COMMIT, Y_COMMIT = "a1" * 20, "b2" * 20
OID = "0f" * 20
OWNER_PRINCIPAL = hostspec.EVIDENCE_PRINCIPAL


class Ingest(Case):
    """A monitor state whose record-keys pin one fleet (the ledger's), with
    the host's verify-tag record under d/opt (verify-tag's own writer,
    record_tag) and the owner's allowed_signers."""

    def __init__(self, d: pathlib.Path, entries: list = None, **kw):
        keys = d / "record-keys-one"
        keys.write_text("".join(line + "\n" for line in W.record_keys.read_text().splitlines()[:2])
                        .replace(FLEET, W.fleet_id))
        super().__init__(d, bundles() if entries is None else entries, record_keys=keys, **kw)
        self.opt = d / "opt"
        self.opt.mkdir()
        self.signers = d / "allowed_signers"
        self.signers.write_text(f"{OWNER_PRINCIPAL} " + pathlib.Path(f"{W.owner}.pub").read_text())
        self.trusted = os.getuid()

    def tag(self, tag: str, commit: str, seq: int):
        assert VT.record_tag(self.opt, tag, OID, commit, seq)

    def flags(self) -> list:
        return ["--tags-base", self.opt, "--trusted-uid", self.trusted, "--allowed-signers", self.signers]

    def ack(self, rel: pathlib.Path, sig: pathlib.Path = None, ident: str = None, **kw) -> tuple:
        ident = ident or hashlib.sha256((rel / "manifest").read_bytes()).hexdigest()
        return self.monitor("ack", rel, sig or release_sig(self.d, rel), "--ingest", "--id", ident, *self.flags(), **kw)

    def releases(self) -> dict:
        return json.loads(self.snapshot())["releases"]


def release_at(d: pathlib.Path, commit: str, seq: int, variant: bytes = b"") -> pathlib.Path:
    """A release signed at `commit` with `seq` (test_release's hand-signed
    one); `variant`: another manifest at the same commit and seq."""
    top = d / f"rel-{commit[:4]}-{seq}-{hashlib.sha256(variant).hexdigest()[:6]}"
    top.mkdir()
    for name in ("keys", "pkg"):
        (top / name).symlink_to(W.rel_dir / name)
    kw = {"launcher": test_release.LAUNCHER + variant} if variant else {}
    assert test_release.signed_release(top, commit, seq=str(seq), **kw)
    return top / "rel"


def release_sig(d: pathlib.Path, rel: pathlib.Path, key=None) -> pathlib.Path:
    msg = hashlib.sha256(b"kozane-release-v1\0" + (rel / "manifest").read_bytes() + (rel / "manifest.sig").read_bytes())
    r = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key or W.owner), "-n", "kozane-release-ack"],
                       input=hashlib.sha256(msg.digest()).digest(), capture_output=True, check=True)
    out = rel.parent / f"ack-{len(list(rel.parent.glob('ack-*')))}.sig"
    out.write_bytes(r.stdout)
    return out


def migrated(c: Case) -> str:
    """Release rel acked as before C9: an ack holding no release_seq and no
    tag (M10's, migrated), as the state held it then."""
    rc, out = c.monitor("ack", W.releases["rel"], ack_sig(c.d, "rel"))
    assert rc == 0, out
    state = json.loads(c.snapshot())
    for r in state["releases"].values():
        r.pop("release_seq", None)
    (c.state / "state.json").write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    return out


def backfilled(c: Case) -> str:
    migrated(c)
    rc, out = c.monitor("backfill-acks", "--reason", "M10's acks: release_seq 2")
    assert rc == 0, out
    return out


def case_ingest_release_acked_once(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    rc1, out1 = c.ack(rel)
    entry = next(iter(c.releases().values()), {})
    before = c.snapshot()
    rc2, out2 = c.ack(rel)
    return (rc1 == 0 and entry.get("tag") == "v0.4.0" and entry.get("release_seq") == 3 and entry.get("commit") == X_COMMIT
            and rc2 == 0 and "nothing changed" in out2 and c.snapshot() == before, out1 + out2)


def case_ingest_release_waits_for_its_tag(d):
    c = Ingest(d)
    rel = release_at(d, X_COMMIT, 3)
    rc1, out1 = c.ack(rel)
    waited = rc1 == 2 and "is not yet verified" in out1 and c.releases() == {}
    c.tag("v0.4.0", X_COMMIT, 3)
    rc2, out2 = c.ack(rel)
    return waited and rc2 == 0, out1 + out2


def case_ingest_release_wrong_seq(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 4))
    return rc == 3 and "(b)" in out and c.releases() == {}, out


def case_ingest_second_manifest_at_a_commit(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc1, out1 = c.ack(release_at(d, X_COMMIT, 3))
    rc2, out2 = c.ack(release_at(d, X_COMMIT, 3, b"another"))
    return rc1 == 0 and rc2 == 3 and "(c)" in out2 and len(c.releases()) == 1, out1 + out2


def case_ingest_older_tag_at_a_higher_seq(d):
    c = Ingest(d)
    c.tag("v0.5.0", Y_COMMIT, 3)
    c.tag("v0.4.0", X_COMMIT, 4)
    rc1, out1 = c.ack(release_at(d, Y_COMMIT, 3))
    rc2, out2 = c.ack(release_at(d, X_COMMIT, 4))
    return rc1 == 0 and rc2 == 3 and "(a)" in out2 and len(c.releases()) == 1, out1 + out2


def case_ingest_equal_seq_newer_tag(d):
    c = Ingest(d)
    c.tag("v0.4.0-rc.3", X_COMMIT, 3)
    c.tag("v0.4.0", Y_COMMIT, 3)
    rc1, out1 = c.ack(release_at(d, X_COMMIT, 3))
    rc2, out2 = c.ack(release_at(d, Y_COMMIT, 3))
    return rc1 == 0 and rc2 == 0 and len(c.releases()) == 2, out1 + out2


def case_ingest_equal_seq_tag_not_newer(d):
    c = Ingest(d)
    c.tag("v0.4.0-rc.3", X_COMMIT, 3)
    c.tag("v0.4.0", Y_COMMIT, 3)
    rc1, out1 = c.ack(release_at(d, Y_COMMIT, 3))
    rc2, out2 = c.ack(release_at(d, X_COMMIT, 3))
    return rc1 == 0 and rc2 == 3 and "(a)" in out2 and len(c.releases()) == 1, out1 + out2


def case_ingest_two_tags_on_one_commit(d):
    c = Ingest(d)
    c.tag("v0.4.0-rc.3", X_COMMIT, 2)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3))
    return rc == 0 and next(iter(c.releases().values()), {}).get("tag") == "v0.4.0", out


def case_ingest_after_backfilled_release_2(d):
    c = Ingest(d)
    backfilled(c)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3))
    return rc == 0 and len(c.releases()) == 2, out


def case_ingest_seq_below_the_backfilled(d):
    c = Ingest(d)
    backfilled(c)
    c.tag("v0.4.0", X_COMMIT, 1)
    rc, out = c.ack(release_at(d, X_COMMIT, 1))
    return rc == 3 and "(d)" in out and len(c.releases()) == 1, out


def case_ingest_waits_without_backfill(d):
    c = Ingest(d)
    migrated(c)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3))
    return rc == 2 and "backfill-acks" in out and len(c.releases()) == 1, out


def case_ingest_release_2_again_is_a_no_op(d):
    c = Ingest(d)
    rc1, out1 = c.monitor("ack", W.releases["rel"], ack_sig(d, "rel"))
    before = c.snapshot()
    rc2, out2 = c.ack(W.releases["rel"], ack_sig(d, "rel", name="again.sig"))
    return rc1 == 0 and rc2 == 0 and "acked already" in out2 and c.snapshot() == before, out1 + out2


def case_ingest_tags_record_not_roots(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    c.trusted = os.getuid() + 1
    rc, out = c.ack(release_at(d, X_COMMIT, 3))
    return rc == 2 and "waiting" in out and c.releases() == {}, out


def case_ingest_bad_ack_sig(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    rc, out = c.ack(rel, sig=release_sig(d, rel, key=W.stranger))
    return rc == 3 and "is not the owner ack key's" in out and c.releases() == {}, out


def case_ingest_ack_keygen_killed_waits(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    sig = release_sig(d, rel)
    fake = d / "fake-bin"
    fake.mkdir()
    (fake / "ssh-keygen").write_text("#!/bin/sh\nkill -9 $$\n")
    (fake / "ssh-keygen").chmod(0o755)
    rc, out = c.ack(rel, sig=sig, env={**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"})
    return rc == 2 and "ack: ssh-keygen ended by signal 9; waiting" in out and c.releases() == {}, out


def case_ingest_release_missing_a_file(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    sig = release_sig(d, rel)
    (rel / "boot.desc").unlink()
    rc, out = c.ack(rel, sig=sig)
    return rc == 3 and "boot.desc" in out and c.releases() == {}, out


def case_ingest_release_file_unreadable_waits(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    sig = release_sig(d, rel)
    (rel / "boot.desc").chmod(0)
    try:
        rc, out = c.ack(rel, sig=sig)
    finally:
        (rel / "boot.desc").chmod(0o644)
    return rc == 2 and "boot.desc" in out and "waiting" in out and c.releases() == {}, out


def case_ingest_release_id_off_its_manifest(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3), ident="ee" * 32)
    return rc == 3 and "the link stored this release as" in out and c.releases() == {}, out


def case_ingest_busy_waits(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    fd = os.open(c.state / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        rc, out = c.ack(rel)
    finally:
        os.close(fd)
    return rc == 2 and "holds the monitor state's lock" in out and c.releases() == {}, out


def case_backfill_twice_changes_nothing(d):
    c = Ingest(d)
    backfilled(c)
    before = c.snapshot()
    rc, out = c.monitor("backfill-acks", "--reason", "again")
    return (rc == 0 and "nothing changed" in out and c.snapshot() == before
            and [r.get("release_seq") for r in c.releases().values()] == [2], out)


def case_backfill_leaves_an_ack_holding_its_seq(d):
    c = Ingest(d)
    migrated(c)
    c.tag("v0.4.0", X_COMMIT, 3)
    rel = release_at(d, X_COMMIT, 3)
    rc0, out0 = c.monitor("ack", rel, release_sig(d, rel))
    rc, out = c.monitor("backfill-acks", "--reason", "M10's acks")
    seqs = sorted(r.get("release_seq") for r in c.releases().values())
    return rc0 == 0 and rc == 0 and seqs == [2, 3] and "1 ack(s)" in out, out0 + out


def case_backfill_named_in_the_cleared_log(d):
    c = Ingest(d)
    backfilled(c)
    rc, out = c.run()
    return "cleared backfill-acks at" in out and "M10's acks: release_seq 2" in out, out


def bundle_dir(c: Case, ledger: pathlib.Path, version: int, fleet: str = None, key=None, sig: bool = True,
               message: str = None) -> pathlib.Path:
    """The bundle as the link stores it: ledger/ and the owner's bundle.sig
    over the statement keyhost-ops signs (`message`: the sha256 of what
    log-message prints, its v<v>.message file)."""
    out = c.d / f"bundle-{len(list(c.d.glob('bundle-*')))}"
    shutil.copytree(ledger, out / "ledger")
    if message is None:
        rc, printed = test_policy.run(W.policy_bin, "log-message", "--ledger", ledger, "--keys-pub", W.keys_pub,
                                      "--version", version)
        assert rc == 0, printed
        message = hashlib.sha256(f"{printed.strip()}\n".encode()).hexdigest()
    statement = f"kozane-bundle v1 fleet={fleet or W.fleet_id} version={version} message={message}\n"
    if sig:
        r = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key or W.owner), "-n", "kozane-bundle"],
                           input=statement.encode(), capture_output=True, check=True)
        (out / "bundle.sig").write_bytes(r.stdout)
    return out


def ledger_ingest(c: Ingest, bundle: pathlib.Path, version, **kw) -> tuple:
    return c.monitor("ledger", "--ingest", bundle, "--id", version, *c.flags(), **kw)


def ledger_of(c: Case) -> str:
    return json.loads(c.snapshot())["fleets"]["f1"]["ledger"]


def bundle_refused(d, needle, ledger=None, version=2, **kw) -> tuple:
    c = Ingest(d)
    bundle = bundle_dir(c, ledger or W.ledger_v2, version, **kw)
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, version)
    return rc == 3 and needle in out and c.snapshot() == before and not list((c.state / "ledgers").rglob("*.bin")), out


def case_bundle_next_version_accepted(d):
    c = Ingest(d)
    rc, out = ledger_ingest(c, bundle_dir(c, W.ledger_v2, 2), 2)
    now = ledger_of(c)
    rc2, out2 = c.run()
    return (rc == 0 and now == str(c.state / "ledgers/f1/2") and (pathlib.Path(now) / "entries/0000000002.bin").is_file()
            and rc2 == 0, out + out2)


def case_bundle_equal_is_a_no_op(d):
    c = Ingest(d)
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle_dir(c, W.ledger, 1), 1)
    return rc == 0 and "nothing changed" in out and c.snapshot() == before, out


def case_bundle_without_sig(d):
    return bundle_refused(d, "holds no bundle.sig", sig=False)


def case_bundle_sig_by_another_key(d):
    return bundle_refused(d, "is not the owner's signature", key=W.stranger)


def case_bundle_sig_over_another_fleet(d):
    return bundle_refused(d, "is not the owner's signature", fleet=OTHER_FLEET)


def case_bundle_sig_over_another_message(d):
    return bundle_refused(d, "is not the owner's signature", message="00" * 32)


def case_bundle_skipped_version(d):
    c = Ingest(d)
    shutil.rmtree(c.ledger)
    shutil.copytree(W.ledger_v0, c.ledger)
    bundle = bundle_dir(c, W.ledger_v2, 2)
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, 2)
    return rc == 3 and "is not the next after the copy's head 0" in out and c.snapshot() == before, out


def case_bundle_forked_ledger(d):
    return bundle_refused(d, "a forked prefix", ledger=W.ledger_fork)


def case_bundle_changed_prefix(d):
    """The current copy holds v1's proof; the new ledger lacks it."""
    c = Ingest(d)
    test_policy.attach_proof(W.keys_pub, c.ledger, 1, d / "slot1.bin")
    bundle = bundle_dir(c, W.ledger_v2, 2)
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, 2)
    return rc == 3 and "a forked prefix" in out and c.snapshot() == before, out


def case_bundle_failing_verify_keeps_the_old_copy(d):
    c = Ingest(d)
    bundle = bundle_dir(c, W.ledger_v2, 2)
    entry = bundle / "ledger/entries/0000000002.bin"
    data = bytearray(entry.read_bytes())
    data[200] ^= 1
    entry.write_bytes(bytes(data))
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, 2)
    return (rc == 3 and "policy verify --ledger" in out and c.snapshot() == before
            and os.listdir(c.state / "ledgers/f1") == [], out)


def case_bundle_id_off_its_version(d):
    c = Ingest(d)
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle_dir(c, W.ledger_v2, 2), 3)
    return rc == 3 and "as version 3" in out and c.snapshot() == before, out


def case_bundle_kill_before_the_repoint(d):
    c = Ingest(d)
    bundle = bundle_dir(c, W.ledger_v2, 2)
    old = ledger_of(c)
    rc1, out1 = c.monitor("ledger", "--ingest", bundle, "--id", 2, "--test-hook", "ledger-kill", *c.flags())
    kept = rc1 == -9 and ledger_of(c) == old and (c.state / "ledgers/f1/2").is_dir()
    rc2, out2 = ledger_ingest(c, bundle, 2)
    return kept and rc2 == 0 and ledger_of(c) == str(c.state / "ledgers/f1/2"), f"{rc1} {out1}\n{rc2} {out2}"


def case_bundle_signers_unreadable_waits(d):
    c = Ingest(d)
    bundle = bundle_dir(c, W.ledger_v2, 2)
    c.signers.unlink()
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, 2)
    return rc == 2 and "waiting" in out and c.snapshot() == before, out


def case_bundle_keygen_killed_waits(d):
    c = Ingest(d)
    bundle = bundle_dir(c, W.ledger_v2, 2)
    fake = d / "fake-bin"
    fake.mkdir()
    (fake / "ssh-keygen").write_text("#!/bin/sh\nkill -9 $$\n")
    (fake / "ssh-keygen").chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"}
    before = c.snapshot()
    rc, out = ledger_ingest(c, bundle, 2, env=env)
    return rc == 2 and "ended by signal" in out and c.snapshot() == before, out


def v2_leaf() -> bytes:
    rc, message = test_policy.run(W.policy_bin, "log-message", "--ledger", W.ledger_v2, "--keys-pub", W.keys_pub,
                                  "--version", 2)
    assert rc == 0, message
    return bytes.fromhex(message.strip())


def case_bundle_leaf_seen_first_is_cleared_by_the_ingest(d):
    c = Ingest(d, bundles() + [(v2_leaf(), TL.SUBMITTER)])
    rc1, out1 = c.run()
    rc2, out2 = ledger_ingest(c, bundle_dir(c, W.ledger_v2, 2), 2)
    left = json.loads(c.snapshot())["findings"]
    rc3, out3 = c.run()
    return rc1 == 1 and "unaccounted" in out1 and rc2 == 0 and left == [] and rc3 == 0, out1 + out2 + out3


def case_custodian_ledger_clears_the_leaf_it_accounts(d):
    c = Case(d, bundles() + [(v2_leaf(), TL.SUBMITTER)])
    rc1, out1 = c.run()
    copy = d / "ledger-v2"
    shutil.copytree(W.ledger_v2, copy)
    rc2, out2 = c.monitor("ledger", "f1", copy, "--reason", "the v2 bundle")
    return rc1 == 1 and rc2 == 0 and json.loads(c.snapshot())["findings"] == [], out1 + out2


def attestation_ingest(c: Case, files: list, ident: str = None) -> tuple:
    return c.monitor("receive-attestation", *files, "--ingest", "--id", ident or manifest_of("rb"))


def case_ingest_attestation_counted(d):
    c = rebuild_case(d)
    rc, out = attestation_ingest(c, rebuild_files(c, attestation()))
    return rc == 0 and "counted" in out, out


def case_ingest_attestation_before_its_release_waits(d):
    c = Case(d, bundles())
    rc0, out0 = enrol_rebuilder(c, "a", RB_A, RB_A_SUB)
    before = c.snapshot()
    rc, out = attestation_ingest(c, rebuild_files(c, attestation()))
    return rc0 == 0 and rc == 2 and "is no acked release's" in out and c.snapshot() == before, out0 + out


def case_ingest_attestation_malformed(d):
    c = rebuild_case(d)
    before = c.snapshot()
    rc, out = attestation_ingest(c, rebuild_files(c, b"not an attestation\n"))
    return rc == 3 and c.snapshot() == before, out


def case_ingest_attestation_mismatch_recorded(d):
    c = rebuild_case(d)
    rc, out = attestation_ingest(c, rebuild_files(c, attestation(result="mismatch:pcrs")))
    return rc == 1 and "FINDING" in out and len(json.loads(c.snapshot())["attestations"]) == 1, out


def case_ingest_attestation_id_off_its_manifest(d):
    c = rebuild_case(d)
    before = c.snapshot()
    rc, out = attestation_ingest(c, rebuild_files(c, attestation()), ident="ee" * 32)
    return rc == 3 and "the link stored this attestation as" in out and c.snapshot() == before, out


def case_ingest_attestation_unenrolled_signer(d):
    c = rebuild_case(d)
    before = c.snapshot()
    rc, out = attestation_ingest(c, rebuild_files(c, attestation(), signer=TL.Key("stranger-rebuilder")))
    return rc == 3 and "verifies under no enrolled rebuilder's" in out and c.snapshot() == before, out


def killed_verb(d: pathlib.Path, verb: str) -> pathlib.Path:
    """The seams `release`, but `verb` ends by SIGKILL (as a timeout's
    kill would): a verifier that examined nothing."""
    p = d / f"release-killed-{verb}"
    p.write_text(f'#!/bin/sh\nif [ "$1" = "{verb}" ]; then kill -9 $$; fi\nexec {test_release.SEAMS_BIN} "$@"\n')
    p.chmod(0o755)
    return p


def case_ingest_release_verify_killed_waits(d):
    c = Ingest(d)
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3), release_bin=killed_verb(d, "verify"))
    return rc == 2 and "release-killed-verify verify" in out and c.releases() == {}, out


def case_ingest_release_verify_refusal_definite(d):
    c = Ingest(d, release_keys=W.rel_dir / "other")
    c.tag("v0.4.0", X_COMMIT, 3)
    rc, out = c.ack(release_at(d, X_COMMIT, 3))
    return rc == 3 and "release verify" in out and c.releases() == {}, out


def case_ingest_rebuild_proof_killed_waits(d):
    c = rebuild_case(d)
    before = c.snapshot()
    rc, out = c.monitor("receive-attestation", *rebuild_files(c, attestation()), "--ingest", "--id", manifest_of("rb"),
                        release_bin=killed_verb(d, "check-rebuild-proof"))
    return rc == 2 and "check-rebuild-proof" in out and c.snapshot() == before, out


def case_ingest_rebuild_proof_refusal_definite(d):
    c = rebuild_case(d)
    before = c.snapshot()
    rc, out = attestation_ingest(c, rebuild_files(c, attestation(), submitter=RB_B_SUB))
    return rc == 3 and "check-rebuild-proof" in out and c.snapshot() == before, out


# ---- A0 H2: the owner's signed status clears a restart's unverified-tail


def owner_signers(d: pathlib.Path) -> pathlib.Path:
    p = d / "owner_signers"
    p.write_text(f"{OWNER_PRINCIPAL} " + pathlib.Path(f"{W.owner}.pub").read_text())
    return p


def status_sig(d: pathlib.Path, data: bytes, key=None, namespace=hostspec.EVIDENCE_NAMESPACE) -> pathlib.Path:
    """status-sig/<t> as keyhost-ops puts it: status.json and the owner's
    status.json.sig."""
    top = d / f"status-sig-{len(list(d.glob('status-sig-*')))}"
    top.mkdir()
    (top / "status.json").write_bytes(data)
    r = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(key or W.owner), "-n", namespace], input=data,
                       capture_output=True, check=True)
    (top / "status.json.sig").write_bytes(r.stdout)
    return top


def tails_case(d) -> tuple:
    """ended_boot's state (gw1 with one standing unverified-tail), the
    status that run wrote as the monitor's outbox copy, and the owner's
    allowed_signers: (case, the cause's key, the outbox copy, signers)."""
    c, g, nxt, key, rc, out = ended_boot(d)
    mine = d / "outbox-status.json"
    shutil.copyfile(c.state / "status.json", mine)
    return c, key, mine, owner_signers(d)


def clear_tails(c: Case, top: pathlib.Path, mine: pathlib.Path, signers: pathlib.Path, ident=None, **kw) -> tuple:
    ident = ident or json.loads((top / "status.json").read_text())["time"]
    return c.monitor("clear-tails", "--ingest", top, "--monitor-status", mine, "--id", ident, "--allowed-signers",
                     signers, **kw)


def causes_of(c: Case) -> list:
    return [x["key"] for x in c.gateway("gw1")["causes"]]


def case_tails_cleared_by_the_owners_status(d):
    c, key, mine, signers = tails_case(d)
    listed = json.loads(mine.read_text())["gateways"]["gw1"].get("unverified_tail")
    rc, out = clear_tails(c, status_sig(d, mine.read_bytes()), mine, signers)
    cleared = [x for x in json.loads(c.snapshot())["cleared"] if x["id"] == key]
    rc2, out2 = c.run()
    return (listed == [key] and rc == 0 and key not in causes_of(c) and len(cleared) == 1
            and f"the owner's signed status of {NOW}" in cleared[0]["reason"] and rc2 == 0
            and "CAUSE unverified-tail" not in out2, out + out2)


def case_tails_second_ingest_no_op(d):
    c, key, mine, signers = tails_case(d)
    top = status_sig(d, mine.read_bytes())
    rc, out = clear_tails(c, top, mine, signers)
    before = c.snapshot()
    rc2, out2 = clear_tails(c, top, mine, signers)
    return rc == 0 and rc2 == 0 and "nothing changed" in out2 and c.snapshot() == before, out + out2


def case_tails_not_listed_stand(d):
    """The status signed before the restart lists no tail: the cause the
    restart raised later stands."""
    c, g, dev = tail_case(d)
    mine = d / "outbox-status.json"
    shutil.copyfile(c.state / "status.json", mine)
    nxt = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles()), tail=0)
    g.receive(nxt)
    c.run()
    key = tail_key(2, AV.RESET_AT_PROVISION + 2)
    before = c.snapshot()
    rc, out = clear_tails(c, status_sig(d, mine.read_bytes()), mine, owner_signers(d))
    return ("unverified_tail" not in json.loads(mine.read_text())["gateways"]["gw1"] and rc == 0
            and causes_of(c) == [key] and c.snapshot() == before, out)


def case_tails_raised_after_the_status_stand(d):
    c, key, mine, signers = tails_case(d)
    state = json.loads(c.snapshot())
    for x in state["gateways"]["gw1"]["causes"]:
        x["time"] = NOW + 1
    (c.state / "state.json").write_text(json.dumps(state))
    before = c.snapshot()
    rc, out = clear_tails(c, status_sig(d, mine.read_bytes()), mine, signers)
    return rc == 0 and causes_of(c) == [key] and c.snapshot() == before, out


def tails_refused(d, code: int, needle: str, sign=None, mine_bytes=None, ident=None, signers=None, **kw) -> tuple:
    c, key, mine, owner = tails_case(d)
    top = status_sig(d, mine.read_bytes(), **(sign or {}))
    if callable(mine_bytes):
        mine.write_bytes(mine_bytes(mine.read_bytes()))
    before = c.snapshot()
    rc, out = clear_tails(c, top, mine if mine_bytes is not False else d / "no-such-status.json",
                          signers or owner, ident=ident, **kw)
    return rc == code and needle in out and causes_of(c) == [key] and c.snapshot() == before, out


def case_tails_stranger_signature(d):
    return tails_refused(d, 3, "is not the owner's signature", sign={"key": W.stranger})


def case_tails_other_namespace(d):
    return tails_refused(d, 3, "is not the owner's signature", sign={"namespace": "kozane-bundle"})


def case_tails_not_the_monitors_status(d):
    return tails_refused(d, 3, "is not the status this monitor signed", mine_bytes=lambda b: b.replace(b"{", b"{ ", 1))


def case_tails_no_status_in_the_outbox(d):
    return tails_refused(d, 3, "signed no status at", mine_bytes=False)


def case_tails_id_off_the_time(d):
    return tails_refused(d, 3, "its time is", ident=str(NOW + 1))


def case_tails_signers_unreadable(d):
    return tails_refused(d, 2, "waiting", signers=d / "no-such-signers")


def case_tails_keygen_killed(d):
    fake = d / "fake-bin"
    fake.mkdir()
    (fake / "ssh-keygen").write_text("#!/bin/sh\nkill -9 $$\n")
    (fake / "ssh-keygen").chmod(0o755)
    env = {**os.environ, "PATH": f"{fake}:{os.environ['PATH']}"}
    c, key, mine, signers = tails_case(d)
    top = status_sig(d, mine.read_bytes())
    before = c.snapshot()
    rc, out = clear_tails(c, top, mine, signers, env=env)
    return rc == 2 and "ended by signal" in out and c.snapshot() == before, out


def case_tails_without_ingest(d):
    c, key, mine, signers = tails_case(d)
    top = status_sig(d, mine.read_bytes())
    rc, out = c.monitor("clear-tails", top, "--monitor-status", mine, "--allowed-signers", signers)
    return rc == 2 and "clear-tails goes with --ingest" in out and causes_of(c) == [key], out


INGEST_CASES = [
    ("ingest: release verify ended by a signal waits (2)", case_ingest_release_verify_killed_waits),
    ("ingest deny: release verify's own refusal is definite (3)", case_ingest_release_verify_refusal_definite),
    ("ingest: check-rebuild-proof ended by a signal waits (2)", case_ingest_rebuild_proof_killed_waits),
    ("ingest deny: check-rebuild-proof's own refusal is definite (3)", case_ingest_rebuild_proof_refusal_definite),
    ("ingest: a release at a verified commit with its seq is acked once; a second arrival is a no-op",
     case_ingest_release_acked_once),
    ("ingest: a release before its tag is verified waits (2), then is acked", case_ingest_release_waits_for_its_tag),
    ("ingest deny (b): a release_seq other than its tag's is refused (3)", case_ingest_release_wrong_seq),
    ("ingest deny (c): a second manifest at one commit is refused (3)", case_ingest_second_manifest_at_a_commit),
    ("ingest deny (a): an older tag at a higher seq is refused (3)", case_ingest_older_tag_at_a_higher_seq),
    ("ingest allow (d): an equal seq from a newer tag at another commit (rc.3, then the release)",
     case_ingest_equal_seq_newer_tag),
    ("ingest deny (a): an equal seq from a tag not newer, at another commit, is refused (3)",
     case_ingest_equal_seq_tag_not_newer),
    ("ingest: two tags on one commit use the newer one's release_seq", case_ingest_two_tags_on_one_commit),
    ("ingest allow: seq 3 after the backfilled release 2 ack; the migrated ack does not block (a)",
     case_ingest_after_backfilled_release_2),
    ("ingest deny (d): seq 1 below the backfilled release 2 is refused (3)", case_ingest_seq_below_the_backfilled),
    ("ingest: an ack without release_seq and no backfill waits (2)", case_ingest_waits_without_backfill),
    ("ingest: release 2 arriving again is a no-op before (a)", case_ingest_release_2_again_is_a_no_op),
    ("ingest: a verified-tags record not root's waits (2)", case_ingest_tags_record_not_roots),
    ("ingest deny: a bad ack.sig is refused (3)", case_ingest_bad_ack_sig),
    ("ingest: ssh-keygen ended by a signal during the ack check waits (2)", case_ingest_ack_keygen_killed_waits),
    ("ingest deny: a release missing a file is refused (3)", case_ingest_release_missing_a_file),
    ("ingest: a release file the monitor cannot read waits (2)", case_ingest_release_file_unreadable_waits),
    ("ingest deny: a release stored under another ID than its manifest's sha256 (3)",
     case_ingest_release_id_off_its_manifest),
    ("ingest: busy (the lock held) waits (2)", case_ingest_busy_waits),
    ("backfill-acks: a second run changes nothing", case_backfill_twice_changes_nothing),
    ("backfill-acks: an ack already holding its release_seq is untouched", case_backfill_leaves_an_ack_holding_its_seq),
    ("backfill-acks: the cleared log names the backfill", case_backfill_named_in_the_cleared_log),
    ("bundle ingest allow: v+1 with the owner's bundle.sig re-points the ledger", case_bundle_next_version_accepted),
    ("bundle ingest: the current version again is a no-op", case_bundle_equal_is_a_no_op),
    ("bundle ingest deny: no bundle.sig (3)", case_bundle_without_sig),
    ("bundle ingest deny: bundle.sig by another key (3)", case_bundle_sig_by_another_key),
    ("bundle ingest deny: bundle.sig over another fleet (3)", case_bundle_sig_over_another_fleet),
    ("bundle ingest deny: bundle.sig over another message (3)", case_bundle_sig_over_another_message),
    ("bundle ingest deny: a skipped version (3)", case_bundle_skipped_version),
    ("bundle ingest deny: a forked ledger under a valid sig (3)", case_bundle_forked_ledger),
    ("bundle ingest deny: a changed prefix under a valid sig (3)", case_bundle_changed_prefix),
    ("bundle ingest: a ledger failing verify is refused, the old copy kept", case_bundle_failing_verify_keeps_the_old_copy),
    ("bundle ingest deny: a bundle stored under another version (3)", case_bundle_id_off_its_version),
    ("bundle ingest: a kill between extract and re-point leaves the old copy in use; the next run re-points",
     case_bundle_kill_before_the_repoint),
    ("bundle ingest: allowed_signers unreadable waits (2)", case_bundle_signers_unreadable_waits),
    ("bundle ingest: ssh-keygen ended by a signal waits (2)", case_bundle_keygen_killed_waits),
    ("bundle ingest: a bundle leaf seen first by run is cleared by the ingest",
     case_bundle_leaf_seen_first_is_cleared_by_the_ingest),
    ("ledger (custodian): a leaf the new copy accounts is cleared", case_custodian_ledger_clears_the_leaf_it_accounts),
    ("ingest: an attestation of an acked release is counted (0)", case_ingest_attestation_counted),
    ("ingest: an attestation before its release is acked waits (2)", case_ingest_attestation_before_its_release_waits),
    ("ingest deny: a malformed attestation (3)", case_ingest_attestation_malformed),
    ("ingest: a recorded mismatch exits 1 (ingested)", case_ingest_attestation_mismatch_recorded),
    ("ingest deny: an attestation stored under another ID (3)", case_ingest_attestation_id_off_its_manifest),
    ("ingest deny: an attestation by no enrolled rebuilder (3)", case_ingest_attestation_unenrolled_signer),
    ("clear-tails allow: the owner's signed status clears the unverified-tail it lists (H2)",
     case_tails_cleared_by_the_owners_status),
    ("clear-tails allow: a second ingest of the same status changes nothing", case_tails_second_ingest_no_op),
    ("clear-tails deny: a status signed before the restart lists no tail; the later cause stands",
     case_tails_not_listed_stand),
    ("clear-tails deny: a listed cause raised after the status's time stands", case_tails_raised_after_the_status_stand),
    ("clear-tails deny: a status signed by another key (3)", case_tails_stranger_signature),
    ("clear-tails deny: a status signed under another namespace (3)", case_tails_other_namespace),
    ("clear-tails deny: a status not byte-equal to the monitor's own (3)", case_tails_not_the_monitors_status),
    ("clear-tails deny: no status of that time in the monitor's outbox (3)", case_tails_no_status_in_the_outbox),
    ("clear-tails deny: an ID other than the status's time (3)", case_tails_id_off_the_time),
    ("clear-tails wait: allowed_signers unreadable (2)", case_tails_signers_unreadable),
    ("clear-tails wait: ssh-keygen ended by a signal (2)", case_tails_keygen_killed),
    ("clear-tails deny: without --ingest", case_tails_without_ingest),
]


CASES = [
    # First: a cause added to a run with no gateway fails every such case, this one by name (T207).
    ("a whole zero-item result: no cause (T121)", case_spool_child_zero_items),
    ("bundles accounted, the checkpoint advanced", case_bundles_accounted),
    ("a head equal to the checkpoint leaves it unchanged", case_head_unchanged),
    ("a grown log is consistent with the checkpoint", case_growth_consistent),
    ("cosignatures exactly 24 h old count", case_cosignatures_exactly_a_day_old),
    ("an owner-recorded checkpoint is the starting point", case_recorded_checkpoint),
    ("a release logged, monitored, then acked: its findings in both logs go", case_release_logged_monitored_then_acked),
    ("a release acked before it is logged is accounted", case_release_acked_before_it_is_logged),
    ("clear with a reason removes the finding, the cleared log reports it", case_clear_with_reason),
    ("one log unreachable, the other still advances", case_per_log_advance),
    ("a new gateway from its record, then its first capture at reset 1", case_gateway_first_capture),
    ("an old-size honest root is consistent", case_gateway_old_size_root),
    ("a size above the head, cosigned before receipt: exit 2, then 0", case_gateway_above_the_head_then_within),
    ("a rotation, then a new-key capture at reset + 1", case_gateway_rotation),
    ("a reprovision leaves only the discontinuity, cleared to 0", case_gateway_reprovision),
    ("a reprovision after a FAILED capture leaves both findings", case_gateway_reprovision_after_a_failed_capture),
    ("one log unreachable, the gateway naming the other advances", case_gateway_per_log_advance),
    ("enrol leaves the logs, acks and other gateways unchanged", case_enrol_leaves_the_rest),
    ("an unaccounted entry is a finding", case_unaccounted),
    ("an entry under a retired, watched key is a finding", case_retired_key_watched),
    ("an un-acked logged release is a finding", case_unacked_release),
    ("another root at the checkpoint's size is a split view", case_split_view_at_the_checkpoint),
    ("a finding is reported again until cleared", case_finding_reported_until_cleared),
    ("an ack for another checksum leaves the finding", case_ack_of_another_release_leaves_the_finding),
    ("a downgrade in the M9 shape is a finding", case_gateway_downgrade),
    ("a downgrade inside a FAILED capture's verified part is a finding", case_gateway_downgrade_inside_a_failed_capture),
    ("a forked root at the head's size is a split view", case_gateway_fork_at_the_head),
    ("a forked root at an old size is a split view", case_gateway_fork_at_an_old_size),
    ("a size above a head cosigned after receipt is a split view", case_gateway_fork_above_the_head),
    ("an M10 acceptance missing root record 7 is not examinable", case_gateway_missing_root_record_7),
    ("a FAILED capture with no verified finding is not examinable", case_gateway_failed_capture),
    ("a continuity gap is not examinable", case_gateway_gap),
    ("an old-key capture after a rotation is not examinable", case_gateway_old_key_after_rotation),
    ("a rotation whose first boot is reset + 2 is not examinable", case_gateway_rotation_reset_jump),
    ("a same-boot resume across a key change is not examinable", case_gateway_resume_across_rotation),
    ("a stored anchor not under the old key is not examinable", case_gateway_anchor_not_under_the_old_key),
    ("a stored anchor under a changed audit.pub: audit key changed", case_gateway_audit_key_changed),
    ("reprovision refuses a record with one signature", case_reprovision_one_signature),
    ("reprovision refuses the anchor's srk", case_reprovision_same_srk),
    ("reprovision refuses reset_at_provision 1", case_reprovision_reset_one),
    ("reprovision refuses a record for another node", case_reprovision_another_node),
    ("reprovision refuses another fleet's record signed by its keys", case_reprovision_another_fleet),
    ("reprovision refuses a record signed by another fleet's keys", case_reprovision_unpinned_signer),
    ("enrol refuses a new gateway already enrolled", case_enrol_new_for_an_enrolled_gateway),
    ("rotate refuses with a signed checkpoint past the anchor", case_rotate_with_the_anchor_not_current),
    ("rotate refuses a gateway with no anchor line", case_rotate_with_no_anchor),
    ("reprovision refuses with a capture not examined", case_reprovision_with_an_unexamined_capture),
    ("missing state is not examinable", case_missing_state),
    ("an unreadable findings list is not examinable", case_unreadable_findings),
    ("cosignatures 24 h + 1 s old do not count", case_cosignatures_a_day_and_a_second_old),
    ("cosignatures 5 min + 1 s in the future do not count", case_cosignatures_from_the_future),
    ("a quorum short is not examinable", case_quorum_short),
    ("a tampered consistency proof is not examinable", case_tampered_consistency),
    ("an empty response is not examinable", case_empty_response),
    ("a truncated response is not examinable", case_truncated_response),
    ("leaves that do not give the head's root are not examinable", case_leaves_disagree_with_the_head),
    ("a ledger with a forged approval accounts nothing", case_ledger_forged_approval),
    ("a ledger under other bundle keys than the state's accounts nothing", case_ledger_under_other_bundle_keys),
    ("ack refuses a release under another release key", case_ack_wrong_release_key),
    ("ack refuses without an ack.sig", case_ack_without_signature),
    ("ack refuses an ack.sig over another release's checksum", case_ack_signature_over_another_release),
    ("ack refuses an ack.sig by a key other than the owner ack key", case_ack_signed_by_another_key),
    ("ack refuses the owner key's signature under another namespace", case_ack_another_namespace),
    ("ack refuses without ssh-keygen", case_ack_without_ssh_keygen),
    ("clear refuses an unknown finding", case_clear_unknown),
    ("clear refuses without a reason", case_clear_without_reason),
    ("clear refuses an empty reason", case_clear_empty_reason),
    ("a SEAMS=0 override is refused", case_seams_flags_need_seams_binaries),
    ("a seams binary at a default path is refused", case_seams_binary_at_the_default_path),
    ("a boot going on after a held acceptance resumes the chain anchor", case_gateway_overlapping_capture_after_a_hold),
    ("the chain anchor moves past a held acceptance, which stays pending", case_gateway_overlapping_capture_still_held),
    ("a spool that does not resume at the chain anchor changes nothing", case_gateway_capture_not_resuming_is_refused),
    ("drop-spool with a reason, then the next boot resumes", case_drop_spool_then_the_next_resumes),
    ("drop-spool refuses an empty reason", case_drop_spool_without_a_reason),
    ("drop-spool refuses a --to past the spool's end", case_drop_spool_past_the_end),
    ("drop-spool refuses a --to inside a line", case_drop_spool_inside_a_line),
    ("drop-spool refuses a --to one line start below the read position", case_drop_spool_below_the_read_position),
    ("drop-spool refuses a --to in a generation the spool does not hold", case_drop_spool_an_absent_generation),
    ("drop-spool takes a --to of exactly the read position, the gap standing", case_drop_spool_at_the_read_position),
    ("run refuses a spool file one byte shorter than its piece, the spool kept",
     case_spool_file_shorter_than_its_piece),
    ("a size above the head, then a new capture once it is within: exit 0", case_gateway_above_the_head_then_a_new_capture),
    ("a pending acceptance is judged again into a split view", case_gateway_pending_judged_into_a_split_view),
    ("an acceptance after the last checkpoint, signed in the next capture", case_gateway_tail_acceptance_signed_next),
    ("the cut without a signed continuation starts at the next boot, a standing cause",
     case_cut_without_a_signed_continuation),
    ("a signed continuation is in the cut, and the next boot still leaves its cause (D2)",
     case_cut_with_a_signed_continuation),
    ("a tail after a signed continuation, in one cut with the next boot: the cause counts its lines",
     case_cut_with_a_signed_continuation_and_a_tail),
    ("the first boot after provisioning leaves no unverified-tail cause", case_first_boot_leaves_no_tail_cause),
    ("clear removes a standing cause by its exact key", case_clear_a_standing_cause_by_its_exact_key),
    ("clear of a partial key leaves the standing cause", case_clear_a_partial_key_leaves_the_cause),
    ("clear of another key leaves the standing cause", case_clear_another_key_leaves_the_cause),
    ("clear of another gateway's key leaves the standing cause", case_clear_another_gateways_key_leaves_the_cause),
    ("enrol --from-anchor a node already running, aligned at its exact anchor line", case_enrol_from_anchor),
    ("the anchor line absent from the spool is a cause", case_enrol_from_anchor_the_line_absent),
    ("enrol --from-anchor refuses a gateway already enrolled", case_enrol_from_anchor_already_enrolled),
    ("enrol --from-anchor refuses a malformed line", case_enrol_from_anchor_malformed),
    ("enrol --from-anchor refuses a line under another key", case_enrol_from_anchor_under_another_key),
    ("enrol --from-anchor refuses an anchor of another TPM than the record's", case_enrol_from_anchor_another_tpm),
    ("enrol --from-provisioning refuses an unsigned record", case_enrol_unsigned_record),
    ("enrol --from-provisioning refuses a record naming another fleet", case_enrol_record_of_a_forged_fleet),
    ("an internal error exits 2, not 1", case_internal_error_exits_2),
    ("a tool past its timeout is not examinable", case_tool_timeout_is_unexaminable),
    ("a tool within its timeout returns its output", case_tool_within_its_timeout),
    ("a log served over HTTP is examined", case_log_over_http),
    ("an HTTP body cut short is not examinable, and not asked again", case_log_body_cut_short_over_http),
    ("a log that drops connections is asked again (C9)", case_log_dropped_connections_asked_again),
    ("a log dropping every connection is asked FETCH_TRIES times, then a cause",
     case_log_dropping_every_connection_is_a_cause),
    ("a recovered retry logs exactly one retried line (C1)", case_recovered_retry_logs_one_line),
    ("a first-try success logs no retried line (C1)", case_first_try_success_logs_no_retried_line),
    ("a file:// log is not asked again", case_file_log_not_asked_again),
    ("a log answering past ACCOUNT_DEADLINE stops the log side, not the spool", case_log_side_past_its_deadline),
    ("an entry under a retired release submitter key is a finding", case_retired_release_key_watched),
    ("an unwatched entry beside a retired release key is not", case_unwatched_key_beside_a_retired_release_key),
    ("ack acks the bytes release verify checked", case_ack_acks_the_bytes_it_verified),
    ("cosignatures exactly 5 min in the future count", case_cosignatures_exactly_5_min_ahead),
    ("the shipped builds at the default paths pass the build check", case_shipped_binaries_at_the_default_paths),
    ("the shipped builds refuse a spool seam", case_shipped_build_refuses_a_spool_seam),
    ("init keeps the roster's pin in state (D6)", case_init_keeps_the_pin),
    ("init refuses a policy build with another pin (D6)", case_init_refuses_another_pin),
    ("init refuses without --roster-sha256 (D6)", case_init_needs_the_pin),
    ("init refuses a malformed --roster-sha256 (D6)", case_init_refuses_a_malformed_pin),
    ("run refuses a policy build whose pin is not the state's (D6)", case_run_refuses_a_pin_mismatch),
    ("run refuses a policy build that prints no pin (D6)", case_run_refuses_a_build_without_a_pin),
    ("the shipped build with another pin is refused before accounting (D6)", case_shipped_build_with_another_pin),
    ("a continuation across a rotation verifies", case_spool_continuation_across_rotation),
    ("a line cut at a rotation reads as a cause", case_spool_cut_line_across_rotation),
    ("a generation without its header line is refused", case_spool_generation_without_its_header),
    ("an equal overlap is accepted", case_spool_equal_overlap),
    ("a conflicting overlap starts a candidate", case_spool_conflicting_overlap),
    ("the next generation is accepted", case_spool_next_generation),
    ("a lower generation starts a candidate", case_spool_lower_generation),
    ("the same nonce continues the stream", case_spool_same_nonce_continues),
    ("a changed nonce within a generation starts a candidate", case_spool_nonce_changed_within_a_generation),
    ("run keeps the genuine stream sent first", case_run_keeps_the_genuine_stream_genuine_first),
    ("run keeps the genuine stream sent second (T52)", case_run_keeps_the_genuine_stream_forged_first),
    ("neither stream verifies: the conflict stays a cause", case_conflict_neither_verifies),
    ("both streams verify: equivocation", case_conflict_both_verify),
    ("further copies are counted, not kept", case_further_copies_are_counted),
    ("one conflicting copy past the cap: conflict-flood, refused", case_conflict_flood),
    ("clear removes an unverified conflict stream", case_clear_an_unverified_stream),
    ("clear refuses a verified conflict stream", case_clear_a_verified_stream_is_refused),
    ("a hung spool child: spool-timeout, the log side reported, the spool as before", case_spool_hung_past_its_deadline),
    ("a spool child within its deadline consumes the spool", case_spool_within_its_deadline),
    ("a crashed spool child: other", case_spool_child_crashes),
    ("an empty spool result: other (T109)", case_spool_child_empty_result),
    ("a truncated spool result: other", case_spool_child_truncated_result),
    ("the spool child's process group is killed whole (T107)", case_spool_child_group_killed),
    ("a segment exactly at the spool quota is accepted", case_spool_quota_exactly),
    ("a segment one byte over the spool quota: spool-quota", case_spool_quota_one_byte_over),
    ("receive refuses a symlink", case_receive_a_symlink),
    ("receive refuses a hard-linked file", case_receive_a_hard_link),
    ("receive refuses a file another uid owns", case_receive_another_owner),
    ("receive refuses another gateway's segment", case_receive_another_gateways_segment),
    ("waiting is absent at WAIT - 1 s", case_waiting_a_second_before),
    ("waiting is raised at WAIT + 1 s", case_waiting_a_second_after),
    ("lagging is absent at its threshold", case_lagging_at_its_threshold),
    ("lagging is raised one line under it", case_lagging_a_line_under),
    ("lagging while warming up is absent at the prorated threshold", case_lagging_warm_up_at_its_threshold),
    ("lagging while warming up is raised one line under it", case_lagging_warm_up_a_line_under),
    ("reanchor recovers a gap with a discontinuity finding", case_reanchor_recovers_a_gap),
    ("reanchor refuses a forged line before the first checkpoint", case_reanchor_forged_line_before_the_checkpoint),
    ("reanchor refuses a checkpoint under another key", case_reanchor_checkpoint_under_another_key),
    ("reanchor refuses one flipped byte", case_reanchor_one_flipped_byte),
    ("reanchor refuses another srk", case_reanchor_another_srk),
    ("reanchor refuses a reset not above the anchor's", case_reanchor_reset_not_above),
    ("reanchor refuses a --to that is not a seq-0 boot", case_reanchor_not_a_seq_0_boot),
    ("reanchor refuses without a reason", case_reanchor_without_a_reason),
    ("reanchor refuses a boot with no signed checkpoint", case_reanchor_no_signed_checkpoint),
    ("reanchor refuses a gateway not enrolled", case_reanchor_an_unenrolled_gateway),
    ("reanchor refuses a gateway with no anchor line", case_reanchor_with_no_anchor),
    ("reanchor refuses a --to one line start below the read position", case_reanchor_below_the_read_position),
    ("reanchor refuses a --to in a generation the spool does not hold", case_reanchor_an_absent_generation),
    ("reanchor takes a --to a line start past the read position", case_reanchor_past_the_read_position),
    ("reanchor refuses a gap before the first anchor, naming re-provisioning (FB11-3)",
     case_reanchor_a_gap_before_the_first_anchor),
    ("reanchor's boot updates the status (F55)", case_reanchor_feeds_status),
    ("reanchor's boot raises its BelowFloor (F55)", case_reanchor_below_floor_is_raised),
    ("rotate with only unsigned lines past the anchor", case_rotate_with_only_unsigned_lines),
    ("reprovision discards the spool", case_reprovision_discards_the_spool),
    ("floor: 2 then 3 is clean", case_floor_two_then_three),
    ("floor: 3 then 2 in one capture is a downgrade", case_floor_three_then_two_in_one_capture),
    ("floor: 3 then 2 across runs is a downgrade", case_floor_three_then_two_across_runs),
    ("one gateway's floor leaves another's", case_floor_of_one_gateway_leaves_another),
    ("status ignores unverified bytes", case_status_ignores_unverified_bytes),
    ("status shows a release without a counted match as no", case_status_release_without_a_match),
    ("BelowFloor is a finding", case_below_floor_is_a_finding),
    ("another unavailable reason is a cause", case_other_unavailable_reason_is_a_cause),
    ("an M10-shaped state refuses run", case_m10_state_refuses_run),
    ("migrate preserves or seeds every member", case_migrate_preserves_and_seeds_every_member),
    ("a migrated gateway aligns at its anchor line", case_migrated_gateway_aligns_at_its_anchor),
    ("migrate refuses an ack without its directory", case_migrate_an_ack_without_its_directory),
    ("migrate refuses a directory of no ack", case_migrate_a_directory_of_no_ack),
    ("a second migrate changes nothing", case_migrate_twice_is_a_no_op),
    ("migrate refuses held M10 captures", case_migrate_refuses_held_captures),
    ("migrate refuses a gateway not in M10's shape", case_migrate_a_gateway_not_in_m10s_shape),
    ("migrate after drop-capture", case_migrate_after_drop_capture),
    ("drop-capture refuses an empty reason", case_drop_capture_without_a_reason),
    ("an acceptance after the last checkpoint of a boot that ended stays until cleared",
     case_migrated_acceptance_of_an_ended_boot),
    ("a rebuild match is counted: the release's match state is yes", case_rebuild_match_counted),
    ("a rebuild attestation under no enrolled signing key is refused", case_rebuild_unenrolled_signing_key),
    ("a rebuild attestation naming no acked release's manifest is refused", case_rebuild_manifest_of_no_acked_release),
    ("a rebuild attestation naming another commit than the manifest's is refused", case_rebuild_commit_not_the_manifests),
    ("a rebuild proof under another rebuilder's submitter key is refused", case_rebuild_proof_under_another_rebuilders_key),
    ("a rebuild attestation without its domain line first is refused", case_rebuild_domain_line_not_first),
    ("a rebuild attestation with ct=fail is a ct-fail finding, not counted", case_rebuild_ct_fail),
    ("a rebuild attestation without a ct line is refused", case_rebuild_ct_missing),
    ("a rebuild attestation with an unknown ct is refused", case_rebuild_ct_unknown),
    ("a rebuild proof for another leaf is refused", case_rebuild_proof_for_another_leaf),
    ("a rebuild proof release check-rebuild-proof alone refuses is refused (T53)",
     case_rebuild_check_rebuild_proof_refusing_alone),
    ("a rebuild proof sigsum-verify alone refuses is refused (T53)", case_rebuild_sigsum_verify_refusing_alone),
    ("sigsum-verify's usage error is no verdict", case_rebuild_sigsum_verify_usage_error),
    ("sigsum-verify's exit 1 without a proof failure is no verdict", case_rebuild_sigsum_verify_exit_1_of_no_proof),
    ("a rebuild mismatch is a finding at once, the match state stays no", case_rebuild_mismatch_is_a_finding),
    ("status S10-5: a standing mismatch beside another's match exports match=mismatch until cleared",
     case_status_mismatch_beside_a_match),
    ("unrebuilt is absent a second before REBUILD_GRACE", case_unrebuilt_absent_a_second_before_the_grace),
    ("unrebuilt is raised a second after REBUILD_GRACE", case_unrebuilt_raised_a_second_after_the_grace),
    ("unrebuilt runs from a migrated ack's migrate time (T48)", case_unrebuilt_migrated_ack),
    ("a rebuild attestation before its leaf", case_rebuild_attestation_before_its_leaf),
    ("a rebuild leaf before its attestation", case_rebuild_leaf_before_its_attestation),
    ("enrol-rebuilder refuses a fingerprint other than the compared one", case_enrol_rebuilder_another_fingerprint),
    ("a custodian command during a run is refused, naming the run; the state is as it was",
     case_lock_custodian_during_a_run),
    ("the same custodian command once the run has ended", case_lock_custodian_after_the_run),
    ("run under a custodian's lock: busy, nothing read; then it runs", case_lock_run_meets_a_custodian),
    ("every state-writing command refuses while another holds the lock; status still reads",
     case_lock_every_writer_refuses),
    ("a lock that cannot be opened is a refusal", case_lock_that_cannot_be_opened),
    ("a conflict-flood segment offered again is counted once", case_conflict_flood_counts_a_segment_once),
    ("a segment refused at the quota, offered again, is counted once", case_spool_quota_counts_a_segment_once),
    ("receive refuses an offset past the bytes held", case_receive_a_hole_in_the_generation),
    ("drop-segment quarantines the named inbox entry, records it, and the next segment flows", case_drop_segment),
    ("drop-segment refuses without a reason", case_drop_segment_without_a_reason),
    ("drop-segment of another name moves nothing", case_drop_segment_another_name),
    ("drop-segment refuses a symlinked entry", case_drop_segment_a_symlink),
    ("drop-segment refuses once the quarantine holds 8", case_drop_segment_quarantine_full),
    ("drop-segment with 7 in the quarantine", case_drop_segment_quarantine_one_under),
    ("clear of the first stream leaves a regressed candidate readable, and reanchor recovers",
     case_clear_the_first_stream_of_a_regressed_conflict),
    ("clear in an ordinary conflict keeps the read position", case_clear_in_an_ordinary_conflict_keeps_the_read_position),
    ("run removes the spool files its state does not name", case_run_sweeps_unreferenced_spool_files),
    ("an acceptance below the floor shows group=downgrade", case_downgrade_shows_in_status),
    ("one gateway's broken spool entry is its own cause; the other gateway is verified",
     case_one_gateways_broken_spool_entry_leaves_the_other_verified),
    ("one gateway's piece without its file stops the whole state, every command refused (T303)",
     case_one_gateways_piece_without_its_file_stops_the_state),
    ("one gateway's hung verification spends its share; the other gateway is verified",
     case_one_gateways_hung_verification_leaves_the_other_verified),
    ("enrol-rebuilder refuses the release signing key", case_enrol_rebuilder_the_release_signing_key),
    ("enrol-rebuilder refuses a watched submitter key as its submitter key", case_enrol_rebuilder_a_watched_submitter_key),
    ("enrol-rebuilder refuses a watched submitter key as its signing key",
     case_enrol_rebuilder_a_fleets_submitter_as_signing_key),
    ("audit-verify runs isolated from PYTHONPATH", case_audit_verify_runs_isolated),
    ("the generation header the monitor expects is the launcher's fixture", case_generation_header_is_the_launchers),
    ("a recorded run replays to the recorded state and status, the log gone (T56)", case_record_and_replay),
    ("replay refuses a tree head with one byte changed", case_replay_a_changed_tree_head),
    ("replay refuses a leaf page with one byte changed", case_replay_a_changed_leaf),
    ("replay refuses a consistency proof with one byte changed", case_replay_a_changed_consistency_proof),
    ("replay refuses a spooled byte changed", case_replay_a_changed_spool_byte),
    ("replay refuses a record whose state after the run is another", case_replay_another_recorded_state),
    ("replay refuses a record whose status after the run is another", case_replay_another_recorded_status),
    ("replay refuses a record whose exit code is another", case_replay_another_recorded_exit),
    ("replay refuses a record whose printed findings are others", case_replay_another_recorded_finding),
    ("replay refuses a directory that exists", case_replay_into_an_existing_directory),
    ("replay refuses a record made under another trust policy", case_replay_under_another_trust_policy),
    ("run --record refuses a directory that exists", case_record_into_an_existing_directory),
    ("a record at RECORD_MAX is whole, one byte past it incomplete, and replay refuses that", case_record_bound),
    ("a record that cannot be written is a cause, and the run does its work", case_record_that_cannot_be_written),
    ("ledger reads the fleet's copy from its new path", case_ledger_repointed),
    ("ledger refuses a copy that does not verify", case_ledger_that_does_not_verify),
    ("ledger refuses without a reason", case_ledger_without_a_reason),
    ("ledger refuses a fleet the state lacks", case_ledger_of_no_fleet),
    ("receive refuses a file over CAPTURE_MAX", case_receive_over_capture_max),
    ("receive refuses a file without a segment header", case_receive_without_a_header),
    ("receive refuses a header whose length is not the bytes held", case_receive_length_mismatch),
    ("receive refuses nonce 0 past generation 0", case_receive_nonce_zero_past_generation_zero),
    ("receive refuses a skipped generation", case_receive_a_skipped_generation),
    ("receive refuses an offset one byte inside the generation's header line", case_receive_an_offset_inside_the_header),
    ("receive takes an offset just past the header line", case_receive_an_offset_just_past_the_header),
    ("a hole in the spooled stream is a gap", case_spool_hole_is_a_gap),
    ("an anchor that is not the cut's last line is not taken", case_anchor_that_is_not_the_cuts_last_line),
    ("a state of another version is refused", case_state_of_another_version),
    ("a state whose gateway has an unknown member is refused (D9)", case_state_gateway_with_an_unknown_member),
    ("a state whose gateway lacks a member is refused (D9)", case_state_gateway_lacking_a_member),
    ("a spool result without the gateway's entry: other", case_spool_child_partial_result),
    ("enrol-rebuilder refuses one key in both roles", case_enrol_rebuilder_one_key_in_both_roles),
    ("enrol-rebuilder refuses a key enrolled before, in either role", case_enrol_rebuilder_a_key_enrolled_before),
    ("receive-attestation refuses sigsum-go of another version", case_rebuild_sigsum_go_of_another_version),
    ("the status export, signed, passes the gate's reader with its slot, version, release_seq and match (T7)",
     case_status_export_through_the_gates_reader),
    ("unaccounted, unrebuilt and mismatch are reported while the spool hangs (T68)",
     case_log_side_findings_while_the_spool_hangs),
    ("unaccounted, unrebuilt and mismatch are reported while the spool child crashes (T68)",
     case_log_side_findings_while_the_spool_child_crashes),
    ("unrebuilt is raised at exactly REBUILD_GRACE", case_unrebuilt_raised_at_exactly_the_grace),
    ("drop-spool --from-entry: a lost generation: the stream begins again at the entry and the boot verifies (F202 A)",
     case_drop_spool_from_entry_after_a_lost_generation),
    ("drop-spool --from-entry: a lost entry: the run says gap, and reanchor at the next boot recovers (F202 B)",
     case_drop_spool_from_entry_after_a_lost_entry),
    ("drop-spool --from-entry records the read position, the held end, the entry's position and digest",
     case_drop_spool_from_entry_records_what_is_given_up),
    ("drop-spool --from-entry refuses an entry at exactly the held end: it continues the spool",
     case_from_entry_at_the_held_end),
    ("drop-spool --from-entry takes an entry one byte past the held end", case_from_entry_a_byte_past_the_held_end),
    ("drop-spool --from-entry refuses offset 0 of the next generation: it continues the spool",
     case_from_entry_the_next_generations_first_byte),
    ("drop-spool --from-entry takes the next generation past its first byte",
     case_from_entry_the_next_generation_past_its_first_byte),
    ("drop-spool --from-entry refuses a copy of bytes held", case_from_entry_a_copy),
    ("drop-spool --from-entry refuses a conflicting copy", case_from_entry_a_conflicting_copy),
    ("drop-spool --from-entry refuses an entry that begins an empty spool", case_from_entry_into_an_empty_spool),
    ("drop-spool --from-entry refuses while two streams are held", case_from_entry_with_two_streams),
    ("drop-spool --from-entry refuses a file without a segment header", case_from_entry_without_a_header),
    ("drop-spool --from-entry refuses another gateway's entry", case_from_entry_of_another_gateway),
    ("drop-spool --from-entry refuses a --to that is not the entry's position", case_from_entry_at_another_position),
    ("drop-spool --from-entry refuses without --to", case_from_entry_without_its_position),
    ("drop-spool --from-entry refuses without a reason", case_from_entry_without_a_reason),
    ("drop-spool --from-entry removes only the entry it read", case_from_entry_removes_only_the_entry_it_read),
    ("drop-spool --from-entry leaves an entry replaced between its read and its unlink (T301)",
     case_from_entry_leaves_an_entry_replaced_after_its_read),
    ("drop-spool --from-entry refuses an entry with an earlier one the spool does not hold (F302)",
     case_from_entry_not_the_earliest),
    ("drop-spool --from-entry takes an entry after an earlier one the spool holds as a copy",
     case_from_entry_after_an_earlier_copy),
    ("drop-spool --from-entry refuses an entry after an earlier copy of an older generation (R4-1)",
     case_from_entry_after_an_earlier_copy_of_an_older_generation),
    ("drop-spool --from-entry takes an entry after an earlier copy up to the held end",
     case_from_entry_after_an_earlier_copy_up_to_the_held_end),
    ("drop-spool --from-entry refuses a file not named as an inbox entry", case_from_entry_not_named_as_an_entry),
    ("bytes below the read position merged, sent again, are a copy (F301)", case_merged_bytes_sent_again_are_a_copy),
    ("bytes below the read position merged, sent again altered, conflict at the first differing byte",
     case_merged_bytes_sent_again_altered_conflict),
    ("a run merges the pieces below the read position into one spool file",
     case_run_merges_the_pieces_below_the_read_position),
    ("a merge keeps the piece across the read position whole", case_merge_keeps_a_piece_across_the_read_position),
    ("a merge that cannot be written keeps the pieces and says other",
     case_merge_that_cannot_be_written_keeps_the_pieces),
    ("a merge after a crash before its save: the next run merges, the strays go",
     case_merge_after_a_crash_before_the_save),
    ("a run that merges replays", case_merged_run_replays),
    ("a day of minute pieces merges to whole chunks, which later merges leave unread",
     case_a_day_of_minutes_merges_to_chunks),
    ("a merge refuses pieces that do not follow one another", case_merge_refuses_pieces_that_do_not_follow),
    # After the merge's cases: its second receive needs the bytes the first
    # run merged, and a merge that lost them is the merge's cases' to catch
    # first (review 4 R4-2).
    ("clear of one of two standing causes leaves the other", case_clear_one_of_two_standing_causes),
    ("replay refuses a record whose gateway is named by an absolute path, the directory unswept (S201)",
     case_replay_a_gateway_named_by_an_absolute_path),
    ("replay refuses a record whose gateway is named ../../victim, the directory unswept",
     case_replay_a_gateway_named_upwards),
    ("replay refuses a record whose gateway is named a/b", case_replay_a_gateway_named_with_a_slash),
    ("replay refuses a record whose spool piece's file is ../x.seg", case_replay_a_piece_file_named_upwards),
    ("replay refuses a record whose fleet is named ../x", case_replay_a_fleet_named_upwards),
    ("replay refuses a record whose spool piece lies at a negative offset", case_replay_a_piece_at_a_negative_offset),
    ("replay refuses a record whose state has other types: not a whole record, never a run",
     case_replay_a_state_of_other_types),
    ("replay refuses a record whose state is not JSON, nothing made", case_replay_a_state_that_is_not_json),
    ("replay refuses a record one of whose files is a link", case_replay_a_linked_file_of_the_record),
    ("replay refuses a record with a name at its top level no run records (S301)",
     case_replay_a_record_with_another_top_level_name),
    ("replay refuses a record one byte past REPLAY_MAX, its copy gone", case_replay_a_record_one_byte_past_its_budget),
    ("replay copies a record of exactly REPLAY_MAX", case_replay_a_record_of_exactly_its_budget),
    ("replay refuses a record deeper than a record goes", case_replay_a_record_deeper_than_a_record_goes),
    ("replay refuses a new directory inside a monitor's state (S12)", case_replay_inside_a_monitor_state),
    ("a live state whose gateway is named by a path is refused, the directory unswept",
     case_state_gateway_named_by_a_path),
    ("a state's gateway name of 63 characters is read", case_state_gateway_name_of_63_characters),
    ("a state's gateway name of 64 characters is refused", case_state_gateway_name_of_64_characters),
    ("RECORD_MAX bounds the run's and its spool children's answers together, to the byte (F207)",
     case_record_bound_is_the_whole_records),
    ("drop-segment refuses a spool file under the state directory", case_drop_segment_a_spool_piece),
    ("drop-segment refuses a dot name", case_drop_segment_a_dot_name),
    ("drop-segment refuses a directory", case_drop_segment_a_directory),
    ("drop-segment refuses a FIFO", case_drop_segment_a_fifo),
    ("drop-segment refuses a file one byte over CAPTURE_MAX", case_drop_segment_over_capture_max),
    ("drop-segment takes a file of exactly CAPTURE_MAX", case_drop_segment_at_capture_max),
    ("drop-segment refuses when the quarantine holds other bytes under the entry's name",
     case_drop_segment_quarantine_holds_other_bytes),
    ("drop-segment completes an interrupted drop whose copy has the entry's bytes",
     case_drop_segment_completes_an_interrupted_drop),
    ("drop-segment leaves an entry replaced while it was read, the copy and the cleared log kept",
     case_drop_segment_entry_replaced_while_read),
    ("replay refuses a record whose meta.json is of another version", case_replay_a_record_of_another_version),
    ("replay refuses a record whose meta.json has another member", case_replay_a_record_with_another_member),
    ("replay refuses a record whose meta.json names a log by no key hash", case_replay_a_record_whose_url_is_of_no_log),
    ("ledger refuses when policy verify exits 0 without its verifies line", case_ledger_whose_verify_says_nothing),
    # Review round 12.
    ("reprovision keeps the new TPM's first boot received and run before it; the next run verifies it (FB12-1)",
     case_reprovision_keeps_the_first_boot_received_before_it),
    ("reprovision keeps a first boot that begins at exactly the read position",
     case_reprovision_keeps_a_first_boot_at_the_read_position),
    ("reprovision keeps the spool from the first of two new boots", case_reprovision_keeps_the_first_of_two_new_boots),
    ("reprovision discards a first boot not signed under --pub", case_reprovision_discards_a_first_boot_under_another_key),
    ("reprovision refuses a spool it cannot read, nothing discarded", case_reprovision_with_an_unreadable_spool),
    ("reprovision refuses a conflict whose stream holds the first boot", case_reprovision_with_a_conflict_holding_the_first_boot),
    ("reprovision --discard-spool gives up an unreadable spool, the reason cleared (F13-2)",
     case_reprovision_discards_an_unreadable_spool_given_up),
    ("reprovision --discard-spool refuses a spool that can be read", case_reprovision_discard_spool_of_a_readable_spool),
    ("reprovision --discard-spool refuses an empty --reason", case_reprovision_discard_spool_without_a_reason),
    ("enrol --discard-spool refuses without --reprovision", case_discard_spool_without_reprovision),
    ("reprovision names a conflict whose candidate begins behind the read position",
     case_reprovision_with_a_conflict_begun_behind_the_read_position),
    ("reprovision discards a conflict whose streams hold no first boot (T13-3)",
     case_reprovision_discards_a_conflict_without_the_first_boot),
    ("reprovision refuses a boot whose first checkpoint has not arrived (F13-3)",
     case_reprovision_before_the_first_checkpoint_arrived),
    ("reprovision keeps that boot once its first checkpoint arrived", case_reprovision_once_the_first_checkpoint_arrived),
    ("reprovision keeps a first boot of a later generation, the earlier one gone (T13-4)",
     case_reprovision_keeps_a_first_boot_of_a_later_generation),
    ("reprovision discards an old-srk boot otherwise the first", case_reprovision_discards_an_old_srk_boot_otherwise_the_first),
    # Review round 14.
    ("reprovision discards an old boot whose auditkey could not sign (F14-1)",
     case_reprovision_after_an_old_boot_whose_auditkey_could_not_sign),
    ("reprovision discards an old boot unsigned for auditkey-core's CODE_BASE itself",
     case_reprovision_after_an_old_boot_unsigned_at_code_base),
    ("reprovision refuses an old boot with no checkpoint, naming both ways on",
     case_reprovision_after_an_old_boot_with_no_checkpoint),
    # Review round 15.
    ("reprovision refuses an old boot whose only checkpoint is refused (F15-2)",
     case_reprovision_after_an_old_boot_unsigned_refused),
    ("reprovision refuses an old boot whose only checkpoint had a bad reply",
     case_reprovision_after_an_old_boot_unsigned_bad_reply),
    ("reprovision refuses an old boot unsigned just below auditkey-core's CODE_BASE",
     case_reprovision_after_an_old_boot_unsigned_below_code_base),
    ("reprovision refuses by name without auditkey-core's source; run needs none",
     case_reprovision_without_auditkey_core_source),
    ("reprovision refuses a first boot whose only checkpoint is pending",
     case_reprovision_after_a_first_boot_whose_checkpoint_is_pending),
    ("reprovision names --discard-spool for one stream with a hole at the read position (F14-2)",
     case_reprovision_with_one_stream_gapped_at_the_read_position),
    ("reprovision --discard-spool gives up one stream with a hole at the read position",
     case_reprovision_gives_up_one_stream_gapped_at_the_read_position),
    ("reprovision refuses a conflict one stream of which lost a piece, even with --discard-spool",
     case_reprovision_with_a_conflict_one_stream_of_which_lost_a_piece),
    ("migrate refuses two acks of one manifest (S13-2)", case_migrate_two_acks_of_one_manifest),
    ("migrate takes two acks of two manifests", case_migrate_two_acks_of_two_manifests),
    ("init refuses a --checkpoint of a log not in the trust policy (FB12-2)", case_init_refuses_a_checkpoint_of_no_policy_log),
    ("init refuses a log checkpointed twice", case_init_refuses_a_log_checkpointed_twice),
    ("init refuses size 0 with another root than the empty tree's", case_init_refuses_size_0_with_another_root),
    ("init takes size 0 with the empty tree's root", case_init_takes_size_0_with_the_empty_root),
    ("init refuses release keys without the submitter key", case_init_refuses_release_keys_without_the_submitter_key),
    ("init refuses a fleet's keys without the submitter key", case_init_refuses_fleet_keys_without_the_submitter_key),
    ("init refuses release keys without ed25519.pub", case_init_refuses_release_keys_without_ed25519),
    ("init refuses release keys without ml-dsa-65.pub", case_init_refuses_release_keys_without_ml_dsa),
    ("init refuses two fleets of one name", case_init_refuses_duplicate_fleet_names),
    ("init refuses a fleet name that is not an identifier", case_init_refuses_a_fleet_name_not_an_identifier),
    ("init refuses a state that exists, which stays as it was", case_init_refuses_an_existing_state),
    ("init refuses after an interrupted init, whose directory stays", case_init_refuses_after_an_interrupted_init),
    ("ack refuses a manifest acked already under another checksum (FB12-4)", case_ack_a_manifest_acked_under_another_checksum),
    ("ack of the same release again changes nothing; another manifest is acked",
     case_ack_the_same_release_again_and_another_manifest),
    ("enrol-rebuilder refuses a name that is not [a-z0-9_-]+", case_enrol_rebuilder_a_bad_name),
    ("enrol-rebuilder refuses fresh keys under a name enrolled before", case_enrol_rebuilder_a_name_enrolled_before),
    ("check-rebuild-sig's usage error examined nothing (FS12-1)", case_rebuild_check_rebuild_sig_usage_error),
    ("check-rebuild-sig that cannot be run examined nothing (T13-6)", case_rebuild_check_rebuild_sig_not_run),
    ("an attestation signed by the second enrolled rebuilder is its", case_rebuild_attributed_to_the_second_rebuilder),
    ("check-rebuild-sig's exit 1 other than does-not-verify examined nothing",
     case_rebuild_check_rebuild_sig_exit_1_of_no_verdict),
    ("an attestation received again after its finding is cleared changes nothing (TB12-2)",
     case_rebuild_attestation_received_again_after_a_clear),
    ("an attestation of exactly its bound is read", case_rebuild_attestation_of_exactly_its_bound_is_read),
    ("an attestation a byte past its bound is refused", case_rebuild_attestation_a_byte_past_its_bound),
    ("an attestation signature a byte past its bound is refused", case_rebuild_signature_a_byte_past_its_bound),
    ("a rebuild proof of exactly its bound is read", case_rebuild_proof_of_exactly_its_bound_is_read),
    ("a rebuild proof a byte past its bound is refused", case_rebuild_proof_a_byte_past_its_bound),
    ("a log signature with one byte flipped is not examinable (TB12-1)", case_log_signature_one_byte_flipped),
    ("cosigners exactly the quorum count", case_cosigners_exactly_the_quorum),
    ("cosigners exactly the quorum, one cosignature byte flipped: lacks a quorum",
     case_cosignature_one_byte_flipped_at_the_quorum),
    ("a head below the stored checkpoint is not examinable", case_head_below_the_checkpoint),
    ("leaves that give another root at the recorded checkpoint are not examinable",
     case_leaves_below_the_recorded_checkpoint_give_another_root),
    ("a recorded checkpoint of another root is not examinable", case_recorded_checkpoint_of_another_root),
    ("waiting is absent at exactly WAIT (TB12-3)", case_waiting_at_exactly_wait),
    ("reanchor takes a --to of exactly the read position (TR12-7)", case_reanchor_at_exactly_the_read_position),
]
CASES += INGEST_CASES


def main() -> int:
    global W
    failures = 0
    with tempfile.TemporaryDirectory() as base:
        W = World(pathlib.Path(base) / "world")
        for i, (name, case) in enumerate(CASES):
            d = pathlib.Path(base) / f"case-{i:02d}"
            d.mkdir()
            try:
                ok, out = case(d)
            except Exception as e:  # a fixture that breaks is a failing case, not a crash
                ok, out = False, f"{type(e).__name__}: {e}"
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {out.strip()[-400:]}"))
    print(f"MONITOR-CASES {len(CASES)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
