"""tools/sigsum-monitor (M10 plan C6): logs served from directories
tools/sigsum-testlog writes (`file://` base URLs), a ledger from
test_policy's fixture under its genesis-pinned test-seams `policy`,
releases from test_release's fixture under the seams verifier, an owner
ack key made with ssh-keygen, and gateway captures from
test_audit_verify's device model, with provisioning records signed by
`tools/provision record-sign` under record keys made for the run. The
genesis pin (M10 Phase 4 D6) is the fixture roster's digest, which the real
pinned `policy` carries.

Usage: python3 -B tests/tools/test_sigsum_monitor.py
  (after `make release-tool release-seams policy-tool policy-seams`)
Prints "MONITOR-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import test_audit_verify as AV  # noqa: E402  (its signed-capture builder)
import test_policy  # noqa: E402  (its pinned tools/policy build and ledger fixture)
import test_release  # noqa: E402  (its release fixture and the seams verifier)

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
        rc, out = ctx.sign(ctx.draft1, [ctx.a1, ctx.b1], d / "slot1.bin")
        assert rc == 0, out
        self.ledger, self.keys_pub = ctx.ledger, ctx.keys
        self.bundles = [bytes.fromhex(test_policy.run(self.policy_bin, "log-message", "--ledger", self.ledger,
                                                      "--keys-pub", self.keys_pub, "--version", v)[1].strip())
                        for v in (0, 1)]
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
                                   "--allow-dirty", "--release-bin", test_release.SEAMS_BIN)
        assert rc == 0, out
        rc, out = test_release.attach_proof(self.rel_dir, "rel2")
        assert rc == 0, out
        self.releases = {name: self.rel_dir / name for name in ("rel", "rel2")}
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

    def __init__(self, d: pathlib.Path, entries: list, keys_pub=None, policy=None, log=TL.LOG, release_keys=None,
                 checkpoint=None, cosigners=(0, 1, 2), time=TL.TIME):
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
                               "--record-keys", W.record_keys, "--roster-sha256", W.roster_sha256,
                               "--fleet", "f1", keys_pub or W.keys_pub, self.ledger, *extra)
        assert rc == 0, out

    def monitor(self, *args, env=None, now=NOW, seams=True) -> tuple:
        flags = []
        if seams:
            flags = ["--release-bin", test_release.SEAMS_BIN, "--policy-bin", W.policy_bin, "--now", now]
            flags += [x for log, path in self.urls.items() for x in ("--log-url", f"{log}=file://{path}")]
            flags += ["--policy", self.policy] if self.policy else []
        r = subprocess.run([str(x) for x in (*MONITOR, args[0], "--state", self.state, *args[1:], *flags)], cwd=ROOT,
                           capture_output=True, text=True, env=env)
        return r.returncode, r.stdout + r.stderr

    def run(self, **kw) -> tuple:
        return self.monitor("run", **kw)

    def snapshot(self) -> bytes:
        return (self.state / "state.json").read_bytes()

    def gateway(self, name: str) -> dict:
            return json.loads(self.snapshot())["gateways"][name]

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
    """One gateway of a Case: its audit key, captures and records."""

    def __init__(self, c: Case, name: str = "gw1"):
        self.c, self.name, self.key, self.n = c, name, AV.Key(), 0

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

    def receive(self, *boots, raw: bytes = None, now=NOW) -> tuple:
        return self.c.monitor("receive", self.name, self.file(raw if raw is not None else AV.capture(*boots), "cap"),
                              now=now)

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

    def reprovision(self, text: str = None, signers=(0, 1), key=None) -> tuple:
        rec, *sigs = self.sign(text or record(srk=NEW_SRK, reset=0), *signers)
        return self.enrol("--reprovision", rec, *sigs, key=key)


def anchored(d, entries=None) -> tuple:
    """A case whose gateway gw1 is enrolled and anchored by one examined
    capture (reset 5): (case, gateway, the first boot)."""
    entries = entries or bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    first = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries))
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
    return rc1 == 0 and rc2 == 0 and gw["anchor"] is not None and gw["record"] is None and not gw["captures"], out1 + out2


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


def case_gateway_capture_exactly_a_day_after(d):
    c = Case(d, bundles())
    Gw(c).enrol_new(now=NOW - DAY)
    rc, out = c.run()
    return rc == 0, out


def case_gateway_rotation(d):
    c, g, _ = anchored(d)
    new = AV.Key()
    rc1, out1 = g.enrol("--rotate", key=new)
    g.key = new
    g.receive(boot(new, 2, AV.RESET_AT_PROVISION + 2, group(bundles())))
    rc2, out2 = c.run()
    gw = c.gateway("gw1")
    return rc1 == 0 and rc2 == 0 and gw["anchor_pub"] is None and not gw["captures"], out1 + out2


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
    return (rc1 == 2 and rc2 == 0 and rc3 == 1 and "discontinuity" in out3 and "failed-capture" in out3,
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


def case_gateway_no_capture_for_a_day(d):
    c = Case(d, bundles())
    Gw(c).enrol_new(now=NOW - DAY - 1)
    rc, out = c.run()
    return rc == 2 and "no capture received for more than 24 h" in out, out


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
    return enrol_refused(d, "the anchor is not current", lambda c, g: g.enrol("--rotate", key=AV.Key()),
                         setup=failed_capture)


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
    shutil.copyfile(ROOT / "tools/pin.py", tree / "tools/pin.py")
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


def tail_accepted(dev, entries, version=1):
    """`policy`'s acceptance of another version after the boot's last
    checkpoint: lines nothing has signed yet."""
    dev.line(f"policy: accepted version={version} slot=B lost=0")
    dev.line("policy: release_seq=2 lost=0")
    for text in group(entries):
        dev.line(text)


def after_anchor(dev, start: int, events: int = 1) -> bytes:
    """The SIEM's next capture of `dev`'s boot: from the line after the
    anchor at `start` - 1, repeating the unsigned tail, then signed."""
    dev.events(events)
    dev.checkpoint()
    return AV.capture(dev.lines[start:])


def held_then_resumed(d, regrow: bool):
    """A capture held by the honest race (exit 2); the SIEM's next capture
    repeats its unsigned tail. Each is verified from the chain anchor the
    one before it left."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries[:1])))
    c.run()
    dev = boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(entries))
    start = len(dev.lines) - 2
    g.receive(dev)
    rc1, out1 = c.run()
    if regrow:
        c.regrow(entries)
    g.receive(raw=after_anchor(dev, start))
    rc2, out2 = c.run()
    return c, dev, rc1, rc2, out1 + out2


def case_gateway_overlapping_capture_after_a_hold(d):
    c, dev, rc1, rc2, out = held_then_resumed(d, regrow=True)
    gw = c.gateway("gw1")
    return (rc1 == 2 and "not yet examinable" in out and rc2 == 0 and not gw["captures"] and not gw["pending"]
            and gw["anchor"] == dev.lines[-1].decode(), out)


def case_gateway_overlapping_capture_still_held(d):
    """The same, the log not grown: the second capture passes, the chain
    anchor moves past it, the acceptance stays pending."""
    c, _, rc1, rc2, out = held_then_resumed(d, regrow=False)
    gw = c.gateway("gw1")
    return rc2 == 2 and not gw["captures"] and len(gw["pending"]) == 1 and "not yet examinable" in out, out


def not_resuming(d):
    """An anchored gateway and a capture that skips the line after the
    anchor: (case, gateway, its stored file name)."""
    c, g, first = anchored(d)
    raw = after_anchor(first, len(first.lines) - 1)
    g.receive(raw=raw)
    return c, g, hashlib.sha256(raw).hexdigest() + ".cap"


def case_gateway_capture_not_resuming_is_refused(d):
    c, g, name = not_resuming(d)
    before = c.snapshot()
    ok, out = unchanged(c, before, *c.run(), f"capture {name} does not resume at the chain anchor")
    return ok and (c.state / "gateways/gw1" / name).exists(), out


def case_drop_capture_then_the_next_resumes(d):
    """The custodian drops the capture with a reason; the cleared log keeps
    it and the next capture is verified from the same anchor."""
    c, g, name = not_resuming(d)
    c.run()
    rc1, out1 = c.monitor("drop-capture", "gw1", name, "--reason", "a SIEM export cut at the wrong line")
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())))
    rc2, out2 = c.run()
    return (rc1 == 0 and rc2 == 0 and f"cleared {name} at {NOW}: a SIEM export cut at the wrong line" in out2
            and not (c.state / "gateways/gw1" / name).exists(), out1 + out2)


def case_drop_capture_without_a_reason(d):
    c, g, name = not_resuming(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("drop-capture", "gw1", name, "--reason", " "), "non-empty --reason")


def case_drop_capture_unknown(d):
    c, g, name = not_resuming(d)
    before = c.snapshot()
    return unchanged(c, before, *c.monitor("drop-capture", "gw1", "00" * 32 + ".cap", "--reason", "no such"),
                     "has no capture")


def case_gateway_above_the_head_then_a_new_capture(d):
    """The honest race again, a new boot's capture in between: exit 0."""
    entries = bundles()
    c = Case(d, entries[:1])
    g = Gw(c)
    g.enrol_new()
    g.receive(boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries)))
    rc1, out1 = c.run()
    c.regrow(entries)
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(entries)))
    rc2, out2 = c.run()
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


def tail_case(d):
    """An anchored gateway whose first capture ends with an acceptance after
    its last checkpoint: (case, gateway, its device, the anchor's index)."""
    entries = bundles()
    c = Case(d, entries)
    g = Gw(c)
    g.enrol_new()
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 1, group(entries), tail=1)
    start = len(dev.lines) - 1
    tail_accepted(dev, entries)
    g.receive(dev)
    rc, out = c.run()
    assert rc == 0 and len(c.gateway("gw1")["pending"]) == 1, out
    return c, g, dev, start


def case_gateway_tail_acceptance_signed_next(d):
    c, g, dev, start = tail_case(d)
    g.receive(raw=after_anchor(dev, start))
    rc, out = c.run()
    return rc == 0 and not c.gateway("gw1")["pending"], out


def case_gateway_tail_acceptance_of_an_ended_boot(d):
    """The next capture starts a new boot: the acceptance can never be
    signed; exit 2 on every run until cleared by its id."""
    c, g, dev, start = tail_case(d)
    g.receive(boot(g.key, 2, AV.RESET_AT_PROVISION + 2, group(bundles())))
    rc1, out1 = c.run()
    rc2, out2 = c.run()
    ident = c.gateway("gw1")["pending"][0]["id"] if c.gateway("gw1")["pending"] else "-"
    rc3, out3 = c.monitor("clear", ident, "--reason", "the node rebooted before its next checkpoint")
    rc4, out4 = c.run()
    return (rc1 == 2 and rc2 == 2 and "that boot ended unsigned" in out2 and f"(pending {ident})" in out2
            and rc3 == 0 and rc4 == 0 and f"cleared {ident}" in out4, out1 + out2 + out3 + out4)


def running_node(c: Case, g: Gw) -> tuple:
    """A node's boot as the SIEM has it: (device, its anchor line, the index
    after it)."""
    dev = boot(g.key, 1, AV.RESET_AT_PROVISION + 3, group(bundles()))
    return dev, dev.lines[-3].decode(), len(dev.lines) - 2


def case_enrol_from_anchor(d):
    """A node already running: enrolled from the SIEM's anchor line, its
    next capture resumes from it."""
    c = Case(d, bundles())
    g = Gw(c)
    dev, line, start = running_node(c, g)
    rc1, out1 = g.enrol_new(anchor=line)
    g.receive(raw=after_anchor(dev, start))
    rc2, out2 = c.run()
    gw = c.gateway("gw1")
    return rc1 == 0 and rc2 == 0 and gw["record"] is None and gw["anchor"] != line, out1 + out2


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
    del state["gateways"]["gw1"]["last_received"]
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


def served(c: Case, truncate: bool):
    """Serves the case's log directory over HTTP, each body cut short when
    `truncate`: (server, its base URL)."""
    root = c.log_dir

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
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

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def over_http(d, truncate: bool):
    c = Case(d, bundles())
    server, url = served(c, truncate)
    try:
        c.urls = {}
        before = c.snapshot()
        rc, out = c.monitor("run", "--log-url", f"{TL.LOG.pub.hex()}={url}")
    finally:
        server.shutdown()
    return c, before, rc, out


def case_log_over_http(d):
    c, before, rc, out = over_http(d, truncate=False)
    return rc == 0 and '"size": 2' in c.snapshot().decode(), out


def case_log_body_cut_short_over_http(d):
    c, before, rc, out = over_http(d, truncate=True)
    return unchanged(c, before, rc, out, f"NOT-EXAMINED log {TL.LOG.pub.hex()}: http://")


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
    shutil.copyfile(ROOT / "tools/pin.py", tree / "tools/pin.py")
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
    ok, out = unchanged(c, before, r.returncode, r.stdout + r.stderr, "NOT-EXAMINED accounting: policy verify")
    return ok and "SEAMS" not in out and "genesis pin" not in out, out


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
    shutil.copyfile(ROOT / "tools/pin.py", tree / "tools/pin.py")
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


CASES = [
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
    ("a capture exactly 24 h ago is in time", case_gateway_capture_exactly_a_day_after),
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
    ("no capture for 24 h + 1 s is not examinable", case_gateway_no_capture_for_a_day),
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
    ("rotate refuses while the anchor is not current", case_rotate_with_the_anchor_not_current),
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
    ("a capture repeating a held capture's tail resumes the chain anchor", case_gateway_overlapping_capture_after_a_hold),
    ("the chain anchor moves past a held capture, the acceptance stays pending", case_gateway_overlapping_capture_still_held),
    ("a capture that does not resume at the chain anchor changes nothing", case_gateway_capture_not_resuming_is_refused),
    ("drop-capture with a reason, then the next capture resumes", case_drop_capture_then_the_next_resumes),
    ("drop-capture refuses an empty reason", case_drop_capture_without_a_reason),
    ("drop-capture refuses an unknown capture", case_drop_capture_unknown),
    ("a size above the head, then a new capture once it is within: exit 0", case_gateway_above_the_head_then_a_new_capture),
    ("a pending acceptance is judged again into a split view", case_gateway_pending_judged_into_a_split_view),
    ("an acceptance after the last checkpoint, signed in the next capture", case_gateway_tail_acceptance_signed_next),
    ("an acceptance after the last checkpoint of a boot that ended stays until cleared",
     case_gateway_tail_acceptance_of_an_ended_boot),
    ("enrol --from-anchor a node already running", case_enrol_from_anchor),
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
    ("an HTTP body cut short is not examinable", case_log_body_cut_short_over_http),
    ("an entry under a retired release submitter key is a finding", case_retired_release_key_watched),
    ("an unwatched entry beside a retired release key is not", case_unwatched_key_beside_a_retired_release_key),
    ("ack acks the bytes release verify checked", case_ack_acks_the_bytes_it_verified),
    ("cosignatures exactly 5 min in the future count", case_cosignatures_exactly_5_min_ahead),
    ("the shipped builds at the default paths pass the build check", case_shipped_binaries_at_the_default_paths),
    ("init keeps the roster's pin in state (D6)", case_init_keeps_the_pin),
    ("init refuses a policy build with another pin (D6)", case_init_refuses_another_pin),
    ("init refuses without --roster-sha256 (D6)", case_init_needs_the_pin),
    ("init refuses a malformed --roster-sha256 (D6)", case_init_refuses_a_malformed_pin),
    ("run refuses a policy build whose pin is not the state's (D6)", case_run_refuses_a_pin_mismatch),
    ("run refuses a policy build that prints no pin (D6)", case_run_refuses_a_build_without_a_pin),
    ("the shipped build with another pin is refused before accounting (D6)", case_shipped_build_with_another_pin),
]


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
