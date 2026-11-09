"""tools/sigsum-monitor (M10 plan C6): logs served from directories
tools/sigsum-testlog writes (`file://` base URLs), a ledger from
test_policy's fixture under its genesis-pinned test-seams `policy`,
releases from test_release's fixture under the seams verifier, an owner
ack key made with ssh-keygen, and gateway captures from
test_audit_verify's device model, with provisioning records signed by
`tools/provision record-sign` under record keys made for the run.

Usage: python3 -B tests/tools/test_sigsum_monitor.py
  (after `make release-tool release-seams policy-tool policy-seams`)
Prints "MONITOR-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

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
        self.policy_bin = test_policy.build_binary(test_policy._digest(base, roster))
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
                               "--record-keys", W.record_keys, "--fleet", "f1", keys_pub or W.keys_pub, self.ledger, *extra)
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

    def enrol_new(self, now=NOW) -> tuple:
        return self.enrol("--from-provisioning", self.file(record(), "rec"), now=now)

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
    return (rc == 2 and c.gateway("gwa")["anchor"] is not None and c.gateway("gwb")["anchor"] is None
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
    shutil.copyfile(ROOT / "tools/sigsum-monitor", tree / "tools/sigsum-monitor")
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
