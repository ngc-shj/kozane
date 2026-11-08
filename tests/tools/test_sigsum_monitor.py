"""tools/sigsum-monitor's log side, `ack` and `clear` (M10 plan C6): logs
served from directories tools/sigsum-testlog writes (`file://` base URLs),
a ledger from test_policy's fixture under its genesis-pinned test-seams
`policy`, releases from test_release's fixture under the seams verifier,
and an owner ack key made with ssh-keygen.

Usage: python3 -B tests/tools/test_sigsum_monitor.py
  (after `make release-tool release-seams policy-tool policy-seams`)
Prints "MONITOR-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import importlib.machinery
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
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
    proof = c.log_dir / "get-consistency-proof/1/2"
    test_release.flip(proof, 12)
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
    ("an unaccounted entry is a finding", case_unaccounted),
    ("an entry under a retired, watched key is a finding", case_retired_key_watched),
    ("an un-acked logged release is a finding", case_unacked_release),
    ("another root at the checkpoint's size is a split view", case_split_view_at_the_checkpoint),
    ("a finding is reported again until cleared", case_finding_reported_until_cleared),
    ("an ack for another checksum leaves the finding", case_ack_of_another_release_leaves_the_finding),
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
