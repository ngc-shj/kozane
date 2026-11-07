"""tools/sigsum-testlog (M10 plan C2, C7): the test policy in the tree is
the generator's own render (so the keys it signs with are the keys the
config and sigsum-verify trust), the cases are deterministic, and a proof
it writes is accepted for its message and refused for another, by the
built `sigsum-wire-check`.

Usage: python3 -B tests/tools/test_sigsum_testlog.py
Prints "SIGSUM-TESTLOG-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/sigsum-testlog"
CHECK = ROOT / "target/debug/sigsum-wire-check"
TEST_POLICY = ROOT / "crates/sigsum-wire/policy/test.policy"


def testlog(*args):
    r = subprocess.run([sys.executable, "-B", str(TOOL), *args], capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"sigsum-testlog {' '.join(args)} failed: {r.stderr.decode().strip()}")
    return r.stdout


def case_committed_test_policy_is_the_render():
    assert TEST_POLICY.read_bytes() == testlog("policy"), f"{TEST_POLICY} differs from `sigsum-testlog policy`"


def case_cases_are_deterministic():
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        testlog("cases", a)
        testlog("cases", b)
        fa = sorted(p.relative_to(a) for p in pathlib.Path(a).rglob("*") if p.is_file())
        fb = sorted(p.relative_to(b) for p in pathlib.Path(b).rglob("*") if p.is_file())
        assert fa == fb and len(fa) > 40, f"{len(fa)} vs {len(fb)} files"
        for f in fa:
            assert (pathlib.Path(a) / f).read_bytes() == (pathlib.Path(b) / f).read_bytes(), f"{f} differs"


def verdict(proof, message):
    if not CHECK.is_file():
        raise SystemExit(f"{CHECK} missing: build it (make transparency builds it first)")
    submitter = testlog("submitter").decode().strip()
    with tempfile.NamedTemporaryFile() as f:
        f.write(proof)
        f.flush()
        r = subprocess.run([str(CHECK), str(TEST_POLICY), submitter, message, f.name], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise SystemExit(f"sigsum-wire-check failed: {r.stderr.strip()}")
    return r.stdout.strip()


def case_a_written_proof_is_accepted_for_its_message():
    m = "11" * 32
    out = verdict(testlog("proof", "--message", m, "--size", "6", "--index", "5"), m)
    assert out.startswith("accept log=0 size=6 "), out


def case_a_written_proof_is_refused_for_another_message():
    proof = testlog("proof", "--message", "11" * 32)
    assert verdict(proof, "22" * 32) == "refuse LeafSignature"


CASES = [case_committed_test_policy_is_the_render, case_cases_are_deterministic,
         case_a_written_proof_is_accepted_for_its_message, case_a_written_proof_is_refused_for_another_message]

if __name__ == "__main__":
    for c in CASES:
        c()
    print(f"SIGSUM-TESTLOG-FIXTURES {len(CASES)}")
