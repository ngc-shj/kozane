"""`tools/sigsum-submit` with stand-ins (M10 plan C4): a stub `sigsum-submit`
records its argv and stdin, a stub `policy` prints a known message. Each
deny sits beside the allow it differs from in one respect, and asserts the
stub never ran.

Usage: python3 tests/tools/test_sigsum_submit.py   (in the dev container)
Prints "SUBMIT-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/sigsum-submit"
MESSAGE = "ab" * 32


def stub(path: pathlib.Path, body: str):
    path.write_text("#!/usr/bin/env python3\nimport json, sys\n" + body)
    path.chmod(0o755)


class Run:
    def __init__(self, d: pathlib.Path):
        self.d = d
        self.record = d / "submit.json"
        stub(d / "sigsum-submit", f"json.dump({{'argv': sys.argv[1:], 'stdin': sys.stdin.read()}}, open({str(self.record)!r}, 'w'))\n"
             "out = sys.argv[sys.argv.index('-o') + 1]\nopen(out, 'w').write('version=2\\n')\n")
        stub(d / "policy", f"print({MESSAGE!r}) if sys.argv[1] == 'log-message' else sys.exit(2)\n")
        self.key = d / "keys" / "sigsum-submitter"
        self.key.parent.mkdir()
        self.key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        self.config = d / "submit.toml"
        self.config.write_text(f'key = "{self.key}"\n')
        self.release = d / "release"
        self.release.mkdir()
        (self.release / "manifest").write_bytes(b"manifest\n")
        (self.release / "manifest.sig").write_bytes(b"sig\n")
        self.n = 0

    def submit(self, *args, config=None) -> tuple:
        self.n += 1
        if self.record.exists():
            self.record.unlink()
        out = self.d / f"{self.n}.proof"
        env = dict(os.environ, KOZANE_SIGSUM_SUBMIT=str(self.d / "sigsum-submit"))
        r = subprocess.run([sys.executable, "-B", str(TOOL), *map(str, args), "--out", str(out), "--config",
                            str(config or self.config), "--policy-bin", str(self.d / "policy")],
                           capture_output=True, text=True, env=env)
        called = json.loads(self.record.read_text()) if self.record.exists() else None
        return r.returncode, r.stdout + r.stderr, called, out


def cases(run: Run) -> list:
    out = []
    policy = str(ROOT / "crates/sigsum-wire/policy/sigsum-generic-2025-1.policy")
    want = ["--raw-hash", "-k", str(run.key), "-a", str(run.key), "-d", "jpng.jp", "-p", policy]

    rc, text, called, proof = run.submit("--bundle", run.d / "ledger", "3", "--keys-pub", run.d / "keys")
    ok = rc == 0 and called and called["argv"][:len(want)] == want and called["stdin"] == MESSAGE + "\n" and proof.exists()
    out.append(("allow: a bundle's message from log-message, the key, jpng.jp and the vendored policy", ok, text, called))

    rc, text, called, _ = run.submit("--release", run.release)
    release = hashlib.sha256(b"kozane-release-v1\0manifest\nsig\n").hexdigest()
    out.append(("allow: a release's D2 message", rc == 0 and called and called["stdin"] == release + "\n", text, called))

    other = run.d / "other.toml"
    other.write_text(f'key = "{run.key}"\ndomain = "example.org"\n')
    rc, text, called, _ = run.submit("--release", run.release, config=other)
    out.append(("allow: the config's domain", rc == 0 and called and called["argv"][6] == "example.org", text, called))

    inside = run.d / "inside.toml"
    inside.write_text(f'key = "{ROOT / "config/placeholder-submitter.pub"}"\n')
    rc, text, called, _ = run.submit("--release", run.release, config=inside)
    out.append(("deny: a submitter key inside the repository", rc != 0 and called is None and "inside the repository" in text,
                text, called))

    rc, text, called, _ = run.submit("--release", run.release, config=run.d / "missing.toml")
    out.append(("deny: no config", rc != 0 and called is None and "the config" in text, text, called))

    rc, text, called, _ = run.submit("--bundle", run.d / "ledger", "3")
    out.append(("deny: a bundle without --keys-pub", rc != 0 and called is None and "needs --keys-pub" in text, text, called))

    stub(run.d / "policy", "sys.stderr.write('verify: the chain does not verify'); sys.exit(1)\n")
    rc, text, called, _ = run.submit("--bundle", run.d / "ledger", "3", "--keys-pub", run.d / "keys")
    out.append(("deny: a ledger tools/policy refuses", rc != 0 and called is None and "chain does not verify" in text,
                text, called))

    stub(run.d / "sigsum-submit", "sys.exit(3)\n")
    rc, text, called, _ = run.submit("--release", run.release)
    out.append(("deny: sigsum-submit failing", rc != 0 and "exited 3" in text, text, called))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sigsum-submit-") as d:
        results = cases(Run(pathlib.Path(d)))
    bad = 0
    for name, ok, text, called in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}\n  called={called}"))
    print(f"SUBMIT-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
