#!/usr/bin/env python3
"""tools/rehearse-deploy's dev-image steps, chained for real: each step
reads what an earlier one wrote, and only the rehearsal itself ran them
in that order until now (C8's first fence stopped on a floor bundle
written away from its rp.pub). test_rehearse_deploy stubs docker, so this
is the one place the hand-ons between steps run before the rehearsal.

The steps run unprivileged in this tree. `client-entry` is the one left
out: `kzc keygen` runs as root, so its entry and rp.pub are composed here
as `client-setup export` composes them. The steps that need the host
(provisioning, N's worktree, the rebuild) are not dev-chain steps.
`prepare` pins the shipped policy build to the throwaway roster;
`make policy-tool` puts the tree's pin back however the chain ends, and
before it starts, over what a killed run left (T5-11). Every step is
bounded: a hung one is a failing line, not a hung layer."""

import base64
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
RD = ROOT / "tools/rehearse-deploy"
POLICY_SEAMS = ROOT / "build/rehearsal/policy-seams/release/policy"
POLICY_BIN = ROOT / "build/policy/target/release/policy"
TRACKED_PIN = ROOT / "tools/policy/genesis-roster.sha256"
STEP_TIMEOUT_S = 1800


def run(cmd: list, cwd=None) -> subprocess.CompletedProcess:
    """`cmd` in a session of its own, killed with everything it started
    after STEP_TIMEOUT_S (exit 124)."""
    proc = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            cwd=cwd, start_new_session=True)
    try:
        stdout, stderr = proc.communicate(timeout=STEP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        stdout, stderr = proc.communicate()
        return subprocess.CompletedProcess(proc.args, 124, stdout, stderr + f"\ntimed out after {STEP_TIMEOUT_S} s\n")
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)


def restore_pin() -> str:
    """The tree's shipped policy build put back on the tracked pin and
    asked for it: "" when it carries it, else why not."""
    r = run(["make", "-s", "-C", ROOT, "policy-tool"])
    if r.returncode != 0:
        return f"make policy-tool exited {r.returncode}: {(r.stdout + r.stderr).strip()[-2000:]}"
    r = run([POLICY_BIN, "--genesis-pin"])
    if r.returncode != 0 or r.stdout.strip() != TRACKED_PIN.read_text().strip():
        return f"{POLICY_BIN} --genesis-pin: exit {r.returncode}, {r.stdout.strip()!r}, not the tracked pin"
    return ""


def rehearse_module():
    sys.path.insert(0, str(ROOT / "tools"))
    loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(RD))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def dev(work: pathlib.Path, step: str, **params) -> subprocess.CompletedProcess:
    return run([sys.executable, "-B", RD, "_dev", step, json.dumps({**params, "work": str(work)})], cwd=work)


def client_entry(work: pathlib.Path):
    """What dev_client_entry leaves, from a fixed Rosenpass key."""
    entry = work / "h/client-entry"
    entry.mkdir(mode=0o755, parents=True)
    (entry / "rp.pub").write_bytes(bytes([7]) * 524_160)
    r = run([POLICY_SEAMS, "rp-digest", entry / "rp.pub"])
    if r.returncode != 0:
        raise RuntimeError(f"policy rp-digest exited {r.returncode}: {r.stderr.strip()[-2000:]}")
    digest = r.stdout.strip()
    wg = base64.b64encode(bytes([9]) * 32).decode()
    (entry / "entry.txt").write_text(f"# client-setup export: this client's peers.toml entry (kzc keygen's)\n"
                                     f"# rp_digest = {digest}\n"
                                     f'[[peers]]\nwg_pub = "{wg}"\nrp_pub_path = "rp.pub"\n')


def chain(base: pathlib.Path) -> list:
    work = base / "work"
    (work / "node").mkdir(mode=0o700, parents=True)
    r = run([sys.executable, "-B", ROOT / "tools/nodehost", "template", work / "node",
             "--outside-ip", "192.0.2.20", "--router-mac", "02:00:00:00:20:13", "--inside-prefix",
             "10.98.0.0/24", "--inside-ip", "10.98.0.1", "--backend", "10.98.0.2:8080", "--backend-mac",
             "02:00:00:00:98:02"])
    if r.returncode != 0:
        return [("allow: nodehost template for the chain's node", False, r.stdout + r.stderr)]
    steps = [
        ("prepare", {}),
        ("client-entry", None),
        ("ledger", {"client_ip": "10.77.0.2", "rule": "tcp:10.0.0.9/32:443", "wg_endpoint": "192.0.2.1:51820",
                    "rp_endpoint": "192.0.2.1:51819"}),
        ("floor", {}),
        ("log-junk", {}),
        ("log-api", {"now": 1_700_000_000}),
    ]
    out, failed = [], None
    for step, params in steps:
        if failed:
            out.append((f"allow: dev step {step} after the steps before it", False, f"not run: {failed} failed"))
            continue
        if params is None:
            client_entry(work)
            continue
        r = dev(work, step, **params)
        ok = r.returncode == 0
        failed = None if ok else step
        out.append((f"allow: dev step {step} after the steps before it", ok, r.stdout + r.stderr))
    floor = work / "h/v1"
    out.append(("allow: the floor bundle is logged as version 1", not failed and floor.is_dir() and any(floor.iterdir()),
                str(sorted(p.name for p in floor.iterdir())) if floor.is_dir() else "no h/v1"))
    # The monitor's enrol-rebuilder refuses a submitter key it watches: any
    # release's or fleet's sigsum-submitter*.pub (C8's rebuild).
    rebuilder = rehearse_module().rebuilder_submitter(work)
    blob = rebuilder.read_text().split()[1] if rebuilder.is_file() else None
    watched = sorted(str(p.relative_to(work)) for p in work.rglob("sigsum-submitter*.pub")
                     if p.read_text().split()[1] == blob)
    out.append(("allow: the rebuilder's submitter key is no release's or fleet's",
                not failed and blob is not None and watched == [], f"{rebuilder}: {blob}; also in {watched}"))
    # keyhost record-sign signs only a record naming its ledger's head:
    # reprovision, after fence, records against the hand-on holding it
    # (C8's reprovision).
    def files(d: pathlib.Path) -> dict:
        return {str(p.relative_to(d)): p.read_bytes() for p in d.rglob("*") if p.is_file()} if d.is_dir() else {}
    head = files(work / "genesis/ledger")
    given = files(rehearse_module().provision_hand_on(work / "h", 2) / "ledger")
    out.append(("allow: reprovision records against keyhost's ledger as it stands after the floor",
                not failed and head != {} and given == head, f"{sorted(given)} vs {sorted(head)}"))
    return out


def main() -> int:
    bad, count = 0, 0
    try:
        # A run killed mid-chain (check-selftest's timeout) left the pin
        # behind; it is put back here, before the chain reads the tree.
        why = restore_pin()
        print(f"{'FAIL' if why else 'ok  '} allow: the tree's shipped policy build carries the tracked pin before the "
              "chain" + (f"\n  {why}" if why else ""))
        if why:
            return 1
        count += 1
        with tempfile.TemporaryDirectory(prefix="rehearse-dev-") as d:
            for name, ok, text in chain(pathlib.Path(d)):
                bad += not ok
                count += 1
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[-2000:]}"))
    finally:
        why = restore_pin()
        if why:
            print(f"FAIL the tree's shipped policy build after the chain\n  {why}")
            return 1
    print(f"REHEARSE-DEV-CHAIN-CASES {count}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
