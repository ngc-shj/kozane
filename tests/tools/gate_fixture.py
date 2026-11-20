"""Fixtures shared by the suites of hostspec's rehearsal-prefix gate (M11
plan C4: host-setup upgrade and write-slot, nodehost retire-package): a
prefix tree under a test seam's root, the launchers placed at it, and the
owner's status export signed under a throwaway key.

The SEAMS=0 launcher is the real release build (`make host-launcher`), not
a stub (the plan's testing strategy); every other launcher is a SYNTHETIC
script. Signing uses the real /usr/bin/ssh-keygen.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import hostspec as H  # noqa: E402

RELEASE_LAUNCHER = ROOT / "build/host/target/release/kozane-vm"
PREFIX = "/srv/kozane-rehearsal"

# A launcher stub: `--build-info` prints REPORT and exits EXIT; every run
# first writes MARKER when one is named (S78: a launcher at a path that
# fails the check must never run). `--root-prefix P pin-firmware REL` pins
# REL's release_seq under P, as kozane-vm's seams build does.
LAUNCHER = r'''#!/usr/bin/env python3
import hashlib, pathlib, sys
argv = sys.argv[1:]
MARKER = __MARKER__
if MARKER:
    with open(MARKER, "a") as f:
        f.write(" ".join(argv) + "\n")
if argv == ["--build-info"]:
    print(__REPORT__ + "\nVM_ARGS_SHA256=" + "cd" * 32)
    sys.exit(__EXIT__)
if argv[:1] == ["--root-prefix"] and argv[2:3] == ["pin-firmware"]:
    top, rel = pathlib.Path(argv[1]), pathlib.Path(argv[3])
    if not all((top / "etc/kozane/release-keys" / n).is_file()
               for n in ("ed25519.pub", "ml-dsa-65.pub", "sigsum-submitter.pub")):
        sys.exit("kozane-vm: no release-keys under the prefix")
    seq = int(next(l for l in (rel / "manifest").read_text().splitlines() if l.startswith("release_seq="))[12:])
    pin = top / "etc/kozane/firmware.pin"
    if pin.exists():
        cur = int(next(l for l in pin.read_text().splitlines() if l.startswith("release_seq="))[12:])
        if seq < cur:
            sys.exit(f"kozane-vm: release_seq {seq} is below the pinned {cur}")
    d = {n: hashlib.sha256((rel / n).read_bytes()).hexdigest() for n in ("boot.desc", "u-boot.bin", "published.img")}
    pin.write_text(f"boot_desc_sha256={d['boot.desc']}\nfirmware_sha256={d['u-boot.bin']}\n"
                   f"loader_img_sha256={d['published.img']}\nrelease_seq={seq}\n")
    print(f"kozane-vm: pinned release_seq={seq}")
    sys.exit(0)
sys.exit(2)
'''


def launcher(report: str = "SEAMS=1", code: int = 0, marker: pathlib.Path = None) -> bytes:
    return (LAUNCHER.replace("__MARKER__", repr(str(marker)) if marker else "None")
            .replace("__REPORT__", repr(report)).replace("__EXIT__", str(code))).encode()


def release_launcher() -> bytes:
    if not RELEASE_LAUNCHER.is_file():
        raise SystemExit(f"{RELEASE_LAUNCHER} is missing: `make host-launcher` first (the SEAMS=0 side of the gate "
                         "runs the real release build)")
    return RELEASE_LAUNCHER.read_bytes()


def put(root: pathlib.Path, fixed: str, data: bytes, mode: int = 0o644) -> pathlib.Path:
    """`data` at `fixed` under `root`, its directories 0755."""
    p = root / fixed.lstrip("/")
    p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    p.write_bytes(data)
    p.chmod(mode)
    return p


def place_launcher(root: pathlib.Path, data: bytes | None, prefix: str = PREFIX) -> pathlib.Path:
    """The launcher already at the prefix (None: absent)."""
    p = root / H.prefixed(prefix, H.LAUNCHER).lstrip("/")
    p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.path.lexists(p):
        p.unlink()
    if data is not None:
        p.write_bytes(data)
        p.chmod(0o755)
    return p


def snapshot(top: pathlib.Path) -> dict:
    """Every entry under `top`: (mode, bytes or link target)."""
    out = {}
    if not os.path.lexists(top):
        return out
    for p in [top, *sorted(top.rglob("*"))]:
        st = os.lstat(p)
        out[str(p)] = (st.st_mode, os.readlink(p) if p.is_symlink() else p.read_bytes() if p.is_file() else None)
    return out


class Signer:
    """A throwaway key standing in for the owner's YubiKey key."""

    def __init__(self, d: pathlib.Path, name: str):
        d.mkdir(parents=True, exist_ok=True)
        self.key = d / name
        subprocess.run([H.SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(self.key)], check=True)
        pub = (d / f"{name}.pub").read_text().split()
        self.allowed = f'{H.EVIDENCE_PRINCIPAL} namespaces="{H.EVIDENCE_NAMESPACE}" {pub[0]} {pub[1]}\n'.encode()

    def sign(self, path: pathlib.Path, namespace: str = H.EVIDENCE_NAMESPACE) -> pathlib.Path:
        sig = path.with_name(path.name + ".sig")
        sig.unlink(missing_ok=True)
        subprocess.run([H.SSH_KEYGEN, "-Y", "sign", "-q", "-f", str(self.key), "-n", namespace, str(path)], check=True,
                       capture_output=True)
        return path


def export(path: pathlib.Path, signer: Signer, *, time: int = 100, gateway: str = "gw1", version: int = 4,
           slot: str = "A", release_seq: int = 3, releases: dict = None, namespace: str = H.EVIDENCE_NAMESPACE):
    """sigsum-monitor's status_of shape, signed."""
    last = {"id": "x", "boot": "b", "seq": 9, "version": version, "slot": slot, "release_seq": release_seq,
            "receipt": 1, "group": "consistent"}
    path.write_text(json.dumps({"time": time, "gateways": {gateway: {"floor": release_seq, "last_accepted": last}},
                                "releases": releases or {}}))
    return signer.sign(path, namespace)
