"""tools/image-check's refusals and its allow (M10 plan C2, C11), on
synthetic images that carry `release trust-blob`'s bytes for the key a
minimal config/gateway.toml names. Each case runs the
script from a copy of the tree whose build/ it stages, since the script
reads fixed paths under its ROOT.

Usage: python3 tests/tools/test_image_check.py   (after `make release-tool release-seams`)
Prints "IMAGE-CHECK-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "build/release/target/release/release"
SEAMS_BIN = ROOT / "build/release-seams/target/release/release"
KEY = ROOT / "config/sigsum-submitter.pub"
PLACEHOLDER = ROOT / "config/placeholder-submitter.pub"


def blob(binary: pathlib.Path, key: pathlib.Path = KEY) -> bytes:
    r = subprocess.run([str(binary), "trust-blob", "--submitter", str(key)], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"release trust-blob failed: {r.stderr}")
    return bytes.fromhex(r.stdout.strip())


# What repro's default-config image carries, and what run.py's test image does.
PRODUCTION = bytes(0x200) + blob(BIN) + bytes(0x100)
TEST_IMAGE = bytes(0x200) + blob(SEAMS_BIN) + bytes(0x100)
# The production policy with the all-zero placeholder key: the image a
# config still naming the placeholder would build.
PLACEHOLDER_IMAGE = bytes(0x200) + blob(BIN, PLACEHOLDER) + bytes(0x100)


def setup(d: pathlib.Path, image: bytes = PRODUCTION, binary: pathlib.Path = BIN) -> pathlib.Path:
    """A tree holding the script, the key, the verifier and repro's copy
    with its recorded digest."""
    for rel in ("tools/image-check", "config/sigsum-submitter.pub"):
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, d / rel)
    (d / "config/gateway.toml").write_text('[transparency]\nsubmitter = "sigsum-submitter.pub"\n')
    shipped = d / "build/release/target/release/release"
    shipped.parent.mkdir(parents=True)
    shutil.copyfile(binary, shipped)
    shipped.chmod(0o755)
    (d / "build/repro").mkdir(parents=True)
    (d / "build/repro/loader.img").write_bytes(image)
    (d / "build/repro/loader.img.sha256").write_text(hashlib.sha256(image).hexdigest() + "\n")
    return d


def check(d: pathlib.Path) -> tuple:
    r = subprocess.run([sys.executable, "-B", str(d / "tools/image-check")], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def case_allow(d):
    rc, out = check(setup(d))
    return rc == 0 and out == "IMAGE-CHECK 1\n", out


def case_test_image(d):
    rc, out = check(setup(d, image=TEST_IMAGE))
    return rc == 1 and "not this verifier's" in out, out


def case_digest(d):
    setup(d)
    (d / "build/repro/loader.img").write_bytes(PRODUCTION + b"\0")
    rc, out = check(d)
    return rc == 1 and "not the" in out and "repro recorded" in out, out


def case_copy_absent(d):
    setup(d)
    (d / "build/repro/loader.img").unlink()
    rc, out = check(d)
    return rc == 1 and "build/repro/loader.img is missing" in out, out


def case_seams_bin(d):
    rc, out = check(setup(d, binary=SEAMS_BIN))
    return rc == 1 and "is not the shipped build (SEAMS=1)" in out, out


def case_placeholder_image(d):
    rc, out = check(setup(d, image=PLACEHOLDER_IMAGE))
    return rc == 1 and "not this verifier's" in out, out


def case_key_absent(d):
    setup(d)
    (d / "config/sigsum-submitter.pub").unlink()
    rc, out = check(d)
    return rc == 1 and "config/sigsum-submitter.pub is missing" in out, out


def case_config_names_no_key(d):
    setup(d)
    (d / "config/gateway.toml").write_text("[gateway]\n")
    rc, out = check(d)
    return rc == 1 and "config/gateway.toml: no [transparency] submitter" in out, out


CASES = [
    ("repro's image with the production blob passes", case_allow),
    ("image-check refuses run.py's test image by its blob", case_test_image),
    ("image-check refuses a copy repro did not record", case_digest),
    ("image-check refuses an absent copy", case_copy_absent),
    ("image-check refuses a seams verifier", case_seams_bin),
    ("image-check refuses an image built for the placeholder key", case_placeholder_image),
    ("image-check refuses an absent submitter key", case_key_absent),
    ("image-check refuses a config naming no submitter key", case_config_names_no_key),
]


def main() -> int:
    failures = 0
    for name, case in CASES:
        with tempfile.TemporaryDirectory() as d:
            ok, out = case(pathlib.Path(d))
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {out.strip()[-300:]}"))
    print(f"IMAGE-CHECK-FIXTURES {len(CASES)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
