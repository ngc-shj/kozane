"""`tools/handoff.py` (M10 deploy plan C4, T18, A1): each refusal beside
the directory it differs from in that one respect, which passes. One case
per form (raw, hex of each case, base64 and base64url at each of the 3
alignments, wrapped), the 15/16-byte boundary, an unreadable secret, a
link, an unlisted file or directory, each private-key marker, a blob's
spans (`mksecrets spans`) and public bytes excluded from the secret set.

Usage: python3 tests/tools/test_handoff.py   (in the dev container)
Prints "HANDOFF-CASES <n>" and exits non-zero on any mismatch.
"""

import base64
import hashlib
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import handoff  # noqa: E402

TOOL = ROOT / "tools/handoff.py"
# Fixed bytes, so a failure reproduces; no 16-byte window repeats.
SECRET = hashlib.sha512(b"handoff test secret").digest()[:48]
FILLER = hashlib.sha512(b"handoff test filler").digest() * 4


def refusal(d: pathlib.Path, admit, secrets, **kw):
    """None when `d` passes, else the refusal's text."""
    try:
        handoff.check(d, admit, secrets, **kw)
    except handoff.Refused as e:
        return str(e)
    return None


class Case:
    """A secret file and an out directory with one admitted file."""

    def __init__(self, d: pathlib.Path, secret: bytes = SECRET):
        self.secret = d / "s.key"
        self.secret.write_bytes(secret)
        self.out = d / "out"
        self.out.mkdir()

    def pair(self, clean: bytes, leaked: bytes, needle: str, name="f", **kw) -> tuple:
        """Passes with `clean` as the out file, refused naming `needle` with
        `leaked`."""
        f = self.out / name
        f.write_bytes(clean)
        allow = refusal(self.out, [name], [self.secret], **kw)
        f.write_bytes(leaked)
        deny = refusal(self.out, [name], [self.secret], **kw)
        return allow is None and deny is not None and needle in deny, f"allow={allow!r} deny={deny!r}"


def wrap(text: bytes, width: int) -> bytes:
    return b"\n".join(text[i:i + width] for i in range(0, len(text), width)) + b"\n"


def form_cases(d: pathlib.Path) -> list:
    out = []
    window = SECRET[7:23]
    # The clean twin: the same form of the window with one byte changed.
    twin = bytearray(window)
    twin[8] ^= 1
    forms = [
        ("raw", lambda w: FILLER[:31] + w + FILLER[:9], "(raw)"),
        ("hex, lower case", lambda w: b"x=" + w.hex().encode() + b"\n", "(hex)"),
        ("hex, upper case", lambda w: b"X=" + w.hex().upper().encode() + b"\n", "(hex)"),
        ("hex, wrapped", lambda w: wrap(w.hex().encode(), 6), "(hex)"),
    ]
    for k in range(3):
        forms += [
            (f"base64, alignment {k}", lambda w, k=k: b"v: " + base64.b64encode(FILLER[:k] + w + FILLER[:20]) + b"\n",
             "(base64)"),
            (f"base64url, alignment {k}, no padding",
             lambda w, k=k: base64.urlsafe_b64encode(FILLER[:k] + w + FILLER[:20]).rstrip(b"=") + b"\n", "(base64)"),
            (f"base64, alignment {k}, wrapped at 7",
             lambda w, k=k: wrap(base64.b64encode(FILLER[:k] + w + FILLER[:20]), 7), "(base64)"),
        ]
    for name, render, needle in forms:
        with tempfile.TemporaryDirectory(dir=d) as t:
            ok, text = Case(pathlib.Path(t)).pair(render(bytes(twin)), render(window), needle)
            out.append((f"{name}: refused; its clean twin passes", ok, text))
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        conf = b"[Interface]\nPrivateKey = %s\nListenPort = 51820\n"
        ok, text = c.pair(conf % base64.b64encode(FILLER[:32]), conf % base64.b64encode(SECRET[:32]), "(base64)",
                          name="client.conf")
        out.append(("base64 of a secret inside client.conf: refused; another key passes", ok, text))
    return out


def boundary_cases(d: pathlib.Path) -> list:
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        ok, text = c.pair(FILLER[:20] + SECRET[10:25] + FILLER[:20], FILLER[:20] + SECRET[10:26] + FILLER[:20], "(raw)")
        out.append(("a 16-byte window refused; 15 bytes of it pass", ok, text))
    for size, refused in ((15, False), (16, True)):
        with tempfile.TemporaryDirectory(dir=d) as t:
            c = Case(pathlib.Path(t), SECRET[:size])
            (c.out / "f").write_bytes(FILLER[:9] + SECRET[:size] + FILLER[:9])
            r = refusal(c.out, ["f"], [c.secret])
            out.append((f"a {size}-byte secret file {'is' if refused else 'is not'} scanned (documented rule)",
                        (r is not None) == refused, repr(r)))
    return out


def admission_cases(d: pathlib.Path) -> list:
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        (c.out / "f").write_bytes(FILLER)
        (c.out / "tree").mkdir()
        (c.out / "tree/a").write_bytes(FILLER[:10])
        allow = refusal(c.out, ["f", "tree/"], [c.secret])
        (c.out / "extra").write_bytes(b"public\n")
        deny = refusal(c.out, ["f", "tree/"], [c.secret])
        out.append(("an unlisted file refused; the listed set passes", allow is None and deny is not None
                    and "extra is not admitted" in deny, f"{allow!r} {deny!r}"))
        (c.out / "extra").unlink()
        (c.out / "sub").mkdir()
        deny = refusal(c.out, ["f", "tree/"], [c.secret])
        out.append(("an unlisted directory refused", deny is not None and "sub is not admitted" in deny, repr(deny)))
        (c.out / "sub").rmdir()
        deny = refusal(c.out, ["f", "tree"], [c.secret])
        out.append(("a directory named without `/` is not a tree", deny is not None and "tree is not admitted" in deny,
                    repr(deny)))
        (c.out / "tree/link").symlink_to(c.out / "f")
        deny = refusal(c.out, ["f", "tree/"], [c.secret])
        out.append(("a link inside an admitted tree refused", deny is not None and "is a link" in deny, repr(deny)))
        (c.out / "tree/link").unlink()
        (c.out / "f").unlink()
        (c.out / "f").symlink_to(c.secret)
        deny = refusal(c.out, ["f", "tree/"], [c.secret])
        out.append(("an admitted name that is a link refused", deny is not None and "is a link" in deny, repr(deny)))
        (c.out / "f").unlink()
        os.mkfifo(c.out / "f")
        deny = refusal(c.out, ["f", "tree/"], [c.secret])
        out.append(("a fifo refused", deny is not None and "not a plain file" in deny, repr(deny)))
        (c.out / "f").unlink()
        alias = pathlib.Path(t) / "alias"
        alias.symlink_to(c.out)
        deny = refusal(alias, ["tree/"], [c.secret])
        allow = refusal(c.out, ["tree/"], [c.secret])
        out.append(("the directory itself a link refused; the real one passes", allow is None and deny is not None
                    and "is not a directory" in deny, f"{allow!r} {deny!r}"))
    return out


def secret_cases(d: pathlib.Path) -> list:
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        (c.out / "f").write_bytes(FILLER)
        allow = refusal(c.out, ["f"], [c.secret])
        missing = refusal(c.out, ["f"], [c.secret, pathlib.Path(t) / "gone.key"])
        unreadable = refusal(c.out, ["f"], [c.secret, pathlib.Path(t)])
        none = refusal(c.out, ["f"], [])
        out.append(("an unreadable secret refused; the readable set passes", allow is None
                    and missing is not None and "cannot read the secret" in missing
                    and unreadable is not None and "cannot read the secret" in unreadable, f"{missing!r} {unreadable!r}"))
        out.append(("no secret at all refused", none is not None and "no secret given" in none, repr(none)))
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        nodedir = pathlib.Path(t) / "nodedir"
        nodedir.mkdir()
        shutil.copyfile(c.secret, nodedir / "s.key")
        (nodedir / "gateway.toml").write_bytes(b"public\n")
        clean_tar, leaked_tar = pathlib.Path(t) / "a.tar", pathlib.Path(t) / "b.tar"
        with tarfile.open(clean_tar, "w") as tf:
            tf.add(nodedir / "gateway.toml", "gateway.toml")
        with tarfile.open(leaked_tar, "w") as tf:
            tf.add(nodedir, "nodedir")
        ok, text = c.pair(clean_tar.read_bytes(), leaked_tar.read_bytes(), "(raw)", name="node.tar")
        out.append(("a tar of the node directory refused; a tar of its public file passes", ok, text))
    # A key file in hex text: the binary key is found too.
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t), SECRET.hex().encode() + b"\n")
        ok, text = c.pair(FILLER[:60], FILLER[:5] + SECRET[20:40] + FILLER[:5], "(raw)")
        out.append(("a hex key file's binary bytes refused", ok, text))
    return out


def marker_cases(d: pathlib.Path) -> list:
    out = []
    magic = b"openssh-key-v1\0\0\0\0\x04none"
    for name, leaked in (
            ("a PEM private key", b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n"),
            ("a PKCS#8 PEM private key", b"-----BEGIN PRIVATE KEY-----\nAAAA\n"),
            ("an OpenSSH private key", b"-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            *((f"OpenSSH's magic in base64, alignment {k}", wrap(base64.b64encode(FILLER[:k] + magic), 9))
              for k in range(3))):
        with tempfile.TemporaryDirectory(dir=d) as t:
            c = Case(pathlib.Path(t))
            ok, text = c.pair(b"-----BEGIN PUBLIC KEY-----\nAAAA\n", leaked, "private key")
            out.append((f"{name} refused; a public key passes", ok, text))
    return out


def audit_blob(seed: bytes) -> bytes:
    """secret-blob's audit layout: magic, version, reserved, seed, then
    blake2s over all of that; zero up to the 4096-byte region."""
    head = b"SOSAUDK1" + struct.pack("<II", 1, 0) + seed
    return (head + hashlib.blake2s(head).digest()).ljust(4096, b"\0")


def blob_cases(d: pathlib.Path) -> list:
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        blob = pathlib.Path(t) / "audit-secrets.bin"
        data = audit_blob(SECRET[:32])
        blob.write_bytes(data)
        # The blob's header and checksum are not secret; its seed is.
        clean, leaked = data[:16] + data[48:80] + FILLER[:40], data[:16] + data[48:80] + SECRET[:32].hex().encode()
        ok, text = c.pair(clean, leaked, "(hex)", blobs=[blob])
        out.append(("a blob's seed refused as hex; its header and checksum pass", ok, text))
        (c.out / "f").write_bytes(clean)
        whole = refusal(c.out, ["f"], [blob])
        out.append(("the same blob taken whole refuses its public bytes (why spans)", whole is not None, repr(whole)))
        bad = bytearray(data)
        bad[20] ^= 1
        blob.write_bytes(bytes(bad))
        r = refusal(c.out, ["f"], [], blobs=[blob])
        out.append(("a blob mksecrets spans refuses is a refusal", r is not None and "mksecrets spans" in r, repr(r)))
    return out


def constant_window_cases(d: pathlib.Path) -> list:
    """A secret with a run of zeros (as the McEliece private key's control
    bits have) refuses neither a file of zeros (a package's PCRs 0-7, in
    hex) nor a binary holding the run's edge (`86` and zeros, as the PD
    ELFs do); its random part is still found."""
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t), SECRET + b"\x86" + bytes(48) + b"\x16" + SECRET[::-1])
        pcrs = ("00" * 32 + "\n") * 8
        ok, why = c.pair(pcrs.encode(), (pcrs + SECRET.hex() + "\n").encode(), "hex")
        out.append(("constant windows dropped: zero PCRs pass beside a zero run in the secret, its random part refused",
                    ok, why))
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t), SECRET + b"\x86" + bytes(48) + b"\x16" + SECRET[::-1])
        elf = b"\x7fELF" + b"\x86" + bytes(15) + bytes(15) + b"\x16" + b"\x01\x02"
        ok, why = c.pair(elf, elf + SECRET[:20], "raw")
        out.append(("low-entropy windows dropped: a zero run's edges in a binary pass, the random part refused", ok, why))
    return out


def public_cases(d: pathlib.Path) -> list:
    out = []
    with tempfile.TemporaryDirectory(dir=d) as t:
        # An OpenSSH key embeds its public key: without the .pub as public
        # bytes, the allowed-signers line handed on would be refused.
        key = pathlib.Path(t) / "ack"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "x", "-f", str(key)], check=True)
        pub = pathlib.Path(f"{key}.pub")
        o = pathlib.Path(t) / "out"
        o.mkdir()
        (o / "ack.allowed-signers").write_text(f"owner {pub.read_text().strip()}\n")
        allow = refusal(o, ["ack.allowed-signers"], [key], public=[pub])
        unmasked = refusal(o, ["ack.allowed-signers"], [key])
        (o / "ack.allowed-signers").write_bytes(key.read_bytes().replace(b"PRIVATE KEY", b"PUBLIC THING"))
        deny = refusal(o, ["ack.allowed-signers"], [key], public=[pub])
        out.append(("public bytes excluded: the .pub's line passes, the private body is still refused",
                    allow is None and unmasked is not None and deny is not None, f"{allow!r} {unmasked!r} {deny!r}"))
    return out


def cli_cases(d: pathlib.Path) -> list:
    with tempfile.TemporaryDirectory(dir=d) as t:
        c = Case(pathlib.Path(t))
        (c.out / "f").write_bytes(FILLER)
        a = subprocess.run([sys.executable, "-B", str(TOOL), "check", str(c.out), "--admit", "f",
                            "--secrets", str(c.secret)], capture_output=True, text=True)
        (c.out / "f").write_bytes(FILLER[:3] + SECRET + FILLER[:3])
        r = subprocess.run([sys.executable, "-B", str(TOOL), "check", str(c.out), "--admit", "f",
                            "--secrets", str(c.secret)], capture_output=True, text=True)
        ok = a.returncode == 0 and r.returncode == 1 and "holds a secret's bytes (raw)" in r.stderr
        return [("the CLI: exit 0 on a clean directory, 1 naming the leak", ok, a.stdout + a.stderr + r.stderr)]


def main() -> int:
    results = []
    with tempfile.TemporaryDirectory(prefix="handoff-") as d:
        for group in (form_cases, boundary_cases, admission_cases, secret_cases, marker_cases, blob_cases,
                      constant_window_cases, public_cases, cli_cases):
            results += group(pathlib.Path(d))
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()}"))
    print(f"HANDOFF-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
