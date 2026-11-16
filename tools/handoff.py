#!/usr/bin/env python3
"""The check every directory passes before it crosses hosts (M10 deploy
plan C4, S7): it holds the named files only, and none of them carries a
secret of the directory's producer in any of the forms below.

Usage:
  handoff.py check DIR --admit NAME... --secrets FILE... [--blobs FILE...] [--public FILE...]

Imported by tools/keyhost (and the other producers) as `check(...)`.

Refused, each naming the path:
  - an entry of DIR not admitted: NAME is a file's path under DIR, or with a
    trailing `/` a directory admitted as a tree (`ledger/`, `release/`);
  - a link anywhere, DIR itself included, or anything but a plain file or
    directory;
  - a PEM private key (`-----BEGIN ... PRIVATE KEY-----`) or OpenSSH's
    private-key magic `openssh-key-v1`, raw or base64 at any alignment;
  - any 16-byte window of a secret span found in a file raw, as hex of
    either case, or as base64 or base64url at any of the 3 byte alignments,
    the file's whitespace removed for the hex and base64 forms (a 16-byte
    window in base64 holds at least 12 bytes on a group boundary, so those
    16 characters are what is searched);
  - a secret, a blob or a file of DIR that cannot be read, or a blob
    `mksecrets spans` refuses.

The secret set is spans, not files:
  - each --secrets file whole, and also its bytes decoded when the file is
    hex text, base64 text or PEM armour (a key leaked as binary is still
    found);
  - each --blobs file's spans as `mksecrets spans` reports them (the keys
    and seeds inside a secrets blob; its header, public parts and checksum
    are not secret).
Public bytes are excluded: a 16-byte window of a span that also occurs in a
--public file (raw, or decoded from hex or base64 there) is published
already, and is dropped before the scan. Without this an ML-DSA private key
(which begins with the public key's rho) or an OpenSSH private key (which
embeds its public key) would match the public keys handed on beside it.

Spans shorter than 16 bytes, and what is left of a span between public
windows when shorter than 16 bytes, hold no 16-byte window and are not
scanned. Every real key and seed is at least 32 bytes.

A window in which one byte value fills half or more (a run of zeros and
its edges) is dropped: the McEliece private key's control bits hold long
zero runs, whose windows matched the zero PCRs 0-7 in a package's
`pcrs` and the zero-padded data of every PD ELF in `published.img` (M10
owner runs). A random window is one with probability about 2^-42, so a
random key keeps all its windows to about 1 in 10^9; the rest of a
low-entropy key is still scanned.

Control class: fail-closed verification gate over the forms listed; not a
boundary against a deliberate re-encoding (encryption, compression, another
alphabet).
"""

import argparse
import base64
import binascii
import os
import pathlib
import re
import stat
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
MKSECRETS = ["cargo", "run", "--locked", "-q", "-p", "mksecrets", "--"]
WINDOW = 16
WHITESPACE = b" \t\n\r\v\f"
URL_TO_STD = bytes.maketrans(b"-_", b"+/")
PEM_PRIVATE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
PEM_BLOCK = re.compile(rb"-----BEGIN [^\n-]+-----(.*?)-----END [^\n-]+-----", re.S)
OPENSSH_MAGIC = b"openssh-key-v1\0"
HEX_RUN = re.compile(rb"[0-9a-fA-F]{32,}")
B64_RUN = re.compile(rb"[A-Za-z0-9+/]{16,}")


class Refused(Exception):
    pass


def read(path: pathlib.Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as e:
        raise Refused(f"handoff: cannot read {what} {path}: {e}") from e


def b64_cores(data: bytes) -> list:
    """The base64 text of `data` at each of the 3 alignments, only the
    groups made of `data`'s own bytes."""
    out = []
    for a in range(3):
        groups = (len(data) - a) // 3
        if groups > 0:
            out.append(base64.b64encode(data[a:a + 3 * groups]))
    return out


def own_decodings(data: bytes) -> list:
    """A secret file's bytes, and their decoding when the whole file is hex
    or base64 text, or holds PEM armour."""
    out = [data]
    bare = data.translate(None, WHITESPACE)
    if len(bare) >= 32 and re.fullmatch(rb"[0-9a-fA-F]+", bare) and len(bare) % 2 == 0:
        out.append(bytes.fromhex(bare.decode()))
    elif len(bare) >= 16 and re.fullmatch(rb"[A-Za-z0-9+/\-_]+={0,2}", bare):
        try:
            out.append(base64.b64decode(bare.translate(URL_TO_STD), validate=True))
        except binascii.Error:
            pass
    for m in PEM_BLOCK.finditer(data):
        body = m.group(1).translate(None, WHITESPACE)
        try:
            out.append(base64.b64decode(body, validate=True))
        except binascii.Error:
            pass
    return out


def public_decodings(data: bytes) -> list:
    """A public file's bytes and every hex or base64 run in it decoded, at
    each starting parity or group offset: what it publishes in any form."""
    out = [data]
    bare = data.translate(None, WHITESPACE)
    for m in HEX_RUN.finditer(bare):
        run = m.group(0)
        for o in (0, 1):
            n = (len(run) - o) // 2 * 2
            out.append(bytes.fromhex(run[o:o + n].decode()))
    for m in B64_RUN.finditer(bare.translate(URL_TO_STD)):
        run = m.group(0)
        for o in range(4):
            n = (len(run) - o) // 4 * 4
            if n:
                out.append(base64.b64decode(run[o:o + n]))
    return out


def windows(data: bytes) -> set:
    return {data[i:i + WINDOW] for i in range(len(data) - WINDOW + 1)}


def unpublished(span: bytes, public: set) -> list:
    """`span` without its windows that occur in public: the runs of at
    least 16 bytes no public window covers."""
    covered = bytearray(len(span))
    for i in range(len(span) - WINDOW + 1):
        if span[i:i + WINDOW] in public:
            covered[i:i + WINDOW] = b"\1" * WINDOW
    runs, start = [], None
    for i, c in enumerate(bytes(covered) + b"\1"):
        if not c and start is None:
            start = i
        elif c and start is not None:
            if i - start >= WINDOW:
                runs.append(span[start:i])
            start = None
    return runs


class Needles:
    """Fixed-length strings to find in a haystack. Only every k-th position
    is probed (k = n/2) against all k-length pieces of the needles, so any
    occurrence is met by one probe; a probe that hits checks the whole
    needle around it."""

    def __init__(self, n: int):
        self.n, self.k, self.full, self.pieces = n, n // 2, set(), set()

    def add(self, needle: bytes) -> None:
        self.full.add(needle)
        for o in range(self.n - self.k + 1):
            self.pieces.add(needle[o:o + self.k])

    def find(self, hay: bytes):
        n, k = self.n, self.k
        for p in range(0, len(hay) - k + 1, k):
            if hay[p:p + k] in self.pieces:
                for i in range(max(0, p - (n - k)), min(p, len(hay) - n) + 1):
                    if hay[i:i + n] in self.full:
                        return i
        return None


def low_entropy(window: bytes) -> bool:
    return max(window.count(b) for b in set(window)) * 2 >= len(window)


class SecretSet:
    def __init__(self, spans: list):
        self.raw, self.hex, self.b64 = Needles(WINDOW), Needles(2 * WINDOW), Needles(WINDOW)
        for s in spans:
            for i in range(len(s) - WINDOW + 1):
                if not low_entropy(s[i:i + WINDOW]):
                    self.raw.add(s[i:i + WINDOW])
                    self.hex.add(s[i:i + WINDOW].hex().encode())
            for core in b64_cores(s):
                for i in range(0, len(core) - WINDOW + 1, 4):
                    if not low_entropy(base64.b64decode(core[i:i + WINDOW])):
                        self.b64.add(core[i:i + WINDOW])
        self.empty = not self.raw.full

    def found(self, data: bytes):
        """The form a secret window is found in, or None."""
        if self.empty:
            return None
        bare = data.translate(None, WHITESPACE)
        for form, needles, hay in (("raw", self.raw, data), ("hex", self.hex, bare.lower()),
                                   ("base64", self.b64, bare.translate(URL_TO_STD))):
            if needles.find(hay) is not None:
                return form
        return None


def marker(data: bytes):
    if PEM_PRIVATE.search(data):
        return "a PEM private key"
    if OPENSSH_MAGIC[:-1] in data:
        return "an OpenSSH private key"
    b64 = data.translate(None, WHITESPACE).translate(URL_TO_STD)
    for prefix in (b"", b"\0", b"\0\0"):
        enc = base64.b64encode(prefix + OPENSSH_MAGIC)
        core = enc[4 if prefix else 0:4 * ((len(prefix) + len(OPENSSH_MAGIC)) // 3)]
        if core in b64:
            return "an OpenSSH private key (base64)"
    return None


def blob_spans(blob: pathlib.Path, mksecrets: list) -> list:
    data = read(blob, "the secrets blob")
    try:
        # Absolute: mksecrets runs in the checkout, not the caller's directory.
        r = subprocess.run([*map(str, mksecrets), "spans", os.path.abspath(blob)], capture_output=True, text=True, cwd=ROOT,
                           timeout=600)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"handoff: mksecrets spans {blob}: {e}") from e
    if r.returncode != 0:
        raise Refused(f"handoff: mksecrets spans {blob} refused: {(r.stderr or r.stdout).strip()}")
    spans = []
    for line in r.stdout.splitlines():
        m = re.fullmatch(r"(\d+) (\d+)", line)
        if not m or int(m[1]) + int(m[2]) > len(data) or not int(m[2]):
            raise Refused(f"handoff: mksecrets spans {blob} printed {line!r}")
        spans.append(data[int(m[1]):int(m[1]) + int(m[2])])
    if not spans:
        raise Refused(f"handoff: mksecrets spans {blob} printed no span")
    return spans


def secret_set(secrets, blobs=(), public=(), mksecrets=None) -> SecretSet:
    if not secrets and not blobs:
        raise Refused("handoff: no secret given; the check needs the producer's secrets")
    published = set()
    for p in public:
        for d in public_decodings(read(pathlib.Path(p), "the public file")):
            published |= windows(d)
    spans = [s for p in secrets for s in own_decodings(read(pathlib.Path(p), "the secret"))]
    spans += [s for b in blobs for s in blob_spans(pathlib.Path(b), mksecrets or MKSECRETS)]
    return SecretSet([run for s in spans for run in unpublished(s, published)])


def admitted(rel: str, files: set, trees: list) -> bool:
    return rel in files or any(rel.startswith(t) for t in trees)


def on_the_way(rel: str, files: set, trees: list) -> bool:
    """A directory that is, holds or lies inside an admitted name."""
    d = rel + "/"
    return any(d.startswith(t) or t.startswith(d) for t in trees) or any(f.startswith(d) for f in files)


def check(dir, admit, secrets, blobs=(), public=(), mksecrets=None) -> None:
    """Refuses (Refused) unless `dir` passes; see the module text."""
    root = pathlib.Path(dir)
    names = list(admit)
    if not names or any(not n or n.startswith("/") or ".." in n.split("/") for n in names):
        raise Refused(f"handoff: --admit {names}: each name is a path under the directory")
    trees = [n for n in names if n.endswith("/")]
    files = {n for n in names if not n.endswith("/")}
    if root.is_symlink() or not root.is_dir():
        raise Refused(f"handoff: {root} is not a directory")
    found = secret_set(secrets, blobs, public, mksecrets)
    pending = [root]
    while pending:
        d = pending.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError as e:
            raise Refused(f"handoff: cannot list {d}: {e}") from e
        for e in entries:
            path = pathlib.Path(e.path)
            rel = path.relative_to(root).as_posix()
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                raise Refused(f"handoff: {path} is a link; a handed-on directory holds plain files only")
            if stat.S_ISDIR(mode):
                if not on_the_way(rel, files, trees):
                    raise Refused(f"handoff: {path} is not admitted (admitted: {' '.join(sorted(names))})")
                pending.append(path)
                continue
            if not stat.S_ISREG(mode):
                raise Refused(f"handoff: {path} is not a plain file")
            if not admitted(rel, files, trees):
                raise Refused(f"handoff: {path} is not admitted (admitted: {' '.join(sorted(names))})")
            data = read(path, "the handed-on file")
            what = marker(data)
            if what:
                raise Refused(f"handoff: {path} holds {what}; do not hand {root} on")
            form = found.found(data)
            if form:
                raise Refused(f"handoff: {path} holds a secret's bytes ({form}); do not hand {root} on")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="handoff.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("dir")
    c.add_argument("--admit", nargs="+", required=True)
    c.add_argument("--secrets", nargs="*", default=[])
    c.add_argument("--blobs", nargs="*", default=[])
    c.add_argument("--public", nargs="*", default=[])
    a = ap.parse_args(argv)
    try:
        check(a.dir, a.admit, a.secrets, a.blobs, a.public)
    except Refused as e:
        print(e, file=sys.stderr)
        return 1
    print(f"handoff: {a.dir} holds only {' '.join(a.admit)}, no secret found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
