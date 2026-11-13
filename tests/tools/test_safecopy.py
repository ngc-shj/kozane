"""tools/safecopy.py: what root copies out of a directory another user can
write (M10 deploy plan D4, N7). Each refusal sits beside the nearest copy
that succeeds.

Usage: python3 tests/tools/test_safecopy.py
Prints "SAFECOPY-CASES <n>" and exits non-zero on any mismatch.
"""

import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import safecopy  # noqa: E402


def refused(src, dst, **kw) -> bool:
    try:
        safecopy.copy_in(src, dst, **kw)
    except safecopy.CopyError:
        return True
    return False


def cases(d: pathlib.Path) -> list:
    out = []
    src = d / "src"
    (src / "sub").mkdir(parents=True)
    (src / "a").write_bytes(b"a" * 10)
    (src / "sub" / "b").write_bytes(b"b" * 3)
    dst = safecopy.copy_in(src, d / "copy")
    out.append(("allow: a tree is copied byte for byte",
                (dst / "a").read_bytes() == b"a" * 10 and (dst / "sub" / "b").read_bytes() == b"b" * 3))
    out.append(("allow: a file at exactly the limit", safecopy.copy_in(src / "a", d / "at", limit=10).read_bytes()
                == b"a" * 10))
    out.append(("deny: a file one byte over the limit, not truncated", refused(src / "a", d / "over", limit=9)
                and not (d / "over").exists()))
    (d / "secret").write_bytes(b"s")
    os.symlink(d / "secret", d / "link")
    out.append(("deny: a link at the top", refused(d / "link", d / "c1")))
    linked = d / "linked"
    (linked / "sub").mkdir(parents=True)
    os.symlink(d / "secret", linked / "sub" / "x")
    out.append(("deny: a link inside the tree", refused(linked, d / "c2")
                and not (d / "c2" / "sub" / "x").exists()))
    dirlink = d / "dirlink"
    dirlink.mkdir()
    os.symlink(src / "sub", dirlink / "sub")
    out.append(("deny: a directory link inside the tree", refused(dirlink, d / "c3")))
    os.mkfifo(d / "fifo")
    out.append(("deny: a FIFO", refused(d / "fifo", d / "c4")))
    out.append(("deny: a missing source", refused(d / "absent", d / "c5")))
    (d / "taken").write_bytes(b"t")
    out.append(("deny: an existing destination is never written", refused(src / "a", d / "taken")
                and (d / "taken").read_bytes() == b"t"))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="safecopy-") as d:
        results = cases(pathlib.Path(d))
    bad = 0
    for name, ok in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    print(f"SAFECOPY-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
