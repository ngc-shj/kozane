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
    out += owner_cases(d, src)
    out += top_cases(d)
    return out


def refused_below(src, dst, top) -> bool:
    """copy_in(top=) refused it as CopyError, nothing at dst."""
    try:
        safecopy.copy_in(src, dst, top=top)
    except safecopy.CopyError:
        return not os.path.lexists(dst)
    except Exception:  # any other failure (a crash past a dropped check) is no refusal
        return False
    return False


def top_cases(d: pathlib.Path) -> list:
    """top= (R51): `src` a relative path below top, each component opened
    with O_NOFOLLOW from its parent's descriptor."""
    top = d / "top"
    (top / "a").mkdir(parents=True)
    (top / "a" / "b").write_bytes(b"below")
    (d / "elsewhere").mkdir()
    (d / "elsewhere" / "b").write_bytes(b"elsewhere")
    os.symlink(d / "elsewhere", top / "via")
    os.symlink(top, d / "toplink")
    out = [("allow: top= copies a/b below top",
            safecopy.copy_in("a/b", d / "t1", top=top).read_bytes() == b"below"),
           ("deny: top= refuses a path through a link to a directory", refused_below("via/b", d / "t2", top)),
           ("deny: top= refuses a .. component", refused_below("../elsewhere/b", d / "t3", top)),
           ("deny: top= refuses an absolute src", refused_below(str(d / "elsewhere" / "b"), d / "t4", top)),
           ("deny: top= refuses an empty src", refused_below(".", d / "t5", top)),
           ("deny: top= refuses a top that is a link", refused_below("a/b", d / "t6", d / "toplink"))]
    return out


def owner_cases(d: pathlib.Path, src: pathlib.Path) -> list:
    """owner= (M11 ops plan C9): every component's fstat uid. The test's
    uid owns every file it makes, so a component of another owner is one
    whose fstat says so (the filesystem's answer, stood in for)."""
    uid = os.getuid()
    out = [("allow: owner= of the tree's own uid copies it",
            (safecopy.copy_in(src, d / "o1", owner=uid) / "sub" / "b").read_bytes() == b"b" * 3),
           ("deny: owner= of another uid refuses the tree, nothing copied",
            refused(src, d / "o2", owner=uid + 1) and not (d / "o2").exists())]
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        if os.readlink(f"/proc/self/fd/{fd}").endswith("/src/sub/b"):
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid + 1, *tuple(st)[5:]))
        return st
    safecopy.os.fstat = fstat
    try:
        out.append(("deny: owner= refuses a file deep in the tree of another uid",
                    refused(src, d / "o3", owner=uid)))
        out.append(("allow: without owner= that file is copied", (safecopy.copy_in(src, d / "o4") / "sub/b").exists()))
    finally:
        safecopy.os.fstat = real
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
