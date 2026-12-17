"""Copying a caller's file or tree into a private directory without
following a link (M10 deploy plan D4, N7): what root reads from a
directory another user can write. tools/provision and tools/host-setup
both copy their inputs through `copy_in` and read only the copy.

Every component below `src` is opened through its parent's descriptor with
O_NOFOLLOW, so swapping a directory for a link mid-walk cannot redirect the
read; a link, a device or a FIFO is refused, and so is a file above
LIMIT bytes (refused by name, never truncated). A caller may also bound
the whole tree: its bytes, counted as they are read (a sparse file counts
what it reads as), and how many directories deep it goes; and name the
one uid every component must belong to (`owner`, by fstat of what was
opened: the monitor's ingest of what kozane-link stored, M11 C9). With
`top`, `src` is a path below that directory and each of its components is
opened with O_NOFOLLOW too: what root reads from a directory another user
can write whose members it names (gateway-ops' NODEDIR and spool, R51).
"""

import os
import pathlib
import stat

# The largest input is a release's published.img (about 10 MB) or a ledger
# slot (4.5 MiB); anything larger is not one of ours.
LIMIT = 64 << 20


class CopyError(ValueError):
    pass


def copy_in(src, dst: pathlib.Path, limit: int = LIMIT, total: int = None, depth: int = None,
            owner: int = None, top=None) -> pathlib.Path:
    """`src` (a regular file or a tree of them) copied to the new path `dst`:
    no file past `limit` bytes, at most `total` bytes in all and `depth`
    directories deep (`src` the first), and every component owned by uid
    `owner`, when given; `src` relative to the directory `top`, every
    component of both but top's parents opened with O_NOFOLLOW, when given."""
    shown = str(src) if top is None else str(pathlib.Path(top) / src)
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK) if top is None else _open_below(top, src)
    except OSError as e:
        raise CopyError(f"{shown}: {e.strerror}")
    try:
        _copy_fd(fd, pathlib.Path(dst), shown, limit, [total, total], depth, owner)
    finally:
        os.close(fd)
    return pathlib.Path(dst)


def _open_below(top, src) -> int:
    parts = pathlib.PurePosixPath(src).parts
    if not parts or any(p in ("/", "..", ".") for p in parts):
        raise OSError(0, f"not a path below {top}")
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    for part in parts[:-1]:
        try:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        finally:
            os.close(fd)
        fd = nxt
    try:
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)


def _copy_fd(fd: int, dst: pathlib.Path, shown: str, limit: int, left: list, depth: int, owner: int = None):
    """`left` is [the bytes the tree may still hold, its total], shared
    by the whole walk."""
    st = os.fstat(fd)
    if owner is not None and st.st_uid != owner:
        raise CopyError(f"{shown} is owned by uid {st.st_uid}, not {owner}")
    mode = st.st_mode
    if stat.S_ISREG(mode):
        cap = limit if left[0] is None else min(limit, left[0])
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(cap + 1)
        if len(data) > limit:
            raise CopyError(f"{shown} is larger than {limit} bytes")
        if len(data) > cap:
            raise CopyError(f"{shown} passes the {left[1]} bytes the whole may hold")
        if left[0] is not None:
            left[0] -= len(data)
        try:
            out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            raise CopyError(f"{dst}: {e.strerror}")
        with os.fdopen(out, "wb") as f:
            f.write(data)
    elif stat.S_ISDIR(mode):
        if depth is not None and depth < 1:
            raise CopyError(f"{shown} is a directory deeper than the tree may go")
        try:
            dst.mkdir(mode=0o700)
        except OSError as e:
            raise CopyError(f"{dst}: {e.strerror}")
        for name in sorted(os.listdir(fd)):
            try:
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            except OSError as e:
                raise CopyError(f"{shown}/{name}: {e.strerror}")
            try:
                _copy_fd(child, dst / name, f"{shown}/{name}", limit, left, None if depth is None else depth - 1, owner)
            finally:
                os.close(child)
    else:
        raise CopyError(f"{shown} is not a regular file or a directory")
