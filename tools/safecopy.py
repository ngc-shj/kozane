"""Copying a caller's file or tree into a private directory without
following a link (M10 deploy plan D4, N7): what root reads from a
directory another user can write. tools/provision and tools/host-setup
both copy their inputs through `copy_in` and read only the copy.

Every component below `src` is opened through its parent's descriptor with
O_NOFOLLOW, so swapping a directory for a link mid-walk cannot redirect the
read; a link, a device or a FIFO is refused, and so is a file above
LIMIT bytes (refused by name, never truncated). A caller may also bound
the whole tree: its bytes, counted as they are read (a sparse file counts
what it reads as), and how many directories deep it goes.
"""

import os
import pathlib
import stat

# The largest input is a release's published.img (about 10 MB) or a ledger
# slot (4.5 MiB); anything larger is not one of ours.
LIMIT = 64 << 20


class CopyError(ValueError):
    pass


def copy_in(src, dst: pathlib.Path, limit: int = LIMIT, total: int = None, depth: int = None) -> pathlib.Path:
    """`src` (a regular file or a tree of them) copied to the new path `dst`:
    no file past `limit` bytes, at most `total` bytes in all and `depth`
    directories deep (`src` the first), when given."""
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise CopyError(f"{src}: {e.strerror}")
    try:
        _copy_fd(fd, pathlib.Path(dst), str(src), limit, [total, total], depth)
    finally:
        os.close(fd)
    return pathlib.Path(dst)


def _copy_fd(fd: int, dst: pathlib.Path, shown: str, limit: int, left: list, depth: int):
    """`left` is [the bytes the tree may still hold, its total], shared
    by the whole walk."""
    mode = os.fstat(fd).st_mode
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
                _copy_fd(child, dst / name, f"{shown}/{name}", limit, left, None if depth is None else depth - 1)
            finally:
                os.close(child)
    else:
        raise CopyError(f"{shown} is not a regular file or a directory")
