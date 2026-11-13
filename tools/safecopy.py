"""Copying a caller's file or tree into a private directory without
following a link (M10 deploy plan D4, N7): what root reads from a
directory another user can write. tools/provision and tools/host-setup
both copy their inputs through `copy_in` and read only the copy.

Every component below `src` is opened through its parent's descriptor with
O_NOFOLLOW, so swapping a directory for a link mid-walk cannot redirect the
read; a link, a device or a FIFO is refused, and so is a file above
LIMIT bytes (refused by name, never truncated).
"""

import os
import pathlib
import stat

# The largest input is a release's published.img (about 10 MB) or a ledger
# slot (4.5 MiB); anything larger is not one of ours.
LIMIT = 64 << 20


class CopyError(ValueError):
    pass


def copy_in(src, dst: pathlib.Path, limit: int = LIMIT) -> pathlib.Path:
    """`src` (a regular file or a tree of them) copied to the new path `dst`."""
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise CopyError(f"{src}: {e.strerror}")
    try:
        _copy_fd(fd, pathlib.Path(dst), str(src), limit)
    finally:
        os.close(fd)
    return pathlib.Path(dst)


def _copy_fd(fd: int, dst: pathlib.Path, shown: str, limit: int):
    mode = os.fstat(fd).st_mode
    if stat.S_ISREG(mode):
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(limit + 1)
        if len(data) > limit:
            raise CopyError(f"{shown} is larger than {limit} bytes")
        try:
            out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as e:
            raise CopyError(f"{dst}: {e.strerror}")
        with os.fdopen(out, "wb") as f:
            f.write(data)
    elif stat.S_ISDIR(mode):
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
                _copy_fd(child, dst / name, f"{shown}/{name}", limit)
            finally:
                os.close(child)
    else:
        raise CopyError(f"{shown} is not a regular file or a directory")
