"""One docker job at a time on a host (ops automation plan N6).

Every step that builds or runs build containers (verify-tag --build,
keyhost-ops, rebuild-ops, gateway-ops prepare) holds this lock for its
whole run; a second refuses and names the holder. It is flock(2) on one
file per host, so the kernel releases it when the holder dies: no stale
lock exists, a SIGKILL included. The holder's name is written beside it
(`<lock>.holder`) once the lock is held; it is only read to name the
holder in a refusal, never to decide.

    with oplock.held(oplock.default_path(), "verify-tag --build v0.4.0"):
        ...

This keeps RM11-10's condition (no other build on this docker while D18
runs) when no operator watches.
"""

import contextlib
import fcntl
import os
import pathlib
import platform
import stat
import tempfile
import time

# Linux: /run is a tmpfs every boot empties; the drivers that take the
# lock there run as root, in a directory of root's alone (0700, made on
# first use), so no other account can hold or pre-create it (/run/lock is
# 1777). macOS: the drivers run as the owner, and Docker Desktop is the
# owner's.
LINUX_DIR = "/run/kozane"
LINUX_PATH = f"{LINUX_DIR}/docker.lock"
MACOS_PATH = "~/.kozane-docker.lock"
HOLDER_MAX = 512


class Busy(Exception):
    pass


def default_path() -> pathlib.Path:
    return pathlib.Path(os.path.expanduser(MACOS_PATH if platform.system() == "Darwin" else LINUX_PATH))


def private_dir(d: pathlib.Path):
    """`d` made 0700 when absent; Busy when it is a link, not a directory,
    not the caller's, or open to any other account."""
    try:
        os.mkdir(d, 0o700)
    except FileExistsError:
        pass
    except OSError as e:
        raise Busy(f"{d}: {e.strerror}; the lock's directory is made by root") from None
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise Busy(f"{d} is not a directory of uid {os.geteuid()} with mode 0700 (mode "
                   f"{stat.S_IMODE(st.st_mode):04o}, uid {st.st_uid}, a link is not followed); remove it to take "
                   "the lock")


def holder_of(path: pathlib.Path) -> str:
    """The name the holder wrote beside the lock, or why it cannot be read."""
    try:
        fd = os.open(f"{path}.holder", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        return f"an unnamed holder ({path}.holder: {e.strerror})"
    with os.fdopen(fd, "rb") as f:
        text = f.read(HOLDER_MAX).decode(errors="replace").strip()
    return text or "an unnamed holder"


@contextlib.contextmanager
def held(path: pathlib.Path, name: str):
    """Hold the host's lock at `path` as `name`, or raise Busy naming the
    holder. The lock file is opened without following a link and must be
    the caller's own: one another user made (a sticky directory lets them)
    is refused rather than shared. In LINUX_DIR, that directory is
    checked first (private_dir)."""
    path = pathlib.Path(path)
    if path.parent == pathlib.Path(LINUX_DIR):
        private_dir(path.parent)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise Busy(f"{path} is not a regular file of uid {os.geteuid()}; remove it to take the lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy(f"{path} is held by {holder_of(path)}: one docker job at a time on this host "
                       "(N6); run again when it ends") from None
        tmp = tempfile.NamedTemporaryFile("w", dir=path.parent, prefix=f".{path.name}.holder.", delete=False)
        try:
            with tmp:
                tmp.write(f"{name} (pid {os.getpid()}, since {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})\n")
            os.replace(tmp.name, f"{path}.holder")
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp.name)
            raise
        yield
    finally:
        os.close(fd)
