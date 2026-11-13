"""The genesis-roster pin, as every tool reads it (M10 deploy plan D6).

One format, one place: a pin is 64 lowercase hex digits and one LF, in a
roster.sha256 file and on `policy --genesis-pin`'s stdout alike. keyhost,
keyhost-docker, tools/provision, sigsum-submit, sigsum-monitor and
host-setup each compare the shipped policy build's compiled-in pin with the
key host's roster.sha256 through these functions, and wrap PinError in their
own refusal. A missing, unreadable, undecodable or malformed value is a
refusal, never a pass.

Usage: pin.py check POLICY_BIN ROSTER_SHA256   (exit 0 when they agree)
"""

import re
import subprocess
import sys

PIN_LINE = re.compile(rb"[0-9a-f]{64}\n")
# One byte past a pin: a longer file is malformed, not truncated to a pin.
READ_LIMIT = 66
TIMEOUT = 60


class PinError(ValueError):
    pass


def parse(data: bytes, what: str) -> str:
    """The pin `data` holds, without its LF."""
    if not PIN_LINE.fullmatch(data):
        raise PinError(f"{what} is not 64 lowercase hex digits and LF")
    return data[:64].decode()


def read_file(path) -> str:
    try:
        with open(path, "rb") as f:
            data = f.read(READ_LIMIT)
    except OSError as e:
        raise PinError(f"{path}: {e.strerror or e}")
    return parse(data, str(path))


def of_binary(binary) -> str:
    """The pin `binary --genesis-pin` prints, strictly parsed."""
    try:
        r = subprocess.run([str(binary), "--genesis-pin"], capture_output=True, timeout=TIMEOUT)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PinError(f"{binary} --genesis-pin: {e}")
    if r.returncode != 0:
        raise PinError(f"{binary} --genesis-pin exited {r.returncode}: "
                       f"{r.stderr.decode(errors='replace').strip()!r}")
    return parse(r.stdout, f"{binary} --genesis-pin's output")


def check(binary, roster_file) -> str:
    """The pin, when `binary` carries the one `roster_file` names."""
    want = read_file(roster_file)
    got = of_binary(binary)
    if got != want:
        raise PinError(f"{binary} carries genesis pin {got}, {roster_file} is {want}")
    return got


def main(argv) -> int:
    if len(argv) != 3 or argv[0] != "check":
        print("usage: pin.py check POLICY_BIN ROSTER_SHA256", file=sys.stderr)
        return 2
    try:
        check(argv[1], argv[2])
    except PinError as e:
        print(f"pin: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
