"""tools/pin.py, the one reader of the genesis-roster pin (M10 deploy plan
D6). Every refusal sits beside the nearest value that passes, and names
what it refused.

Usage: python3 tests/tools/test_pin.py
Prints "PIN-CASES <n>" and exits non-zero on any mismatch.
"""

import contextlib
import io
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import pin  # noqa: E402

GOOD = "ab" * 32
MALFORMED = "is not 64 lowercase hex digits and LF"


def refused(f) -> str | None:
    """The PinError's message, or None when `f` passes."""
    try:
        f()
    except pin.PinError as e:
        return str(e)
    return None


def denied(why: str | None, needle: str) -> bool:
    return why is not None and needle in why


def cases(d: pathlib.Path) -> list:
    out = []
    files = {
        "allow: 64 lowercase hex and LF": (GOOD + "\n").encode(),
        "deny: no LF": GOOD.encode(),
        "deny: CRLF": (GOOD + "\r\n").encode(),
        "deny: two LFs": (GOOD + "\n\n").encode(),
        "deny: uppercase": (GOOD.upper() + "\n").encode(),
        "deny: 63 digits": (GOOD[:63] + "\n").encode(),
        "deny: 65 digits": (GOOD + "a\n").encode(),
        "deny: a pin then more bytes": (GOOD + "\n" + "x" * 100).encode(),
        "deny: not UTF-8": b"\xff" * 64 + b"\n",
        "deny: empty": b"",
    }
    for name, data in files.items():
        f = d / f"pin-{len(out)}"
        f.write_bytes(data)
        if name.startswith("allow"):
            ok = refused(lambda: pin.read_file(f)) is None and pin.read_file(f) == GOOD
        else:
            ok = denied(refused(lambda: pin.read_file(f)), f"{f} {MALFORMED}")
        out.append((f"file {name}", ok))
    out.append(("file deny: missing", denied(refused(lambda: pin.read_file(d / "absent")),
                                            f"{d / 'absent'}: No such file")))

    roster = d / "roster.sha256"
    roster.write_text(GOOD + "\n")

    def binary(name: str, body: str) -> pathlib.Path:
        b = d / name
        b.write_text("#!/bin/sh\n" + body)
        b.chmod(0o755)
        return b

    good = binary("good", f'[ "$1" = --genesis-pin ] && printf "{GOOD}\\n"\n')
    out.append(("binary allow: prints the roster's pin", pin.check(good, roster) == GOOD))
    other = binary("other", f'printf "{"cd" * 32}\\n"\n')
    out.append(("binary deny: another pin", denied(refused(lambda: pin.check(other, roster)),
                                                   f"carries genesis pin {'cd' * 32}, {roster} is {GOOD}")))
    loose = binary("loose", f'printf "{GOOD}\\n\\n"\n')
    out.append(("binary deny: the pin with a second LF", denied(refused(lambda: pin.check(loose, roster)),
                                                                f"{loose} --genesis-pin's output {MALFORMED}")))
    spaced = binary("spaced", f'printf "{GOOD}  \\n"\n')
    out.append(("binary deny: the pin with trailing spaces", denied(refused(lambda: pin.check(spaced, roster)),
                                                                    f"{spaced} --genesis-pin's output {MALFORMED}")))
    failing = binary("failing", f'printf "{GOOD}\\n"; exit 3\n')
    out.append(("binary deny: a non-zero exit", denied(refused(lambda: pin.check(failing, roster)),
                                                       f"{failing} --genesis-pin exited 3")))
    out.append(("binary deny: missing", denied(refused(lambda: pin.check(d / "nope", roster)),
                                               f"{d / 'nope'} --genesis-pin: ")))
    out.append(("binary deny: a missing roster file", denied(refused(lambda: pin.check(good, d / "absent")),
                                                             f"{d / 'absent'}: No such file")))
    out.append(("cli allow: exit 0 on agreement", pin.main(["check", str(good), str(roster)]) == 0))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = pin.main(["check", str(other), str(roster)])
    out.append(("cli deny: exit 1 on disagreement", rc == 1 and f"pin: {other} carries genesis pin" in err.getvalue()))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pin-") as d:
        results = cases(pathlib.Path(d))
    bad = 0
    for name, ok in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    print(f"PIN-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
