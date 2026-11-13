"""tools/pin.py, the one reader of the genesis-roster pin (M10 deploy plan
D6). Every refusal sits beside the nearest value that passes.

Usage: python3 tests/tools/test_pin.py
Prints "PIN-CASES <n>" and exits non-zero on any mismatch.
"""

import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import pin  # noqa: E402

GOOD = "ab" * 32


def refused(f) -> bool:
    try:
        f()
    except pin.PinError:
        return True
    return False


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
            ok = not refused(lambda: pin.read_file(f)) and pin.read_file(f) == GOOD
        else:
            ok = refused(lambda: pin.read_file(f))
        out.append((f"file {name}", ok))
    out.append(("file deny: missing", refused(lambda: pin.read_file(d / "absent"))))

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
    out.append(("binary deny: another pin", refused(lambda: pin.check(other, roster))))
    loose = binary("loose", f'printf "{GOOD}\\n\\n"\n')
    out.append(("binary deny: the pin with a second LF", refused(lambda: pin.check(loose, roster))))
    spaced = binary("spaced", f'printf "{GOOD}  \\n"\n')
    out.append(("binary deny: the pin with trailing spaces", refused(lambda: pin.check(spaced, roster))))
    failing = binary("failing", f'printf "{GOOD}\\n"; exit 3\n')
    out.append(("binary deny: a non-zero exit", refused(lambda: pin.check(failing, roster))))
    out.append(("binary deny: missing", refused(lambda: pin.check(d / "nope", roster))))
    out.append(("binary deny: a missing roster file", refused(lambda: pin.check(good, d / "absent"))))
    out.append(("cli allow: exit 0 on agreement", pin.main(["check", str(good), str(roster)]) == 0))
    out.append(("cli deny: exit 1 on disagreement", pin.main(["check", str(other), str(roster)]) == 1))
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
