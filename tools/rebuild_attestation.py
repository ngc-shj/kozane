"""The rebuild attestation (M11 plan D16): its canonical text, rendered by
tools/rebuild and parsed by tools/rebuild verify and sigsum-monitor's
receive-attestation alike, so the two can never read one differently.

    kozane-rebuild-v1
    manifest_sha256=<64 hex>
    commit=<40 hex>
    result=match | result=mismatch:<manifest field>
    image=sha256:<64 hex>
    ct=pass | ct=fail

Exactly these lines, in this order, each ending in a newline, nothing
after. A missing or unknown `ct` is refused (T100); `ct=fail` parses, and a
consumer reports it as `ct-fail` rather than counting the match (T84, T95).
The signature is raw 64-byte Ed25519 over these bytes, checked by
`release check-rebuild-sig`; this module checks only the text.
"""
import re

DOMAIN = "kozane-rebuild-v1"
ATTESTATION_MAX = 4096
KEYS = ("manifest_sha256", "commit", "result", "image", "ct")
FIELD = r"[a-z0-9_]{1,64}"
VALUES = {
    "manifest_sha256": re.compile(r"[0-9a-f]{64}"),
    "commit": re.compile(r"[0-9a-f]{40}"),
    "result": re.compile(rf"match|mismatch:{FIELD}"),
    "image": re.compile(r"sha256:[0-9a-f]{64}"),
    "ct": re.compile(r"pass|fail"),
}


class Malformed(Exception):
    pass


def render(fields: dict) -> bytes:
    """The canonical attestation of `fields` (every key in KEYS), refused
    when any value is not one the parser takes back."""
    if set(fields) != set(KEYS):
        raise Malformed(f"the attestation's fields are {sorted(fields)}, not {sorted(KEYS)}")
    data = (DOMAIN + "\n" + "".join(f"{k}={fields[k]}\n" for k in KEYS)).encode()
    if parse(data) != fields:
        raise Malformed("the attestation does not parse back to its fields")
    return data


def parse(data: bytes) -> dict:
    """The fields of a canonical attestation, or Malformed saying why."""
    if len(data) > ATTESTATION_MAX:
        raise Malformed(f"the attestation is more than {ATTESTATION_MAX} bytes")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise Malformed("the attestation is not ASCII")
    if not text.endswith("\n"):
        raise Malformed("the attestation does not end in a newline")
    lines = text[:-1].split("\n")
    if lines[0] != DOMAIN:
        raise Malformed(f"the attestation does not begin with the {DOMAIN} line")
    if len(lines) != 1 + len(KEYS):
        raise Malformed(f"the attestation has {len(lines) - 1} field lines, not {len(KEYS)}")
    fields = {}
    for key, line in zip(KEYS, lines[1:]):
        k, eq, v = line.partition("=")
        if k != key or not eq:
            raise Malformed(f"the attestation names {k!r} where {key} belongs")
        if not VALUES[key].fullmatch(v):
            raise Malformed(f"the attestation's {key}={v!r} is not a value it takes")
        fields[key] = v
    return fields
