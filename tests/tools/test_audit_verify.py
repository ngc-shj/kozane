"""`tools/audit-verify` over synthetic captures (M8 plan C10): a device
model here prints lines with their ` seq=` trailers, keeps the chain and
signs checkpoints with a test Ed25519 key made for the run (never a
committed key), as `audit` and `auditkey` do. Each deny names its cause
and sits beside the nearest allow, which differs from it in that one
respect.

Usage: python3 tests/tools/test_audit_verify.py   (in the dev container)
Prints "AUDIT-VERIFY-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import os
import pathlib
import struct
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/audit-verify"
H0 = hashlib.sha256(b"kozane-audit-v1\0").digest()
SIG_DOMAIN = b"kozane-audit-checkpoint-v1\0"
SRK = bytes.fromhex("000b") + hashlib.sha256(b"test srk").digest()
OTHER_SRK = bytes.fromhex("000b") + hashlib.sha256(b"another srk").digest()
RESET_AT_PROVISION = 4
# Lines the firmware prints between boots: no trailer, skipped.
FIRMWARE = [b"U-Boot 2025.01 (kozane)", b"kozane: measured", b"MON: booting"]


class Key:
    def __init__(self):
        self.private = Ed25519PrivateKey.generate()
        raw = self.private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pub = raw.hex() + "\n"


class Device:
    """One boot's `audit` and `auditkey`: lines numbered from `start`, the
    chain from `chain`, checkpoints signed by `key` for this identity."""

    def __init__(self, key: Key, boot_id: bytes, reset: int, restart: int = 0, srk: bytes = SRK,
                 start: int = 0, chain: bytes = H0):
        self.key, self.srk, self.boot_id, self.reset, self.restart = key, srk, boot_id, reset, restart
        self.seq, self.chain, self.lost, self.lines = start, chain, 0, []

    def line(self, text: str) -> bytes:
        raw = f"{text} seq={self.seq}".encode()
        self.chain = hashlib.sha256(self.chain + raw).digest()
        self.seq += 1
        self.lines.append(raw)
        return raw

    def signed_text(self, lost=None, identity=None) -> str:
        srk, boot_id, reset, restart = identity or (self.srk, self.boot_id, self.reset, self.restart)
        lost = self.lost if lost is None else lost
        msg = SIG_DOMAIN + srk + boot_id + struct.pack(">IIQ", reset, restart, self.seq) + self.chain + \
            struct.pack(">Q", lost)
        sig = self.key.private.sign(msg)
        return (f"audit: checkpoint srk={srk.hex()} boot={boot_id.hex()} reset={reset} restart={restart} "
                f"chain={self.chain.hex()} lost={lost} sig={sig.hex()}")

    def checkpoint(self, **kw) -> bytes:
        return self.line(self.signed_text(**kw))

    def unsigned(self, reason: int) -> bytes:
        return self.line(f"audit: checkpoint boot=unavailable chain={self.chain.hex()} lost={self.lost} "
                         f"sig=unavailable reason={reason}")

    def events(self, n: int, src: str = "ingress"):
        for i in range(n):
            self.line(f"audit: src={src} ArpReplied total={i + 1} lost=0")


def ready_boot(key: Key, boot_id: bytes, reset: int, restart: int = 0, tail: int = 3, srk: bytes = SRK) -> Device:
    """A healthy boot: audit's and the PDs' ready lines, policy's version
    lines, the ready checkpoint, then `tail` event lines."""
    d = Device(key, boot_id, reset, restart, srk)
    d.line("audit: ready")
    for pd in ("eth_out", "eth_in", "ingress", "inner", "data", "hs", "pq", "tls"):
        d.line(f"{pd}: ready")
    d.line("policy: accepted version=0 slot=A lost=0")
    d.line("policy: release_seq=1 lost=0")
    d.line("policy: ready")
    d.checkpoint()
    d.events(tail)
    return d


ROOT_BYTES = bytes(range(32))


def logged_lines(size: int = 2**32 + 2, log: int = 1, root: bytes = ROOT_BYTES) -> list:
    """The ten `policy logged` lines (M10 plan C3), in `audit`'s order."""
    words = [f"policy: logged root{i}={root[4 * i:4 * i + 4].hex()} lost=0" for i in range(8)]
    return [f"policy: logged log={log} size_low={size & 0xffffffff} lost=0",
            f"policy: logged size_high={size >> 32} lost=0"] + words


def logged_boot(key: Key, boot_id: bytes, reset: int, lines: list) -> Device:
    """`ready_boot` with `lines` between policy's version lines and its
    ready line, as `policy` emits them."""
    d = Device(key, boot_id, reset)
    d.line("audit: ready")
    for pd in ("eth_out", "eth_in", "ingress", "inner", "data", "hs", "pq", "tls"):
        d.line(f"{pd}: ready")
    d.line("policy: accepted version=0 slot=A lost=0")
    d.line("policy: release_seq=1 lost=0")
    for text in lines:
        d.line(text)
    d.line("policy: ready")
    d.checkpoint()
    d.events(3)
    return d


def capture(*boots, raw=None) -> bytes:
    """The UART text: firmware lines before each boot, CR CR LF endings as
    QEMU's pty gives them."""
    out = []
    for b in boots:
        out += FIRMWARE
        out += b if isinstance(b, list) else b.lines
    return b"".join(line + b"\r\r\n" for line in (raw if raw is not None else out))


def record(srk: bytes = SRK, reset: int = RESET_AT_PROVISION) -> str:
    return (f"body_sha256={'ab' * 32}\nfleet_id={'cd' * 16}\nnode=n1\nreset_at_provision={reset}\n"
            f"srk_name={srk.hex()}\nv0=0\n")


class Run:
    def __init__(self, d: pathlib.Path):
        self.dir, self.n = d, 0
        self.key, self.other = Key(), Key()

    def verify(self, data: bytes, pub: str = None, rec: str = None, after: bytes = None, flag: bool = True,
               events: bool = False, anchor_pub: str = None, fresh: bytes = None, extra: tuple = ()) -> tuple:
        self.n += 1
        cap, pubf, recf, oldf = (self.dir / f"{self.n}.{x}" for x in ("cap", "pub", "rec", "old"))
        cap.write_bytes(data)
        pubf.write_text(pub or self.key.pub)
        args = [sys.executable, str(TOOL), "--pub", str(pubf)]
        if after is not None:
            args += ["--after", after.decode()]
        if anchor_pub is not None:
            oldf.write_text(anchor_pub)
            args += ["--anchor-pub", str(oldf)]
        if fresh is not None:
            args += ["--fresh-boot", fresh.decode()]
        if after is None and fresh is None and flag:
            recf.write_text(rec or record())
            args += ["--from-provisioning", str(recf)]
        args += [str(x) for x in extra]
        if events:
            args.append("--events")
        args.append(str(cap))
        r = subprocess.run(args, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr


def boot_id(n: int) -> bytes:
    return hashlib.sha256(f"boot {n}".encode()).digest()[:16]


def cases(run: Run) -> list:
    """(name, (rc, text), want rc, needle that must be in text)."""
    k = run.key
    first = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1)
    clean = capture(first)
    out = []

    def case(name, result, rc, needle):
        out.append((name, result, rc, needle))

    case("allow: a clean first boot with the matching record", run.verify(clean), 0, "audit-verify: ok")
    case("allow: the baseline line from the record", run.verify(clean), 0,
         f"baseline srk={SRK.hex()} reset={RESET_AT_PROVISION} restart=- seq=-")
    # M10 plan C3: the `policy logged` group, joined; each deny breaks the
    # group in one respect.
    reset = RESET_AT_PROVISION + 1
    whole = logged_lines()
    case("allow: a policy logged group is joined and verified",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole))), 0,
         f"logged boot=0 seq=11 verified=yes: log=1 size=4294967298 root={ROOT_BYTES.hex()}")
    case("deny: a policy logged group missing its last root line",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole[:-1]))), 1,
         "policy logged group at seq=11: interleaved at seq=20")
    # Cut in the last boot's unsigned tail: the next capture repeats it.
    cut = ready_boot(k, boot_id(1), reset, tail=0)
    for text in whole[:5]:
        cut.line(text)
    case("allow: a policy logged group cut by the capture's end",
         run.verify(capture(cut)), 0, "boot 0: policy logged group at seq=13: cut by the capture's end")
    case("deny: a policy logged group in a boot that ended",
         run.verify(capture(cut, ready_boot(k, boot_id(2), reset + 1))), 1,
         "boot 0: policy logged group at seq=13: incomplete")
    case("deny: another line inside a policy logged group",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole[:5] + ["audit: src=ingress ArpReplied total=1 lost=0"]
                                         + whole[5:]))), 1,
         "policy logged group at seq=11: interleaved at seq=16")
    case("deny: two root lines swapped",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole[:5] + [whole[6], whole[5]] + whole[7:]))), 1,
         "policy logged group at seq=11: out of order at seq=16")
    case("deny: a policy logged group without its size_high line",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole[:1] + whole[2:]))), 1,
         "policy logged group at seq=11: out of order at seq=12")
    case("deny: a root line with no group before it",
         run.verify(capture(logged_boot(k, boot_id(1), reset, whole[2:3]))), 1,
         "policy logged line at seq=11 outside a group (out of order)")
    case("allow: the C9 lines are extracted, verified", run.verify(clean), 0,
         "c9 boot=0 seq=9 verified=yes: policy: accepted version=0 slot=A lost=0")
    case("allow: the unverified tail is reported", run.verify(clean), 0, "boot 0: 3 unverified lines after the last checkpoint")
    rejected = Device(k, boot_id(1), RESET_AT_PROVISION + 1)
    rejected.line("audit: ready")
    rejected.line("policy: rejected slot=B reason=RolledBack version=3 lost=0")
    rejected.line("policy: accepted version=0 slot=A lost=0")
    rejected.checkpoint()
    rejected.events(1)
    case("allow: --events prints a policy rejection, verified", run.verify(capture(rejected), events=True), 0,
         "event boot=0 seq=1 verified=yes: policy: rejected slot=B reason=RolledBack version=3 lost=0")
    case("allow: --events marks the lines after the last checkpoint unverified", run.verify(capture(rejected), events=True), 0,
         "event boot=0 seq=4 verified=no: audit: src=ingress ArpReplied total=1 lost=0")

    # M9 plan C3: audit's heartbeat is a chained line like any other, so a
    # checkpoint after it signs it and an edited count breaks the chain.
    beating = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, tail=0)
    beating.line("audit: Heartbeat ticks=60")
    beating.checkpoint()
    case("allow: --events prints a heartbeat, verified", run.verify(capture(beating), events=True), 0,
         "event boot=0 seq=13 verified=yes: audit: Heartbeat ticks=60")
    stalled = list(beating.lines)
    stalled[13] = stalled[13].replace(b"ticks=60", b"ticks=120")
    case("deny: an edited heartbeat (ticks changed)", run.verify(capture(stalled)), 1,
         "checkpoint seq=14: the chain does not match the lines before it (a line edited)")

    case("allow: a capture cut mid-line skips its unterminated last line",
         run.verify(clean + b"audit: src=ingress ArpReplied total=4 lost=0 seq=1"), 0,
         "note: the capture's unterminated last line was skipped")

    lines = list(first.lines)
    deleted = lines[:4] + lines[5:]
    case("deny: a deleted line", run.verify(capture(deleted)), 1, "sequence hole: seq=5 where seq=4 was due")
    reordered = lines[:4] + [lines[5], lines[4]] + lines[6:]
    case("deny: two lines reordered", run.verify(capture(reordered)), 1, "sequence hole: seq=5 where seq=4 was due")
    edited = list(lines)
    edited[4] = edited[4].replace(b"inner: ready", b"inner: Ready")
    case("deny: an edited line (trailer intact)", run.verify(capture(edited)), 1,
         "checkpoint seq=12: the chain does not match the lines before it (a line edited)")

    forged = list(lines)
    forged[12] = forged[12].replace(b" lost=0 ", b" lost=7 ")
    case("deny: a forged checkpoint (lost changed)", run.verify(capture(forged)), 1,
         "checkpoint seq=12: the signature does not verify under the device key")
    case("deny: the device key is another device's", run.verify(clean, pub=run.other.pub), 1,
         "checkpoint seq=12: the signature does not verify under the device key")

    # Another boot's checkpoint, validly signed (same seq, chain and lost):
    # only its identity differs from this boot's first one.
    two = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, tail=0)
    two.events(5)
    spliced = Device(k, boot_id(1), RESET_AT_PROVISION + 1)
    spliced.seq, spliced.chain = two.seq, two.chain
    two.line(spliced.signed_text(identity=(SRK, boot_id(9), RESET_AT_PROVISION + 1, 0)))
    case("deny: a checkpoint from another boot", run.verify(capture(two)), 1,
         f"checkpoint seq=18 is from another boot (boot={boot_id(9).hex()}")
    same = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, tail=0)
    same.events(5)
    same.checkpoint()
    case("allow: a second checkpoint of the same boot", run.verify(capture(same)), 0, "signed checkpoints=2")

    lossy = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, tail=0)
    lossy.lost = 3
    lossy.events(2)
    lossy.checkpoint()
    case("report: lost > 0", run.verify(capture(lossy)), 0, "boot 0: lost=3: the device dropped events")
    unsigned = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, tail=0)
    unsigned.unsigned(2)
    unsigned.events(2)
    unsigned.checkpoint()
    case("report: an unsigned checkpoint", run.verify(capture(unsigned)), 0,
         "boot 0: unsigned checkpoint at seq=13 reason=2")
    none = Device(k, boot_id(1), RESET_AT_PROVISION + 1)
    none.line("audit: ready")
    none.unsigned(142)
    none.events(2)
    case("deny: a boot with no signed checkpoint", run.verify(capture(none)), 1, "boot 0: no signed checkpoint")
    dup = list(lines) + [lines[12]]
    case("deny: a checkpoint seq that does not increase", run.verify(capture(dup)), 1,
         "checkpoint seq=12 does not follow checkpoint seq=12")
    case("deny: no audit lines", run.verify(b"U-Boot 2025.01\r\r\nkozane: measured\r\r\n"), 1,
         "no audit lines (no ` seq=` trailer)")
    case("deny: trailers dropped", run.verify(b"".join(raw.rsplit(b" seq=", 1)[0] + b"\r\r\n" for raw in lines)), 1,
         "no audit lines")

    # Boots in one capture: a TPM Reset or Restart successor, or a gap.
    reset = ready_boot(k, boot_id(2), RESET_AT_PROVISION + 2)
    restart = ready_boot(k, boot_id(2), RESET_AT_PROVISION + 1, restart=1)
    jump = ready_boot(k, boot_id(2), RESET_AT_PROVISION + 3)
    case("allow: a second boot after a TPM Reset", run.verify(capture(first, reset)), 0, "audit-verify: ok")
    case("allow: a second boot after a TPM Restart", run.verify(capture(first, restart)), 0, "audit-verify: ok")
    case("deny: a missing boot (reset jump)", run.verify(capture(first, jump)), 1,
         "boot 1: gap after boot 0: reset=7 restart=0 after reset=5 restart=0")
    again = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 2)
    case("deny: a boot ID that starts again", run.verify(capture(first, again)), 1,
         f"the same boot ID {boot_id(1).hex()} starts again")

    # --from-provisioning.
    case("deny: the record's capture without the flag", run.verify(clean, flag=False), 2,
         "one of the arguments --after --from-provisioning --fresh-boot is required")
    case("deny: a record for another TPM", run.verify(clean, rec=record(srk=OTHER_SRK)), 1,
         f"srk_name {SRK.hex()} does not match the provisioning record's {OTHER_SRK.hex()}")
    later = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 2)
    case("deny: the flag on a later cold boot", run.verify(capture(later)), 1,
         "has reset=6, want reset_at_provision + 1 = 5")
    post_restart = ready_boot(k, boot_id(1), RESET_AT_PROVISION + 1, restart=1)
    case("deny: the flag on a post-Restart boot", run.verify(capture(post_restart)), 1,
         "has restart=1, want 0")
    case("deny: the flag on a mid-boot start", run.verify(capture(lines[5:])), 1,
         "the capture starts inside a boot (first seq=5)")
    late = Device(k, boot_id(1), RESET_AT_PROVISION + 1)
    late.line("audit: ready")
    late.unsigned(1)
    late.events(2)
    late.checkpoint()
    case("deny: the flag where the first checkpoint is not the ready one", run.verify(capture(late)), 1,
         "the first boot's first checkpoint (seq=1) is not signed")

    # --after: the anchor is the last signed checkpoint of the previous
    # capture, verified, and the capture is exactly one successor of it.
    anchor = first.lines[12]
    case("allow: the baseline line from the anchor", run.verify(capture(reset), after=anchor), 0,
         f"baseline srk={SRK.hex()} reset={RESET_AT_PROVISION + 1} restart=0 seq=12")
    forged_anchor = anchor.replace(b" lost=0 ", b" lost=1 ")
    case("deny: a forged --after", run.verify(capture(reset), after=forged_anchor), 1,
         "the --after anchor's signature does not verify under the device key")
    case("deny: a --after under another key", run.verify(capture(reset), after=anchor, pub=run.other.pub), 1,
         "the --after anchor's signature does not verify under the device key")
    case("allow: --after, a TPM Reset successor", run.verify(capture(reset), after=anchor), 0, "audit-verify: ok")
    case("allow: --after, a TPM Restart successor", run.verify(capture(restart), after=anchor), 0, "audit-verify: ok")
    case("report: --after, a new boot leaves the anchor's tail unverifiable", run.verify(capture(reset), after=anchor), 0,
         "note: the anchor's boot may have continued past seq=12; its lines after the anchor are not verifiable")
    case("deny: --after, a reset jump", run.verify(capture(jump), after=anchor), 1,
         "gap after the anchor: reset=7 restart=0 after reset=5 restart=0")
    # A capture split inside one boot: the rest of `first`'s boot.
    anchor_chain = bytes.fromhex(anchor.split(b"chain=")[1][:64].decode())
    rest = Device(k, boot_id(1), RESET_AT_PROVISION + 1, start=13,
                  chain=hashlib.sha256(anchor_chain + anchor).digest())
    rest.events(4)
    rest.checkpoint()
    case("allow: --after, the same boot resumed", run.verify(capture(rest.lines), after=anchor), 0,
         "audit-verify: ok")
    case("deny: --after, a line deleted just after the anchor", run.verify(capture(rest.lines[1:]), after=anchor), 1,
         "the capture does not resume at the anchor: first seq=14, want seq=13")
    rc_resumed, out_resumed = run.verify(capture(rest.lines), after=anchor)
    case("allow: --after, the same boot resumed has no unverifiable-tail note",
         (rc_resumed, "no note" if "may have continued past" not in out_resumed else out_resumed), 0, "no note")
    case("allow: the next capture's anchor is printed", run.verify(capture(rest.lines), after=anchor), 0,
         f"anchor: {rest.lines[-1].decode()}")

    # M10 plan C6: --anchor-pub, a key rotation on the same TPM. The anchor
    # is under the old key (run.key), the capture under the new (run.other).
    new = run.other
    rotated = ready_boot(new, boot_id(2), RESET_AT_PROVISION + 2)
    case("allow: --anchor-pub, the new key's first boot is a TPM Reset successor",
         run.verify(capture(rotated), pub=new.pub, after=anchor, anchor_pub=k.pub), 0, "audit-verify: ok")
    case("deny: --anchor-pub, a capture still under the old key",
         run.verify(capture(reset), pub=new.pub, after=anchor, anchor_pub=k.pub), 1,
         "the signature does not verify under the device key")
    case("deny: --anchor-pub, the new key's first boot is reset + 2",
         run.verify(capture(ready_boot(new, boot_id(2), RESET_AT_PROVISION + 3)), pub=new.pub, after=anchor,
                    anchor_pub=k.pub), 1, "gap after the anchor: reset=7 restart=0 after reset=5 restart=0")
    case("deny: --anchor-pub, the anchor not under the old key",
         run.verify(capture(rotated), pub=new.pub, after=anchor, anchor_pub=new.pub), 1,
         "the --after anchor's signature does not verify under the old key (--anchor-pub)")
    resumed = Device(new, boot_id(1), RESET_AT_PROVISION + 1, start=13,
                     chain=hashlib.sha256(anchor_chain + anchor).digest())
    resumed.events(4)
    resumed.checkpoint()
    case("deny: --anchor-pub, the same boot resumed across the key change",
         run.verify(capture(resumed.lines), pub=new.pub, after=anchor, anchor_pub=k.pub), 1,
         "resumes the anchor's boot (first seq=13) across a key change")
    case("deny: --anchor-pub without --after", run.verify(capture(rotated), pub=new.pub, anchor_pub=k.pub), 2,
         "--anchor-pub needs --after")

    # M11 plan D5: --fresh-boot, `reanchor`'s mode (T66, F67, T77, T85, T97).
    # The anchor: the first boot's ready checkpoint, reset 5; the fresh boot
    # three resets on (boots outside any capture between them).
    fresh_reset = RESET_AT_PROVISION + 4
    good = ready_boot(k, boot_id(7), fresh_reset)
    case("fresh-boot allow: a seq-0 boot under the anchor's TPM, its reset above the anchor's",
         run.verify(capture(good), fresh=anchor), 0, "audit-verify: ok")
    case("fresh-boot allow: the reset need not follow the provisioning record (T77)",
         run.verify(capture(good), fresh=anchor), 0, f"baseline srk={SRK.hex()} reset>{RESET_AT_PROVISION + 1}")
    forged = ready_boot(k, boot_id(7), fresh_reset)
    forged.lines[2] = forged.lines[2].replace(b"eth_in: ready", b"eth_in: reddy")
    case("fresh-boot deny: a forged line before the first checkpoint",
         run.verify(capture(forged), fresh=anchor), 1, "the chain does not match the lines before it")
    case("fresh-boot deny: a checkpoint under another key",
         run.verify(capture(ready_boot(run.other, boot_id(7), fresh_reset)), fresh=anchor), 1,
         "the signature does not verify under the device key")
    flipped = ready_boot(k, boot_id(7), fresh_reset)
    # A signature digit replaced by another of its alphabet, so the line
    # still parses as a signed checkpoint and only its signature is wrong.
    assert flipped.lines[12].endswith(b" seq=12") and b" sig=" in flipped.lines[12][:-8]
    flipped.lines[12] = flipped.lines[12][:-8] + (b"1" if flipped.lines[12][-8:-7] == b"0" else b"0") \
        + flipped.lines[12][-7:]
    case("fresh-boot deny: one flipped byte", run.verify(capture(flipped), fresh=anchor), 1,
         "boot 0: checkpoint seq=12: the signature does not verify under the device key")
    case("fresh-boot deny: another TPM",
         run.verify(capture(ready_boot(k, boot_id(7), fresh_reset, srk=OTHER_SRK)), fresh=anchor), 1,
         "the fresh boot is on another TPM")
    case("fresh-boot deny: a reset not above the anchor's",
         run.verify(capture(ready_boot(k, boot_id(7), RESET_AT_PROVISION + 1, restart=1)), fresh=anchor), 1,
         f"reset={RESET_AT_PROVISION + 1} is not above the anchor's reset={RESET_AT_PROVISION + 1}")
    mid = Device(k, boot_id(7), fresh_reset, start=40)
    mid.events(3)
    mid.checkpoint()
    case("fresh-boot deny: a boot that does not start at seq 0",
         run.verify(capture(mid.lines), fresh=anchor), 1, "the fresh boot does not start at seq 0 (first seq=40)")
    unsigned = Device(k, boot_id(7), fresh_reset)
    unsigned.line("audit: ready")
    unsigned.events(3)
    case("fresh-boot deny: a boot with no signed checkpoint yet (T58)",
         run.verify(capture(unsigned.lines), fresh=anchor), 1, "boot 0: no signed checkpoint")
    case("fresh-boot deny: with --after (F67)",
         run.verify(capture(good), fresh=anchor, after=anchor), 2, "not allowed with argument")
    case("fresh-boot deny: with --from-provisioning (F67)",
         run.verify(capture(good), fresh=anchor, extra=("--from-provisioning", run.dir / "1.rec")), 2,
         "not allowed with argument")
    case("deny: --anchor-pub with --from-provisioning (T97)",
         run.verify(clean, anchor_pub=k.pub), 2, "--anchor-pub needs --after or --fresh-boot")
    # One signature digit replaced by another of its alphabet: XOR could leave
    # the alphabet and make the line unparsable rather than unverifiable.
    bad_anchor = anchor[:-30] + (b"1" if anchor[-30:-29] == b"0" else b"0") + anchor[-29:]
    case("fresh-boot deny: an anchor line with one flipped byte (T85)",
         run.verify(capture(good), fresh=bad_anchor), 1, "the --fresh-boot anchor's signature does not verify")
    case("fresh-boot deny: an anchor valid only under the other key (T85)",
         run.verify(capture(good), pub=run.other.pub, fresh=anchor), 1,
         "the --fresh-boot anchor's signature does not verify under the device key")
    fresh_new = ready_boot(new, boot_id(7), fresh_reset)
    case("fresh-boot allow: after a rotation, the anchor under --anchor-pub (T85)",
         run.verify(capture(fresh_new), pub=new.pub, fresh=anchor, anchor_pub=k.pub), 0, "audit-verify: ok")
    case("fresh-boot deny: after a rotation, the same anchor under --pub alone (T85)",
         run.verify(capture(fresh_new), pub=new.pub, fresh=anchor), 1,
         "the --fresh-boot anchor's signature does not verify under the device key")
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="audit-verify-") as d:
        try:
            results = cases(Run(pathlib.Path(d)))
        except Exception as e:  # a fixture that breaks is a failing line, and no count
            print(f"FAIL cases: {type(e).__name__}: {e}")
            return 1
    failures = 0
    for name, (rc, text), want_rc, needle in results:
        ok = rc == want_rc and needle in text
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  rc={rc}, want {want_rc}; needle "
                                                                   f"{needle!r}\n{text}"))
    print(f"AUDIT-VERIFY-FIXTURES {len(results)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
