"""Builds a dev deployment and exercises it end to end (plan C18).

Usage: run.py            (from `make test`)

Generates fresh keys with tools/mksecrets into a temporary directory
(removed on every exit path), signs each deployment's peers into a v0
bundle with tools/policy (M8 plan C13), provisions a swtpm state per
deployment, reads its SRK and writes its NV state and slot A, builds the
image against that configuration and packages it
on a release kernel (M5 plan C7: no debug printing; every line on the
console is `audit`'s, C6) with its secrets sealed to that SRK (C11). Then
it re-runs itself inside `unshare -rn` (no NET_ADMIN in the container;
architecture R5). Every boot is the shipped path (C14): U-Boot measures the
published image and descriptor into PCR 8, copies the envelopes in and
runs the loader; its TPM is a fresh copy of the deployment's swtpm state,
removed after the boot. The boots:

  1. raw frames: the outside NIC on a `-netdev dgram` socket; ARP, one frame
     per wire::DropReason, a coalesced flood, ARP as the liveness barrier;
  2. WireGuard: the outside NIC on user-net with hostfwds to 51820 and the
     Rosenpass port, the inside NIC on a dgram socket played by a Python
     inside host; wireguard-go is the interop oracle, tests/integration/wg.py
     sends what wireguard-go will not. Every negative case asserts a
     positive audit line and then a liveness barrier (a ping through
     wireguard-go). Also the M3 cases: the MCE-COST quiet window, L8 pair,
     expiry, rotation, pq->hs link residue, and a reboot (system_reset);
  3. cookie-a and 4. cookie-b (M2.5 plan C6), each a fresh boot so audit
     totals start at zero: the outside NIC on a tap in the netns, which
     plays the router (10.0.2.2) for Python sockets and wireguard-go and
     carries spoofed frames injected with AF_PACKET. cookie-a runs the
     Rosenpass 0.2.3 interop and mac/bucket pairs, the passive keepalive
     case, then the paired cookie case under a below-capacity flood;
     cookie-b the cookie-under-flood case;
  5. peer binding (M3 plan C7): a deployment whose bundle pairs each
     WireGuard key with the other client's Rosenpass key;
  6. a blob whose public key does not match the configuration: `key`
     stays up Unavailable and `hs`, its only caller, audits `KeyUnavailable`
     with the boot error's code, then halts; `tls`, on `tlskey`, gets ready;
  7. measured boot (C8): U-Boot's measure variant against tools/measure.py;
  8. sealed boots (C14): another image, a tampered descriptor and another
     TPM's envelopes leave the three key PDs Unavailable with the codes the
     Rust tables give; after a sealed boot PCR 8 is capped;
  9. the A7 proxy between QEMU and swtpm: the unmodified relay passes a
     sealed boot, a flipped Unseal response is refused;
 10. https (M6 plan C3, C7, C9, C10): the outside NIC on the tap, the
     inside NIC on a second tap whose kernel end is a raw Python backend
     (each connection's peer and bytes logged; every peer must be the
     gateway's inside address, so nothing reaches the backend around it); OpenSSL
     s_client, curl and Python's ssl complete X25519MLKEM768 handshakes
     against the dev CA and reach the backend through the proxy: the
     backend sees exactly `rewrite`'s bytes and exact POST bodies, smuggling
     forms and oversized heads and bodies are refused before it, its RST
     mid-response reaches the client as a RST without close_notify, a
     client's early FIN aborts it; classical-only and TLS 1.2-only clients
     are refused; the probe canary; the TLS scalar count;
 11. https-residue (M6 plan C8): slowloris first, then one connection's
     secrets and marker checked at each backend-logged barrier (head, body
     after each KeyUpdate) and absent from guest RAM once it closed, while
     a live connection held in response streaming keeps its secret;
 12. tls key failure (M6 plan C12, case 8): a TLS blob whose scalar does
     not match the certificate, on the same image: `tlskey` is Unavailable,
     `tls` halts at init before it listens, PCR 8 is capped, the VPN still
     handshakes.

Since M3 (L8) hs refuses every WireGuard initiation without a fresh
Rosenpass PSK, so each WireGuard peer first runs upstream rosenpass (the VE9
oracle in the dev image) and its key_out is the PresharedKey. Boots 1, 6 to
9, 10 and 11 run no Rosenpass.

Missing prerequisites fail the run; nothing is skipped.

KOZANE_SUITE selects M9's gates instead (their own deployment, cases and
counts): `kvm` for `make test-kvm` (plan C6: a release boot through
kozane-vm, seal and unseal, a kzc session, HTTPS, a policy update, a
supervisor reset and the tick rate, every boot under KVM), `kzc` for `make
test-kzc` (plan C11: kzc on kernel WireGuard against the gateway under TCG,
and kzc against upstream rosenpass as responder, the D4 oracle).
"""

import array
import base64
import bisect
import contextlib
import ctypes
import errno
import hashlib
import hmac
import importlib.machinery
import importlib.util
import itertools
import json
import math
import os
import pathlib
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
import time
import tomllib

import pexpect

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../tools"))
import vm  # noqa: E402  (M9 plan C1: the one source of the QEMU and swtpm argv)

BOOT_TIMEOUT_S = 60
REPLY_TIMEOUT_S = 5
LINE_TIMEOUT_S = 10

GW_MAC = vm.OUTSIDE_MAC
GW_IP = bytes([10, 0, 2, 15])
PEER_MAC = bytes.fromhex("52550a000202")
PEER_IP = bytes([10, 0, 2, 2])
WG_PORT = 51820
INSIDE_MAC = vm.INSIDE_MAC
INSIDE_IP = bytes([10, 99, 0, 1])
HOST_MAC = bytes.fromhex("0200000099" "02")
HOST_IP = bytes([10, 99, 0, 2])
BCAST = b"\xff" * 6
# M8 plan C8 [T15]: the inside host's TCP ports the A bundle's groups name.
# Client 0 (group "web") reaches P, client 1 (group "ops") reaches R, and no
# group names Q; the inside host answers a SYN at all three.
IT_PORT_P, IT_PORT_Q, IT_PORT_R = 7001, 7002, 7003

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


class Fail(Exception):
    pass


# ---------------------------------------------------------------- frames


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def eth(dst: bytes, src: bytes, ethertype: int, body: bytes) -> bytes:
    return dst + src + struct.pack("!H", ethertype) + body


def arp(op: int, sha: bytes, spa: bytes, tha: bytes, tpa: bytes, dst=BCAST) -> bytes:
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + spa + tha + tpa
    return eth(dst, sha, 0x0806, body)


def ipv4_udp(src_ip, dst_ip, sport, dport, payload, dst_mac=GW_MAC, src_mac=PEER_MAC) -> bytes:
    udp_len = 8 + len(payload)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, udp_len)
    udp = struct.pack("!HHHH", sport, dport, udp_len, 0) + payload
    c = csum(pseudo + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", c) + udp[8:]
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + udp_len, 0, 0x4000, 64, 17, 0) + src_ip + dst_ip
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return eth(dst_mac, src_mac, 0x0800, hdr + udp)


def fix_ip_csum(f: bytearray) -> bytearray:
    f[24:26] = b"\0\0"
    f[24:26] = struct.pack("!H", csum(bytes(f[14:34])))
    return f


def udp_frame(payload=b"abcd") -> bytearray:
    return bytearray(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, payload))


TCP_FIN, TCP_SYN, TCP_RST, TCP_ACK = 0x01, 0x02, 0x04, 0x10


def ipv4_tcp(flags: int, options=b"", payload=b"", sport=40000, dport=443) -> bytearray:
    """An IPv4/TCP datagram from PEER_IP to GW_IP, both checksums right."""
    seg = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, (20 + len(options)) // 4 << 4, flags, 65535, 0, 0)
    seg += options + payload
    c = csum(PEER_IP + GW_IP + struct.pack("!BBH", 0, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return bytearray(ip_hdr(PEER_IP, GW_IP, 6, len(seg)) + seg)


def fix_tcp_csum(p: bytearray) -> bytearray:
    p[36:38] = b"\0\0"
    p[36:38] = struct.pack("!H", csum(bytes(p[12:20]) + struct.pack("!BBH", 0, 6, len(p) - 20) + bytes(p[20:])))
    return p


def tcp_frame(p: bytearray) -> bytes:
    return eth(GW_MAC, PEER_MAC, 0x0800, bytes(p))


def frame_for(reason: str) -> bytes:
    """One frame per wire::DropReason (mirrors crates/wire tests::frame_for)."""
    f = udp_frame()
    if reason == "TooShort":
        return bytes(f[:13])
    if reason == "TooLong":
        return bytes(f + b"\0" * (1515 - len(f)))
    if reason == "EthBadSrc":
        f[6] |= 1
    elif reason == "UnknownEtherType":
        f[12] = 0x86
    elif reason == "ArpMalformed":
        f = bytearray(arp(1, PEER_MAC, PEER_IP, b"\0" * 6, GW_IP))
        f[14 + 7] = 3
    elif reason == "ArpBadSender":
        f = bytearray(arp(1, PEER_MAC, PEER_IP, b"\0" * 6, GW_IP))
        f[14 + 8] |= 1
    elif reason == "Ipv4Version":
        f[14] = 0x65
    elif reason == "Ipv4Options":
        f[14] = 0x46
    elif reason == "Ipv4Fragment":
        f[14 + 6] = 0x20
    elif reason == "Ipv4BadLength":
        f[14 + 2] = 0x10
    elif reason == "Ipv4BadChecksum":
        f[14 + 8] ^= 1
    elif reason == "Ipv4BadSrc":
        f[14 + 12] = 224
        fix_ip_csum(f)
    elif reason == "NotUdp":
        # GRE: a protocol nothing serves (TCP has reasons of its own).
        f[14 + 9] = 47
        fix_ip_csum(f)
    elif reason == "UdpBadLength":
        f[14 + 20 + 5] -= 1
    elif reason == "UdpBadChecksum":
        f[-1] ^= 1
    elif reason == "TcpBadLength":
        p = bytearray(ip_hdr(PEER_IP, GW_IP, 6, 19) + bytes(19))
        return tcp_frame(p)
    elif reason == "TcpBadOffset":
        p = ipv4_tcp(TCP_SYN)
        p[20 + 12] = 4 << 4
        return tcp_frame(fix_tcp_csum(p))
    elif reason == "TcpBadChecksum":
        p = ipv4_tcp(TCP_SYN)
        p[20 + 16] ^= 1
        return tcp_frame(p)
    elif reason == "TcpBadPort":
        p = ipv4_tcp(TCP_SYN)
        p[20:22] = b"\0\0"
        return tcp_frame(fix_tcp_csum(p))
    elif reason == "TcpBadFlags":
        return tcp_frame(ipv4_tcp(TCP_SYN | TCP_FIN))
    elif reason == "TcpBadOptions":
        return tcp_frame(ipv4_tcp(TCP_SYN, options=bytes([2, 1, 0, 0])))
    else:
        raise Fail(f"no frame for {reason}")
    return bytes(f)


# Must list every wire::DropReason; checked against the Rust source below.
DROP_REASONS = [
    "TooShort", "TooLong", "EthBadSrc", "UnknownEtherType", "ArpMalformed",
    "ArpBadSender", "Ipv4Version", "Ipv4Options", "Ipv4Fragment", "Ipv4BadLength",
    "Ipv4BadChecksum", "Ipv4BadSrc", "NotUdp", "UdpBadLength", "UdpBadChecksum",
    "TcpBadLength", "TcpBadOffset", "TcpBadChecksum", "TcpBadPort", "TcpBadFlags", "TcpBadOptions",
]
# Produced by forwarding (wire::forward_ipv4), not by any outside frame.
FORWARD_ONLY = ["TtlExpired"]
# Produced by ingress_core::tls_egress on what `tls` sends, not by any
# outside frame.
EGRESS_ONLY = ["TcpEgressRefused"]


def check_reason_list_matches_rust():
    src = open(os.path.join(os.path.dirname(__file__), "../../crates/wire/src/lib.rs")).read()
    block = src[src.index("pub enum DropReason {"):]
    block = block[: block.index("}")]
    rust = re.findall(r"^\s+(\w+) = \d+,", block, re.M)
    mirror = DROP_REASONS + FORWARD_ONLY + EGRESS_ONLY
    if sorted(rust) != sorted(mirror) or len(set(mirror)) != len(mirror):
        raise Fail(f"DROP_REASONS out of sync with wire: {rust}")
    # The enum and DropReason::ALL are two lists since M4 (C5) took away the
    # macro that declared both; a variant missing from ALL is invisible to
    # the audit PD's decoder.
    all_block = src[src.index("pub const ALL: &'static [DropReason] = &["):]
    all_block = all_block[: all_block.index("];")]
    listed = re.findall(r"DropReason::(\w+),", all_block)
    if listed != rust:
        raise Fail(f"DropReason::ALL out of sync with the enum: {listed}")


# ---------------------------------------------------------------- harness


# QEMU's serial console ends lines with "\r\r\n". `audit` prints these for
# each PD's `Ready` record, and its own. `policy` (M8 plan C5) prints its
# ready whatever its outcome: readiness is that it answers `Await`.
READY_LINE = re.compile(r"(eth_out|eth_in|ingress|inner|data|hs|audit|pq|tls|policy): ready\r*\n")

# M8 plan C10: every line `audit` prints ends in ` seq=<n>` before its line
# end ("\r\r\n" here, as above). The harness matches against a derived view
# without it, so every pattern keeps its form; the raw text stays for
# tools/audit-verify (Console.raw). Anchored at the line end: a ` seq=`
# anywhere else is text.
SEQ_TRAILER = re.compile(r" seq=\d+(?=\r*$)", re.M)
# The end of an unfinished line that may still turn out to be a trailer.
SEQ_TRAILER_START = re.compile(r" (?:s(?:e(?:q(?:=\d*\r*)?)?)?)?$")


def strip_trailer(text: str) -> str:
    """The derived view of console text: each line's ` seq=<n>` trailer
    removed, nothing else changed. check-selftest strips its needles' text
    with the same pattern."""
    return SEQ_TRAILER.sub("", text)


def start_without_stop_signals(thread: threading.Thread):
    """Starts a helper thread with the stop signals blocked; it inherits the
    mask, so process-directed signals reach only the main thread, where
    `signals_held` can hold them during a teardown."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    try:
        thread.start()
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def guard_thread_starts():
    """From here on, starting a thread through `threading` while the stop
    signals are unblocked raises: such a thread would let a stop signal
    through mid-teardown (F-R5-1). Checked at start time; a thread target
    that unblocks signals itself, or raw `_thread`, is not covered (none do)."""
    original = threading.Thread.start

    def start(self):
        if not STOP_SIGNALS <= signal.pthread_sigmask(signal.SIG_BLOCK, set()):
            raise RuntimeError("thread started with stop signals unblocked; use start_without_stop_signals")
        original(self)

    threading.Thread.start = start


class Console:
    """QEMU serial output, drained by a thread so QEMU never blocks on a
    full pty. Waits search the text after a cursor.

    `text` is the derived view (strip_trailer) every wait, count and offset
    uses; `raw` is what QEMU printed. The view only grows: a line's end that
    may still become a trailer is held back until the line decides it."""

    def __init__(self, child: pexpect.spawn):
        self.child = child
        self.text = ""
        self.raw = ""
        self.held = ""
        # Arrival time of each chunk, by the text length after it.
        self.ends = []
        self.times = []
        self.lock = threading.Lock()
        self.alive = True
        self.started = time.monotonic()
        start_without_stop_signals(threading.Thread(target=self._drain, daemon=True))

    def _drain(self):
        while self.alive:
            try:
                s = self.child.read_nonblocking(4096, timeout=0.2)
            except pexpect.TIMEOUT:
                continue
            except (pexpect.EOF, OSError, ValueError):
                with self.lock:
                    self._commit("", final=True)
                self.alive = False
                return
            sys.stdout.write(s)
            sys.stdout.flush()
            with self.lock:
                self._commit(s)
                self.ends.append(len(self.text))
                self.times.append(time.monotonic())

    def _commit(self, s: str, final: bool = False):
        """Appends `s` to `raw` and what is decided of it to the view."""
        self.raw += s
        pending = self.held + s
        cut = pending.rfind("\n") + 1
        done, rest = pending[:cut], pending[cut:]
        m = None if final else SEQ_TRAILER_START.search(rest)
        hold = m.start() if m else len(rest)
        self.text += strip_trailer(done) + (strip_trailer(rest) if final else rest[:hold])
        self.held = rest[hold:]

    def mark(self) -> int:
        with self.lock:
            return len(self.text)

    def wait_for(self, pattern: str, since: int = 0, timeout: float = LINE_TIMEOUT_S,
                 strip_ready: bool = False) -> re.Match:
        """`strip_ready` removes other PDs' "<pd>: ready" lines first: during
        boot a PD that exhausts its budget mid-line is preempted, and another
        PD's line lands inside it (characters are printed one by one). The
        match's offsets index the searched copy, not `self.text`."""
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                text = self.text[since:]
            if strip_ready:
                # Keep the ready line being waited for.
                text = READY_LINE.sub(lambda r: r.group(0) if f"{r.group(1)}: ready" in pattern else "", text)
            m = rx.search(text)
            if m:
                return m
            if not self.alive:
                # The last chunk can land between the copy above and the
                # drain thread seeing EOF (a guest that powers off at once).
                with self.lock:
                    text = self.text[since:]
                if strip_ready:
                    text = READY_LINE.sub(lambda r: r.group(0) if f"{r.group(1)}: ready" in pattern else "", text)
                m = rx.search(text)
                if m:
                    return m
                raise Fail(f"QEMU exited while waiting for {pattern!r}")
            time.sleep(0.05)
        raise Fail(f"timed out waiting for {pattern!r}")

    def count(self, pattern: str, since: int = 0) -> list:
        with self.lock:
            return re.findall(pattern, self.text[since:])

    def time_at(self, offset: int) -> float:
        """When the text up to `offset` had been read (monotonic)."""
        with self.lock:
            i = bisect.bisect_left(self.ends, offset)
            if i == len(self.ends):
                raise Fail(f"console offset {offset} not read yet")
            return self.times[i]


_handed_out = set()
# Below the kernel's ephemeral range: a port bind(0) can hand to anyone
# (another suite, another QEMU) between this probe and QEMU's own bind,
# which is how a hostfwd rule once failed to bind (M11 rc.3 C17); a port
# below the range is taken only by a process that names it.
PORT_FLOOR = 20000


def ephemeral_low() -> int:
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as f:
            return int(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def free_udp_port() -> int:
    """A currently free port below the ephemeral range, never handed out
    before in this run (a port released by bind/close can be offered again
    by the next call)."""
    top = ephemeral_low()
    if top <= PORT_FLOOR:
        raise Fail(f"the ephemeral range starts at {top}, at or below {PORT_FLOOR}: no port is safe from bind(0)")
    while True:
        port = PORT_FLOOR + secrets.randbelow(top - PORT_FLOOR)
        if port in _handed_out:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            continue
        finally:
            s.close()
        _handed_out.add(port)
        return port


# The accelerator every boot runs under (M9 plan C1, C6): `tcg` on every
# worker, `kvm` for `make test-kvm`; vm.machine refuses anything else.
ACCEL = os.environ.get("KOZANE_ACCEL", "tcg")


def same_bytes(a: str, b: str) -> bool:
    """A copy of the shipped firmware (a release's u-boot.bin, M7 plan C11)."""
    with open(a, "rb") as f, open(b, "rb") as g:
        return f.read() == g.read()


def qemu_machine(firmware: str, tpm: str, netdevs: tuple, rng: bool = True, media=()) -> list:
    """The QEMU arguments of every boot: vm.machine's, under ACCEL, with
    `tpm` the socket QEMU's TPM backend connects to and `netdevs` the
    (outside, inside) backends without an id. The only firmware a boot may
    run is one of the two U-Boot images `make firmware` builds, or a copy of
    the shipped one, so no boot skips U-Boot's measurements (I2.1)."""
    if firmware not in (FIRMWARE, FIRMWARE_MEASURE) and not same_bytes(firmware, FIRMWARE):
        raise Fail(f"qemu_machine: {firmware} is not a firmware image `make firmware` builds")
    return vm.machine(ACCEL, firmware, tpm, netdevs, rng=rng, media=tuple(media))


def boot(pkg: "Package", outside: str, inside: str, monitor: str = "", media=None, flip=None,
         fail_extend: bool = False, inject_pcr: int = None, fail_nth: tuple = None,
         firmware: str = None, rng: bool = True, shutdown: str = None, resets: tuple = None,
         swallow_pcr9: bool = False) -> tuple:
    """Every boot is the shipped one (M5 plan C14): U-Boot measures and
    assembles the package's boot media (`media`, the package's own unless
    given: (path, address) pairs at measure.LOAD_*), and its TPM is a fresh
    copy of the deployment's provisioned swtpm state (the same SRK, fresh
    PCRs), stopped and removed by kill(). `flip` puts the A7 proxy between
    QEMU and swtpm, flipping a byte of each Unseal response if true;
    `fail_extend` puts it there failing the cap's PCR_Extend (post-M6 P3).
    `outside` and `inside` are netdev backends without an id (vm.machine
    names them).

    M7 plan C11: QEMU starts paused under `-no-reboot`, with a QMP socket in
    a fresh 0700 directory; the harness negotiates QMP, then continues it.
    `shutdown` is the one SHUTDOWN reason the case expects (None: none
    before kill(); a case that learns it later sets child.shutdown), and
    kill() fails a boot that saw another, or that QEMU left without one.
    `resets` drops `-no-reboot` (the opt-outs: S11's monitor reset and the
    supervisor's reboot case): the boot must then see exactly those RESET
    reasons, in order, and no SHUTDOWN."""
    tpm = Swtpm(os.path.dirname(pkg.dir), state=pkg.state)
    proxy = None
    try:
        if flip is not None or fail_extend or inject_pcr is not None or fail_nth or swallow_pcr9:
            proxy = TpmProxy(tpm, bool(flip), fail_extend, inject_pcr, fail_nth, swallow_pcr9)
        cmd = qemu_machine(firmware or FIRMWARE, (proxy or tpm).qemu_socket(), (outside, inside), rng,
                           media or pkg.media())
    except BaseException:
        close_tpm(proxy, tpm)
        raise
    return spawn_qemu(cmd, shutdown, resets, tpm, proxy, monitor)


def spawn_qemu(cmd: list, shutdown: str = None, resets: tuple = None, tpm=None, proxy=None,
               monitor: str = "") -> tuple:
    """Every QEMU the suite runs (M7 plan C11): paused (`-S`) under
    `-no-reboot` unless `resets` opts out, with a QMP socket in a fresh
    0700 directory; QMP negotiated, then continued. kill() ends it and
    the TPM handed here, and judges its QMP events (see boot()). These, and
    `monitor`'s HMP socket (the residue scans, S11's reset), are the only
    arguments the harness adds to vm.machine's (M9 plan C1)."""
    qmp_dir = None
    try:
        qmp_dir = tempfile.mkdtemp(prefix="kozane-qmp-")
        qmp_path = os.path.join(qmp_dir, "qmp.sock")
        cmd = cmd + ["-S", "-qmp", f"unix:{qmp_path},server=on,wait=off"] + \
            ([] if resets is not None else ["-no-reboot"]) + \
            (["-monitor", f"unix:{monitor},server,nowait"] if monitor else [])
        # pexpect makes the child a session leader, so kill() takes the group.
        child = pexpect.spawn(DIE_WITH_PARENT[0], DIE_WITH_PARENT[1:] + ["qemu-system-aarch64"] + cmd,
                              encoding="utf-8", timeout=BOOT_TIMEOUT_S)
    except BaseException:
        close_tpm(proxy, tpm)
        if qmp_dir is not None:
            shutil.rmtree(qmp_dir, ignore_errors=True)
        raise
    child.tpm, child.proxy, child.qmp, child.qmp_dir = tpm, proxy, None, qmp_dir
    child.shutdown, child.resets, child.qemu_cmd = shutdown, resets, cmd
    try:
        con = Console(child)
        child.qmp = Qmp(qmp_path)
        if ACCEL == "kvm":
            # M9 plan C6 (T1.3, T2.1): the boot runs under KVM, as QEMU
            # itself reports it, not only as the argv asked.
            kvm = child.qmp.query_kvm()
            if kvm != {"enabled": True, "present": True}:
                raise Fail(f"kvm: not enabled: query-kvm returned {kvm} for {cmd[:6]}")
        child.qmp.cont()
    except BaseException:
        kill(child)
        raise
    return child, con


def run_interactive(pkg_dir: str = "", state: str = "", port: str = "51820", slot_a: str = "",
                    slot_b: str = "", key: str = "") -> int:
    """`make run` (M7 plan I2.1): a package booted interactively the shipped
    way, through qemu_machine's firmware and a per-run copy of the swtpm
    state it was sealed to; both NICs as the suite wires them (outside on
    user-net with the WireGuard port forwarded to `port`, inside on a dgram
    socket). Not a test: no QMP, and the console is the terminal.

    The node's slots (M8 plan C4, C13): `slot_a` is the bundle `tools/
    provision nv` wrote when it provisioned `state`, `slot_b` the inactive
    slot, zero if not given. The operator brings both, as for the package.
    `key` is the file the state is encrypted with (M9 plan C1, H2): the
    `swtpm_setup --keyfile` that created it, 64 hex digits (AES-256)."""
    if not pkg_dir or not state or not slot_a or not key:
        print("run: PKG=<a `make package` OUT> TPM_STATE=<the swtpm state it was sealed to> "
              "SLOT_A=<the slot `tools/provision nv` wrote for it> TPM_KEY=<the state's key file> "
              "[SLOT_B=<the inactive slot>]", file=sys.stderr)
        return 2
    slots = tempfile.mkdtemp(prefix="kozane-slots-")
    data = []
    for path in (slot_a, slot_b):
        data.append(open(path, "rb").read() if path else bytes(measure.BUNDLE_MAX))
        if len(data[-1]) != measure.BUNDLE_MAX:
            print(f"run: {path} is {len(data[-1])} bytes, not a {measure.BUNDLE_MAX:#x}-byte slot", file=sys.stderr)
            shutil.rmtree(slots, ignore_errors=True)
            return 2
    pkg = Package(pkg_dir, state, write_slots(slots, *data))
    tpm = Swtpm(tempfile.gettempdir(), state=state, key=key)
    try:
        cmd = qemu_machine(FIRMWARE, tpm.qemu_socket(),
                           (f"user,net=10.0.2.0/24,hostfwd=udp:127.0.0.1:{int(port)}-:{WG_PORT}",
                            dgram(45001, 45002)), media=pkg.media())
        return subprocess.run(["qemu-system-aarch64", *cmd]).returncode
    finally:
        tpm.close()
        shutil.rmtree(slots, ignore_errors=True)


def close_tpm(proxy, tpm):
    """The proxy, then swtpm and its state directory (T6: a leftover fails)."""
    try:
        if proxy is not None:
            proxy.close()
    finally:
        if tpm is not None:
            tpm.close()


def kill_qemu(child: pexpect.spawn):
    """SIGKILLs QEMU's group, judging the QMP events first (once): after
    the kill, QEMU's exit is the harness's, not the guest's."""
    qmp = getattr(child, "qmp", None)
    if qmp is not None and not hasattr(child, "verdict"):
        if not child.isalive():
            # QEMU is gone: every event it sent is read once QMP is at EOF.
            with qmp.cond:
                qmp.cond.wait_for(lambda: qmp.eof, LINE_TIMEOUT_S)
        child.verdict = qmp.verdict(child.shutdown, child.resets)
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.close(force=True)


def kill(child: pexpect.spawn):
    """Ends QEMU, then the boot's TPM. Idempotent: the teardown paths call
    it again after a stop signal. On a case's own success path (no exception
    in flight) a QMP verdict other than the declared one fails it (C11)."""
    qmp = getattr(child, "qmp", None)
    kill_qemu(child)
    verdict, child.verdict = getattr(child, "verdict", None), None
    tpm, proxy = getattr(child, "tpm", None), getattr(child, "proxy", None)
    child.tpm = child.proxy = child.qmp = None
    try:
        close_tpm(proxy, tpm)
    finally:
        if qmp is not None:
            qmp.close()
        qmp_dir, child.qmp_dir = getattr(child, "qmp_dir", None), None
        if qmp_dir is not None:
            shutil.rmtree(qmp_dir, ignore_errors=True)
    if verdict is not None and sys.exception() is None:
        raise Fail(verdict)


class Monitor:
    """QEMU human monitor over a unix socket (physical memory reads)."""

    def __init__(self, path: str):
        deadline = time.monotonic() + 10
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise Fail("QEMU monitor socket did not appear")
                time.sleep(0.05)
        self.sock.settimeout(LINE_TIMEOUT_S)
        self._read_until(b"(qemu) ")

    def _read_until(self, marker: bytes) -> bytes:
        buf = b""
        while not buf.endswith(marker):
            chunk = self.sock.recv(4096)
            if not chunk:
                raise Fail("QEMU monitor closed")
            buf += chunk
        return buf

    def command(self, line: str) -> str:
        self.sock.sendall(f"{line}\n".encode())
        return self._read_until(b"(qemu) ").decode(errors="replace")

    def pmem(self, addr: int, size: int, path: str) -> bytes:
        # HMP parses an unquoted absolute path as part of the preceding
        # integer expression (`/tmp/...` starts with division). JSON string
        # quoting is accepted by HMP and also handles unusual path bytes.
        # A stale snapshot from an earlier call must never be read back.
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        # The dump holds guest RAM, secrets region included: it is removed on
        # every path, the monitor I/O's failures too (M3b plan T4).
        # A full-RAM dump takes longer than a monitor line.
        self.sock.settimeout(max(LINE_TIMEOUT_S, size >> 26))
        try:
            self.sock.sendall(f"pmemsave {addr:#x} {size:#x} {json.dumps(path)}\n".encode())
            reply = self._read_until(b"(qemu) ")
            if not os.path.exists(path):
                detail = reply.decode(errors="replace").strip()
                raise Fail(f"pmemsave did not create {path}: {detail}")
            with open(path, "rb") as f:
                data = f.read()
        finally:
            self.sock.settimeout(LINE_TIMEOUT_S)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        if len(data) != size:
            raise Fail(f"pmemsave returned {len(data)} of {size} bytes")
        return data


class Qmp:
    """QEMU's QMP over a unix socket (M7 plan C11). The boot starts paused
    (`-S`): the harness reads the greeting, negotiates capabilities, then
    sends `cont`, so no event can precede the reader. A thread keeps every
    event; EOF (QEMU gone) is recorded too."""

    def __init__(self, path: str):
        deadline = time.monotonic() + 10
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.monotonic() > deadline:
                    raise Fail("QEMU QMP socket did not appear")
                time.sleep(0.05)
        self.sock.settimeout(LINE_TIMEOUT_S)
        self.file = self.sock.makefile("rb")
        self.events = []
        self.eof = False
        self.cond = threading.Condition()
        if "QMP" not in self._message():
            raise Fail("QMP: no greeting")
        self._execute("qmp_capabilities")

    def _message(self) -> dict:
        line = self.file.readline()
        if not line:
            raise Fail("QMP closed during negotiation")
        return json.loads(line)

    def _execute(self, command: str):
        self.sock.sendall(json.dumps({"execute": command}).encode() + b"\n")
        while True:
            msg = self._message()
            if "event" in msg:
                self.events.append(msg)
            elif "error" in msg:
                raise Fail(f"QMP {command}: {msg['error']}")
            elif "return" in msg:
                return msg["return"]

    def query_kvm(self) -> dict:
        """`query-kvm`, before `cont` (the reader thread owns the socket
        after it)."""
        return self._execute("query-kvm")

    def cont(self):
        self._execute("cont")
        self.sock.settimeout(None)
        start_without_stop_signals(threading.Thread(target=self._read, daemon=True))

    def _read(self):
        try:
            for line in self.file:
                msg = json.loads(line)
                if "event" in msg:
                    with self.cond:
                        self.events.append(msg)
                        self.cond.notify_all()
        except (OSError, ValueError):
            pass
        with self.cond:
            self.eof = True
            self.cond.notify_all()

    def reasons(self, event: str) -> list:
        with self.cond:
            return [e.get("data", {}).get("reason") for e in self.events if e.get("event") == event]

    def wait_shutdown(self, reason: str, timeout: float = BOOT_TIMEOUT_S):
        """The first SHUTDOWN, which must give `reason`; QEMU leaving
        without one fails."""
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                got = [e.get("data", {}).get("reason") for e in self.events if e.get("event") == "SHUTDOWN"]
                if got:
                    if got[0] != reason:
                        raise Fail(f"QMP: SHUTDOWN {got[0]}, want {reason}")
                    return
                if self.eof:
                    raise Fail(f"QMP: QEMU exited without a SHUTDOWN event (want {reason})")
                left = deadline - time.monotonic()
                if left <= 0:
                    raise Fail(f"QMP: no SHUTDOWN {reason} within {timeout}s")
                self.cond.wait(left)

    def verdict(self, shutdown, resets):
        """None when the events so far are what the case declared, else
        why not."""
        with self.cond:
            eof = self.eof
        downs, rs = self.reasons("SHUTDOWN"), self.reasons("RESET")
        if resets is not None:
            if downs or rs != list(resets):
                return f"QMP: want RESET {list(resets)} and no SHUTDOWN, saw RESET {rs}, SHUTDOWN {downs}"
            return None
        if downs != ([shutdown] if shutdown else []):
            return f"QMP: SHUTDOWN {downs}, the case declared {[shutdown] if shutdown else 'none'}"
        if eof and not downs:
            return "QMP: QEMU exited without a SHUTDOWN event"
        return None

    def close(self):
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self.file.close()
            self.sock.close()


# Guest RAM scanned for residue. Which frames back which region at run time
# is not knowable from the Microkit report, so the whole window is read and
# a positive control (a session key that data or hs memory must hold) proves
# it covers PD memory.
# Kozane's EL1 board puts RAM at 0x4000_0000, and its PD frames fill about
# 52 MiB from there (build/report.txt; M9 deviation D-14).
OBJECT_RAM = (0x4000_0000, 0x0400_0000)


def wait_absent(mon: Monitor, needle: bytes, control: bytes, scratch: str, timeout: float = 5.0,
                what: str = "install message", control_what: str = "live session key"):
    """Polls until `needle` occurs nowhere in OBJECT_RAM while `control`
    does, in the same snapshot (bounded: the 1 Hz timer retries the reclaim
    if a wakeup was missed). A missing control fails: the scan would prove
    nothing."""
    base, size = OBJECT_RAM
    deadline = time.monotonic() + timeout
    while True:
        ram = mon.pmem(base, size, scratch)
        if ram.find(control) < 0:
            raise Fail(f"scan window does not cover PD memory: {control_what} not found")
        at = ram.find(needle)
        if at < 0:
            return
        if time.monotonic() > deadline:
            raise Fail(f"{what} still in guest RAM at {base + at:#x}")
        time.sleep(0.2)


# All of guest RAM (`-m size=2G` from the virt machine's RAM base), for the
# OSK residue scan (M3b plan C7, VE12).
GUEST_RAM = (0x4000_0000, 0x8000_0000)


def scan_absent(mon: Monitor, needle: bytes, control: bytes, scratch: str, what: str, control_what: str):
    """`needle` occurs nowhere in all of guest RAM while `control` does, in
    one snapshot; one retry after hs's 1 Hz tick. Prints how often the
    control occurs (recorded, not asserted: a copy outside hs's table is a
    finding to fix, M3b T7)."""
    base, size = GUEST_RAM
    for attempt in range(2):
        ram = mon.pmem(base, size, scratch)
        copies = ram.count(control)
        if copies == 0:
            raise Fail(f"guest RAM scan: {control_what} not found; the scan proves nothing")
        at = ram.find(needle)
        del ram
        if at < 0:
            print(f"\nguest RAM scan: {control_what} occurs {copies} time(s)", flush=True)
            return
        if attempt == 0:
            time.sleep(1.5)
    raise Fail(f"{what} still in guest RAM at {base + at:#x}")


def install_len_from_rust() -> int:
    src = open(os.path.join(ROOT, "crates/msgs/src/lib.rs")).read()
    m = re.search(r"pub const INSTALL_LEN: usize = ([0-9 +]+);", src)
    if not m:
        raise Fail("INSTALL_LEN not found in crates/msgs/src/lib.rs")
    return sum(int(x) for x in m.group(1).split("+"))


def pack_install(peer: int, local: int, remote: int, send: bytes, recv: bytes) -> bytes:
    return struct.pack("<HII", peer, local, remote) + send + recv


def check_install_layout_matches_rust():
    """The needle's packing must equal msgs::Install::encode on the golden
    inputs of crates/msgs/src/tests.rs, not merely have its length."""
    src = open(os.path.join(ROOT, "crates/msgs/src/tests.rs")).read()
    m = re.search(r'INSTALL_GOLDEN_HEX: &str = "([0-9a-f]+)"', src)
    if not m:
        raise Fail("INSTALL_GOLDEN_HEX not found in crates/msgs/src/tests.rs")
    mine = pack_install(0x0102, 0x03040506, 0x0708090A, b"\x11" * 32, b"\x22" * 32)
    if mine.hex() != m.group(1):
        raise Fail("install layout in run.py differs from msgs::Install::encode")


def install_bytes(peer: int, i) -> bytes:
    """The `msgs::Install` hs sent for initiator `i`'s session: our index is
    the receiver of its transport packets, its sender index is our remote,
    and our send/recv keys are its recv/send keys."""
    check_install_layout_matches_rust()
    b = pack_install(peer, i.receiver, i.sender, i.recv_key, i.send_key)
    if len(b) != install_len_from_rust():
        raise Fail(f"install layout drifted: {len(b)} bytes vs msgs::INSTALL_LEN")
    return b


def psk_install_bytes(peer: int, osk: bytes) -> bytes:
    """The `msgs::PskInstall` pq sent hs for `peer`: the peer index, then the
    OSK (the client's key_out)."""
    src = open(os.path.join(ROOT, "crates/msgs/src/lib.rs")).read()
    # Since M4 (C3) encode is verified against this spec function, so the
    # spec's body is the layout to compare with.
    if "pub open spec fn spec_encode_psk_install(peer: u16, osk: Seq<u8>) -> Seq<u8>\n" \
            "    recommends\n        osk.len() == 32,\n{\n    u16_to_le(peer) + osk\n}" not in src:
        raise Fail("PskInstall::encode in crates/msgs/src/lib.rs no longer writes peer then osk")
    m = re.search(r"pub const PSK_INSTALL_LEN: usize = ([0-9 +]+);", src)
    b = struct.pack("<H", peer) + osk
    if not m or len(b) != sum(int(x) for x in m.group(1).split("+")):
        raise Fail("PskInstall layout drifted from msgs::PSK_INSTALL_LEN")
    return b


def dgram(local: int, remote: int) -> str:
    return (f"dgram,local.type=inet,local.host=127.0.0.1,local.port={local},"
            f"remote.type=inet,remote.host=127.0.0.1,remote.port={remote}")


class Wire:
    """Host end of a dgram netdev."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        _handed_out.add(self.port)  # held open; never offered to QEMU
        self.qemu_port = free_udp_port()
        self.sock.settimeout(REPLY_TIMEOUT_S)

    def netdev(self) -> str:
        return dgram(self.qemu_port, self.port)

    def send(self, frame: bytes):
        self.sock.sendto(frame, ("127.0.0.1", self.qemu_port))

    def recv_matching(self, pred, timeout=REPLY_TIMEOUT_S) -> bytes:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.sock.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                data, _ = self.sock.recvfrom(2048)
            except socket.timeout:
                break
            if pred(data):
                return data
        raise Fail("no matching reply")


# ---------------------------------------------------------------- boot 1


def is_arp_reply(d: bytes) -> bool:
    return d[12:14] == b"\x08\x06" and d[20:22] == b"\x00\x02"


def arp_roundtrip(w: Wire, timeout=REPLY_TIMEOUT_S):
    """ARP request for our IP -> the exact reply (also the liveness barrier:
    rings are FIFO, so the reply proves everything sent before was handled)."""
    w.send(arp(1, PEER_MAC, PEER_IP, b"\0" * 6, GW_IP))
    r = w.recv_matching(is_arp_reply, timeout)
    if r[:42] != arp(2, GW_MAC, GW_IP, PEER_MAC, PEER_IP, dst=PEER_MAC):
        raise Fail(f"bad ARP reply {r.hex()}")


def wait_arp_ready(w: Wire, con: Console):
    """ARP round trips until the gateway answers (boot done). Requests sent
    before `ingress` serves wait in the driver ring (M8 plan C6: the barrier
    holds them while `policy` verifies) and each is answered once it does;
    those late replies are drained here, or a later arp_roundtrip would take
    one as its FIFO barrier and return before its own frames were handled."""
    deadline = time.monotonic() + BOOT_TIMEOUT_S
    sent = 0
    while time.monotonic() < deadline:
        sent += 1
        try:
            arp_roundtrip(w, timeout=1)
        except Fail:
            if not con.alive:
                raise Fail("QEMU exited during boot")
            continue
        for _ in range(sent - 1):
            try:
                w.recv_matching(is_arp_reply, timeout=1)
            except Fail:
                break
        return
    raise Fail("no ARP reply after boot")


FLOOD_BATCH = 32


def test_raw(pkg: "Package"):
    w = Wire()
    child, con = boot(pkg, w.netdev(), dgram(free_udp_port(), free_udp_port()))
    try:
        wait_arp_ready(w, con)
        con.wait_for(r"audit: src=ingress ArpReplied total=1 lost=0")
        for reason in DROP_REASONS:
            w.send(frame_for(reason))
            con.wait_for(rf"audit: src=ingress FrameDropped\({reason}\) total=1 lost=0")
        # Non-WireGuard UDP on the listen port is not a WireGuard message.
        w.send(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, b"hello"))
        con.wait_for(r"audit: src=ingress WgBadMessage total=1 lost=0")
        flood(w, con, "Ipv4BadChecksum", k=640)
        arp_roundtrip(w)
    finally:
        try:
            with signals_held():
                kill(child)
        except SystemExit:
            kill(child)
            raise


def flood(w: Wire, con: Console, reason: str, k: int):
    """k more frames of one reason in batches, each followed by an ARP round
    trip (FIFO rings: the reply proves the batch was consumed). Then exactly
    the coalesced lines 65, 129, ... with lost == 0."""
    mark = con.mark()
    frame = frame_for(reason)
    for start in range(0, k, FLOOD_BATCH):
        for _ in range(min(FLOOD_BATCH, k - start)):
            w.send(frame)
        arp_roundtrip(w)
    want = list(range(65, k + 2, 64))
    # The whole last line: audit prints a character at a time, so waiting
    # only for "total=N " could count it before its "lost=" arrived.
    con.wait_for(rf"FrameDropped\({reason}\) total={want[-1]} lost=\d+\r*\n", since=mark)
    got = con.count(rf"audit: src=ingress FrameDropped\({reason}\) total=(\d+) lost=(\d+)", since=mark)
    if [int(t) for t, _ in got] != want or any(int(l) for _, l in got):
        raise Fail(f"flood lines {got}, want totals {want} lost=0")


# ---------------------------------------------------------------- boot 2


def ip_hdr(src: bytes, dst: bytes, proto: int, payload_len: int) -> bytes:
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + payload_len, 0, 0x4000, 64, proto, 0) + src + dst
    return hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]


def icmp_echo(src: bytes, dst: bytes, kind: int, ident: int, seq: int, data: bytes) -> bytes:
    icmp = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + data
    icmp = icmp[:2] + struct.pack("!H", csum(icmp)) + icmp[4:]
    return ip_hdr(src, dst, 1, len(icmp)) + icmp


def tcp_packet(src: bytes, dst: bytes, sport: int, dport: int, flags: int, seq: int = 1, ack: int = 0) -> bytes:
    """An IPv4/TCP segment with no payload, both checksums right."""
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    c = csum(src + dst + struct.pack("!BBH", 0, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return ip_hdr(src, dst, 6, len(seg)) + seg


def ttl_set(packet: bytes, ttl: int) -> bytes:
    """`packet` with its TTL replaced and the header checksum redone."""
    p = bytearray(packet)
    p[8] = ttl
    p[10:12] = b"\0\0"
    p[10:12] = struct.pack("!H", csum(bytes(p[:20])))
    return bytes(p)


class InsideHost(threading.Thread):
    """10.99.0.2 on the inside NIC: answers ICMP echo from the tunnel, and a
    TCP SYN to IT_PORT_P, Q or R with a SYN-ACK (a listener on each, so a
    connection that fails there was dropped on the way), and records every
    IPv4 datagram it receives."""

    def __init__(self, w: Wire):
        super().__init__(daemon=True)
        self.w = w
        self.received = []
        self.stop = False

    def run(self):
        self.w.sock.settimeout(0.2)
        while not self.stop:
            try:
                f, _ = self.w.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                return
            if len(f) < 34 or f[12:14] != b"\x08\x00" or f[:6] != HOST_MAC:
                continue
            ip = f[14:]
            self.received.append(ip)
            if ip[9] == 1 and ip[20] == 8 and ip[16:20] == HOST_IP:
                ident, seq = struct.unpack("!HH", ip[24:28])
                reply = icmp_echo(HOST_IP, ip[12:16], 0, ident, seq, ip[28:])
                self.w.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, reply))
            elif ip[9] == 6 and len(ip) >= 40 and ip[16:20] == HOST_IP and ip[33] & (TCP_SYN | TCP_ACK) == TCP_SYN:
                sport, dport, seq = struct.unpack("!HHI", ip[20:28])
                if dport in (IT_PORT_P, IT_PORT_Q, IT_PORT_R):
                    reply = tcp_packet(HOST_IP, ip[12:16], dport, sport, TCP_SYN | TCP_ACK, 1000, (seq + 1) & 0xFFFFFFFF)
                    self.w.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, reply))


def b64(s: str) -> bytes:
    return base64.b64decode(s)


def conf_value(text: str, key: str) -> str:
    return re.search(rf"^{key} = (\S+)$", text, re.M).group(1)


def wait_listening(path: str, proc, deadline: float, what: str):
    """Until a connect to the Unix socket `path` succeeds: a path that
    exists may be a dead run's leftover, or bound but not yet listening
    (code review round 7). `proc` exiting, or `deadline`, is `what`'s Fail."""
    while True:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(path)
            return
        except OSError:
            pass
        finally:
            s.close()
        if proc.poll() is not None or time.monotonic() > deadline:
            raise Fail(what)
        time.sleep(0.05)


def sh(*args, **kw):
    return subprocess.run(list(args), check=True, capture_output=True, text=True, **kw)


class WgGo:
    """wireguard-go in the test netns. Its UAPI socket directory is shared
    by every netns in the container, so the interface name is per run.
    Its PresharedKey is the Rosenpass OSK: a watcher applies each new
    key_out of `rp` with `wg set … preshared-key` (M3 plan C7)."""

    def __init__(self, conf: str, address: str, inside_prefix: str, rp: "Rosenpass"):
        self.inside_prefix = inside_prefix
        self.rp = rp
        self.gw_pub = conf_value(open(conf).read(), "PublicKey")
        self.psk_file = os.path.join(os.path.dirname(conf), "wg-go.psk")
        self.applied = None
        self.error = None
        self.stopped = False
        self.watcher = None
        self.dev = dev = f"wgt{os.getpid() % 100000}"
        # A socket of this name with no link is a killed run's leftover (pids
        # repeat after a container restart): remove it, so the readiness
        # probe below meets this run's wireguard-go and not a dead socket.
        uapi = f"/var/run/wireguard/{dev}.sock"
        if os.path.exists(uapi) and subprocess.run(["ip", "link", "show", dev], capture_output=True).returncode:
            os.unlink(uapi)
        self.proc = subprocess.Popen(DIE_WITH_PARENT + ["wireguard-go", "-f", dev], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env={**os.environ, "LOG_LEVEL": "error"})
        try:
            self._configure(conf, address)
            self.watcher = threading.Thread(target=self._watch, daemon=True)
            start_without_stop_signals(self.watcher)
        except BaseException:
            self.close()
            raise

    def _configure(self, conf: str, address: str):
        dev = self.dev
        deadline = time.monotonic() + 10
        while subprocess.run(["ip", "link", "show", dev], capture_output=True).returncode:
            if time.monotonic() > deadline or self.proc.poll() is not None:
                raise Fail(f"wireguard-go did not create {dev}")
            time.sleep(0.05)
        # The link appears before wireguard-go accepts on its UAPI socket, and
        # `wg` needs that socket: wait until `wg show` really talks to it (a
        # path that exists may be bound but not listening yet), then
        # configure once, keeping wg's reason if it refuses.
        while (probe := subprocess.run(["wg", "show", dev], capture_output=True, text=True)).returncode:
            if time.monotonic() > deadline or self.proc.poll() is not None:
                raise Fail(f"wireguard-go's UAPI for {dev} never answered: {(probe.stderr or probe.stdout).strip()}")
            time.sleep(0.05)
        r = subprocess.run(["wg", "setconf", dev, conf], capture_output=True, text=True)
        if r.returncode != 0:
            raise Fail(f"wg setconf {dev}: {(r.stderr or r.stdout).strip()}")
        psk = self.rp.osk()
        if psk is None:
            raise Fail("wireguard-go started before its rosenpass wrote key_out")
        self._set_psk(psk)
        sh("ip", "addr", "add", address, "dev", dev)
        sh("ip", "link", "set", dev, "up")
        sh("ip", "route", "add", self.inside_prefix, "dev", dev)

    def _set_psk(self, psk: bytes):
        # A copy of the validated key: key_out itself may be mid-rewrite.
        with open(os.open(self.psk_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(base64.b64encode(psk).decode())
        sh("wg", "set", self.dev, "peer", self.gw_pub, "preshared-key", self.psk_file)
        self.applied = psk

    def _watch(self):
        while not self.stopped:
            psk = self.rp.osk()
            if psk is not None and psk != self.applied:
                try:
                    self._set_psk(psk)
                except (subprocess.CalledProcessError, OSError) as e:
                    self.error = e
                    return
            time.sleep(0.2)

    def wait_applied(self, psk: bytes, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        while self.applied != psk:
            if self.error is not None:
                raise Fail(f"key_out watcher failed: {self.error}")
            if time.monotonic() > deadline:
                raise Fail("key_out watcher did not apply the new key to wireguard-go")
            time.sleep(0.1)
        shown = sh("wg", "show", self.dev, "preshared-keys").stdout.split()
        if len(shown) < 2 or b64(shown[1]) != psk:
            raise Fail("wireguard-go's preshared key differs from key_out")

    def listen_port(self) -> int:
        return int(sh("wg", "show", self.dev, "listen-port").stdout)

    def latest_handshake(self) -> int:
        out = sh("wg", "show", self.dev, "latest-handshakes").stdout.split()
        return int(out[1]) if len(out) >= 2 else 0

    def close(self):
        self.stopped = True
        if self.watcher is not None:
            self.watcher.join(timeout=5)
        self.proc.kill()
        self.proc.wait()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.psk_file)
        subprocess.run(["ip", "link", "del", self.dev], capture_output=True)
        # The socket outlives a killed daemon.
        try:
            os.unlink(f"/var/run/wireguard/{self.dev}.sock")
        except FileNotFoundError:
            pass


def ping(tries: int) -> None:
    for _ in range(tries):
        if subprocess.run(["ping", "-c", "1", "-W", "2", "10.99.0.2"], capture_output=True).returncode == 0:
            return
    raise Fail("no ping reply through the tunnel")


# ---------------------------------------------------------------- rosenpass (M3 plan C7)

RP_PORT = 51819
RP_MASTER = "/opt/rosenpass-master/rosenpass"
RP_023 = "/opt/rosenpass-023/rosenpass"
PQKEY_CORE = "crates/pqkey-core/src/lib.rs"
# A client's start until its PSK is installed at hs. On TCG at pq's budget
# one InitHello costs about 8 s (MCE-COST), and ingress also admits the
# client's early retransmissions, which pq answers in turn before it reaches
# the InitConf: about 45 s measured for one client. The rest covers another
# client's exchange queued in front of it.
RP_EXCHANGE_S = 240.0
PSK_RETRY_S = 2.0              # between Python-peer handshakes waiting for an install
COST_SLACK = 0.25              # quiet window: high-water <= PQ_HANDSHAKE_COST_NS x (1 + this)
EXPIRY_ALLOW_S = 10.0          # expiry allow side: this long before REJECT_AFTER_TIME
EXPIRY_SLACK_S = 5.0           # expiry stale side: hs's 1 Hz tick plus scheduling
ROTATION_PING_LOSS = 2         # pings lost while the client's rosenpass restarts
ROTATION_RESTARTS = 4           # rotation: restarts tried to find a provably-Live pair
PING_LOOP_S = 1.0
RP_RESET_TRIES = 10            # reboot: replays of the capture until hs has booted
PEER2_IP = bytes([10, 200, 0, 4])


class Rosenpass:
    """Upstream rosenpass as peer `peer`'s initiator, run from the bundle
    mksecrets wrote, aimed at `endpoint`. A start removes the old key_out,
    so every key read afterwards comes from this run."""

    def __init__(self, deploy: str, peer: int, endpoint: str, binary: str = RP_MASTER, listen_port: int = 0):
        self.deploy, self.peer, self.binary = deploy, peer, binary
        self.listen_port = listen_port
        self.key_out = os.path.join(deploy, f"peer-{peer}.osk")
        text = open(os.path.join(deploy, f"peer-{peer}.rosenpass.toml")).read()
        text, n = re.subn(r'^endpoint = ".*"$', f'endpoint = "{endpoint}"', text, flags=re.M)
        if n != 1:
            raise Fail(f"peer-{peer}.rosenpass.toml: expected one endpoint line, found {n}")
        if listen_port:
            # A fixed source port, so the gateway sees one endpoint for this
            # client across restarts (the cookie and proven state are per
            # endpoint, M3b).
            text, n = re.subn(r"^listen = \[\]$", f'listen = ["{ip_str(PEER_IP)}:{listen_port}"]', text, flags=re.M)
            if n != 1:
                raise Fail(f"peer-{peer}.rosenpass.toml: expected one empty listen line, found {n}")
        self.conf = os.path.join(deploy, f"rp-{peer}.toml")
        with open(os.open(self.conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
        self.proc = None
        self.start()

    def start(self):
        self.stop()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.key_out)
        # The bundle's paths are relative to its directory.
        self.proc = subprocess.Popen(DIE_WITH_PARENT + [self.binary, "exchange-config", self.conf], cwd=self.deploy,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def osk(self):
        """The current key_out, or None (not written yet, or mid-write)."""
        try:
            text = open(self.key_out).read().strip()
            key = base64.b64decode(text, validate=True)
        except (FileNotFoundError, ValueError):
            return None
        return key if len(key) == 32 else None

    def written_at(self) -> float:
        """key_out's mtime on the monotonic clock. The client writes it on the
        RespHello, before its InitConf: no later than pq's install."""
        return time.monotonic() - (time.time() - os.stat(self.key_out).st_mtime)

    def wait_key(self, deadline: float, other_than=None) -> bytes:
        while True:
            key = self.osk()
            if key is not None and key != other_than:
                return key
            if self.proc.poll() is not None:
                raise Fail(f"rosenpass for peer {self.peer} exited with {self.proc.returncode}")
            if time.monotonic() > deadline:
                raise Fail(f"rosenpass for peer {self.peer}: no new key_out within {RP_EXCHANGE_S:.0f} s")
            time.sleep(0.1)

    def stop(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None

    close = stop


def exported(con: Console, rp: Rosenpass, since: int, what: str = "") -> bytes:
    """Waits for `rp`'s key_out and the boot's first RpPskExported (later
    ones coalesce, so only a boot's first export is ever printed)."""
    deadline = time.monotonic() + RP_EXCHANGE_S
    try:
        key = rp.wait_key(deadline)
        con.wait_for(r"audit: src=pq RpPskExported total=1 ", since=since,
                     timeout=max(0.0, deadline - time.monotonic()))
    except Fail as e:
        raise Fail(f"{what}{e}") from e
    return key


def check_quiet_cost(con: Console, start: int, end: int):
    """MCE-COST quiet window [R4-T-Q3, R5-T-R3]: the last RpCostHighWater
    emitted in [start, end) against PQ_HANDSHAKE_COST_NS plus COST_SLACK;
    none emitted in it fails."""
    with con.lock:
        text = con.text[start:end]
    costs = [int(us) for us in re.findall(r"audit: src=pq RpCostHighWater us=(\d+) ", text)]
    if not costs:
        raise Fail("MCE-COST: no RpCostHighWater in the quiet window")
    limit_us = rust_const(PQKEY_CORE, "PQ_HANDSHAKE_COST_NS") / 1000 * (1 + COST_SLACK)
    print(f"\nMCE-COST quiet window: RpCostHighWater {costs} us, limit {limit_us:.0f} us", flush=True)
    if costs[-1] > limit_us:
        raise Fail(f"MCE-COST: handshake cost {costs[-1]} us above PQ_HANDSHAKE_COST_NS plus "
                   f"{COST_SLACK:.0%} ({limit_us:.0f} us)")


def wait_response(sock: socket.socket, i, timeout: float):
    """The next handshake response to initiator `i` on `sock` before
    `timeout`, or None; datagrams for earlier initiators are skipped."""
    until = time.monotonic() + timeout
    while (left := until - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            d = sock.recv(2048)
        except socket.timeout:
            return None
        if len(d) == 92 and d[0] == 2 and struct.unpack("<I", d[8:12])[0] == i.sender:
            return d
    return None


class Pinger(threading.Thread):
    """Pings the inside host through wireguard-go once per PING_LOOP_S,
    counting the misses."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sent = self.lost = 0
        self.stop = False

    def run(self):
        while not self.stop:
            t = time.monotonic()
            ok = subprocess.run(["ping", "-c", "1", "-W", "1", "10.99.0.2"], capture_output=True).returncode == 0
            self.sent += 1
            self.lost += not ok
            time.sleep(max(0.0, t + PING_LOOP_S - time.monotonic()))


# C8 [T15]: client 0's tunnel address (wireguard-go's in the wireguard boot),
# and the time the group cases need from peer 1's session.
CLIENT0_IP = bytes([10, 200, 0, 2])
C8_BUDGET_S = 40.0


def udp_arrived(host: InsideHost, src: bytes, sport: int, dport: int, what: str):
    """Waits for the inside host to receive a UDP datagram src:sport ->
    dport."""
    deadline = time.monotonic() + REPLY_TIMEOUT_S
    while time.monotonic() < deadline:
        if any(ip[9] == 17 and ip[12:16] == src and struct.unpack("!HH", ip[20:24]) == (sport, dport)
               for ip in list(host.received)):
            return
        time.sleep(0.05)
    raise Fail(f"{what} did not reach the inside host")


def udp_received(sock: socket.socket, until: bytes = None, timeout: float = REPLY_TIMEOUT_S) -> list:
    """The datagrams `sock` receives within `timeout`, stopping early once
    `until` arrives."""
    got = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            got.append(sock.recv(2048))
        except socket.timeout:
            break
        if until is not None and got[-1] == until:
            break
    return got


def group_authorization_cases(con: Console, deploy: str, host: InsideHost, inside: Wire, good, out: socket.socket,
                              hostfwd: int, passed: list):
    """M8 plan C8 [T15] on the A bundle's groups (peers_toml): X is client 0
    (wireguard-go, group "web": TCP to the inside host's port P), Y client 1
    (the Python peer `good`, group "ops": port R). The inside host answers
    a SYN at P, Q and R alike and records every datagram, so each drop is
    `inner`'s, seen both as an InnerDenied line naming the peer and reason
    and as a datagram the host never got; each deny follows its allow."""
    x, y = peer_id(deploy, 0), peer_id(deploy, 1)
    gw = ("127.0.0.1", hostfwd)

    def syns(src: bytes, port: int) -> list:
        return [ip for ip in list(host.received) if ip[9] == 6 and ip[12:16] == src and ip[16:20] == HOST_IP
                and struct.unpack("!H", ip[22:24])[0] == port and ip[33] & TCP_SYN]

    def denied(reason: str, peer: int, mark: int):
        con.wait_for(rf"audit: src=inner InnerDenied\({reason}\) peer={peer} total=1 lost=\d+", since=mark)

    # X reaches P: the kernel's connect completes on the host's SYN-ACK, which
    # came back only on the flow X's SYN opened. Closed with a reset.
    s = socket.create_connection((ip_str(HOST_IP), IT_PORT_P), timeout=REPLY_TIMEOUT_S)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()
    if not syns(CLIENT0_IP, IT_PORT_P):
        raise Fail("C8: X connected to port P, but the inside host saw no SYN")
    passed.append("group rule: X reaches its group's port")
    print("\nPASS [C8: peer X (group web) connects to the inside host's port P]")

    # X -> Q: the host listens there too, but no group of X names it.
    mark = con.mark()
    try:
        socket.create_connection((ip_str(HOST_IP), IT_PORT_Q), timeout=3.0).close()
        raise Fail("C8: X connected to port Q, which no group of X names")
    except TimeoutError:
        pass
    denied("NoRule", x, mark)
    if syns(CLIENT0_IP, IT_PORT_Q):
        raise Fail("C8: X's SYN to port Q reached the inside host")
    passed.append("group rule: X refused a port its groups do not name")
    print(f"\nPASS [C8: X -> port Q dropped, InnerDenied(NoRule) peer={x}]")

    # Y's tunnel is up: its SYN to its own rule's port R draws the host's
    # SYN-ACK back through the tunnel. Then Y -> P is dropped.
    def y_syn(port: int, sport: int):
        out.sendto(good.transport(tcp_packet(PEER1_IP, HOST_IP, sport, port, TCP_SYN, 5000)), gw)

    def y_syn_ack(sport: int, port: int) -> bool:
        deadline = time.monotonic() + REPLY_TIMEOUT_S
        try:
            while time.monotonic() < deadline:
                out.settimeout(max(0.01, deadline - time.monotonic()))
                try:
                    d = out.recv(2048)
                except socket.timeout:
                    return False
                try:
                    _, plain = good.open_transport(d)
                except Exception:
                    continue
                if len(plain) >= 40 and plain[9] == 6 and plain[12:16] == HOST_IP and plain[16:20] == PEER1_IP \
                        and struct.unpack("!HH", plain[20:24]) == (port, sport) \
                        and plain[33] & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK:
                    return True
            return False
        finally:
            out.settimeout(REPLY_TIMEOUT_S)

    y_syn(IT_PORT_R, 41000)
    if not y_syn_ack(41000, IT_PORT_R):
        raise Fail("C8: Y's SYN to port R (its group ops) drew no SYN-ACK through the tunnel")
    mark = con.mark()
    y_syn(IT_PORT_P, 41001)
    denied("NoRule", y, mark)
    if syns(PEER1_IP, IT_PORT_P) or y_syn_ack(41001, IT_PORT_P):
        raise Fail("C8: Y's SYN to port P (group web, not Y's) reached the inside host")
    passed.append("group rule: Y refused another group's port")
    print(f"\nPASS [C8: Y reaches port R; Y -> port P dropped, InnerDenied(NoRule) peer={y}]")

    # An unsolicited LAN datagram for X is dropped; X's own request opens
    # the flow, and the host's reply on it passes.
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind((ip_str(CLIENT0_IP), 0))
        port = u.getsockname()[1]
        mark = con.mark()
        inside.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, udp_packet(HOST_IP, CLIENT0_IP, 7777, port, b"unsolicited")))
        denied("NoFlow", x, mark)
        early = udp_received(u, timeout=1.0)
        if early:
            raise Fail(f"C8: an unsolicited LAN datagram reached X: {early}")
        u.sendto(b"request", (ip_str(HOST_IP), 7777))
        udp_arrived(host, CLIENT0_IP, port, 7777, "C8: X's request")
        inside.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, udp_packet(HOST_IP, CLIENT0_IP, 7777, port, b"reply")))
        got = udp_received(u, b"reply")
        if got != [b"reply"]:
            raise Fail(f"C8: X received {got} on its own flow, want the host's reply")
    finally:
        u.close()
    passed.append("flows: unsolicited LAN datagram dropped, the reply on a peer's flow passes")
    print(f"\nPASS [C8: LAN -> X unsolicited dropped, InnerDenied(NoFlow) peer={x}; X's reply traffic passes]")


# What the gateway sees as a client's outer source under QEMU user-net: the
# hostfwd delivers every client datagram from the slirp host address.
SLIRP_HOST_IP = "10.0.2.2"


def peer_handshake(con: Console, peer: int, since: int, index: int = None) -> int:
    """M8 plan C12: hs's PeerHandshake line for `peer` (with `index`, that
    receiver index); returns the index it names."""
    want = r"[0-9a-f]{8}" if index is None else f"{index:08x}"
    m = con.wait_for(rf"audit: src=hs PeerHandshake peer={peer} index=0x(?P<index>{want}) lost=\d+\r*\n", since=since)
    return int(m.group("index"), 16)


def peer_endpoint(con: Console, peer: int, since: int) -> tuple:
    """M8 plan C12: ingress's PeerEndpoint lines for `peer`, the IP and then
    the port of one change (a checkpoint line may fall between them, and,
    when the two records drain on separate notifications, a heartbeat line
    and its checkpoint: M9 plan C3); returns (ip, port)."""
    m = con.wait_for(rf"audit: src=ingress PeerEndpoint peer={peer} ip=(?P<ip>\d+\.\d+\.\d+\.\d+) lost=\d+\r*\n"
                     rf"(?:audit: (?:checkpoint|Heartbeat) [^\n]*\n){{0,2}}"
                     rf"audit: src=ingress PeerEndpoint peer={peer} port=(?P<port>\d+) lost=\d+\r*\n", since=since)
    return m.group("ip"), int(m.group("port"))


def test_wireguard(pkg: "Package", deploy: str, passed: list):
    inside = Wire()
    hostfwd = free_udp_port()
    rp_fwd = free_udp_port()
    host = InsideHost(inside)
    monitor = os.path.join(deploy, "monitor.sock")
    # S11 resets the machine from the monitor: the one host reset C11 opts out.
    child, con = boot(pkg, f"user,net=10.0.2.0/24,hostfwd=udp:127.0.0.1:{hostfwd}-:{WG_PORT},"
                              f"hostfwd=udp:127.0.0.1:{rp_fwd}-:{RP_PORT}", inside.netdev(), monitor,
                      resets=("host-qmp-system-reset",))
    wg = None
    rps = []
    threads = []
    out = None
    try:
        start_without_stop_signals(host)
        mon = Monitor(monitor)
        scratch = os.path.join(deploy, "pmem.bin")
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        gw_pub = b64(cfg["gateway"]["public_key"])
        peer0 = open(os.path.join(deploy, "peer-0.conf")).read()
        peer1 = open(os.path.join(deploy, "peer-1.conf")).read()
        conf0 = os.path.join(deploy, "wg0.conf")
        with open(conf0, "w") as f:
            f.write(re.sub(r"^Endpoint = .*$", f"Endpoint = 127.0.0.1:{hostfwd}", peer0, flags=re.M))
        os.chmod(conf0, 0o600)
        rp_endpoint = f"127.0.0.1:{rp_fwd}"
        reject_s = rust_const(WG_CORE, "REJECT_AFTER_TIME_NS") / NS

        # Prelude: peer 0's Rosenpass exchange, the only traffic until its
        # export, which makes it the MCE-COST quiet window. Peer 1 is exempt:
        # it is the L8 pair's.
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        prelude = con.mark()
        # The boot's budget against BOOT_TIMEOUT_S (M8 plan P2: `policy`
        # verifies a signed bundle under TCG before any barrier PD serves).
        accepted = con.text.find("\n", con.text.find("policy: accepted"))
        print(f"\nboot timing: pq ready {time.monotonic() - con.started:.1f} s after QEMU started, policy accepted "
              f"at {con.time_at(accepted) - con.started if accepted >= 0 else float('nan'):.1f} s", flush=True)
        rp0 = Rosenpass(deploy, 0, rp_endpoint)
        rps.append(rp0)
        osk0 = exported(con, rp0, prelude, "prelude: ")
        check_quiet_cost(con, prelude, con.mark())
        passed.append("MCE-COST quiet window")
        print("\nPASS [MCE-COST: the prelude's handshake cost is within PQ_HANDSHAKE_COST_NS]")

        # Case 1: wireguard-go handshakes with key_out as its PSK (the first
        # ping triggers it; it retries every 5 s).
        wg = WgGo(conf0, "10.200.0.2/32", cfg["gateway"]["inside_prefix"], rp0)
        ping(tries=30)
        first = wg.latest_handshake()
        if not first:
            raise Fail("wg show reports no handshake")
        con.wait_for(r"audit: src=hs HandshakeOk total=1 ")
        con.wait_for(r"audit: src=data SessionPromoted total=1 ")
        # M8 plan C12: who and from where. wireguard-go's datagrams reach the
        # gateway from the slirp host address, from wireguard-go's own port.
        peer_handshake(con, peer_id(deploy, 0), prelude)
        endpoint = peer_endpoint(con, peer_id(deploy, 0), prelude)
        print(f"\npeer {peer_id(deploy, 0)} endpoint as the gateway sees it: {endpoint[0]}:{endpoint[1]}", flush=True)
        if endpoint != (SLIRP_HOST_IP, wg.listen_port()):
            raise Fail(f"PeerEndpoint for wireguard-go is {endpoint}, want ({SLIRP_HOST_IP!r}, {wg.listen_port()})")
        passed.append("per-peer attribution: PeerHandshake and PeerEndpoint for wireguard-go")
        print("\nPASS [C12: PeerHandshake and PeerEndpoint name wireguard-go's peer and its endpoint]")
        # A routed hop: wireguard-go's echo request (TTL 64) reaches the
        # inside host with TTL 63.
        requests = [ip for ip in host.received if ip[9] == 1 and ip[20] == 8]
        if not requests or any(ip[8] != 63 for ip in requests):
            raise Fail(f"echo requests arrived with TTLs {[ip[8] for ip in requests]}, want 63")
        passed.append("wireguard-go handshake and ping")
        print("\nPASS [wireguard-go handshake and ping]")
        # Interop: hs mixed the OSK pq derived; the session opened with the
        # client's key_out, so the two are equal.
        if wg.applied != osk0:
            raise Fail("wireguard-go's PSK is not the prelude's key_out")
        passed.append("rosenpass interop (master)")
        print("\nPASS [rosenpass master interop: the gateway's OSK is the client's key_out]")

        # M8 plan C5, C9: NV provisioned at v0 = 0, the signed v0 bundle in
        # slot A and slot B empty, so `policy` uses slot A (version ==
        # current), says so with the release, and rejects nothing; the
        # peers the handshake above used came from that bundle.
        con.wait_for(r"policy: accepted version=0 slot=A lost=0\r*\n", strip_ready=True)
        release = rust_usize("crates/release-seq/src/lib.rs", "RELEASE_SEQ")
        con.wait_for(rf"policy: release_seq={release} lost=0\r*\n", strip_ready=True)
        con.wait_for(r"policy: ready\r*\n", strip_ready=True)
        if con.count(r"policy: (unavailable|rejected)") or con.count(r"audit: src=\w+ Halted reason="):
            raise Fail("policy: an unavailable or rejected line, or a PD halted, with a valid v0 in slot A")
        # M10 plan C3: v0's proof, exactly (log, size, root, lost=0).
        with con.lock:
            text = READY_LINE.sub("", con.text)
        check_logged(text, "policy v0", open(os.path.join(deploy, SLOT_FILES[0]), "rb").read())
        passed.append("policy accepted v0 from slot A")
        print(f"\nPASS [policy: accepted version=0 slot=A, release_seq={release}]")

        def initiator(conf: str, psk: bytes, static=None):
            return wg_mod.Initiator(static or b64(conf_value(conf, "PrivateKey")), gw_pub, psk,
                                    sender=secrets.randbits(32))

        out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        out.bind(("127.0.0.1", 0))
        out.settimeout(REPLY_TIMEOUT_S)

        def installed(conf: str, rp: Rosenpass, deadline: float, key: bytes = None) -> tuple:
            """Handshakes with `rp`'s current key_out until the response
            opens: proof that pq's export reached hs (later exports are not
            printed). Returns the initiator and the initiation it sent; the
            initiator's `refused_at` is the send time of the last attempt that
            did not open (None if the first one did), a lower bound on the
            install, since hs handled that attempt without the PSK. With
            `key`, only that PSK is tried."""
            refused_at = None
            while True:
                psk = key if key is not None else rp.osk()
                if psk is not None:
                    i = initiator(conf, psk)
                    msg = i.initiation(ts_offset_s=30)
                    sent = time.monotonic()
                    out.sendto(msg, ("127.0.0.1", hostfwd))
                    # The suite's reply budget, so "no answer" means hs
                    # refused it, not that the answer was slow.
                    r = wait_response(out, i, REPLY_TIMEOUT_S)
                    if r is not None and i.consume_response(r):
                        i.psk_used = psk
                        i.refused_at = refused_at
                        return i, msg
                    refused_at = sent
                if time.monotonic() > deadline:
                    raise Fail(f"peer {rp.peer}: no handshake with its key_out was accepted within {RP_EXCHANGE_S:.0f} s")
                time.sleep(PSK_RETRY_S)

        # Case 2: peer 0's own key with a wrong PSK and a newer timestamp.
        mark = con.mark()
        bad = initiator(peer0, psk=b"\x42" * 32)
        out.sendto(bad.initiation(ts_offset_s=30), ("127.0.0.1", hostfwd))
        resp, _ = out.recvfrom(2048)
        # Allow side first: the same response opens with peer 0's real PSK,
        # so the failure below is the PSK, not a broken response.
        probe = initiator(peer0, rp0.osk())
        probe.c, probe.h, probe.e, probe.sender = bad.c, bad.h, bad.e, bad.sender
        if not probe.consume_response(resp):
            raise Fail("response does not open even with the right PSK")
        if bad.consume_response(resp):
            raise Fail("response opened with a wrong PSK")
        out.sendto(bad.transport(b""), ("127.0.0.1", hostfwd))
        con.wait_for(r"audit: src=data TransportRejected total=1 ", since=mark)
        ping(tries=3)
        if wg.latest_handshake() != first:
            raise Fail("wireguard-go had to re-handshake: the unconfirmed session displaced current")
        passed.append("wrong PSK")
        print("\nPASS [wrong PSK: response unusable, transport rejected, current kept]")

        # Case 3: unknown static key.
        mark = con.mark()
        out.sendto(initiator(peer1, b"\0" * 32, static=secrets.token_bytes(32)).initiation(), ("127.0.0.1", hostfwd))
        con.wait_for(r"audit: src=hs HandshakeUnknownPeer total=1 ", since=mark)
        ping(tries=3)
        passed.append("unknown peer")
        print("\nPASS [unknown peer rejected]")

        # Rotation without interruption. It runs before any case that
        # installs over peer 0's entry (cases 2 and 3 install nothing), and
        # after case 2, whose "no re-handshake" check must stay well inside
        # wireguard-go's REKEY_AFTER_TIME (120 s) of case 1. wireguard-go
        # pings throughout while peer 0's rosenpass restarts; every restart's
        # first key must be accepted by hs, superseding the entry, and the
        # last is applied to wireguard-go. Restarts repeat until one is
        # accepted less than REJECT_AFTER_TIME − slack after the previous
        # one was written: the previous key's install is no earlier than its
        # write and the new one's no later than its acceptance, so the
        # previous entry was provably Live. An hs that ignores supersession
        # refuses a key of that pair (or an earlier one), on every run.
        pinger = Pinger()
        threads.append(pinger)
        start_without_stop_signals(pinger)
        old = rp0.wait_key(time.monotonic() + RP_EXCHANGE_S)
        rotation_mark = con.mark()
        prev_written = None
        for n in range(1, ROTATION_RESTARTS + 1):
            rp0.start()
            new = rp0.wait_key(time.monotonic() + RP_EXCHANGE_S, other_than=old)
            written = rp0.written_at()
            try:
                installed(peer0, rp0, time.monotonic() + RP_EXCHANGE_S, key=new)
            except Fail:
                raise Fail(f"rotation: hs did not accept restart {n}'s first key") from None
            if prev_written is not None and time.monotonic() - prev_written < reject_s - EXPIRY_SLACK_S:
                break
            prev_written, old = written, new
        else:
            raise Fail(f"rotation: no two of {ROTATION_RESTARTS} restarts close enough to prove supersession; precondition broken")
        # A pair beyond REJECT_AFTER_TIME lets peer 0's entry expire between
        # installs, and a wireguard-go rekey in that window spends the boot's
        # one coalesced stale line that the expiry case needs: report it here.
        if con.count(r"audit: src=hs HandshakePskStale total=", since=rotation_mark):
            raise Fail("rotation: peer 0's entry expired between restarts (slow run); precondition broken")
        wg.wait_applied(new)
        pinger.stop = True
        pinger.join()
        print(f"\nrotation: {pinger.lost} of {pinger.sent} pings lost", flush=True)
        if pinger.lost > ROTATION_PING_LOSS or pinger.sent - pinger.lost < 1:
            raise Fail(f"rotation: {pinger.lost} of {pinger.sent} pings lost, budget {ROTATION_PING_LOSS}")
        passed.append("rotation without interruption")
        print("\nPASS [rotation: new OSK accepted and applied, pings kept flowing]")
        # C7: the superseded OSK is gone from all of guest RAM; the new one,
        # accepted just above, is the control.
        scan_absent(mon, old, new, scratch, "superseded OSK", "peer 0's current OSK")
        passed.append("superseded OSK gone from guest RAM")
        print("\nPASS [guest RAM: the superseded OSK occurs nowhere]")

        # L8 pair [T3]: peer 1 has run no Rosenpass, so hs has no PSK for it
        # and refuses (an absent PSK is never a zero one); meanwhile peer 0
        # works; then peer 1 runs Rosenpass and succeeds.
        mark = con.mark()
        nopsk = initiator(peer1, b"\0" * 32)
        out.sendto(nopsk.initiation(ts_offset_s=30), ("127.0.0.1", hostfwd))
        if wait_response(out, nopsk, REPLY_TIMEOUT_S) is not None:
            raise Fail("L8: peer 1 got a handshake response without a Rosenpass PSK")
        con.wait_for(r"audit: src=hs HandshakePskMissing total=1 ", since=mark)
        if con.count(rf"audit: src=hs PeerHandshake peer={peer_id(deploy, 1)} ", since=mark):
            raise Fail("L8: peer 1's refused initiation drew a PeerHandshake line")
        ping(tries=3)
        rp1 = Rosenpass(deploy, 1, rp_endpoint)
        rps.append(rp1)
        good, _ = installed(peer1, rp1, time.monotonic() + RP_EXCHANGE_S)
        peer_handshake(con, peer_id(deploy, 1), mark, good.receiver)
        accepted_at = time.monotonic()
        # The install is no earlier than the last refused attempt, nor than
        # key_out (written on RespHello, before the install).
        installed_after = max(good.refused_at or 0.0, rp1.written_at())
        # The install lies in [installed_after, accepted_at]. The allow probe
        # at installed_after + 170 s discriminates a PSK refused up to 10 s
        # early only if that window is narrower than EXPIRY_ALLOW_S.
        if accepted_at - installed_after >= EXPIRY_ALLOW_S:
            raise Fail(f"expiry: install bound {accepted_at - installed_after:.1f} s wide; precondition broken")
        osk1 = good.psk_used
        # No rotation for peer 1 from here: the expiry case below.
        rp1.stop()
        passed.append("L8 pair")
        print("\nPASS [L8 pair: peer 1 refused without a PSK while peer 0 works, accepted after Rosenpass]")

        # Expiry, concurrently with the cases below [R2-T-N9]: accepted near
        # REJECT_AFTER_TIME after the install's lower bound, refused once that
        # long has passed since the accepted handshake (its upper bound). The
        # bounds are PSK_RETRY_S plus one exchange apart.
        expiry = {}

        def expiry_probe():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind(("127.0.0.1", 0))
                try:
                    allow_at = installed_after + reject_s - EXPIRY_ALLOW_S
                    if time.monotonic() > allow_at:
                        raise Fail("expiry: the allow point passed before the probe started")
                    time.sleep(allow_at - time.monotonic())
                    i = initiator(peer1, osk1)
                    sock.sendto(i.initiation(ts_offset_s=30), ("127.0.0.1", hostfwd))
                    r = wait_response(sock, i, REPLY_TIMEOUT_S)
                    if r is None or not i.consume_response(r):
                        raise Fail(f"expiry: a handshake {reject_s - EXPIRY_ALLOW_S:.0f} s after the install was not accepted")
                    time.sleep(max(0.0, accepted_at + reject_s + EXPIRY_SLACK_S - time.monotonic()))
                    expiry["mark"] = con.mark()
                    i = initiator(peer1, osk1)
                    sock.sendto(i.initiation(ts_offset_s=30), ("127.0.0.1", hostfwd))
                    if wait_response(sock, i, REPLY_TIMEOUT_S) is not None:
                        raise Fail(f"expiry: a handshake {reject_s + EXPIRY_SLACK_S:.0f} s after the install got a response")
                finally:
                    sock.close()
            except (Fail, OSError) as e:
                expiry["error"] = e

        probe_thread = threading.Thread(target=expiry_probe, daemon=True)
        threads.append(probe_thread)
        start_without_stop_signals(probe_thread)

        # Case 4: peer 1 sends a datagram with a source outside its allowed
        # IPs (10.200.0.3/32) through the session it just made.
        mark = con.mark()
        spoofed = icmp_echo(bytes([10, 200, 0, 99]), HOST_IP, 8, 1, 1, b"spoof")
        out.sendto(good.transport(spoofed), ("127.0.0.1", hostfwd))
        con.wait_for(r"audit: src=data SpoofedSource total=1 ", since=mark)
        # Its first authenticated packet: peer 1's endpoint is `out`'s port.
        endpoint = peer_endpoint(con, peer_id(deploy, 1), mark)
        if endpoint != (SLIRP_HOST_IP, out.getsockname()[1]):
            raise Fail(f"PeerEndpoint for peer 1 is {endpoint}, want ({SLIRP_HOST_IP!r}, {out.getsockname()[1]})")
        ping(tries=3)
        if any(ip[12:16] == bytes([10, 200, 0, 99]) for ip in host.received):
            raise Fail("spoofed datagram reached the inside host")
        # The install for peer 1 carried transport keys through the shared
        # `hd` region; once delivered, no copy of it may remain anywhere in
        # guest memory (L12), without waiting for another handshake.
        # Control: this key must be somewhere in the window (data's session,
        # or hs/data stack residue), proving the window covers PD memory; it
        # does not prove the window covers `hd` itself. That is pinned by the
        # check-selftest case `integration-residue`, which removes the
        # reclaim and requires this check to fail.
        wait_absent(mon, install_bytes(peer_id(deploy, 1), good), good.recv_key, scratch)
        passed.append("spoofed inner source, install scrubbed")
        print("\nPASS [spoofed inner source dropped, install scrubbed]")

        # pq->hs link residue [R2-T-N7]: the PskInstall for peer 1 (its OSK
        # is the client's key_out) is gone from guest RAM once hs took it.
        # Control: the OSK itself, live in hs's PSK table until expiry.
        wait_absent(mon, psk_install_bytes(peer_id(deploy, 1), osk1), osk1, scratch, what="PskInstall message",
                    control_what="peer 1's live OSK")
        passed.append("pq->hs link scrubbed")
        print("\nPASS [pq->hs link: the PskInstall is scrubbed, the OSK lives only in hs's table]")

        # M8 plan C8 [T15], while peer 1's session `good` is fresh.
        if time.monotonic() - accepted_at > reject_s - EXPIRY_ALLOW_S - C8_BUDGET_S:
            raise Fail("C8: too little of peer 1's session left for the group cases (slow run); precondition broken")
        group_authorization_cases(con, deploy, host, inside, good, out, hostfwd, passed)

        # Case 5: an inside datagram with TTL 1 must not be forwarded into
        # the tunnel; TTL 2 still is (the boundary). Both answer a UDP flow
        # wireguard-go's host opened: since C8 the inside can open none.
        x = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            x.bind((ip_str(CLIENT0_IP), 0))
            port = x.getsockname()[1]
            x.sendto(b"open", (ip_str(HOST_IP), 7))
            udp_arrived(host, CLIENT0_IP, port, 7, "TTL boundary: the flow's opening datagram")
            mark = con.mark()
            for ttl in (1, 2):
                pkt = ttl_set(udp_packet(HOST_IP, CLIENT0_IP, 7, port, f"ttl{ttl}".encode()), ttl)
                inside.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, pkt))
            con.wait_for(r"audit: src=inner FrameDropped\(TtlExpired\) total=1 ", since=mark)
            # Allow side: the TTL 2 reply crossed the tunnel to wireguard-go's
            # host; the TTL 1 one, sent first on the same FIFO path, did not.
            got = udp_received(x, b"ttl2")
        finally:
            x.close()
        if b"ttl1" in got or b"ttl2" not in got:
            raise Fail(f"TTL boundary: wireguard-go's host received {got}, want ttl2 only")
        ping(tries=3)
        passed.append("ttl expiry")
        print("\nPASS [TTL 1 dropped, TTL 2 forwarded at the inside hop]")

        probe_thread.join(timeout=max(0.0, accepted_at + reject_s + EXPIRY_SLACK_S + 2 * REPLY_TIMEOUT_S
                                      - time.monotonic()))
        if probe_thread.is_alive():
            raise Fail("expiry: the probe did not finish")
        if "error" in expiry:
            raise expiry["error"]
        # Coalesced: total=1 prints once per boot, so no earlier stale refusal
        # may have used it up (e.g. peer 0's prelude PSK during rotation).
        # After the mark no other case can draw one: peer 1's only user is
        # the probe, and nothing initiates for peer 0 between the mark and
        # the join below (the pinger has stopped and cases 4 and 5 are done).
        stale = r"audit: src=hs HandshakePskStale total="
        if len(con.count(stale)) > len(con.count(stale, since=expiry["mark"])):
            raise Fail("expiry: a stale refusal before the probe used up the audit line; precondition broken")
        con.wait_for(r"audit: src=hs HandshakePskStale total=1 ", since=expiry["mark"])
        passed.append("PSK expiry")
        print("\nPASS [expiry: accepted before REJECT_AFTER_TIME, HandshakePskStale after]")
        # C7: peer 1's expired OSK is gone from all of guest RAM; peer 0's
        # key, accepted just before the scan, is the control.
        live0 = rp0.wait_key(time.monotonic() + RP_EXCHANGE_S)
        installed(peer0, rp0, time.monotonic() + RP_EXCHANGE_S, key=live0)
        scan_absent(mon, osk1, live0, scratch, "expired OSK", "peer 0's live OSK")
        passed.append("expired OSK gone from guest RAM")
        print("\nPASS [guest RAM: peer 1's expired OSK occurs nowhere]")

        # Reboot [S11]: an initiation that drew an opening response before a
        # system_reset is refused with HandshakePskMissing after it, before
        # any Rosenpass exchange.
        _, capture = installed(peer0, rp0, time.monotonic() + RP_EXCHANGE_S)
        # Nothing but the replay may initiate after the reset.
        wg.close()
        wg = None
        rp0.stop()
        mark = con.mark()
        mon.command("system_reset")
        con.wait_for(r"pq: ready", since=mark, timeout=BOOT_TIMEOUT_S, strip_ready=True)
        for _ in range(RP_RESET_TRIES):
            out.sendto(capture, ("127.0.0.1", hostfwd))
            try:
                out.settimeout(PSK_RETRY_S)
                d = out.recv(2048)
                raise Fail(f"reboot: the replayed initiation drew a {len(d)}-byte reply")
            except socket.timeout:
                pass
            if con.count(r"audit: src=hs HandshakePskMissing total=1 ", since=mark):
                break
        else:
            raise Fail("reboot: no HandshakePskMissing for the replayed initiation")
        passed.append("reboot replay refused")
        print("\nPASS [reboot: the pre-reset initiation is refused with HandshakePskMissing]")
    finally:
        try:
            with signals_held():
                host.stop = True
                for t in threads:
                    t.stop = True
                close_all(wg, out, *rps)
                kill(child)
        except SystemExit:
            host.stop = True
            close_all(wg, out, *rps)
            kill(child)
            raise


# ---------------------------------------------------------------- peer binding (M3 plan C7)


def test_peer_binding(pkg: "Package", deploy: str, passed: list):
    """Only client 0 runs, with WireGuard key wg0 and Rosenpass key rp0, on
    deployment `c`, whose bundle pairs rp0 with wg1: its PSK lands at wg1's
    peer, so wg0 is refused, while wg1 with that PSK is accepted [R5-T-R1].
    The correctly bound allow side is boot 2's interop."""
    peers = bundle_peers(pkg.slot_bytes()[0])
    for client, other in ((0, 1), (1, 0)):
        with open(os.path.join(deploy, f"peer-{other}.rp.pk"), "rb") as f:
            if peers[peer_id(deploy, client)][1] != f.read():
                raise Fail(f"peer binding: the bundle does not pair wg{client} with rp{other}")
    hostfwd = free_udp_port()
    rp_fwd = free_udp_port()
    child, con = boot(pkg, f"user,net=10.0.2.0/24,hostfwd=udp:127.0.0.1:{hostfwd}-:{WG_PORT},"
                              f"hostfwd=udp:127.0.0.1:{rp_fwd}-:{RP_PORT}",
                      dgram(free_udp_port(), free_udp_port()))
    rp = sock = None
    try:
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        gw_pub = b64(cfg["gateway"]["public_key"])
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        mark = con.mark()
        rp = Rosenpass(deploy, 0, f"127.0.0.1:{rp_fwd}")
        # Precondition: the Rosenpass handshake completed.
        osk = exported(con, rp, mark, "peer binding precondition: ")
        rp.stop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))

        def initiation(peer: int, psk: bytes):
            conf = open(os.path.join(deploy, f"peer-{peer}.conf")).read()
            i = wg_mod.Initiator(b64(conf_value(conf, "PrivateKey")), gw_pub, psk, sender=secrets.randbits(32))
            sock.sendto(i.initiation(), ("127.0.0.1", hostfwd))
            return i

        mark = con.mark()
        if wait_response(sock, initiation(0, osk), REPLY_TIMEOUT_S) is not None:
            raise Fail("peer binding: wg0 got a handshake response with the PSK rp0 exported to wg1's peer")
        con.wait_for(r"audit: src=hs HandshakePskMissing total=1 ", since=mark)
        i = initiation(1, osk)
        r = wait_response(sock, i, REPLY_TIMEOUT_S)
        if r is None or not i.consume_response(r):
            raise Fail("peer binding: wg1 with client 0's key_out was not accepted; the PSK did not land at wg1's peer")
        con.wait_for(r"audit: src=hs HandshakeOk total=1 ", since=mark)
        passed.append("peer binding")
        print("\nPASS [peer binding: rp0's PSK is wg1's peer's; wg0 refused, wg1 accepted with it]")
    finally:
        try:
            with signals_held():
                close_all(rp, sock)
                kill(child)
        except SystemExit:
            close_all(rp, sock)
            kill(child)
            raise


# ---------------------------------------------------------------- boot 3


# `key` blob v2's gateway key (secret_blob::GATEWAY_PRIVATE_AT, pinned
# numerically by its offsets test), and the TLS scalar in `tlskey`'s own
# blob, tls-secrets.bin (secret_blob::tls::TLS_PRIVATE_AT; M6 plan C12):
# `key`'s blob holds no TLS scalar.
KEY_BLOB_GATEWAY_PRIVATE = slice(16, 48)
TLS_BLOB_TLS_PRIVATE = slice(16, 48)


def key_boot_code(variant: str) -> int:
    """`BootError::<variant> => <n>,` from key-core's code table (C6)."""
    src = open(os.path.join(ROOT, "crates/key-core/src/lib.rs")).read()
    m = re.search(rf"^\s+BootError::{variant} => (\d+),$", src, re.M)
    if not m:
        raise Fail(f"BootError::{variant} has no code in crates/key-core/src/lib.rs")
    return int(m.group(1))


# Where a PD's `halt` reason table lives, if not in the PD itself: `tls`'s
# is tls-core's (M6 plan C12, its sign-path halt unit-tested there).
HALT_TABLES = {"tls": "crates/tls-core/src/halt.rs"}


def halt_reason(pd: str, name: str) -> int:
    """`pub const <name>: u32 = <n>;` in the PD's `halt` reason table, or
    `= layout::<module>::<const>;` for a code the PDs share (M8 plan C6:
    every barrier PD's POLICY_UNAVAILABLE is layout::policy's)."""
    rel = HALT_TABLES.get(pd, f"crates/pds/{pd}/src/main.rs")
    src = open(os.path.join(ROOT, rel)).read()
    m = re.search(rf"^\s*pub const {name}: u32 = (?:(\d+)|layout::(\w+)::(\w+));$", src, re.M)
    if not m:
        raise Fail(f"no halt reason {name} in {rel}")
    if m.group(1) is not None:
        return int(m.group(1))
    layout = open(os.path.join(ROOT, "crates/layout/src/lib.rs")).read()
    module = re.search(rf"^pub mod {m.group(2)} \{{\n(.*?)^\}}$", layout, re.M | re.S)
    value = module and re.search(rf"^\s*pub const {m.group(3)}: u32 = (\d+);$", module.group(1), re.M)
    if not value:
        raise Fail(f"halt reason {name} in {rel} names layout::{m.group(2)}::{m.group(3)}, which has no value")
    return int(value.group(1))


def test_mismatched_blob(pkg: "Package"):
    """Under the release kernel nothing but `audit` prints (C6, C7): `key`
    stays up Unavailable, and `hs`'s boot-seed call, its first call to
    `key`, is where the failure shows. `tls` calls `tlskey`, not `key` (M6
    plan C12): it audits no KeyUnavailable and gets ready.

    The envelope unseals and opens: only validation fails, after the unseal.
    An Unavailable `key` holds no secret (M5 plan C6), so the opened blob's
    gateway key must be gone from guest RAM, while pqkey, which booted, still
    holds its own plaintext (the control, so the scan proves something)."""
    code = key_boot_code("GatewayKeyMismatch")
    reason = halt_reason("hs", "NO_BOOT_SEED")
    deploy = os.path.dirname(pkg.dir)
    with open(os.path.join(deploy, "secrets.bin"), "rb") as f:
        gateway_private = f.read()[KEY_BLOB_GATEWAY_PRIVATE]
    with open(os.path.join(os.path.dirname(deploy), "a", "pqkey-secrets.bin"), "rb") as f:
        pq_plain = f.read()[1024:1088]  # inside the McEliece secret key
    if not any(gateway_private) or not any(pq_plain):
        raise Fail("mismatched blob: a needle is all zero; the scan would prove nothing")
    monitor = os.path.join(deploy, "monitor.sock")
    child, con = boot(pkg, dgram(free_udp_port(), free_udp_port()),
                      dgram(free_udp_port(), free_udp_port()), monitor)
    try:
        m = con.wait_for(rf"audit: src=hs KeyUnavailable code={code} lost=\d+\r*\n", timeout=BOOT_TIMEOUT_S)
        con.wait_for(rf"audit: src=hs Halted reason={reason} lost=\d+\r*\n", since=m.end(), timeout=LINE_TIMEOUT_S)
        m = con.wait_for(r"audit: src=tls KeyUnavailable code=(\d+) lost=\d+\r*\n|tls: ready\r*\n",
                         timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if m.group(1) is not None:
            raise Fail(f"mismatched blob: tls audited KeyUnavailable code={m.group(1)}: it shares key's failure")
        # pq audits pqkey's stack mark only once pqkey's init has returned:
        # before it, pqkey may not yet have unsealed its control plaintext.
        con.wait_for(r"audit: src=pq KeyStackHighWater bytes=", timeout=BOOT_TIMEOUT_S)
        scan_absent(Monitor(monitor), gateway_private, pq_plain, os.path.join(deploy, "pmem-b.bin"),
                    "key's opened blob (an Unavailable key must hold no secret)", "pqkey's plaintext")
        no_supervisor_record(con, "mismatched blob")
    finally:
        try:
            with signals_held():
                kill(child)
        except SystemExit:
            kill(child)
            raise


# ---------------------------------------------------------------- measured boot (M5 plan C8)

# The envelopes tools/package writes, in descriptor range order (one per key
# PD; M8 plan C10 added `auditkey`'s).
ENVELOPE_FILES = ("secrets.env", "pq_secrets.env", "tls_secrets.env", "audit_secrets.env")


sys.path.insert(0, os.path.join(ROOT, "tools"))
import measure  # noqa: E402  (the host model of support/u-boot/boot.cmd)

# U-Boot's measure variant, which stops after measuring (M9 plan C2: U-Boot
# alone is the firmware, run as -bios).
FIRMWARE_MEASURE = os.path.join(ROOT, "build/u-boot-measure/u-boot.bin")
# What every other boot runs (M5 plan C14): the shipped U-Boot, whose boot
# command ends in the jump to the loader.
FIRMWARE = os.path.join(ROOT, "build/u-boot-shipped/u-boot.bin")
SWTPM_SOCKET_WAIT_S = 10.0
# How often measure_boot repeats its Ctrl-C until the boot command decides.
CTRLC_REPEAT_S = 0.25
# The swtpm state file that holds the TPM's seeds (the SRK derives from
# them); a volatile state file would make U-Boot's TPM2_Startup fail.
SWTPM_PERMALL = "tpm2-00.permall"
SWTPM_VOLATILE = "tpm2-00.volatilestate"
# M9 plan C1 (H2): every swtpm state of a run is encrypted under one
# per-run AES-256 key, in the run's 0700 directory, never in the tree: the
# outer harness writes it before provisioning, the netns harness reads it.
SWTPM_KEY_FILE = "swtpm.key"
swtpm_key = None


def use_swtpm_key(root: str, create: bool = False) -> str:
    """The run's swtpm key file in `root`, made here (64 hex digits, mode
    0600, never an existing file) when `create`; every Swtpm and
    swtpm_setup of the run uses it from then on."""
    global swtpm_key
    path = os.path.join(root, SWTPM_KEY_FILE)
    if create:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    elif not os.path.isfile(path):
        raise Fail(f"{path} is missing: the outer harness writes the run's swtpm key")
    swtpm_key = path
    return path


class Swtpm:
    """One swtpm per boot, in its own state directory (plan T6): started
    before QEMU, stopped and its directory removed after, and a directory
    that survives the removal fails the case. `state`, a provisioned state
    directory, is copied in first: the deployment's SRK, fresh PCRs. Its
    argv is vm.swtpm's, under `key` (the run's swtpm key unless given)."""

    def __init__(self, parent: str, state: str = None, key: str = None):
        key = key or swtpm_key
        if key is None:
            raise Fail("Swtpm: no swtpm key (use_swtpm_key was not called)")
        self.dir = tempfile.mkdtemp(prefix="swtpm-", dir=parent)
        self.sock = os.path.join(self.dir, "ctrl.sock")
        self.proc = None
        # M8 plan C13: a case-scoped state directory that close() hands
        # this TPM's permall back to (a case's next boot starts from it).
        self.keep = None
        try:
            if state is not None:
                shutil.copy2(os.path.join(state, SWTPM_PERMALL), self.dir)
            self.proc = subprocess.Popen(DIE_WITH_PARENT + ["swtpm", *vm.swtpm(self.dir, key, self.sock)],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
            wait_listening(self.sock, self.proc, time.monotonic() + SWTPM_SOCKET_WAIT_S,
                           "swtpm did not open its control socket")
        except BaseException:
            self.close()
            raise

    def qemu_socket(self) -> str:
        """The socket QEMU's TPM backend connects to (vm.machine's `tpm`)."""
        return self.sock

    def close(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait()
        try:
            if self.keep is not None:
                staged = os.path.join(self.keep, f".{SWTPM_PERMALL}")
                shutil.copy2(os.path.join(self.dir, SWTPM_PERMALL), staged)
                os.replace(staged, os.path.join(self.keep, SWTPM_PERMALL))
        finally:
            shutil.rmtree(self.dir, ignore_errors=True)
        if os.path.exists(self.dir):
            raise Fail(f"swtpm state {self.dir} survived its boot")


class Package:
    """One deployment's boot media, as tools/package wrote them, the node's
    two bundle slots (M8 plan C4: per node, never in a package) and the
    provisioned swtpm state its envelopes are sealed to."""

    def __init__(self, pkg_dir: str, state: str, slots: tuple):
        self.dir, self.state, self.slots = pkg_dir, state, slots

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def read(self, name: str) -> bytes:
        with open(self.path(name), "rb") as f:
            return f.read()

    def media(self) -> list:
        names = ("published.img", "boot.desc", "secrets.env", "pq_secrets.env", "tls_secrets.env", "audit_secrets.env")
        return list(zip(list(map(self.path, names)) + list(self.slots),
                        (measure.LOAD_IMAGE, measure.LOAD_DESC) + measure.LOADS,
                        strict=True))

    def slot_bytes(self) -> tuple:
        out = []
        for path in self.slots:
            with open(path, "rb") as f:
                out.append(f.read())
        return tuple(out)


def write_slots(parent: str, slot_a: bytes, slot_b: bytes) -> tuple:
    """Slot A and slot B as files in `parent`, for Package and measure_boot."""
    paths = (os.path.join(parent, "slot-a.bin"), os.path.join(parent, "slot-b.bin"))
    for path, data in zip(paths, (slot_a, slot_b)):
        with open(path, "wb") as f:
            f.write(data)
    return paths


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise Fail(f"socket closed after {len(buf)} of {n} bytes")
        buf += chunk
    return buf


# swtpm's control channel (tpm_ioctl.h): commands are big-endian u32 codes.
SWTPM_CMD_SET_DATAFD = 16
# TPML_PCR_SELECTIONs of the sha256 bank: PCRs 0-7 (one PCR_Read returns at
# most eight digests), and PCR 8 (tpm2_wire::CAP_PCR_SELECTION) with PCR 9
# (the bundle slots, M8 plan C4).
PCR0_7_SELECTION = bytes.fromhex("00000001" "000b" "03" "ff0000")
PCR8_9_SELECTION = bytes.fromhex("00000001" "000b" "03" "000300")


@contextlib.contextmanager
def tpm_data(tpm: Swtpm, init: bool = False):
    """A data socket to `tpm` through a control connection of our own
    (CMD_SET_DATAFD). After a killed QEMU, no CMD_INIT (it would restart the
    TPM): probed host-side in M5 slice 7, swtpm keeps the TPM running once
    the killed QEMU's data socket closes. `init` (M8 plan C13: a swtpm no
    QEMU has started) sends CMD_INIT first."""
    ctrl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        ctrl.settimeout(LINE_TIMEOUT_S)
        ctrl.connect(tpm.sock)
        if init:
            ctrl.sendall(struct.pack(">II", SWTPM_CMD_INIT, 0))
            if recv_exact(ctrl, 4) != bytes(4):
                raise Fail("swtpm refused CMD_INIT")
        ctrl.sendmsg([struct.pack(">I", SWTPM_CMD_SET_DATAFD)],
                     [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [theirs.fileno()]))])
        if recv_exact(ctrl, 4) != bytes(4):
            raise Fail("swtpm refused a data socket")
        theirs.close()
        mine.settimeout(LINE_TIMEOUT_S)
        yield mine
    finally:
        for s in (ctrl, mine, theirs):
            s.close()


def tpm_command(sock: socket.socket, tag: int, cc: int, body: bytes) -> bytes:
    """One TPM command on a data socket: its whole response, which must
    report success."""
    sock.sendall(struct.pack(">HII", tag, 10 + len(body), cc) + body)
    head = recv_exact(sock, 10)
    rsp = head + recv_exact(sock, struct.unpack(">I", head[2:6])[0] - 10)
    if rsp[6:10] != bytes(4):
        raise Fail(f"TPM command {cc:#x} answered {struct.unpack('>I', rsp[6:10])[0]:#x}")
    return rsp


def read_pcrs(tpm: Swtpm) -> list:
    """PCRs 0-9 of a swtpm whose QEMU has been killed (T11; M7 plan C3, C4):
    two TPM2_PCR_Reads on a fresh data socket (tpm_data). A response that is
    not the selection as asked with its digests is a named failure."""
    pcrs = []
    with tpm_data(tpm) as sock:
        for selection, count in ((PCR0_7_SELECTION, 8), (PCR8_9_SELECTION, 2)):
            rsp = tpm_command(sock, 0x8001, 0x17E, selection)
            # header, pcrUpdateCounter, the selection as asked, then the
            # TPML_DIGEST: count, and (size 32, digest) per PCR.
            digests = rsp[24 + 4:]
            if (rsp[14:24] != selection or rsp[24:28] != struct.pack(">I", count)
                    or len(digests) != 34 * count
                    or any(digests[34 * i:34 * i + 2] != b"\x00\x20" for i in range(count))):
                raise Fail(f"unexpected PCR_Read response {rsp.hex()}")
            pcrs += [digests[34 * i + 2:34 * i + 34] for i in range(count)]
    return pcrs


# M8 plan C3, C13: the anti-rollback indices, read and advanced from the
# host as `tpm` does, under the empty password session.
CC_NV_INCREMENT = 0x134
CC_NV_READ = 0x14E
CC_NV_READ_PUBLIC = 0x169
CC_SHUTDOWN = 0x145
SWTPM_CMD_INIT = 2
PASSWORD_SESSION = struct.pack(">IIHBH", 9, 0x40000009, 0, 0, 0)


def nv_checked_u64(sock: socket.socket, index: int, name: bytes) -> int:
    """An 8-byte NV index's value, once NV_ReadPublic gave exactly `name`."""
    rsp = tpm_command(sock, 0x8001, CC_NV_READ_PUBLIC, struct.pack(">I", index))
    n = struct.unpack(">H", rsp[10:12])[0]
    m = struct.unpack(">H", rsp[12 + n:14 + n])[0]
    got = rsp[14 + n:14 + n + m]
    if got != name:
        raise Fail(f"NV index {index:#x} has the Name {got.hex()}, want {name.hex()}")
    rsp = tpm_command(sock, 0x8002, CC_NV_READ, struct.pack(">II", index, index) + PASSWORD_SESSION
                      + struct.pack(">HH", 8, 0))
    if rsp[14:16] != b"\x00\x08":
        raise Fail(f"NV_Read of {index:#x}: unexpected response {rsp.hex()}")
    return struct.unpack(">Q", rsp[16:24])[0]


def policy_logical(sock: socket.socket, names: tuple) -> int:
    """NV_POLICY_CTR minus NV_POLICY_BASE (mod 2^64), each Name checked."""
    ctr = nv_checked_u64(sock, measure.NV_POLICY_CTR, names[0])
    base = nv_checked_u64(sock, measure.NV_POLICY_BASE, names[1])
    return (ctr - base) % 2**64


def tpm_start_at(copy: str, k: int, names: tuple):
    """M8 plan C13's swtpm lifecycle: the provisioned state in `copy`
    (provisioned at v0 = 0) advanced to logical version k, as `tpm` would:
    swtpm on the copy, CMD_INIT, CMD_SET_DATAFD, TPM2_Startup(CLEAR), the
    Names checked, NV_Increment k times under the password session, the
    logical value read back, Shutdown(CLEAR); then swtpm stopped and its
    permall handed back to `copy`."""
    tpm = Swtpm(os.path.dirname(copy), state=copy)
    try:
        with tpm_data(tpm, init=True) as sock:
            tpm_command(sock, 0x8001, CC_STARTUP, struct.pack(">H", 0))
            if (start := policy_logical(sock, names)) != 0:
                raise Fail(f"tpm_start_at: the provisioned state is at version {start}, not 0")
            for _ in range(k):
                tpm_command(sock, 0x8002, CC_NV_INCREMENT,
                            struct.pack(">II", measure.NV_POLICY_CTR, measure.NV_POLICY_CTR) + PASSWORD_SESSION)
            if (got := policy_logical(sock, names)) != k:
                raise Fail(f"tpm_start_at: logical {got} after {k} increments, want {k}")
            tpm_command(sock, 0x8001, CC_SHUTDOWN, struct.pack(">H", 0))
        tpm.keep = copy
    finally:
        tpm.close()


def read_pcr8(tpm: Swtpm) -> bytes:
    return read_pcrs(tpm)[8]


CC_UNSEAL = 0x15E
CC_PCR_EXTEND = 0x182
CC_POLICY_PCR = 0x17F
# The proxy's own command (M7 plan C4, TE4; M9 plan C2): TPM2_PCR_Extend of
# one policy PCR, sha256, under the empty password session, so PCRs 0-8
# move before the policy reads them. Recorded in the proxy's codes as
# INJECTED_EXTEND.
INJECTED_EXTEND = "INJECTED_EXTEND"


def pcr_extend_command(pcr: int) -> bytes:
    return (struct.pack(">HII", 0x8002, 10 + 4 + 4 + 9 + 4 + 2 + 32, CC_PCR_EXTEND) + struct.pack(">I", pcr)
            + struct.pack(">IIHBH", 9, 0x40000009, 0, 0, 0) + struct.pack(">IH", 1, 0x000B) + b"\x33" * 32)
# TPM_RC_POLICY_FAIL on the policy session (session 1), the refusal Unseal
# gives when PolicyPCR folded in values other than the object's; and
# TPM_RC_PCR_CHANGED, which a PCR moved between PolicyPCR and Unseal gives.
RC_POLICY_FAIL_S1 = 0x99D
RC_PCR_CHANGED = 0x9A8
# TPM_RC_FAILURE, the header-only response the proxy gives a failed extend.
EXTEND_FAILED_RSP = bytes.fromhex("8001" "0000000a" "00000101")


class TpmProxy:
    """The A7 proxy (M5 plan C14): QEMU's tpm-emulator backend talks to
    this socket instead of swtpm's control channel. Control bytes pass
    through as they are; the data socket QEMU hands over (CMD_SET_DATAFD)
    is swapped for one end of a pair whose other end swtpm gets, and TPM
    commands and responses are relayed between the two, framed by their
    headers. With `flip`, the first byte of every successful Unseal
    response's outData is flipped. With `fail_extend`, every PCR_Extend
    with the cap's digest is answered TPM_RC_FAILURE and never reaches
    swtpm (U-Boot's measurements, other digests, pass). With `swallow_pcr9`
    (M8 plan C13 `measure-mismatch`), the second PCR_Extend of PCR 9 (U-Boot's
    of slot B) is answered success and never reaches swtpm. Feasibility
    (F6-A): the unmodified relay must pass a sealed boot first."""

    def __init__(self, tpm: Swtpm, flip: bool, fail_extend: bool = False, inject_pcr: int = None,
                 fail_nth: tuple = None, swallow_pcr9: bool = False):
        self.tpm, self.flip, self.fail_extend, self.inject_pcr = tpm, flip, fail_extend, inject_pcr
        self.swallow_pcr9, self.pcr9_extends, self.pcr9_swallowed = swallow_pcr9, 0, 0
        # (command code, n): the n-th command with that code is answered
        # TPM_RC_FAILURE and never reaches swtpm (M7 plan C3 I3.2), and
        # `failed` records it once it happened.
        self.fail_nth, self.failed = fail_nth, None
        # (command code, response code) of every command relayed, in order;
        # the injected extend's (`inject_pcr`, before the first PolicyPCR)
        # under INJECTED_EXTEND.
        self.codes = []
        self.cap = cap_digest()
        self.path = os.path.join(tpm.dir, "proxy.sock")
        self.unseals = self.flipped = self.extends_failed = 0
        self.error = None
        self.stopped = False
        self.socks = []
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(self.path)
        self.listener.listen(1)
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        start_without_stop_signals(self.thread)

    def qemu_socket(self) -> str:
        return self.path

    def _run(self):
        try:
            self._relay()
        except Exception as e:  # reported by the case, which then fails
            if not self.stopped:
                self.error = e

    def _relay(self):
        while True:
            if self.stopped:
                return
            try:
                qemu, _ = self.listener.accept()
                break
            except socket.timeout:
                continue
        swtpm = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        swtpm.connect(self.tpm.sock)
        self.socks += [qemu, swtpm]
        # (QEMU's data socket, ours to swtpm, command buffer, response
        # buffer, command codes awaiting their response)
        relays = []
        while not self.stopped:
            readable, _, _ = select.select([qemu, swtpm] + [s for r in relays for s in r[:2]], [], [], 0.2)
            for s in readable:
                if s is qemu:
                    data, anc, _, _ = qemu.recvmsg(4096, socket.CMSG_LEN(4 * array.array("i").itemsize))
                    if not data:
                        return
                    fds = [fd for level, kind, raw in anc if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS
                           for fd in array.array("i", raw[:len(raw) - len(raw) % 4])]
                    if fds:
                        theirs = socket.socket(fileno=fds[0])
                        mine, for_swtpm = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                        swtpm.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                                 array.array("i", [for_swtpm.fileno()]))])
                        for_swtpm.close()
                        self.socks += [theirs, mine]
                        relays.append([theirs, mine, b"", b"", []])
                    else:
                        swtpm.sendall(data)
                elif s is swtpm:
                    data = swtpm.recv(4096)
                    if not data:
                        return
                    qemu.sendall(data)
                else:
                    for r in relays:
                        if s is r[0]:
                            self._commands(r, s.recv(4096))
                        elif s is r[1]:
                            self._responses(r, s.recv(4096))

    @staticmethod
    def _frames(buf: bytes):
        """Complete TPM frames at the head of `buf`, and the rest."""
        frames = []
        while len(buf) >= 10 and len(buf) >= struct.unpack(">I", buf[2:6])[0]:
            n = struct.unpack(">I", buf[2:6])[0]
            if n < 10:
                raise Fail(f"proxy: a TPM frame of {n} bytes")
            frames.append(bytearray(buf[:n]))
            buf = buf[n:]
        return frames, buf

    def _commands(self, r: list, data: bytes):
        if not data:
            raise Fail("proxy: QEMU closed its data socket")
        frames, r[2] = self._frames(r[2] + data)
        for cmd in frames:
            cc = struct.unpack(">I", cmd[6:10])[0]
            if self.swallow_pcr9 and cc == CC_PCR_EXTEND and struct.unpack(">I", cmd[10:14])[0] == measure.SLOT_PCR:
                self.pcr9_extends += 1
                if self.pcr9_extends == 2:
                    if r[4]:
                        raise Fail("proxy: a PCR_Extend while another command awaits its response")
                    # Success with an empty parameter area and the password
                    # session's response (nonce, its attributes, hmac).
                    nonce = struct.unpack(">H", cmd[22:24])[0]
                    r[0].sendall(struct.pack(">HIIIHBH", 0x8002, 19, 0, 0, 0, cmd[24 + nonce], 0))
                    self.pcr9_swallowed += 1
                    continue
            if self.fail_extend and cc == CC_PCR_EXTEND and bytes(cmd[-len(self.cap):]) == self.cap:
                # TIS runs one command at a time: none awaits its response.
                if r[4]:
                    raise Fail("proxy: a PCR_Extend while another command awaits its response")
                self.extends_failed += 1
                r[0].sendall(EXTEND_FAILED_RSP)
                continue
            if self.fail_nth and cc == self.fail_nth[0] and self.failed is None:
                seen = sum(1 for c, _ in self.codes if c == cc)
                if seen + 1 == self.fail_nth[1]:
                    if r[4]:
                        raise Fail("proxy: a command to fail while another awaits its response")
                    # Every earlier command of this code succeeded: the
                    # failure lands on the stage the case names.
                    self.failed = (cc, self.fail_nth[1], all(rc == 0 for c, rc in self.codes if c == cc))
                    self.codes.append((cc, "failed"))
                    r[0].sendall(EXTEND_FAILED_RSP)
                    continue
            if self.inject_pcr is not None and cc == CC_POLICY_PCR \
                    and not any(c == INJECTED_EXTEND for c, _ in self.codes):
                if r[4]:
                    raise Fail("proxy: a PolicyPCR while another command awaits its response")
                # swtpm takes one command at a time: the PolicyPCR waits
                # until the extend's response, which is swallowed below
                # (QEMU never sees it).
                r[4].append(INJECTED_EXTEND)
                self.codes.append((INJECTED_EXTEND, None))
                self.held = (cc, cmd)
                r[1].sendall(pcr_extend_command(self.inject_pcr))
                continue
            r[4].append(cc)
            r[1].sendall(cmd)

    def _responses(self, r: list, data: bytes):
        if not data:
            raise Fail("proxy: swtpm closed its data socket")
        frames, r[3] = self._frames(r[3] + data)
        for rsp in frames:
            cc = r[4].pop(0) if r[4] else None
            rc = struct.unpack(">I", rsp[6:10])[0]
            if cc == INJECTED_EXTEND:
                self.codes[self.codes.index((INJECTED_EXTEND, None))] = (INJECTED_EXTEND, rc)
                held_cc, held = self.held
                r[4].append(held_cc)
                r[1].sendall(held)
                continue
            self.codes.append((cc, rc))
            if cc == CC_UNSEAL and rsp[6:10] == bytes(4) and len(rsp) > 16:
                self.unseals += 1
                if self.flip:
                    # parameterSize (4), outData's size (2), then outData.
                    rsp[16] ^= 1
                    self.flipped += 1
            r[0].sendall(bytes(rsp))

    def close(self):
        self.stopped = True
        self.thread.join(timeout=5)
        for s in [self.listener] + self.socks:
            s.close()
        # As Swtpm.close: a relay that outlives its boot fails the case (T2).
        if self.thread.is_alive():
            raise Fail("tpm proxy relay thread survived its boot")


def boot_uboot(firmware: str, files: list, tpm: Swtpm) -> tuple:
    """QEMU with a U-Boot image; `files` are (path, address) pairs, the
    boot media U-Boot reads (measure.LOAD_*). The machine is every boot's,
    so both NICs exist, each on a dgram socket nothing listens on."""
    cmd = qemu_machine(firmware, tpm.qemu_socket(), (dgram(free_udp_port(), free_udp_port()),
                                                     dgram(free_udp_port(), free_udp_port())), media=files)
    # The measure variant always powers off: after its PCR dump, or after
    # a refusal (M7 plan C11).
    return spawn_qemu(cmd, shutdown="guest-shutdown")


# `tpm2 pcr_read 8`'s own print of the digest, 16 bytes a line.
PCR_DUMP = re.compile(r"PCR #8 sha256 32 byte content \(\d+ known updates\):\r*\n"
                      r"((?: [0-9a-f]{2}){16})\r*\n((?: [0-9a-f]{2}){16})\r*\n")


def measure_boot(pkg: str, scratch: str, image: bytes, desc: bytes, envelopes: list) -> tuple:
    """Boots the measure variant on these boot media (`envelopes`: the three
    envelopes, then slot A and slot B): (PCR 8 or None, whether U-Boot
    refused)."""
    paths = []
    for name, data in (("published.img", image), ("boot.desc", desc),
                       *((f"env{i}", env) for i, env in enumerate(envelopes))):
        path = os.path.join(scratch, name)
        with open(path, "wb") as f:
            f.write(data)
        paths.append(path)
    tpm = Swtpm(scratch)
    try:
        child, con = boot_uboot(FIRMWARE_MEASURE, list(zip(paths, (measure.LOAD_IMAGE, measure.LOAD_DESC)
                                                              + measure.LOADS, strict=True)), tpm)
        try:
            # Ctrl-C on the UART throughout the boot command: with the lock
            # (AUTOBOOT_KEYED) it is never read, so it cannot skip a check of
            # the command (S-BOOT-5, R3-N2). It starts after U-Boot's banner,
            # once QEMU's stdio is raw (an earlier 0x03 is the pty's SIGINT)
            # and the PL011 is set up, and repeats, so one is always pending
            # when the command's first loop polls (R4-S1).
            banner = con.wait_for(r"U-Boot \d{4}\.\d{2} ", timeout=BOOT_TIMEOUT_S)
            deadline = time.monotonic() + BOOT_TIMEOUT_S
            while True:
                try:
                    child.send("\x03")
                except OSError:
                    pass  # QEMU has exited; wait_for reports it
                try:
                    m = con.wait_for(r"kozane: (measured|boot refused)\r*\n", since=banner.end(),
                                     timeout=CTRLC_REPEAT_S)
                    break
                except Fail:
                    if not con.alive or time.monotonic() > deadline:
                        raise
            if m.group(1) == "boot refused":
                # A refusal must end the boot: nothing runs after it, not
                # even when someone on the UART presses Ctrl-C (S-BOOT-1,
                # S-BOOT-5). U-Boot powers off; until it does (or for the
                # bound, if its power-off ever returned and it spins), the
                # console must show neither a later measurement nor a prompt.
                # measure-ctrlc proves the lock through the Ctrl-C above; this
                # one has no red-proof of its own (R4-N1).
                try:
                    child.send("\x03")
                except OSError:
                    pass  # already powered off
                deadline = time.monotonic() + LINE_TIMEOUT_S
                while con.alive and time.monotonic() < deadline:
                    time.sleep(0.05)
                after = con.text[banner.end() + m.end():]
                # Two controls, each failing on its own: nothing runs after the
                # refusal (the spin and the Ctrl-C lock), and U-Boot powers off.
                if "kozane: measured" in after or re.search(r"(^|\n)=> ", after):
                    raise Fail("measure_boot: U-Boot ran past its refusal")
                if con.alive:
                    raise Fail("measure_boot: U-Boot did not power off after its refusal")
                # And QEMU says the guest powered off, not reset (M7 plan C11).
                child.qmp.wait_shutdown("guest-shutdown", LINE_TIMEOUT_S)
                return None, True
            dump = PCR_DUMP.search(con.text, 0, banner.end() + m.start())
            if not dump:
                raise Fail("measure variant printed no PCR 8 dump")
            child.qmp.wait_shutdown("guest-shutdown", LINE_TIMEOUT_S)
            return bytes.fromhex((dump.group(1) + dump.group(2)).replace(" ", "")), False
        finally:
            try:
                with signals_held():
                    kill(child)
            except SystemExit:
                kill(child)
                raise
    finally:
        tpm.close()


def test_measured_boot(pkg: str, slots: tuple, passed: list):
    """C8: the PCR 8 U-Boot produces is the one tools/measure.py computes
    from the public release files; it moves with any byte of the image or
    the descriptor; and the descriptor checks U-Boot runs on-device refuse a
    wrapping range, each overlapping pair of the six ranges (M8 plan C4),
    range 2 past image_len and a version-2 descriptor, but allow a range
    ending exactly at image_len."""
    def read(name):
        with open(os.path.join(pkg, name), "rb") as f:
            return f.read()
    image, desc = read("published.img"), read("boot.desc")
    envs = [read("secrets.env"), read("pq_secrets.env"), read("tls_secrets.env"), read("audit_secrets.env"), *slots]
    want = measure.expected_pcr8(desc, image)
    # M7 plan C4, M9 plan C2: the package's PCRs 0-8 are the twin's.
    pcrs = [bytes.fromhex(l) for l in read("pcrs").decode().split()]
    if pcrs != measure.expected_pcrs(desc, image):
        raise Fail("package's pcrs differ from tools/measure.py's")
    scratch = tempfile.mkdtemp(prefix="measure-", dir=pkg)
    try:
        got, refused = measure_boot(pkg, scratch, image, desc, envs)
        if refused or got != want:
            raise Fail(f"measured PCR 8 {got and got.hex()} != expected {want.hex()} (refused={refused})")
        passed.append("measured boot: PCR 8 as computed")

        image_len, ranges = measure.parse(desc)
        # One byte inside image_len but outside every envelope range.
        at = next(i for i in range(image_len // 2, image_len)
                  if not any(o <= i < o + n for o, n in ranges))
        flipped = image[:at] + bytes([image[at] ^ 1]) + image[at + 1:]
        got, refused = measure_boot(pkg, scratch, flipped, desc, envs)
        if refused or got == want or got != measure.expected_pcr8(desc, flipped):
            raise Fail(f"a flipped image byte gave PCR 8 {got and got.hex()} (refused={refused})")
        passed.append("measured boot: image byte measured")

        # A range moved onto the loader's entry code: still in bounds and
        # disjoint, so U-Boot accepts and measures it, and PCR 8 is no longer
        # the release's.
        l0 = ranges[0][1]
        if min(o for o, _ in ranges[1:]) < l0:
            raise Fail(f"another range ({min(o for o, _ in ranges[1:]):#x}) overlaps [0, {l0:#x}); "
                       "pick another target")
        tampered = desc[:24] + struct.pack("<Q", 0) + desc[32:]
        got, refused = measure_boot(pkg, scratch, image, tampered, envs)
        if refused or got == want:
            raise Fail(f"a moved range kept PCR 8 {got and got.hex()} (refused={refused})")
        passed.append("measured boot: descriptor measured")

        def with_ranges(moved: list) -> bytes:
            return desc[:24] + struct.pack(f"<{2 * measure.COUNT}Q", *(v for r in moved for v in r)) \
                + desc[measure.DESC_LEN - 8:]

        def overlapping(i: int, j: int) -> bytes:
            """The shorter range of pair (i, j) moved to start where the
            other does: inside it, so clear of every other range."""
            m, t = (i, j) if ranges[i][1] < ranges[j][1] else (j, i)
            return with_ranges(ranges[:m] + [(ranges[t][0], ranges[m][1])] + ranges[m + 1:])

        # Range 2 moved to run 0x10 past image_len, clear of the others.
        past = (image_len - 0x10, 0x20)
        if max(o + n for k, (o, n) in enumerate(ranges) if k != 2) > past[0]:
            raise Fail("another range reaches the image's last 0x10 bytes; pick another range-2 target")
        # On-device refusals, one measure-variant boot each. Every descriptor
        # but the first is refused by one boot.cmd line alone (one selftest
        # drops each): a pair's overlap moves one range into the other of its
        # pair, which stays disjoint from the rest.
        refusals = (
            # S12: offset + len wraps 64 bits into the image.
            ("wrapping range refused", "a wrapping range was not refused",
             desc[:24] + struct.pack("<QQ", 2**64 - 0x10, 0x20) + desc[40:]),
            *((f"{i}-{j} overlap refused", f"the {i}-{j} overlap was not refused", overlapping(i, j))
              for i, j in measure.PAIRS),
            # Within 32 bits, so only the no-wrap form len <= image_len - offset
            # catches it (offset + len is never computed).
            ("range 2 wrap refused", "the range-2 wrap was not refused", with_ranges(ranges[:2] + [past] + ranges[3:])),
            # M6's version at v3's length: only the version compare catches it.
            ("version-2 descriptor refused", "the version-2 descriptor was not refused",
             desc[:8] + struct.pack("<I", 2) + desc[12:]),
        )
        for case, missing, bad in refusals:
            got, refused = measure_boot(pkg, scratch, image, bad, envs)
            if not refused:
                raise Fail(f"{missing} (PCR 8 {got and got.hex()})")
            passed.append(f"measured boot: {case}")

        # Its allow pair: a range ending exactly at image_len (the first of
        # the six that can move there without overlapping the others).
        for i, (_, length) in enumerate(ranges):
            moved_ranges = ranges[:i] + [(image_len - length, length)] + ranges[i + 1:]
            if not measure.check_ranges(image_len, moved_ranges):
                break
        else:
            raise Fail("no range can end at image_len without overlap")
        edge = with_ranges(moved_ranges)
        got, refused = measure_boot(pkg, scratch, image, edge, envs)
        if refused or got is None:
            raise Fail("a range ending exactly at image_len was refused")
        passed.append("measured boot: range at image_len allowed")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ---------------------------------------------------------------- sealed boots (M5 plan C14)


def code_table(crate: str) -> dict:
    """A key PD core's code table (C6): `BootError::<variant> => <n>,`, each
    above the crate's `CODE_BASE` if it has one (tlskey-core's own range,
    M6 plan C12)."""
    src = open(os.path.join(ROOT, f"crates/{crate}/src/lib.rs")).read()
    base = re.search(r"^pub const CODE_BASE: u32 = (0x[0-9a-fA-F]+|\d+);$", src, re.M)
    base = int(base.group(1), 0) if base else 0
    table = {m.group(1): base | int(m.group(2))
             for m in re.finditer(r"^\s+BootError::(\w+(?:\(\w+::\w+\))?) => (\d+),$", src, re.M)}
    if not table:
        raise Fail(f"no BootError code table in crates/{crate}/src/lib.rs")
    return table


def boot_code(crate: str, variant: str) -> int:
    """`BootError::<variant>`'s code in a key PD core's table (C6)."""
    table = code_table(crate)
    if variant not in table:
        raise Fail(f"BootError::{variant} has no code in crates/{crate}/src/lib.rs")
    return table[variant]


def check_key_code_tables_apart():
    """M6 plan C12 (R1-S F6, R2-T N8): `key`'s, `tlskey`'s and, since M8
    (plan C10), `auditkey`'s codes are pairwise disjoint, so a code names
    the key PD that failed; each table's codes are distinct too. The mirror
    keeps the crates apart (no dependency edge between them)."""
    tables = {crate: code_table(crate) for crate in ("key-core", "tlskey-core", "auditkey-core")}
    for name, table in tables.items():
        if len(set(table.values())) != len(table):
            raise Fail(f"key code tables: {name} uses a code twice: {table}")
    for a, b in itertools.combinations(tables, 2):
        shared = sorted(set(tables[a].values()) & set(tables[b].values()))
        if shared:
            raise Fail(f"key code tables: {a} and {b} share codes {shared}")


def cap_digest() -> bytes:
    """`CAP_DIGEST`, what tpm extends PCR 8 with once both clients finished
    (crates/tpm2-wire, RT3)."""
    src = open(os.path.join(ROOT, "crates/tpm2-wire/src/gate.rs")).read()
    m = re.search(r"^pub const CAP_DIGEST: \[u8; DIGEST_LEN\] = \[0x([0-9A-Fa-f]{2}); DIGEST_LEN\];$", src, re.M)
    n = re.search(r"^pub const DIGEST_LEN: usize = (\d+);$",
                  open(os.path.join(ROOT, "crates/tpm2-wire/src/lib.rs")).read(), re.M)
    if not m or not n:
        raise Fail("CAP_DIGEST or DIGEST_LEN not found in crates/tpm2-wire")
    return bytes([int(m.group(1), 16)]) * int(n.group(1))


# The PDs whose init calls a key PD, and the key PD's code table: each key
# PD has one caller (M6 plan C12), which audits it Unavailable.
KEY_CALLERS = (("hs", "key-core"), ("tls", "tlskey-core"), ("pq", "pqkey-core"))


def key_outcomes(con: Console, codes: dict, what: str):
    """Waits for each caller's `KeyUnavailable` with the code `codes` names
    (a variant per key-core crate). A caller reaching `<pd>: ready` means
    its key PD unsealed: that, or another code, fails at once
    (failure-only)."""
    for pd, crate in KEY_CALLERS:
        want = boot_code(crate, codes[crate])
        m = con.wait_for(rf"audit: src={pd} KeyUnavailable code=(\d+) lost=\d+\r*\n|{pd}: ready\r*\n",
                         timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if m.group(1) is None:
            raise Fail(f"{what}: the {crate.removesuffix('-core')} PD unsealed ({pd} became ready)")
        if int(m.group(1)) != want:
            raise Fail(f"{what}: {pd} audited KeyUnavailable code={m.group(1)}, want {codes[crate]} ({want})")


def media_with(pkg: Package, scratch: str, image: bytes = None, desc: bytes = None) -> list:
    """The package's boot media with the image or the descriptor replaced."""
    media = pkg.media()
    for i, data in ((0, image), (1, desc)):
        if data is not None:
            path = os.path.join(scratch, os.path.basename(media[i][0]))
            with open(path, "wb") as f:
                f.write(data)
            media[i] = (path, media[i][1])
    return media


def sealed_boot(pkg: Package, media=None, flip=None, inject_pcr: int = None, fail_nth: tuple = None,
                firmware: str = None, rng: bool = True, shutdown: str = None, resets: tuple = None) -> tuple:
    return boot(pkg, dgram(free_udp_port(), free_udp_port()), dgram(free_udp_port(), free_udp_port()),
                media=media, flip=flip, inject_pcr=inject_pcr, fail_nth=fail_nth, firmware=firmware, rng=rng,
                shutdown=shutdown, resets=resets)


def stop(child):
    try:
        with signals_held():
            kill(child)
    except SystemExit:
        kill(child)
        raise


def test_sealed(good: Package, foreign: Package, passed: list):
    """C14 on the shipped path: the envelopes open only on the image and
    descriptor they were sealed to, and only on their own TPM; once the three
    key PDs have finished, PCR 8 is capped. The allow side, a sealed boot
    that reaches its handshakes, is every other boot's."""
    image, desc = good.read("published.img"), good.read("boot.desc")
    image_len, ranges = measure.parse(desc)
    refused = {"key-core": "UnsealRefused", "pqkey-core": "UnsealRefused", "tlskey-core": "UnsealRefused"}
    scratch = tempfile.mkdtemp(prefix="sealed-", dir=os.path.dirname(good.dir))
    try:
        # Another image: one byte of audit's text (printed by no case here),
        # inside image_len and outside every envelope range.
        text = b"HandshakePskStale"
        at = image.find(text)
        if image.count(text) != 1 or not at < image_len or any(o <= at < o + n for o, n in ranges):
            raise Fail("wrong image: the byte to flip is not one place inside the image outside the envelopes")
        flipped = image[:at] + bytes([image[at] ^ 1]) + image[at + 1:]
        child, con = sealed_boot(good, media_with(good, scratch, image=flipped))
        try:
            key_outcomes(con, refused, "wrong image")
        finally:
            stop(child)
        passed.append("sealed boot: another image is refused")

        # A tampered descriptor, valid for U-Boot: image_len cut short of the
        # image (every range still inside), so less is measured while the
        # whole image still runs. PCR 8 differs; the TPM refuses.
        end = max(o + n for o, n in ranges)
        if end >= image_len:
            raise Fail("tampered descriptor: an envelope range ends at image_len; cannot cut it short")
        cut = desc[:16] + struct.pack("<Q", end) + desc[24:]
        measure.parse(cut)
        child, con = sealed_boot(good, media_with(good, scratch, desc=cut))
        try:
            key_outcomes(con, refused, "tampered descriptor")
        finally:
            stop(child)
        passed.append("sealed boot: a tampered descriptor is refused")

        # M7 plan C4 (TE4), M9 plan C2: a policy PCR extended before the
        # policy session's PolicyPCR. The TPM folds in the moved value and
        # Unseal refuses with the policy failure, not because a PCR moved
        # after PolicyPCR. Nothing before U-Boot measures PCR 0 (M9 plan D1):
        # only the seal policy's zero guards it (the PCR 0 deny case).
        for pcr in (0, 3):
            label = f"PCR {pcr} extended"
            child, con = sealed_boot(good, inject_pcr=pcr)
            outcome = None
            try:
                try:
                    key_outcomes(con, refused, label)
                except Fail as e:
                    outcome = e
                codes = list(child.proxy.codes)
            finally:
                stop(child)
            unseals = [rc for cc, rc in codes if cc == CC_UNSEAL]
            if any(rc == 0 for rc in unseals):
                raise Fail(f"pcr{pcr}-deny: unsealed with PCR {pcr} moved: Unseal answered "
                           f"{[hex(rc) for rc in unseals]}")
            if outcome is not None:
                raise outcome
            injected = [rc for cc, rc in codes if cc == INJECTED_EXTEND]
            if injected != [0]:
                raise Fail(f"{label}: the proxy's extend gave {injected}, want one success")
            if not unseals or any(rc != RC_POLICY_FAIL_S1 for rc in unseals):
                raise Fail(f"{label}: Unseal answered {[hex(rc) for rc in unseals]}, want TPM_RC_POLICY_FAIL "
                           f"({RC_POLICY_FAIL_S1:#x}), never TPM_RC_PCR_CHANGED ({RC_PCR_CHANGED:#x})")
            for cc in (0x176, CC_POLICY_PCR, 0x16B, 0x156, 0x157):
                if any(c == cc and rc != 0 for c, rc in codes):
                    raise Fail(f"{label}: command {cc:#x} failed before Unseal: {codes}")
            passed.append(f"sealed boot: a PCR {pcr} extended before PolicyPCR refuses the unseal (policy failure)")

        # Envelopes sealed to another TPM's SRK, booted on this one (I10.2).
        child, con = sealed_boot(Package(foreign.dir, good.state, good.slots))
        try:
            key_outcomes(con, {"key-core": "SrkMismatch", "pqkey-core": "SrkMismatch", "tlskey-core": "SrkMismatch"},
                         "foreign TPM")
            # M7 plan C11: exactly the key PDs' callers boot-stop; nothing
            # faults, so no record and (kill's verdict) no SHUTDOWN.
            for pd in KEY_UNAVAILABLE_HALTS:
                con.wait_for(rf"audit: src={pd} Halted reason=", timeout=BOOT_TIMEOUT_S)
            halted = set(re.findall(r"audit: src=(\w+) Halted reason=", con.text))
            if halted != set(KEY_UNAVAILABLE_HALTS):
                raise Fail(f"foreign TPM: {sorted(halted)} halted, want exactly {sorted(KEY_UNAVAILABLE_HALTS)}")
            no_supervisor_record(con, "foreign TPM")
        finally:
            stop(child)
        passed.append("sealed boot: another TPM's envelopes are refused")

        # The cap (T11): once hs, pq and tls are ready the three key PDs have
        # sent Done (tls is ready only after tlskey's init returned its boot
        # seed, M6 plan C12), and tpm extended PCR 8 with CAP_DIGEST before
        # answering the last. Read from swtpm after QEMU is gone and before
        # swtpm is stopped.
        want = measure.extend(measure.expected_pcr8(desc, image), cap_digest())
        child, con = sealed_boot(good)
        try:
            con.wait_for(r"hs: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
            con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
            con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
            # QEMU killed (no CMD_SHUTDOWN reaches swtpm), its TPM kept.
            kill_qemu(child)
            pcrs = read_pcrs(child.tpm)
            got = pcrs[8]
        finally:
            stop(child)
        # M9 plan C2: nothing runs before U-Boot, and U-Boot extends only
        # PCRs 8 and 9, so PCRs 0-7 are as the twin gives them: zero.
        for i, (g, w) in enumerate(zip(pcrs[:8], measure.expected_pcrs(desc, image)[:8])):
            if g != w:
                raise Fail(f"PCR {i} after the shipped boot is {g.hex()}, the twin gives {w.hex()}")
        passed.append("sealed boot: PCRs 0-7 as the twin computes (zero)")
        # M8 plan C4, D3: U-Boot measured slot A, then slot B, over BUNDLE_MAX.
        slot_want = measure.expected_pcr9(*good.slot_bytes())
        if pcrs[measure.SLOT_PCR] != slot_want:
            raise Fail(f"PCR 9 after the shipped boot is {pcrs[measure.SLOT_PCR].hex()}, the slot twin gives "
                       f"{slot_want.hex()}")
        passed.append("sealed boot: PCR 9 as the slot twin computes")
        if got != want:
            capped = "uncapped" if got == measure.expected_pcr8(desc, image) else "unexpected"
            raise Fail(f"cap: PCR 8 after the boot is {got.hex()} ({capped}), want {want.hex()}")
        passed.append("sealed boot: PCR 8 capped after the three key PDs")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


CC_STARTUP = 0x144


def test_tpm_startup(good: Package, passed: list):
    """M9 plan C2: nothing runs before U-Boot, so U-Boot starts the TPM.
    TPM2_Startup failing (the proxy answers the first TPM_RC_FAILURE) must
    refuse at once: U-Boot prints its refusal and powers off, the TPM sees
    no command after the failed Startup, and the loader never starts. The
    allow side is every other sealed boot."""
    nth = (CC_STARTUP, 1)
    child, con = sealed_boot(good, fail_nth=nth, shutdown="guest-shutdown")
    try:
        con.wait_for(r"kozane: boot refused", timeout=BOOT_TIMEOUT_S)
        deadline = time.monotonic() + LINE_TIMEOUT_S
        while con.alive and time.monotonic() < deadline:
            time.sleep(0.05)
        alive, text = con.alive, con.text
        failed, codes = child.proxy.failed, list(child.proxy.codes)
    finally:
        stop(child)
    if "LDR|" in text or "audit: " in text or "kozane: loader returned" in text:
        raise Fail("tpm-startup: loader started after the failed TPM2_Startup")
    if failed is None or failed[:2] != nth or not failed[2]:
        raise Fail(f"tpm-startup: the proxy failed {failed}, want {nth}")
    after = codes[codes.index((CC_STARTUP, "failed")) + 1:]
    if after:
        raise Fail(f"tpm-startup: a TPM command after the failed startup: {after}")
    if alive:
        raise Fail("tpm-startup: QEMU still runs after U-Boot's refusal")
    passed.append("tpm startup: a failed TPM2_Startup refuses the boot and powers off")


# M7 plan C6, C7: the PDs that halt when `rng` gives no seed, and the
# `Halted` reason each uses (its halt module's RNG_UNAVAILABLE).
RNG_HALTS = {"hs": 4, "pq": 7, "ingress": 7, "tls": 5}


def test_no_rng(good: Package, passed: list):
    """M7 plan C6: a boot without the virtio-rng device. Every PD that
    draws randomness and is no callee halts with its RNG_UNAVAILABLE
    reason, exactly that set; the rest (drivers, data, inner, audit, and
    the key PDs, which stay up refusing) does not; no handshake follows
    (L9). Allow: every other boot has the device and serves."""
    child, con = sealed_boot(good, rng=False)
    try:
        for pd, reason in RNG_HALTS.items():
            con.wait_for(rf"audit: src={pd} Halted reason={reason} ", timeout=BOOT_TIMEOUT_S)
        con.wait_for(r"data: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        halted = set(re.findall(r"audit: src=(\w+) Halted reason=", con.text))
        if halted != set(RNG_HALTS):
            raise Fail(f"no rng: {sorted(halted)} halted, want exactly {sorted(RNG_HALTS)}")
        for pd in RNG_HALTS:
            if re.search(rf"(?m)^{pd}: ready", con.text):
                raise Fail(f"no rng: {pd} became ready without a seed")
        no_supervisor_record(con, "no rng")
    finally:
        stop(child)
    passed.append("no rng: exactly hs, pq, ingress and tls halt (RNG_UNAVAILABLE), no handshake")


def test_tpm_proxy(good: Package, passed: list):
    """A7 (C14, integrity evidence only, S9): a proxy between QEMU and swtpm.
    F6-A: the unmodified relay must first pass a sealed boot; only then is
    the flipped Unseal response's refusal evidence."""
    child, con = sealed_boot(good, flip=False)
    try:
        try:
            con.wait_for(r"hs: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
            con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
            con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        except Fail as e:
            raise Fail(f"A7 proxy: the unmodified relay did not pass a sealed boot ({e}); "
                       f"relay error: {child.proxy.error!r}") from None
        # Four raw clients (M8 plan C10): auditkey's flow ends before the
        # cap, which tls's readiness waited for.
        if child.proxy.unseals != 4:
            raise Fail(f"A7 proxy: the relay saw {child.proxy.unseals} Unseal responses, want 4")
    finally:
        stop(child)
    passed.append("A7 proxy: the unmodified relay passes a sealed boot")

    invalid = {"key-core": "TpmResponseInvalid", "pqkey-core": "TpmResponseInvalid", "tlskey-core": "TpmResponseInvalid"}
    child, con = sealed_boot(good, flip=True)
    try:
        key_outcomes(con, invalid, "A7 proxy")
        # auditkey (M8 plan C10) prints nothing yet; its flipped Unseal may
        # still be on its way when the callers' outcomes are in.
        deadline = time.monotonic() + LINE_TIMEOUT_S
        while child.proxy.flipped < 4 and time.monotonic() < deadline:
            time.sleep(0.05)
        if child.proxy.flipped != 4 or child.proxy.error is not None:
            raise Fail(f"A7 proxy: {child.proxy.flipped} responses flipped, relay error {child.proxy.error!r}")
    finally:
        stop(child)
    passed.append("A7 proxy: a flipped Unseal response is refused")


# Each caller's halt reason when its key PD is Unavailable.
KEY_UNAVAILABLE_HALTS = {"hs": "NO_BOOT_SEED", "pq": "NO_BOOT_SEED", "tls": "KEY_UNAVAILABLE"}


def test_tpm_cap_failure(pkg: Package, deploy: str, passed: list):
    """Post-M6 plan P3 (T10): the A7 proxy fails every attempt of the cap's
    PCR_Extend. The three key PDs unseal, then the cap barrier answers
    Failed: hs, pq and tls each audit KeyUnavailable with TpmCapFailed's
    code, then TpmCapFailed, and halt, so the gateway serves neither a
    WireGuard handshake nor HTTPS. The TpmCapFailed line is the needle: a
    caller that becomes ready instead was given its key PD's secrets on an
    unconfirmed cap (failure-only)."""
    cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
    attempts = rust_usize("crates/tpm2-wire/src/gate.rs", "CAP_ATTEMPTS")
    tap = Tap()
    inside = Wire()
    try:
        child, con = boot(pkg, tap.netdev(), inside.netdev(), fail_extend=True)
    except BaseException:
        tap.close()
        raise
    py = None
    try:
        wait_tap_ready(tap, con)
        for pd, crate in KEY_CALLERS:
            m = con.wait_for(rf"(?P<cap>audit: src={pd} TpmCapFailed total=1 lost=\d+)\r*\n|{pd}: ready\r*\n",
                             timeout=BOOT_TIMEOUT_S, strip_ready=True)
            if m.group("cap") is None:
                raise Fail(f"tpm cap failure: {pd} became ready with the cap failed (no TpmCapFailed)")
            want = boot_code(crate, "TpmCapFailed")
            k = con.wait_for(rf"audit: src={pd} KeyUnavailable code=(\d+) lost=\d+\r*\n")
            if int(k.group(1)) != want:
                raise Fail(f"tpm cap failure: {pd} audited KeyUnavailable code={k.group(1)}, want TpmCapFailed ({want})")
            reason = halt_reason(pd, KEY_UNAVAILABLE_HALTS[pd])
            h = con.wait_for(rf"audit: src={pd} Halted reason=(\d+) lost=\d+\r*\n")
            if int(h.group(1)) != reason:
                raise Fail(f"tpm cap failure: {pd} halted with reason={h.group(1)}, want "
                           f"{KEY_UNAVAILABLE_HALTS[pd]} ({reason})")
        if child.proxy.extends_failed != attempts or child.proxy.error is not None:
            raise Fail(f"tpm cap failure: the proxy failed {child.proxy.extends_failed} extends (want {attempts}), "
                       f"relay error {child.proxy.error!r}")
        py = PyPeer(open(os.path.join(deploy, "peer-0.conf")).read(), b64(cfg["gateway"]["public_key"]), bytes(32))
        for _ in range(3):
            py.send(py.init.initiation())
            if py.wait_kind((2,), REPLY_TIMEOUT_S) is not None:
                raise Fail("tpm cap failure: a WireGuard handshake response with the cap failed")
        r = curl(os.path.join(deploy, "devca.pem"), https_url())
        if r.returncode == 0:
            raise Fail("tpm cap failure: HTTPS completed with the cap failed")
        passed.append("tpm cap failure")
        print("\nPASS [tpm cap failure: every key caller audited TpmCapFailed and halted, no handshake, no HTTPS]")
    finally:
        try:
            with signals_held():
                close_all(py)
                kill(child)
                tap.close()
        except SystemExit:
            close_all(py)
            kill(child)
            tap.close()
            raise


# ---------------------------------------------------------------- supervisor (M7 plan C8, C11)

# The fault-inject variants build() packages (Makefile
# package-fault-inject-%), and the frames ingress's variant acts on.
FAULT_INJECT_VARIANTS = ("net", "timer", "policy")
FAULT_FRAME_A = b"KOZANE-FAULT-INJECT-A"
FAULT_FRAME_B = b"KOZANE-FAULT-INJECT-B"
SUPERVISOR_RECORD = r"supervisor: fault pd=(\w+) label=(\d+) lost=(\d+)\r*\n"


def no_supervisor_record(con: Console, what: str):
    """A boot stop never faults (M7 plan D4): no reset record on this boot."""
    m = re.search(SUPERVISOR_RECORD, con.text)
    if m:
        raise Fail(f"{what}: a boot stop reached the supervisor ({m.group(0).strip()})")


def fault_boot(pkg: Package, resets: tuple = None, after_checkpoint: bool = True):
    """A variant boot on a dgram wire, ready: (child, con, wire). Under
    -no-reboot a reset is QEMU's SHUTDOWN guest-reset. `after_checkpoint`
    waits for the ready checkpoint too; without it the caller's frame lands
    while `audit` may still be signing it, the case D-23's drain covers."""
    w = Wire()
    child, con = boot(pkg, w.netdev(), dgram(free_udp_port(), free_udp_port()),
                      shutdown=None if resets is not None else "guest-reset", resets=resets)
    try:
        wait_arp_ready(w, con)
        con.wait_for(r"hs: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if not after_checkpoint:
            return child, con, w
        ready_at = time.monotonic()
        # The ready checkpoint's signature (D-20, D-23): the injection comes
        # after it, and how long it took after the boot was ready is what
        # the supervisor's drain must outlast for a fault that lands during it.
        con.wait_for(AUDIT_SIGNED, timeout=BOOT_TIMEOUT_S)
        print(f"supervisor: the ready checkpoint came {time.monotonic() - ready_at:.3f} s after the boot was ready",
              flush=True)
    except BaseException:
        stop(child)
        raise
    return child, con, w


def reset_after_one_record(child, con: Console, since: int, what: str):
    """QMP's SHUTDOWN guest-reset with one record printed since `since`. A
    second record is positive evidence that the faulting child was resumed
    and faulted again (M7 plan C8's resume mutation), never reset."""
    deadline = time.monotonic() + BOOT_TIMEOUT_S
    while True:
        if len(con.count(SUPERVISOR_RECORD, since=since)) > 1:
            raise Fail(f"{what}: a second supervisor record: the faulting child resumed")
        try:
            child.qmp.wait_shutdown("guest-reset", timeout=0.2)
            return
        except Fail as e:
            if "no SHUTDOWN" not in str(e) or time.monotonic() > deadline:
                raise


def test_supervisor(fi_net: Package, fi_timer: Package, passed: list):
    """M7 plan C8: every fault is recorded by the supervisor, printed by
    audit (which preempts it), and resets the machine through PSCI. Under
    -no-reboot that is QMP's SHUTDOWN guest-reset (C11); without it, one
    guest-reset RESET and a second boot that unseals and serves again."""
    record_a = None
    for frame, halted in ((FAULT_FRAME_A, False), (FAULT_FRAME_B, True)):
        name = "A" if frame == FAULT_FRAME_A else "B"
        # B is sent as soon as the boot is ready, while the ready checkpoint
        # may still be signing: its lines must survive that too (D-23).
        child, con, w = fault_boot(fi_net, after_checkpoint=not halted)
        try:
            mark = con.mark()
            w.send(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, frame))
            if halted:
                h = con.wait_for(r"audit: src=ingress Halted reason=(\d+) ", since=mark)
                if int(h.group(1)) != halt_reason("ingress", "FAULT_INJECT"):
                    raise Fail(f"inject B: ingress halted with reason={h.group(1)}")
            r = con.wait_for(SUPERVISOR_RECORD, since=mark)
            if r.group(1) != "ingress" or r.group(3) != "0":
                raise Fail(f"inject {name}: the record is {r.group(0).strip()}, want pd=ingress lost=0")
            reset_after_one_record(child, con, mark, f"inject {name}")
            if halted:
                cp = re.search(AUDIT_SIGNED, con.text)
                during = cp is None or cp.start() > mark + r.start()
                print(f"supervisor: inject B's record came {'before' if during else 'after'} the ready checkpoint line",
                      flush=True)
            if con.count(r"WgBadMessage", since=mark):
                raise Fail(f"inject {name}: ingress audited the frame instead of stopping")
            record_a = record_a or r.group(0).strip()
        finally:
            stop(child)
        passed.append(f"supervisor: inject {name} records ingress and resets")

    # The one opt-out of -no-reboot: the reset boots the machine again.
    child, con, w = fault_boot(fi_net, resets=("guest-reset",))
    try:
        mark = con.mark()
        sent = time.monotonic()
        w.send(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, FAULT_FRAME_A))
        r = con.wait_for(SUPERVISOR_RECORD, since=mark)
        if r.group(1) != "ingress":
            raise Fail(f"reboot: the record is {r.group(0).strip()}")
        # D-20's margin, measured: from the faulting frame to audit's
        # record, an upper bound on what FAULT_DRAIN_NS must cover.
        print(f"supervisor: the record was printed {con.time_at(r.end() + mark) - sent:.3f} s after the fault", flush=True)
        again = con.wait_for(r"U-Boot \d{4}\.\d{2} ", since=r.end() + mark, timeout=BOOT_TIMEOUT_S)
        second = again.end() + r.end() + mark
        for pd in ("hs", "pq", "tls"):
            con.wait_for(rf"{pd}: ready", since=second, timeout=BOOT_TIMEOUT_S, strip_ready=True)
        wait_arp_ready(w, con)
        if con.count(r"KeyUnavailable", since=second):
            raise Fail("reboot: a key PD was Unavailable on the second boot")
    finally:
        stop(child)
    passed.append("supervisor: without -no-reboot the reset boots again and re-unseals")

    # audit faults itself once it has printed ingress's WgBadMessage.
    child, con, w = fault_boot(fi_net)
    try:
        mark = con.mark()
        w.send(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, b"hello"))
        con.wait_for(r"audit: src=ingress WgBadMessage total=1 ", since=mark)
        child.qmp.wait_shutdown("guest-reset")
    finally:
        stop(child)
    passed.append("supervisor: an audit fault resets")

    # The timer faults on its FAULT_TICK-th tick, the system up.
    child, con = sealed_boot(fi_timer, shutdown="guest-reset")
    try:
        con.wait_for(r"hs: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        r = con.wait_for(SUPERVISOR_RECORD, timeout=BOOT_TIMEOUT_S)
        if r.group(1) != "timer":
            raise Fail(f"timer fault: the record is {r.group(0).strip()}, want pd=timer")
        child.qmp.wait_shutdown("guest-reset")
    finally:
        stop(child)
    passed.append("supervisor: a timer fault is recorded and resets")
    print(f"\nPASS [supervisor: inject A and B, reboot, audit and timer faults reset ({record_a})]")


# ---------------------------------------------------------------- release boot (M7 plan C11)

def manifest_fields(release: str) -> dict:
    """The signed manifest's fields, read through the release tool's own
    verify (which checks the signature first)."""
    keys = os.path.join(os.path.dirname(os.path.dirname(release)), "release-keys")
    out = release_tool("verify", "--pub", keys, "--release", release)
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


# M8 plan C10: the two checkpoint forms `audit` prints, in the view.
AUDIT_SIGNED = (r"audit: checkpoint srk=(?P<srk>[0-9a-f]{68}) boot=(?P<boot>[0-9a-f]{32}) reset=(?P<reset>\d+) "
                r"restart=(?P<restart>\d+) chain=[0-9a-f]{64} lost=\d+ sig=[0-9a-f]{128}\r*\n")
AUDIT_UNSIGNED = r"audit: checkpoint boot=unavailable chain=[0-9a-f]{64} lost=\d+ sig=unavailable reason=(?P<reason>\d+)\r*\n"


def first_checkpoint(pkg: Package, media=None) -> tuple:
    """Boots `pkg` to its first checkpoint line, then stops it: (that
    line's match, the boot's raw console text). The ready checkpoint
    follows every source's ready line, so `policy`'s are out by then."""
    child, con = sealed_boot(pkg, media)
    try:
        m = con.wait_for(f"{AUDIT_SIGNED}|{AUDIT_UNSIGNED}", timeout=BOOT_TIMEOUT_S)
        text = con.text
    finally:
        stop(child)
    deadline = time.monotonic() + LINE_TIMEOUT_S
    while con.alive and time.monotonic() < deadline:
        time.sleep(0.05)
    with con.lock:
        return m, text, con.raw


def policy_stack_headroom(text: str):
    """M8 plan C10 (slice 3's risk note): `policy`'s stack mark, written to
    its log page once both slots are verified, leaves STACK_HEADROOM_MIN of
    its stack_size free."""
    marks = [int(b) for b in re.findall(r"audit: src=policy StackHighWater bytes=(\d+) ", text)]
    if len(marks) != 1:
        raise Fail(f"policy: {len(marks)} stack high-water reports, want one")
    size, hw = system_stack_size("policy"), marks[0]
    print(f"\npolicy: stack high-water {hw} B of {size} B, {size - hw} B free", flush=True)
    if hw < POLICY_STACK_FLOOR:
        raise Fail(f"policy: stack high-water {hw} B is below {POLICY_STACK_FLOOR}; the probe is not measuring")
    if size - hw < STACK_HEADROOM_MIN:
        raise Fail(f"policy: {size - hw} B of stack free, want at least {STACK_HEADROOM_MIN}")


def test_audit_export(good: Package, fi_net: Package, record: str, passed: list):
    """M8 plan C10: a capture of one boot, from the provisioned v0 state,
    verifies end to end with tools/audit-verify, the packaged audit.pub and
    the run's provisioning record; a second boot has another boot ID; and an
    audit envelope sealed to other PCRs (the fault-inject image's, whose
    PCR 8 differs) leaves `auditkey` Unavailable, so the ready checkpoint is
    printed unsigned with its boot error code."""
    scratch = tempfile.mkdtemp(prefix="audit-export-", dir=os.path.dirname(good.dir))
    try:
        m, text, raw = first_checkpoint(good)
        if m.group("boot") is None:
            raise Fail(f"audit export: the first checkpoint is unsigned: {m.group(0).strip()}")
        policy_stack_headroom(text)
        passed.append("policy stack headroom")
        capture = os.path.join(scratch, "boot1.txt")
        with open(capture, "w") as f:
            f.write(raw)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/audit-verify"), "--pub", good.path("audit.pub"),
                            "--from-provisioning", record, capture], capture_output=True, text=True)
        fields = dict(line.split("=", 1) for line in open(record).read().splitlines())
        want = f"baseline srk={fields['srk_name']} reset={fields['reset_at_provision']} restart=- seq=-"
        if r.returncode != 0 or "audit-verify: ok" not in r.stdout or want not in r.stdout:
            raise Fail(f"audit export: tools/audit-verify refused the capture (rc {r.returncode}):\n{r.stdout}{r.stderr}")
        print(f"\naudit export: boot {m.group('boot')} reset={m.group('reset')} verified from provisioning", flush=True)
        passed.append("audit export: one boot verifies end to end from provisioning")
        group_reader(good, capture, record)
        passed.append("monitor group reader: the boot's accepted proof is its (log, size, root)")
        passed.append("monitor group reader: root record 7 dropped is an incomplete group")

        again, _, _ = first_checkpoint(good)
        if again.group("boot") is None or again.group("boot") == m.group("boot"):
            raise Fail(f"audit export: a second boot's checkpoint names boot {again.group('boot')}, "
                       f"the first {m.group('boot')}")
        passed.append("audit export: two boots have distinct boot IDs")

        media = good.media()
        envelope = ENVELOPE_FILES.index("audit_secrets.env") + 2
        if os.path.basename(media[envelope][0]) != "audit_secrets.env":
            raise Fail(f"audit export: media slot {envelope} is {media[envelope][0]}, not the audit envelope")
        media[envelope] = (fi_net.path("audit_secrets.env"), media[envelope][1])
        unsigned, _, _ = first_checkpoint(good, media)
        code = boot_code("auditkey-core", "UnsealRefused")
        if unsigned.group("reason") is None or int(unsigned.group("reason")) != code:
            raise Fail(f"audit export: other PCRs' audit envelope gave {unsigned.group(0).strip()}, "
                       f"want the unsigned form with reason={code} (UnsealRefused)")
        passed.append("audit export: an audit envelope sealed to other PCRs prints the unsigned checkpoint")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def group_reader(good: Package, capture: str, record: str):
    """M10 plan C6: the monitor's group reader over `audit-verify --events`
    of a real boot gives the (log, size, root) of the proof `policy`
    accepted, verified; with root record 7's event line dropped, the same
    acceptance has no group."""
    loader = importlib.machinery.SourceFileLoader("sigsum_monitor", os.path.join(ROOT, "tools/sigsum-monitor"))
    spec = importlib.util.spec_from_loader("sigsum_monitor", loader)
    monitor = importlib.util.module_from_spec(spec)
    loader.exec_module(monitor)
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/audit-verify"), "--pub", good.path("audit.pub"),
                        "--from-provisioning", record, "--events", capture], capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"group reader: audit-verify --events refused the capture (rc {r.returncode}):\n{r.stdout}{r.stderr}")
    words = [line.rsplit(" ", 1)[0].split("=")[-1] for line in logged_lines(good.slot_bytes()[0])]
    want = (0, int(words[1]) << 32 | int(words[0]), bytes.fromhex("".join(words[2:])))
    got = monitor.acceptances(r.stdout)
    if [(a["group"], a["release_seq"], a["verified"]) for a in got] != [(want, rust_usize("crates/release-seq/src/lib.rs",
                                                                                          "RELEASE_SEQ"), True)]:
        raise Fail(f"group reader: the acceptances are {got}, want one verified with group {want}")
    dropped = "\n".join(line for line in r.stdout.splitlines() if not re.search(r": policy: logged root7=", line))
    got = monitor.acceptances(dropped)
    if len(got) != 1 or got[0]["group"] is not None:
        raise Fail(f"group reader: without root record 7 the acceptances are {got}, want one with no group")


def test_release_boot(pkg: Package, release: str, deploy: str, fault_inject: dict, passed: list):
    """M7 plan C11: one boot of exactly the files a verified release names
    (build() made and verified it): every file QEMU loads hashes to the
    manifest, PCRs 0-7 read host-side equal its twin values and PCR 8 its
    twin plus the cap, a WireGuard+Rosenpass handshake and an HTTPS
    request are served, and no supervisor record appears (inject A is the
    positive pair that proves records print). Deny: no fault-inject image
    (every FAULT_INJECT_VARIANTS one, M8 plan C13) is the manifest's image."""
    fields = manifest_fields(release)
    pcrs = [bytes.fromhex(p) for p in fields["pcrs"].split(",")]
    image, desc, firmware = (os.path.join(release, n) for n in ("published.img", "boot.desc", "u-boot.bin"))
    media = [(image, measure.LOAD_IMAGE), (desc, measure.LOAD_DESC)] + \
        list(zip(map(pkg.path, ENVELOPE_FILES), measure.LOAD_ENVELOPES, strict=True)) + \
        list(zip(pkg.slots, measure.LOAD_SLOTS, strict=True))
    for path, key in ((firmware, "firmware_sha256"), (image, "loader_img_sha256"), (desc, "boot_desc_sha256")):
        if file_sha256(path) != fields[key]:
            raise Fail(f"release boot: {os.path.basename(path)} is not the manifest's {key}")
    if sorted(fault_inject) != sorted(FAULT_INJECT_VARIANTS):
        raise Fail(f"release boot: fault-inject packages {sorted(fault_inject)}, want {sorted(FAULT_INJECT_VARIANTS)}")
    for variant, fi in fault_inject.items():
        if file_sha256(fi.path("published.img")) == fields["loader_img_sha256"]:
            raise Fail(f"release boot: the fault-inject image {variant} is the released one")
    cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
    # HTTPS is served only end to end: the inside tap with the raw backend.
    tap = Tap()
    inside = backend = None
    try:
        inside = InsideTap()
        backend = Backend()
        child, con = boot(pkg, tap.netdev(), inside.netdev(), media=media, firmware=firmware)
    except BaseException:
        close_all(backend, inside, tap)
        raise
    rp = py = None
    try:
        # Exactly the verified files, as QEMU was asked to load them.
        # vm.machine names the firmware once, as its -bios (P24).
        loaded = [a for a in child.qemu_cmd if a.startswith("loader,file=")]
        if child.qemu_cmd.count(firmware) != 1 or sorted(a.split(",")[1].removeprefix("file=") for a in loaded) != \
                sorted(p for p, _ in media):
            raise Fail("release boot: QEMU loads other files than the release's")
        wait_tap_ready(tap, con)
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        rp = Rosenpass(deploy, 0, f"{ip_str(GW_IP)}:{RP_PORT}")
        py = py_installed(open(os.path.join(deploy, "peer-0.conf")).read(), b64(cfg["gateway"]["public_key"]), rp,
                          time.monotonic() + RP_EXCHANGE_S)
        con.wait_for(r"audit: src=hs HandshakeOk total=1 ")
        body, _ = curl_get(os.path.join(deploy, "devca.pem"))
        if body != backend_body():
            # What came back, and whether `tls` audited a backend failure, so
            # a recurrence names its leg (D-24's flake note).
            time.sleep(PROBE_SETTLE_S)
            backend_audit = con.count(r"audit: src=tls (?:\w+\()?Backend\w+\)? ")
            raise Fail(f"release boot: HTTPS returned {len(body)} bytes, not the backend's body: {body[:64]!r}; "
                       f"tls backend audit lines: {backend_audit or 'none'}")
        no_supervisor_record(con, "release boot")
        kill_qemu(child)
        got = read_pcrs(child.tpm)
        if got[:8] != pcrs[:8]:
            raise Fail("release boot: PCRs 0-7 differ from the manifest's: "
                       + ", ".join(f"{i}={g.hex()}" for i, (g, w) in enumerate(zip(got, pcrs)) if g != w))
        if got[8] != measure.extend(pcrs[8], cap_digest()):
            raise Fail(f"release boot: PCR 8 is {got[8].hex()}, want the manifest's plus the cap")
        passed.append("release boot")
        print("\nPASS [release boot: the verified files boot, PCRs 0-8 match the manifest, VPN and HTTPS served]")
    finally:
        try:
            with signals_held():
                close_all(py, rp)
                kill(child)
                close_all(backend, inside, tap)
        except SystemExit:
            close_all(py, rp)
            kill(child)
            close_all(backend, inside, tap)
            raise


def file_sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ---------------------------------------------------------------- policy update (M8 plan C13)

# The barrier PDs (M8 plan C6): each serves only once `policy` answered
# Verified, and halts with POLICY_UNAVAILABLE on Unavailable.
BARRIER_PDS = ("hs", "pq", "ingress", "data", "inner")
POLICY_OUTCOME = r"policy: (?P<outcome>accepted version=\d+ slot=[AB]|unavailable reason=\w+ current=\w+) lost=\d+\r*\n"
POLICY_REJECTED = r"policy: rejected slot=([AB]) reason=(\w+) version=(?:\d+|-) lost=\d+\r*\n"
# Deployment A's clients the cases play (D-16: client i is peer i of v0):
# P, revoked from v1 on, and R, in every bundle.
CLIENT_P, CLIENT_R = 0, 1
# How long a LAN probe waits for any frame from the gateway's inside NIC.
LAN_QUIET_S = 2.0


def policy_names(deploy: str) -> tuple:
    """The NV Names the image compiles in ([policy], M8 plan C3)."""
    p = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))["policy"]
    return bytes.fromhex(p["nv_ctr_name"]), bytes.fromhex(p["nv_base_name"])


def policy_domain() -> bytes:
    """policy_wire::DOMAIN, the prefix both bundle signatures cover."""
    src = open(os.path.join(ROOT, "crates/policy-wire/src/lib.rs")).read()
    m = re.search(r'^pub const DOMAIN: &\[u8\] = b"([^"]*)";$', src, re.M)
    if not m:
        raise Fail("policy-wire's DOMAIN moved")
    return m.group(1).encode().decode("unicode_escape").encode("latin-1")


def half_bad(slot: bytes, half: str, ed_pub: bytes) -> bytes:
    """`slot` with one byte of one signature flipped (`half` is "ed25519"
    or "mldsa65"), its body and the other signature intact: checked with
    the Ed25519 half itself, which must verify on `slot`, still verify with
    the ML-DSA half bad and fail with its own byte flipped."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    start = bundle_walk(slot)[1]
    at = start + (10 if half == "ed25519" else 64 + 100)
    bad = bytearray(slot)
    bad[at] ^= 1
    key, domain = Ed25519PublicKey.from_public_bytes(ed_pub), policy_domain()

    def ed_ok(s: bytes) -> bool:
        try:
            key.verify(s[start:start + 64], domain + s[:start])
            return True
        except InvalidSignature:
            return False
    if not ed_ok(slot) or ed_ok(bytes(bad)) != (half == "mldsa65") or any(slot[trailer_end(slot, start):]):
        raise Fail(f"half-bad: the {half} byte at {at} is not where bundle_walk puts the signatures")
    return bytes(bad)


class PolicyCase:
    """One C13 case's TPM state (plan T4, T21, T35): a copy of `state`, at
    the start version `tpm_start_at` advanced it to (None: as copied), kept
    in a case-scoped directory across the case's boots and removed with it."""

    def __init__(self, parent: str, name: str, state: str, names: tuple, start: int = None):
        self.dir = tempfile.mkdtemp(prefix=f"policy-{name}-", dir=parent)
        self.names = names
        try:
            shutil.copy2(os.path.join(state, SWTPM_PERMALL), self.dir)
            if start is not None:
                tpm_start_at(self.dir, start, names)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        if os.path.exists(self.dir):
            raise Fail(f"policy case state {self.dir} survived its case")


class PolicyBoot:
    """One boot of a C13 case: `pkg`'s image on the case's TPM state with
    these two slots, outside on user-net (WireGuard and Rosenpass ports
    forwarded), inside on a dgram wire the harness plays the LAN on."""

    def __init__(self, case: PolicyCase, pkg: Package, slot_a: bytes, slot_b: bytes, relay: bool = False,
                 swallow_pcr9: bool = False):
        """`relay` puts the unmodified A7 proxy between QEMU and swtpm (it
        counts the Unseals); `swallow_pcr9` makes it swallow slot B's PCR 9
        extend."""
        self.case, self.hostfwd, self.rp_fwd = case, free_udp_port(), free_udp_port()
        self.inside = Wire()
        slots = write_slots(case.dir, slot_a, slot_b)
        self.child, self.con = boot(Package(pkg.dir, case.dir, slots),
                                    f"user,net=10.0.2.0/24,hostfwd=udp:127.0.0.1:{self.hostfwd}-:{WG_PORT},"
                                    f"hostfwd=udp:127.0.0.1:{self.rp_fwd}-:{RP_PORT}", self.inside.netdev(),
                                    flip=False if relay else None, swallow_pcr9=swallow_pcr9)

    def unsealed(self, what: str):
        """Every key PD's Unseal succeeded (counted by the relay): the
        refusal is not the seals' (PCR 9 and the NV indices are not sealed)."""
        proxy = self.child.proxy
        deadline = time.monotonic() + BOOT_TIMEOUT_S
        while proxy.unseals < 4 and proxy.error is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if proxy.unseals != 4 or proxy.error is not None:
            raise Fail(f"{what}: the relay saw {proxy.unseals} successful Unseals (want 4), error {proxy.error!r}")

    def finish(self, want: int, what: str):
        """C13's counter check [T2, T25]: QEMU killed, NV_POLICY_CTR read
        (password session, Names checked) at logical `want`; Shutdown(CLEAR)
        and the state handed back to the case for its next boot."""
        child = self.child
        kill_qemu(child)
        if child.proxy is not None:
            proxy, child.proxy = child.proxy, None
            proxy.close()
        with tpm_data(child.tpm) as sock:
            got = policy_logical(sock, self.case.names)
            tpm_command(sock, 0x8001, CC_SHUTDOWN, struct.pack(">H", 0))
        if got != want:
            raise Fail(f"{what}: NV_POLICY_CTR reads logical {got}, want {want}")
        child.tpm.keep = self.case.dir
        self.close()

    def close(self):
        try:
            stop(self.child)
        finally:
            self.inside.sock.close()


def logged_lines(slot: bytes) -> list:
    """The ten `policy logged` lines (M10 plan C3) `policy` prints for the
    accepted `slot`: the log its proof names (the test policy's only one,
    0), the proof's tree size split low/high and its root_hash in eight
    big-endian words, each with lost=0. The monitor checks exactly these
    values, so they are compared exactly, not by shape."""
    start = bundle_walk(slot)[1]
    proof = slot[start + 64 + 3309 + 2:trailer_end(slot, start)].decode()
    fields = dict(line.split("=", 1) for line in proof.splitlines() if line.startswith(("size=", "root_hash=")))
    size, root = int(fields["size"]), bytes.fromhex(fields["root_hash"])
    return ([f"policy: logged log=0 size_low={size & 0xffffffff} lost=0", f"policy: logged size_high={size >> 32} lost=0"]
            + [f"policy: logged root{i}={root[4 * i:4 * i + 4].hex()} lost=0" for i in range(8)])


def check_logged(text: str, what: str, accepted: bytes = None):
    """The console's `policy logged` lines are exactly `accepted`'s (none
    when no slot was accepted)."""
    got = re.findall(r"^policy: logged .*?(?=\r*$)", text, re.M)
    want = logged_lines(accepted) if accepted is not None else []
    if got != want:
        raise Fail(f"{what}: the policy logged lines are {got}, want {want}")


def policy_outcome(con: Console, what: str, want: str, rejected: set, slots: tuple):
    """`policy`'s verdict line is `want`, then its ready line; the slots it
    rejected are exactly `rejected` ({(slot, reason)}); the logged lines are
    exactly the accepted one of `slots` (A, B)'s."""
    m = con.wait_for(POLICY_OUTCOME, timeout=BOOT_TIMEOUT_S, strip_ready=True)
    if m.group("outcome") != want:
        raise Fail(f"{what}: policy {m.group('outcome')}, want {want}")
    con.wait_for(r"policy: ready\r*\n", timeout=LINE_TIMEOUT_S, strip_ready=True)
    with con.lock:
        text = READY_LINE.sub("", con.text)
    got = set(re.findall(POLICY_REJECTED, text))
    if got != rejected:
        raise Fail(f"{what}: policy rejected {sorted(got)}, want {sorted(rejected)}")
    accepted = re.fullmatch(r"accepted version=\d+ slot=([AB])", want)
    check_logged(text, what, slots["AB".index(accepted.group(1))] if accepted else None)


def barrier_serves(con: Console, what: str):
    """Every barrier PD became ready; none halted."""
    for pd in BARRIER_PDS:
        m = con.wait_for(rf"(?P<halt>audit: src={pd} Halted reason=\d+)|{pd}: ready\r*\n", timeout=BOOT_TIMEOUT_S,
                         strip_ready=True)
        if m.group("halt") is not None:
            raise Fail(f"{what}: {pd} halted with a verified bundle ({m.group('halt')})")


def barrier_halts(con: Console, what: str):
    """M8 plan C6: every barrier PD prints its Halted line with
    POLICY_UNAVAILABLE; one that becomes ready instead served without a
    verified bundle."""
    for pd in BARRIER_PDS:
        want = halt_reason(pd, "POLICY_UNAVAILABLE")
        m = con.wait_for(rf"(?P<halt>audit: src={pd} Halted reason=(?P<reason>\d+)) lost=\d+\r*\n|{pd}: ready\r*\n",
                         timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if m.group("halt") is None:
            raise Fail(f"{what}: {pd} became ready with policy unavailable")
        if int(m.group("reason")) != want:
            raise Fail(f"{what}: {pd} halted with reason={m.group('reason')}, want POLICY_UNAVAILABLE ({want})")
    no_supervisor_record(con, what)


def peer_conf(deploy: str, client: int) -> str:
    return open(os.path.join(deploy, f"peer-{client}.conf")).read()


def gateway_public(deploy: str) -> bytes:
    return b64(tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))["gateway"]["public_key"])


def peer_handshakes(b: PolicyBoot, deploy: str, client: int, what: str):
    """Client `client` runs Rosenpass against the gateway, then a WireGuard
    handshake with its key_out as the PSK until the response opens: the
    peer is one the verified bundle names, end to end. Returns the
    initiator, whose `receiver` is the gateway's index for the session."""
    rp = Rosenpass(deploy, client, f"127.0.0.1:{b.rp_fwd}")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        deadline = time.monotonic() + RP_EXCHANGE_S
        while True:
            psk = rp.osk()
            if psk is not None:
                i = wg_mod.Initiator(b64(conf_value(peer_conf(deploy, client), "PrivateKey")), gateway_public(deploy),
                                     psk, sender=secrets.randbits(32))
                sock.sendto(i.initiation(), ("127.0.0.1", b.hostfwd))
                r = wait_response(sock, i, REPLY_TIMEOUT_S)
                if r is not None and i.consume_response(r):
                    return i
            if time.monotonic() > deadline:
                raise Fail(f"{what}: client {client} did not handshake within {RP_EXCHANGE_S:.0f} s")
            time.sleep(PSK_RETRY_S)
    finally:
        close_all(rp, sock)


def initiation_unanswered(b: PolicyBoot, deploy: str, client: int, what: str):
    """Client `client`'s WireGuard initiation (no PSK) draws no response."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("127.0.0.1", 0))
        i = wg_mod.Initiator(b64(conf_value(peer_conf(deploy, client), "PrivateKey")), gateway_public(deploy),
                             bytes(32), sender=secrets.randbits(32))
        sock.sendto(i.initiation(), ("127.0.0.1", b.hostfwd))
        if wait_response(sock, i, REPLY_TIMEOUT_S) is not None:
            raise Fail(f"{what}: client {client}'s initiation got a handshake response")
    finally:
        sock.close()


def lan_frames(b: PolicyBoot) -> list:
    """The LAN host asks for the gateway's inside address (ARP) and sends a
    datagram towards client 0's tunnel address; every frame the gateway's
    inside NIC sends within LAN_QUIET_S, counted."""
    sock = b.inside.sock
    sock.settimeout(0)
    with contextlib.suppress(BlockingIOError):
        while True:
            sock.recv(2048)
    b.inside.send(arp(1, HOST_MAC, HOST_IP, b"\0" * 6, INSIDE_IP))
    b.inside.send(eth(INSIDE_MAC, HOST_MAC, 0x0800, udp_packet(HOST_IP, CLIENT0_IP, 7, 40000, b"lan")))
    frames = []
    deadline = time.monotonic() + LAN_QUIET_S
    while (left := deadline - time.monotonic()) > 0:
        sock.settimeout(left)
        try:
            frames.append(sock.recv(2048))
        except socket.timeout:
            break
    return frames


def policy_cases(good: Package, fi_policy: Package, deploy: str, tmp: str, passed: list) -> list:
    """M8 plan C13, one named case per row, each from the provisioned v0
    state advanced to its start version (tpm_start_at), every boot followed
    by the counter check; and C3's wrong-Name fixture [T14, T42]. The slots
    are tools/policy's bundles (build(): PolicyFixtures.c13_bundles)."""
    c13 = os.path.join(tmp, "policy/c13")
    names = policy_names(deploy)
    state = os.path.join(tmp, "tpm-a")
    empty = bytes(measure.BUNDLE_MAX)

    def bundle(name: str) -> bytes:
        return open(os.path.join(c13, f"{name}.bin"), "rb").read()

    def case(name: str, start: int, run):
        def go():
            with PolicyCase(tmp, name, state, names, start) as c:
                run(c, f"{name} (start {start})")
        return f"policy {name}", go

    def boot_once(c: PolicyCase, what: str, a: bytes, b: bytes, want: str, rejected: set, counter: int,
                  pkg: Package = good, then=None, relay: bool = False, swallow_pcr9: bool = False):
        """One boot: the verdict, the barrier (serving if accepted, halted
        otherwise), `then(boot)`, and the counter check."""
        pb = PolicyBoot(c, pkg, a, b, relay, swallow_pcr9)
        try:
            policy_outcome(pb.con, what, want, rejected, (a, b))
            (barrier_serves if want.startswith("accepted") else barrier_halts)(pb.con, what)
            if then is not None:
                then(pb)
            pb.finish(counter, what)
        except BaseException:
            pb.close()
            raise

    def advance_revoke(c, what):
        # M8 plan C12: each accepted handshake is a PeerHandshake line naming
        # the peer's id in the bundle in force and the session's index.
        def both(pb):
            for client in (CLIENT_P, CLIENT_R):
                mark = pb.con.mark()
                i = peer_handshakes(pb, deploy, client, f"{what}, v0")
                peer_handshake(pb.con, peer_id(deploy, client), mark, i.receiver)
        boot_once(c, f"{what}, v0", bundle("v0"), empty, "accepted version=0 slot=A", set(), 0, then=both)
        passed.append("policy advance-revoke: v0 from slot A, P and R handshake")

        def revoked(pb):
            mark = pb.con.mark()
            initiation_unanswered(pb, deploy, CLIENT_P, f"{what}, v1: revoked P")
            pb.con.wait_for(r"audit: src=hs HandshakeUnknownPeer total=1 ", since=mark)
            if pb.con.count(r"audit: src=hs PeerHandshake ", since=mark):
                raise Fail(f"{what}, v1: the revoked P's initiation drew a PeerHandshake line")
            mark = pb.con.mark()
            i = peer_handshakes(pb, deploy, CLIENT_R, f"{what}, v1")
            # R is v1's only peer: id 0.
            peer_handshake(pb.con, 0, mark, i.receiver)
        boot_once(c, f"{what}, v1", bundle("v0"), bundle("v1"), "accepted version=1 slot=B", set(), 1, then=revoked)
        passed.append("policy advance-revoke: v1 advances from slot B, P refused, R handshakes")

    def restore_old(c, what):
        boot_once(c, what, bundle("v1"), bundle("v0"), "accepted version=1 slot=A", {("B", "RolledBack")}, 1,
                  then=lambda pb: peer_handshakes(pb, deploy, CLIENT_R, what))
        passed.append("policy restore-old: v1 kept, the restored v0 rejected, R handshakes")

    def rolled_back(c, what):
        def denied(pb):
            initiation_unanswered(pb, deploy, CLIENT_R, what)
            frames = lan_frames(pb)
            if frames:
                raise Fail(f"{what}: the gateway's inside NIC sent {len(frames)} frames to the LAN host's probe")
            # F-F5: a verified slot's rejection names its version (v0 in A,
            # v1 in B, both behind the counter).
            for slot, version in (("A", 0), ("B", 1)):
                if not pb.con.count(rf"policy: rejected slot={slot} reason=RolledBack version={version} lost=\d+"):
                    raise Fail(f"{what}: no rejected line for slot {slot} naming version={version}")
            # The halts count as the barrier PDs' last word, so the boot
            # still signs the checkpoint that verifies its `policy:` lines.
            try:
                pb.con.wait_for(AUDIT_SIGNED, timeout=BOOT_TIMEOUT_S)
            except Fail:
                raise Fail(f"{what}: no signed checkpoint on a boot whose barrier PDs halted") from None
        boot_once(c, what, bundle("v0"), bundle("v1"), "unavailable reason=RolledBack current=2",
                  {("A", "RolledBack"), ("B", "RolledBack")}, 2, then=denied)
        passed.append("policy rolled-back: both slots behind the counter, every barrier PD halts")
        # The allow twin: the same slots one version lower.
        with PolicyCase(tmp, "rolled-back-twin", state, names, 1) as twin:
            def served(pb):
                peer_handshakes(pb, deploy, CLIENT_R, f"{what}, twin")
                if not any(is_arp_reply(f) for f in lan_frames(pb)):
                    raise Fail(f"{what}, twin: the LAN host's ARP request got no reply")
            boot_once(twin, f"{what}, twin at start 1", bundle("v0"), bundle("v1"), "accepted version=1 slot=B",
                      {("A", "RolledBack")}, 1, then=served)
        passed.append("policy rolled-back twin: the same slots at start 1 accept v1, R handshakes")

    def skipped(c, what):
        boot_once(c, what, bundle("v1"), bundle("v3"), "accepted version=1 slot=A", {("B", "Skipped")}, 1,
                  then=lambda pb: peer_handshakes(pb, deploy, CLIENT_R, what))
        boot_once(c, f"{what}, A empty", empty, bundle("v3"), "unavailable reason=Skipped current=1",
                  {("B", "Skipped")}, 1)
        passed.append("policy skipped: v3 rejected beside v1, unavailable alone")

    def equivocation(c, what):
        boot_once(c, what, bundle("v1"), bundle("v1pp"), "unavailable reason=Equivocation current=1", set(), 1)
        passed.append("policy equivocation: two bodies for version 1 refused")

    def prev_mismatch(c, what):
        boot_once(c, what, bundle("v1"), bundle("v2p"), "unavailable reason=PrevMismatch current=1", set(), 1)
        passed.append("policy prev-mismatch: a v2 not chained to slot A's v1 refused")

    def no_anchor(c, what):
        boot_once(c, what, empty, bundle("v2"), "unavailable reason=PrevMismatch current=1", set(), 1)
        boot_once(c, f"{what}, v1 written into A", bundle("v1"), bundle("v2"), "accepted version=2 slot=B", set(), 2,
                  then=lambda pb: peer_handshakes(pb, deploy, CLIENT_R, f"{what}, recovery"))
        passed.append("policy no-anchor: v2 without its anchor refused; with v1 in A it advances")

    def floor_lowering(c, what):
        boot_once(c, what, bundle("v1p"), bundle("v2p"), "accepted version=2 slot=B", {("A", "BelowFloor")}, 2)
        passed.append("policy floor-lowering: the anchor counts whatever its floor")

    def half_bad_case(c, what):
        ed_pub = bytes.fromhex(open(os.path.join(tmp, "policy/a/keys/ed25519.pub")).read().strip())
        for half, label in (("mldsa65", "bad ML-DSA"), ("ed25519", "bad Ed25519")):
            # Logged as it stands, so the signature alone refuses it: v2's own
            # proof no longer matches the flipped bytes, and Unlogged would
            # hide a skipped signature check (M10 deviation D-26).
            bad = half_bad(bundle("v2"), half, ed_pub)
            bad = proofed(bad, testlog("proof", "--message", bundle_message(bad).hex()).encode())
            boot_once(c, f"half-bad ({label})", bundle("v1"), bad,
                      "accepted version=1 slot=A", {("B", "BadSignature")}, 1)
            passed.append(f"policy half-bad: v2 with a {label} signature rejected")

    def below_floor(c, what):
        boot_once(c, what, bundle("v1p"), empty, "unavailable reason=BelowFloor current=1", {("A", "BelowFloor")}, 1)
        passed.append("policy below-floor: v1 above this release's floor refused")

    def crash_after_advance(c, what):
        marker = halt_reason("policy", "FAULT_INJECT_ADVANCED")
        pb = PolicyBoot(c, fi_policy, bundle("v1"), bundle("v2"))
        try:
            pb.con.wait_for(rf"audit: src=policy Halted reason={marker} lost=\d+\r*\n", timeout=BOOT_TIMEOUT_S)
            if pb.con.count(r"policy: (accepted|unavailable)"):
                raise Fail(f"{what}: the fault-inject image selected after its ADVANCE")
            pb.finish(2, f"{what}, killed after the ADVANCE")
        except BaseException:
            pb.close()
            raise
        passed.append("policy crash-after-advance: killed after a confirmed ADVANCE, the counter is at 2")
        boot_once(c, f"{what}, then the shipped image", bundle("v1"), bundle("v2"), "accepted version=2 slot=B",
                  {("A", "RolledBack")}, 2, then=lambda pb: peer_handshakes(pb, deploy, CLIENT_R, what))
        passed.append("policy crash-after-advance: the next boot uses v2 from slot B, R handshakes")

    # M10 plan C3: a signed, well-formed slot without an accepted proof is
    # Unlogged, judged as a bad signature; the proofed slot beside it wins.
    def entry(name: str) -> bytes:
        slot = bundle(name)
        end = bundle_walk(slot)[1] + 64 + 3309
        return slot[:end] + bytes(len(slot) - end)

    def proofed(slot: bytes, proof: bytes) -> bytes:
        end = bundle_walk(slot)[1] + 64 + 3309
        out = slot[:end] + len(proof).to_bytes(2, "big") + proof
        return out + bytes(len(slot) - len(out))

    def proof_of(slot: bytes) -> bytes:
        at = bundle_walk(slot)[1] + 64 + 3309
        return slot[at + 2:trailer_end(slot, at - 64 - 3309)]

    def unlogged(c, what):
        v1 = entry("v1")
        release_message = hashlib.sha256(b"kozane-release-v1\0" + v1[:bundle_walk(v1)[1] + 64 + 3309]).digest()
        variants = (
            ("no proof", v1),
            ("v2's proof", proofed(v1, proof_of(bundle("v2")))),
            ("one witness short of quorum", proofed(v1, testlog("proof", "--message", bundle_message(v1).hex(), "--cosigners", "0").encode())),
            ("a release message's proof", proofed(v1, testlog("proof", "--message", release_message.hex()).encode())),
        )
        for label, slot in variants:
            boot_once(c, f"{what}: {label}", slot, empty, "unavailable reason=BadSignature current=1", {("A", "Unlogged")}, 1)
            passed.append(f"policy unlogged: v1 with {label} refused as Unlogged")
        boot_once(c, f"{what}: beside v1", bundle("v1"), entry("v2"), "accepted version=1 slot=A", {("B", "Unlogged")}, 1,
                  then=lambda pb: peer_handshakes(pb, deploy, CLIENT_R, what))
        passed.append("policy unlogged: a proof-less v2 beside a proofed v1, v1 accepted, R handshakes")
        ed_pub = bytes.fromhex(open(os.path.join(tmp, "policy/a/keys/ed25519.pub")).read().strip())
        boot_once(c, f"{what}: tie", half_bad(bundle("v1"), "ed25519", ed_pub), v1, "unavailable reason=BadSignature current=1",
                  {("A", "BadSignature"), ("B", "Unlogged")}, 1)
        passed.append("policy unlogged: a bad signature and an unlogged slot tie as BadSignature")
        boot_once(c, f"{what}: migration", v1, entry("v2"), "unavailable reason=BadSignature current=1",
                  {("A", "Unlogged"), ("B", "Unlogged")}, 1)
        passed.append("policy unlogged: an M8 image's proof-less slots both refused")

    def measure_mismatch(c, what):
        def unsealed(pb):
            if pb.child.proxy.pcr9_swallowed != 1:
                raise Fail(f"{what}: the relay swallowed {pb.child.proxy.pcr9_swallowed} PCR 9 extends, want 1")
            pb.unsealed(what)
        boot_once(c, what, bundle("v1"), empty, "unavailable reason=MeasureMismatch current=1", set(), 1,
                  then=unsealed, swallow_pcr9=True)
        passed.append("policy measure-mismatch: slot B unmeasured, refused, secrets still unseal")

    def wrong_name():
        info = json.load(open(os.path.join(c13, "wrong-name.json")))
        if not 0 <= info["logical"] <= 3:
            raise Fail(f"wrong-name: the redefined counter is at {info['logical']}, no bundle has that version")
        wrong = (bytes.fromhex(info["nv_ctr_name"]), names[1])
        with PolicyCase(tmp, "wrong-name", os.path.join(tmp, "tpm-a-wrong-name"), wrong) as c:
            # With the Name check skipped the device would use this slot.
            boot_once(c, "wrong-name", bundle(f"v{info['logical']}"), empty,
                      "unavailable reason=StateRefused current=unknown", set(), info["logical"],
                      then=lambda pb: pb.unsealed("wrong-name"), relay=True)
        passed.append("policy wrong-name: a counter redefined without POLICY_DELETE is refused (StateRefused)")

    return [case("advance-revoke", 0, advance_revoke), case("restore-old", 1, restore_old),
            case("rolled-back", 2, rolled_back), case("skipped", 1, skipped), case("equivocation", 1, equivocation),
            case("prev-mismatch", 1, prev_mismatch), case("no-anchor", 1, no_anchor),
            case("floor-lowering", 1, floor_lowering), case("half-bad", 1, half_bad_case),
            case("below-floor", 1, below_floor), case("crash-after-advance", 1, crash_after_advance),
            case("measure-mismatch", 1, measure_mismatch), case("unlogged", 1, unlogged), ("policy wrong-name", wrong_name)]


# ---------------------------------------------------------------- cookie boots (M2.5 plan C6)

# Every timing and band the cookie cases judge is named here, once; the
# protocol constants come from the Rust sources.
INGRESS_CORE = "crates/ingress-core/src/lib.rs"
ROSENPASS_WIRE = "crates/rosenpass-wire/src/lib.rs"
WG_CORE = "crates/wg-core/src/lib.rs"
NS = 1e9
TIMER_TICK_S = 1.0             # pd-timer notifies once per second
KEEPALIVE_SLACK_S = 3.0        # keepalive window: [KEEPALIVE_TIMEOUT, + this]
KEEPALIVE_QUIET_S = 10.0       # no second keepalive within this after the first
KEEPALIVE_DENY_S = 13.0        # no keepalive this long after an inside reply
LOAD_CLEARED_SLACK_S = 0.5     # WgLoadCleared window: [UNDER_LOAD_AFTER, + 2 ticks + this]
BAND_LOW = 1.2                 # below-capacity floods: >= BAND_LOW x arrival refill
BAND_HIGH = 0.8                #   ... and <= BAND_HIGH x C
BAND_RATE = 1.4                # x arrival refill: inside that band whenever C >= C_MIN x refill
C_MIN = 2.0                    # x arrival refill (the CF precondition)
STEP2_RATE = 3.0               # Flood step 2, over capacity: x C
STEP2_BAND = (2.5, 3.5)        #   asserted band, x C
STEP2_WARMUP_S = 1.0           #   over capacity this long before the ping starts
PROBE_RATE = 1e6               # unpaced: the injector's own ceiling
PROBE_S = 2.0
PROBE_SETTLE_S = 0.3           # audit lines still printing after the drain
PROBE_STALL_S = 60.0           # a failed drain's second wait: slow, or stalled
DENY_SETTLE_S = 1.0            # a port-B WgMac2Accepted line must print before the count
PROBE_SATURATION = 1.5         # the probe must offer at least this x C
PRECONDITION_S = 4.0           # band flood measuring the below-capacity survival ratio
FAIL_P = 1e-3                  # chance failure allowed per retry budget
SURVIVAL_MARGIN = 0.5          # Flood step 2's survival estimate, C / rate, is scaled by this
COOKIE_WAIT_S = 1.0            # per try, for a cookie reply or a handshake response
PING_INTERVAL_S = 1.0          # Python-peer pings: one try per interval,
PING_WAIT_S = 3.0              #   each answered within this (queueing over capacity)
REKEY_ATTEMPT_S = 5.0 + 0.334  # wireguard-go: REKEY_TIMEOUT plus at most its jitter
HANDSHAKE_SLACK_S = 3.0
FLOOD_STALL_S = 0.5            # a flood that sent nothing for this long is not running
PAIRED_TRIES = 5               # below capacity (survival >= 0.87 measured): < 1e-4 to fail
SPOOF_SOURCES = 256            # > BUCKETS (64): the per-source table churns
WG_LISTEN_PORT = 51900         # wireguard-go's fixed ListenPort in boot b (sniffer filter)
PEER1_IP = bytes([10, 200, 0, 3])
TAP = "tapo0"                  # the netns is private to the run
SNIFF_RCVBUF = 8 << 20

ETH_P_ALL = 0x0003
ETH_P_ARP = 0x0806
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_QDISC_BYPASS = 20
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26


def rust_const(rel: str, name: str) -> int:
    """`pub const NAME: u64 = <integer expression>;` from a Rust source."""
    src = open(os.path.join(ROOT, rel)).read()
    m = re.search(rf"pub const {name}: u\d+ = ([^;]+);", src)
    if not m:
        raise Fail(f"{name} not found in {rel}")
    expr = m.group(1).replace("NS_PER_SEC", "1_000_000_000").replace("NS_PER_MS", "1_000_000")
    if not re.fullmatch(r"[0-9_ *+/]+", expr):
        raise Fail(f"{name} in {rel} is not a plain integer expression: {expr}")
    return int(eval(expr))  # digits and operators only, checked above


def arrival_refill() -> float:
    return NS / rust_const(INGRESS_CORE, "ARRIVAL_INTERVAL_NS")


def keepalive_window() -> tuple:
    timeout = rust_const(WG_CORE, "KEEPALIVE_TIMEOUT_NS") / NS
    return timeout, timeout + KEEPALIVE_SLACK_S


def load_cleared_window() -> tuple:
    """[UNDER_LOAD_AFTER, UNDER_LOAD_AFTER + 2 ticks + 0.5 s] after the last
    flood send: the allow side of the hysteresis. The lower end is coarse;
    the C3 boundary unit test pins the 1 s."""
    after = rust_const(INGRESS_CORE, "UNDER_LOAD_AFTER_NS") / NS
    return after, after + 2 * TIMER_TICK_S + LOAD_CLEARED_SLACK_S


def ip_str(b: bytes) -> str:
    return ".".join(map(str, b))


def tries_for(p: float) -> int:
    """Independent tries, each succeeding with probability p, so that all
    fail with probability below FAIL_P."""
    if p >= 1:
        return 1
    if p <= 0:
        raise Fail(f"survival ratio {p:.3f}: no retry budget can succeed")
    return max(1, math.ceil(math.log(FAIL_P) / math.log(1 - p)))


def close_all(*resources):
    """Closes what was opened, in order; None is skipped (teardown helper)."""
    for r in resources:
        if r is not None:
            r.close()


class Tap:
    """The outside NIC on a tap in the test netns: the kernel end plays the
    router (10.0.2.2/24 with outside_router_mac), so Python sockets and
    wireguard-go reach the gateway directly, and AF_PACKET injects spoofed
    frames."""

    def __init__(self):
        self.inject = None
        # The sniffer does not see injected frames: the last injection's
        # host monotonic time, for wait_rp_credit_full.
        self.last_send = 0.0
        sh("ip", "tuntap", "add", "dev", TAP, "mode", "tap")
        try:
            sh("ip", "link", "set", TAP, "address", PEER_MAC.hex(":"))
            sh("ip", "addr", "add", f"{ip_str(PEER_IP)}/24", "dev", TAP)
            sh("ip", "link", "set", TAP, "up")
            # The gateway's MAC is static, so the kernel sends it no ARP.
            sh("ip", "neigh", "replace", ip_str(GW_IP), "lladdr", GW_MAC.hex(":"), "dev", TAP, "nud", "permanent")
            self.inject = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
            # Straight to the tap's queue: a frame beyond it is dropped, as on
            # a wire, rather than held in a qdisc.
            self.inject.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
            self.inject.bind((TAP, 0))
        except BaseException:
            self.close()
            raise

    def netdev(self) -> str:
        return f"tap,ifname={TAP},script=no,downscript=no"

    def send(self, frame: bytes):
        self.inject.send(frame)
        self.last_send = time.monotonic()

    def close(self):
        if self.inject:
            self.inject.close()
        subprocess.run(["ip", "link", "del", TAP], capture_output=True)


def arp_round_trip(tap: Tap, timeout: float):
    """ARP requests on the tap, one per 0.5 s, until the gateway answers:
    the monotonic time of the reply, or None. The rings are FIFO, so the
    reply also proves every frame queued before its request was handled."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
    try:
        s.bind((TAP, ETH_P_ARP))
        s.settimeout(0.1)
        want = arp(2, GW_MAC, GW_IP, PEER_MAC, PEER_IP, dst=PEER_MAC)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                tap.send(arp(1, PEER_MAC, PEER_IP, b"\0" * 6, GW_IP))
            except OSError as e:
                # QEMU has not attached the tap yet, or its queue is full.
                if e.errno != errno.ENOBUFS:
                    raise
            until = time.monotonic() + 0.5
            while time.monotonic() < until:
                try:
                    f = s.recv(2048)
                except socket.timeout:
                    continue
                if f[:42] == want:
                    return time.monotonic()
        return None
    finally:
        s.close()


def wait_tap_ready(tap: Tap, con: Console):
    """ARP round trips on the tap until the gateway answers (boot done)."""
    if arp_round_trip(tap, BOOT_TIMEOUT_S) is None:
        raise Fail("QEMU exited during boot" if not con.alive else "no ARP reply on the tap after boot")


def udp_fields(frame: bytes):
    """(src ip, sport, dst ip, dport, payload) of an IPv4/UDP frame, or None."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    u = 14 + (frame[14] & 0xF) * 4
    sport, dport, ulen = struct.unpack("!HHH", frame[u:u + 6])
    return frame[26:30], sport, frame[30:34], dport, frame[u + 8:u + ulen]


def udp_filter(port: int, proto: int = 17) -> bytes:
    """Classic BPF: unfragmented IPv4/UDP (or `proto`: TCP) to or from
    `port`."""
    prog = [
        (0x28, 0, 0, 12),       # ldh [12]
        (0x15, 0, 9, 0x0800),   # IPv4, else drop
        (0x30, 0, 0, 23),       # ldb [23]
        (0x15, 0, 7, proto),    # UDP (TCP), else drop
        (0x28, 0, 0, 20),       # ldh [20]
        (0x45, 5, 0, 0x1FFF),   # a fragment: drop
        (0xB1, 0, 0, 14),       # x = IP header length
        (0x48, 0, 0, 14),       # ldh [x + 14]: source port
        (0x15, 3, 0, port),     # accept
        (0x48, 0, 0, 16),       # ldh [x + 16]: destination port
        (0x15, 1, 0, port),     # accept
        (0x06, 0, 0, 0),        # drop
        (0x06, 0, 0, 0x40000),  # accept
    ]
    return b"".join(struct.pack("HBBI", *i) for i in prog)


class Sniffer:
    """AF_PACKET on the tap keeping only UDP (or TCP, `proto` 6) to and from
    one port (classic BPF, enlarged SO_RCVBUF). A kernel-side drop
    (PACKET_STATISTICS) aborts the case, so a lost frame never reads as an
    attribution failure."""

    def __init__(self, port: int, proto: int = 17):
        self.frames = []  # (monotonic, frame, outgoing)
        self.lock = threading.Lock()
        self.drops = 0
        self.alive = True
        # Protocol 0 receives nothing until the bind, after the filter.
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SNIFF_RCVBUF)
            prog = udp_filter(port, proto)
            buf = ctypes.create_string_buffer(prog, len(prog))
            self.sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                                 struct.pack("HL", len(prog) // 8, ctypes.addressof(buf)))
            self.sock.bind((TAP, ETH_P_ALL))
            self.sock.settimeout(0.2)
        except BaseException:
            self.sock.close()
            raise
        start_without_stop_signals(threading.Thread(target=self._run, daemon=True))

    def _run(self):
        while self.alive:
            try:
                f, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            with self.lock:
                self.frames.append((time.monotonic(), f, addr[2] == PACKET_OUTGOING))

    def since(self, i: int) -> list:
        with self.lock:
            return self.frames[i:]

    def check_drops(self):
        _, drops = struct.unpack("II", self.sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
        self.drops += drops  # reading resets the kernel's counters
        if self.drops:
            raise Fail(f"sniffer dropped {self.drops} frames (PACKET_STATISTICS); attribution not judged")

    def close(self):
        self.alive = False
        self.sock.close()


class Flood:
    """Spoofed mac1-valid initiations (random body, zero mac2) from
    SPOOF_SOURCES addresses, sent on the tap at `rate` per second by a helper
    thread. `set_rate` takes effect at once and returns where the new step
    starts, so each step's achieved rate can be checked against its band."""

    def __init__(self, tap: Tap, gw_pub: bytes):
        msg = wg_mod.with_mac1(struct.pack("<I", 1) + secrets.token_bytes(112), gw_pub)
        self.frames = [ipv4_udp(bytes([172, 16, i // 200, 1 + i % 200]), GW_IP, 20000 + i, WG_PORT, msg)
                       for i in range(SPOOF_SOURCES)]
        self.tap = tap
        self.lock = threading.Lock()
        self.rate, self.base, self.t0 = 0.0, 0, time.monotonic()
        self.sent = 0
        self.last_send = 0.0
        self.error = None
        self.stopped = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        start_without_stop_signals(self.thread)

    def _run(self):
        try:
            while not self.stopped:
                with self.lock:
                    n = min(self.base + int((time.monotonic() - self.t0) * self.rate) - self.sent, 256)
                    for _ in range(n):
                        try:
                            self.tap.send(self.frames[self.sent % SPOOF_SOURCES])
                        except OSError as e:
                            # The tap's queue is full: offered and lost, as on a wire.
                            if e.errno != errno.ENOBUFS:
                                raise
                        self.sent += 1
                        self.last_send = time.monotonic()
                if n <= 0:
                    time.sleep(0.001)
        except OSError as e:
            self.error = e

    def set_rate(self, rate: float) -> tuple:
        """(frames sent, time) at the switch."""
        with self.lock:
            self.rate, self.base, self.t0 = rate, self.sent, time.monotonic()
            return self.sent, self.t0

    def snapshot(self) -> tuple:
        with self.lock:
            return self.sent, time.monotonic()

    def running(self) -> bool:
        return (self.thread.is_alive() and self.error is None
                and time.monotonic() - self.last_send < FLOOD_STALL_S)

    def close(self):
        self.stopped = True
        self.thread.join(timeout=5)


def check_band(what: str, start: tuple, end: tuple, lo: float, hi: float) -> float:
    """The harness's own send rate over [start, end] against a step's band."""
    rate = (end[0] - start[0]) / (end[1] - start[1])
    if not lo <= rate <= hi:
        raise Fail(f"{what}: flood rate {rate:.0f}/s outside its band [{lo:.0f}, {hi:.0f}]")
    return rate


def check_low_band_first(what: str, start: tuple, end: tuple, lo: float, cause: Fail):
    """On a behavioural failure: a harness that under-delivered the flood is
    reported first, chained to `cause`, since the failure then says nothing
    about the gateway [code review T4]."""
    rate = (end[0] - start[0]) / (end[1] - start[1])
    if rate < lo:
        raise Fail(f"{what}: flood rate {rate:.0f}/s below its band's lower end {lo:.0f}/s; "
                   f"the behavioural failure is not judged") from cause


def cookie_totals(con: Console) -> tuple:
    """(lower, upper) bounds on initiations ingress answered on the cookie
    path so far, from the coalesced WgCookieSent / WgCookieSuppressed lines
    (each line stands for 64)."""
    lo = hi = 0
    for event in ("WgCookieSent", "WgCookieSuppressed"):
        totals = [int(t) for t in con.count(rf"audit: src=ingress {event} total=(\d+) ")]
        if totals:
            lo += max(totals)
            hi += max(totals) + 63
    return lo, hi


def probe_capacity(con: Console, tap: Tap, flood: Flood, after_rate: float) -> tuple:
    """Per-run C [R5-T-S1]: ingress's processing rate on the cookie path,
    from a short over-capacity probe. C is what was answered from the
    probe's start until an ARP round trip proves the queues drained, over
    that time: a starved handler loop flushes audit only then. The flood
    then continues at `after_rate`, soon enough for load to hold. Returns
    (C, the probe's survival ratio)."""
    _, before = cookie_totals(con)
    start = flood.set_rate(PROBE_RATE)
    time.sleep(PROBE_S)
    end = flood.set_rate(0)
    drained = arp_round_trip(tap, LINE_TIMEOUT_S)
    if drained is None:
        # Still a failure; the second wait only tells a slow drain from a
        # stalled ingress, which would be a denial of service.
        late = arp_round_trip(tap, PROBE_STALL_S)
        after = f"no reply in a further {PROBE_STALL_S:.0f} s either" if late is None else \
            f"a reply came {late - end[1]:.1f} s after the probe"
        raise Fail(f"capacity probe: no ARP reply after the probe; the queues did not drain ({after})")
    time.sleep(PROBE_SETTLE_S)
    after, _ = cookie_totals(con)
    flood.set_rate(after_rate)
    done = after - before
    c = done / (drained - start[1])
    offered = (end[0] - start[0]) / (end[1] - start[1])
    refill = arrival_refill()
    print(f"\ncapacity probe: C = {c:.0f}/s (offered {offered:.0f}/s, survival {done / (end[0] - start[0]):.3f}, "
          f"drained {drained - end[1]:.1f} s after it, arrival refill {refill:.0f}/s)", flush=True)
    if offered < PROBE_SATURATION * c:
        raise Fail(f"capacity probe offered {offered:.0f}/s, not {PROBE_SATURATION} x C = {c:.0f}/s: C not measured")
    if c < C_MIN * refill:
        raise Fail(f"C = {c:.0f}/s is below {C_MIN} x the arrival refill ({refill:.0f}/s): flood bands are empty")
    return c, done / (end[0] - start[0])


class PyPeer:
    """wg.py's initiator on its own UDP port at the tap's address: sends
    what wireguard-go will not and opens what the gateway sends back."""

    def __init__(self, conf: str, gw_pub: bytes, psk: bytes, port: int = 0):
        self.gw_pub = gw_pub
        self.init = wg_mod.Initiator(b64(conf_value(conf, "PrivateKey")), gw_pub, psk, sender=secrets.randbits(32))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind((ip_str(PEER_IP), port))
        except BaseException:
            self.sock.close()
            raise
        self.sent = []  # initiations, to open late cookie replies
        self.lost = 0  # datagrams the tap's full queue refused (ENOBUFS)
        self.established = None

    def send(self, msg: bytes):
        if msg[0] == 1:
            self.sent.append(msg)
        try:
            self.sock.sendto(msg, (ip_str(GW_IP), WG_PORT))
        except OSError as e:
            # The tap's queue is full over capacity: a lost datagram, which
            # the caller's retry budget covers.
            if e.errno != errno.ENOBUFS:
                raise
            self.lost += 1

    def recv(self, until: float):
        """The next datagram before monotonic `until`, or None."""
        left = until - time.monotonic()
        if left <= 0:
            return None
        self.sock.settimeout(left)
        try:
            return self.sock.recv(2048)
        except socket.timeout:
            return None

    def wait_kind(self, kinds: tuple, timeout: float):
        until = time.monotonic() + timeout
        while (d := self.recv(until)) is not None:
            if d[:1] and d[0] in kinds:
                return d
        return None

    def open_cookie(self, reply: bytes):
        """The cookie in a reply to one of our initiations, or None."""
        if struct.unpack("<I", reply[4:8])[0] != self.init.sender:
            return None
        for msg in reversed(self.sent):
            try:
                return wg_mod.open_cookie_reply(self.gw_pub, reply, msg)
            except Exception:
                continue
        return None

    def close(self):
        self.sock.close()


def opens_for(gw_pub: bytes, reply: bytes, initiation: bytes) -> bool:
    """Whether `reply` is a cookie reply to exactly `initiation`."""
    try:
        wg_mod.open_cookie_reply(gw_pub, reply, initiation)
        return True
    except Exception:
        return False


def learn_cookie(peer: PyPeer, tries: int) -> bytes:
    """Under load an initiation without mac2 must draw a cookie reply that
    opens with the public cookie key."""
    for _ in range(tries):
        peer.send(peer.init.initiation())
        r = peer.wait_kind((2, 3), COOKIE_WAIT_S)
        if r is not None and r[0] == 2:
            raise Fail("cookie attribution failed: an initiation without mac2 under load got a handshake response")
        if r is not None:
            cookie = peer.open_cookie(r)
            if cookie is None:
                raise Fail("cookie attribution failed: the cookie reply does not open with the public cookie key")
            return cookie
    raise Fail(f"cookie attribution failed: no cookie reply to {tries} initiations under load")


def cookie_handshake(peer: PyPeer, tries: int) -> bool:
    """A handshake under load through the cookie path: an initiation draws a
    cookie, a fresh one with mac2 gets the response. A cookie reply instead
    of a response (secret rotated, or the cookie was lost) is learned again."""
    cookie = None
    for _ in range(tries):
        if cookie is None:
            peer.send(peer.init.initiation())
            r = peer.wait_kind((3,), COOKIE_WAIT_S)
            cookie = r and peer.open_cookie(r)
            if cookie is None:
                continue
        peer.send(wg_mod.with_mac2(peer.init.initiation(), cookie))
        r = peer.wait_kind((2, 3), COOKIE_WAIT_S)
        if r is not None and r[0] == 2:
            if not peer.init.consume_response(r):
                raise Fail("handshake response under load does not open")
            peer.established = time.monotonic()
            return True
        cookie = r and peer.open_cookie(r)
    return False


def udp_packet(src: bytes, dst: bytes, sport: int, dport: int, data: bytes) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return ip_hdr(src, dst, 17, len(udp)) + udp


def py_ping(peer: PyPeer, tries: int, ident: int, src: bytes = PEER1_IP) -> int:
    """ICMP echoes through the Python peer's session to the inside host, one
    per PING_INTERVAL_S, each an independent try: the sequence number of the
    first reply, or 0 once PING_WAIT_S passed after the last send."""
    seq, next_send, until = 0, time.monotonic(), None
    while True:
        if seq < tries and time.monotonic() >= next_send:
            seq += 1
            peer.send(peer.init.transport(icmp_echo(src, HOST_IP, 8, ident, seq, b"kozane")))
            next_send = time.monotonic() + PING_INTERVAL_S
            if seq == tries:
                until = time.monotonic() + PING_WAIT_S
        d = peer.recv(next_send if seq < tries else until)
        if d is None:
            if seq == tries and time.monotonic() >= until:
                return 0
            continue
        try:
            _, plain = peer.init.open_transport(d)
        except Exception:
            continue
        if len(plain) >= 28 and plain[9] == 1 and plain[20] == 0 and plain[24:26] == struct.pack("!H", ident):
            got = struct.unpack("!H", plain[26:28])[0]
            if 1 <= got <= seq:
                return got


def ping_budget(tries: int) -> float:
    return (tries - 1) * PING_INTERVAL_S + PING_WAIT_S


def keepalive_case(con: Console, peer: PyPeer):
    """Passive keepalive [C7]: allow, then deny."""
    for _ in range(3):
        peer.send(peer.init.initiation())
        r = peer.wait_kind((2,), REPLY_TIMEOUT_S)
        if r is not None:
            break
    else:
        raise Fail("keepalive: no handshake response")
    if not peer.init.consume_response(r):
        raise Fail("keepalive: handshake response does not open")
    lo, hi = keepalive_window()
    # Allow: data the inside never answers, then exactly one keepalive.
    sent = time.monotonic()
    peer.send(peer.init.transport(udp_packet(PEER1_IP, HOST_IP, 40001, 9, b"never answered")))
    got = []
    until = sent + hi + KEEPALIVE_QUIET_S
    while (d := peer.recv(until)) is not None:
        got.append((time.monotonic() - sent, d))
    if len(got) != 1 or not lo <= got[0][0] <= hi:
        raise Fail(f"keepalive: want exactly one message {lo:.0f}-{hi:.0f} s after the send, then none for "
                   f"{KEEPALIVE_QUIET_S:.0f} s; got at {[round(t, 2) for t, _ in got]} s")
    try:
        counter, plain = peer.init.open_transport(got[0][1])
    except Exception as e:
        raise Fail(f"keepalive: the message does not open with the session key: {e!r}")
    if plain or counter != 0:
        raise Fail(f"keepalive: counter {counter}, {len(plain)} plaintext bytes; want the first counter, empty")
    # Deny: an inside reply sealed first clears the debt.
    if not py_ping(peer, 3, ident=0x4b41):
        raise Fail("keepalive deny side: the inside reply did not arrive")
    until = time.monotonic() + KEEPALIVE_DENY_S
    while (d := peer.recv(until)) is not None:
        try:
            _, plain = peer.init.open_transport(d)
        except Exception:
            continue
        if not plain:
            raise Fail("keepalive deny side: a keepalive arrived after the inside reply was sealed")


def paired_case(con: Console, tap: Tap, peer_conf: str, gw_pub: bytes, psk: bytes):
    """Cookie path, paired [M10, R2-T-N7]: learn a cookie at port A, deny it
    at port B, allow it at port A, all under a below-capacity flood, then
    the hysteresis' allow side once the flood stops."""
    refill = arrival_refill()
    flood = a = b = None
    try:
        flood = Flood(tap, gw_pub)
        mark = con.mark()
        start = flood.set_rate(BAND_RATE * refill)
        try:
            try:
                m = con.wait_for(r"audit: src=ingress WgUnderLoad total=1 ", since=mark)
            except Fail:
                raise Fail("paired: WgUnderLoad total=1 did not appear under the band flood")
            loaded_at = mark + m.start()
            a, b = PyPeer(peer_conf, gw_pub, psk), PyPeer(peer_conf, gw_pub, psk)
            cookie = learn_cookie(a, PAIRED_TRIES)
            # Deny: a fresh initiation from port B with port A's cookie.
            for _ in range(PAIRED_TRIES):
                b.send(wg_mod.with_mac2(b.init.initiation(), cookie))
                r = b.wait_kind((2, 3), COOKIE_WAIT_S)
                if r is not None and r[0] == 2:
                    raise Fail("cookie deny: port B's initiation with port A's cookie got a handshake response")
                # Conclusive only for the reply to B's latest initiation: an
                # earlier try that got no reply may still be in flight
                # [code review R2-T5].
                if r is not None and opens_for(gw_pub, r, b.sent[-1]):
                    break
            else:
                raise Fail("cookie deny: no cookie reply at port B (positive signal missing)")
            # Allow: port A with its own cookie. Had the deny step been
            # accepted, total=1 would already be there; the settle lets a
            # line `audit` prints late appear before it is counted.
            time.sleep(DENY_SETTLE_S)
            if con.count(r"audit: src=ingress WgMac2Accepted total=\d+ "):
                raise Fail("WgMac2Accepted appeared before the allow step: port B's initiation was accepted")
            allow = con.mark()
            first_allow = None
            for _ in range(PAIRED_TRIES):
                first_allow = first_allow or time.monotonic()
                a.send(wg_mod.with_mac2(a.init.initiation(), cookie))
                r = a.wait_kind((2, 3), COOKIE_WAIT_S)
                if r is not None and r[0] == 2:
                    break
                cookie = (r and a.open_cookie(r)) or cookie
            else:
                raise Fail("cookie allow: no handshake response at port A")
            m = con.wait_for(r"audit: src=ingress WgMac2Accepted total=1 ", since=allow)
            # Read before port A's first allow send, the line is port B's,
            # printed late by `audit` [code review T5].
            if con.time_at(allow + m.end()) <= first_allow:
                raise Fail("WgMac2Accepted total=1 was read before port A's first allow send: "
                           "port B's initiation was accepted")
            if not a.init.consume_response(r):
                raise Fail("cookie allow: the handshake response does not open")
            if con.count(r"audit: src=ingress WgLoadCleared ", since=loaded_at):
                raise Fail("WgLoadCleared during the paired flood: load did not hold")
            if con.count(r"audit: src=ingress WgCookieSuppressed total=1 "):
                raise Fail("WgCookieSuppressed total=1 during the paired flood: the TX reserve bound below capacity")
        except Fail as e:
            check_low_band_first("paired flood", start, flood.snapshot(), BAND_LOW * refill, e)
            raise
        end = flood.set_rate(0)
        last = flood.last_send
        lo, hi = load_cleared_window()
        m = con.wait_for(r"audit: src=ingress WgLoadCleared total=1 ", since=loaded_at, timeout=hi + 1)
        after = con.time_at(loaded_at + m.end()) - last
        if not lo <= after <= hi:
            raise Fail(f"WgLoadCleared {after:.2f} s after the last flood send, outside [{lo}, {hi}] s")
        # The band's upper end needs this boot's C, measured only now so its
        # own load cannot hide an edge in the window above.
        c, _ = probe_capacity(con, tap, flood, after_rate=0)
        check_band("paired flood", start, end, BAND_LOW * refill, BAND_HIGH * c)
    finally:
        close_all(a, b, flood)


def py_installed(conf: str, gw_pub: bytes, rp: Rosenpass, deadline: float, trace: list = None) -> PyPeer:
    """A Python peer whose handshake with `rp`'s current key_out was
    accepted: proof that pq's export reached hs (only a boot's first export
    is printed). Unloaded only: no cookie path. `trace` collects each try
    (monotonic time, what happened) for a failure's diagnostics."""
    note = trace.append if trace is not None else (lambda _: None)
    while True:
        psk = rp.osk()
        if psk is None:
            note((time.monotonic(), "no key_out"))
        else:
            peer = PyPeer(conf, gw_pub, psk)
            peer.send(peer.init.initiation())
            note((time.monotonic(), f"initiation, key_out {psk[:4].hex()}"
                                    + (", refused by the tap (ENOBUFS)" if peer.lost else "")))
            r = peer.wait_kind((2,), PSK_RETRY_S)
            if r is not None and peer.init.consume_response(r):
                return peer
            note((time.monotonic(), "no response" if r is None else "response does not open"))
            peer.close()
        if time.monotonic() > deadline:
            raise Fail(f"peer {rp.peer}: no handshake with its key_out was accepted within {RP_EXCHANGE_S:.0f} s")
        time.sleep(PSK_RETRY_S)


def rust_usize(rel: str, name: str) -> int:
    """`pub const NAME: usize = <literal>;`, or `= OTHER;` naming another
    such constant of the same file, or `= limits::OTHER;` (the bounds the
    M8 bundle shares, crates/limits)."""
    m = re.search(rf"pub const {name}: (?:usize|u\d+) = (0x[0-9a-fA-F_]+|[0-9_]+|(?:limits::)?[A-Z][A-Z0-9_]*);",
                  open(os.path.join(ROOT, rel)).read())
    if not m:
        raise Fail(f"{name} not found in {rel}")
    if m.group(1).startswith("limits::"):
        return rust_usize("crates/limits/src/lib.rs", m.group(1).removeprefix("limits::"))
    if m.group(1)[0].isalpha():
        return rust_usize(rel, m.group(1))
    return int(m.group(1), 0)


def sniffed_init_hello(sniffer: Sniffer) -> bytes:
    """The first InitHello a client sent to the Rosenpass port."""
    size = rust_usize(INGRESS_CORE, "RP_INIT_HELLO_LEN")
    kind = rust_usize(ROSENPASS_WIRE, "MSG_INIT_HELLO")
    for _, f, outgoing in sniffer.since(0):
        u = udp_fields(f)
        if u is not None and outgoing and u[3] == RP_PORT and len(u[4]) == size and u[4][0] == kind:
            return u[4]
    raise Fail("no InitHello from the client was sniffed")


def wait_rp_load_clear(con: Console, timeout: float = 0.0):
    """Until the Rosenpass cookie gate is off: as many RpLoadCleared as
    RpUnderLoad lines (both never coalesced, so their totals count every
    edge). Bounded by the hold plus a margin."""
    hold = rust_usize(INGRESS_CORE, "RP_UNDER_LOAD_AFTER_NS") / 1e9
    deadline = time.monotonic() + (timeout or hold + LINE_TIMEOUT_S)
    while True:
        entered = [int(n) for n in con.count(r"audit: src=ingress RpUnderLoad total=(\d+) ")]
        cleared = [int(n) for n in con.count(r"audit: src=ingress RpLoadCleared total=(\d+) ")]
        if max(entered, default=0) == max(cleared, default=0):
            return
        if time.monotonic() > deadline:
            raise Fail("the Rosenpass cookie gate did not clear within its hold")
        time.sleep(0.2)


def wait_rp_loaded(con: Console, what: str):
    """Until the Rosenpass cookie gate is on: more RpUnderLoad than
    RpLoadCleared lines (both never coalesced). Load may have engaged
    before the caller's mark, so this reads state, not a new line."""
    deadline = time.monotonic() + LINE_TIMEOUT_S
    while True:
        entered = [int(n) for n in con.count(r"audit: src=ingress RpUnderLoad total=(\d+) ")]
        cleared = [int(n) for n in con.count(r"audit: src=ingress RpLoadCleared total=(\d+) ")]
        if max(entered, default=0) > max(cleared, default=0):
            return
        if time.monotonic() > deadline:
            raise Fail(f"{what}: the Rosenpass cookie gate did not engage under the spoof")
        time.sleep(0.2)


def wait_rp_gate_off(con: Console):
    """Off load and past the legacy probe window (M3b deviation, trigger
    4), so an uncookied InitHello is neither cookied nor re-arms load and
    only the off-load meters decide it. The window ends at most
    RP_LEGACY_PROBE_NS after the clearance line, so after a load this waits
    that long from the clearance, plus a second."""
    wait_rp_load_clear(con)
    if con.count(r"audit: src=ingress RpLoadCleared total=\d+ "):
        time.sleep(rust_usize(INGRESS_CORE, "RP_LEGACY_PROBE_NS") / 1e9 + 1)


def rp_deny_cases(con: Console, hello: bytes, passed: list):
    """ingress's Rosenpass gates, paired [C4]: a genuine InitHello (sniffed
    from a client) with one mac byte flipped is refused as RpBadMac and
    draws no RespHello, while the genuine bytes are answered. A replay right
    after, while the global meter still holds tokens, draws no RespHello:
    only the per-source meter can refuse it. The client after this
    completes once refilled."""
    resp_hello = rust_usize(ROSENPASS_WIRE, "MSG_RESP_HELLO")
    mac_at = len(hello) - rust_usize(ROSENPASS_WIRE, "COOKIE_LEN") - rust_usize(ROSENPASS_WIRE, "MAC_LEN")
    src_interval = rust_usize(INGRESS_CORE, "RP_HELLO_SRC_INTERVAL_NS") / 1e9
    global_interval = rust_usize(INGRESS_CORE, "RP_HELLO_GLOBAL_INTERVAL_NS") / 1e9
    reserve = rust_usize(INGRESS_CORE, "RP_HELLO_PROVEN_RESERVE")
    cost = rust_usize(PQKEY_CORE, "PQ_HANDSHAKE_COST_NS") / 1e9
    # The genuine bytes travel off load as an unproven source (M3b): the
    # global meter must hold more than the proven reserve for them, plus one
    # token for the replay so only the per-source meter can refuse it. From
    # empty that is (reserve + 2) refill intervals.
    refill_wait = max(src_interval + 1, (reserve + 2) * global_interval)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def resp_hellos(window: float, first: bool = False) -> int:
        """RespHellos received within `window`; with `first`, returns at the
        first one, so the caller's next send stays inside the meter's
        interval."""
        n, until = 0, time.monotonic() + window
        while (left := until - time.monotonic()) > 0:
            s.settimeout(left)
            try:
                n += s.recv(2048)[:1] == bytes([resp_hello])
            except socket.timeout:
                break
            if first and n:
                break
        return n

    try:
        s.bind((ip_str(PEER_IP), 0))
        bad = bytearray(hello)
        bad[mac_at] ^= 1
        mark = con.mark()
        s.sendto(bytes(bad), (ip_str(GW_IP), RP_PORT))
        con.wait_for(r"audit: src=ingress RpBadMac total=1 ", since=mark)
        # The client's own InitHellos came from this source: wait out its
        # meter and refill the global one (watching for any answer to the
        # flipped bytes), so only the mac decides the genuine bytes' fate.
        if resp_hellos(refill_wait):
            raise Fail("rosenpass mac pair: the flipped-mac InitHello got a RespHello")
        # And off load, past the probe window: the client exchanges before
        # may have engaged the cookie gate, under which these cookie-less
        # bytes would only draw a CookieReply, and inside the window the
        # genuine bytes would re-arm it before their replay arrives.
        wait_rp_gate_off(con)
        # The genuine bytes and, milliseconds later, their replay: both land
        # inside the source interval the first one opens, by construction
        # (a replay at exactly that interval would be admitted again).
        s.sendto(hello, (ip_str(GW_IP), RP_PORT))
        s.sendto(hello, (ip_str(GW_IP), RP_PORT))
        if not resp_hellos(RP_EXCHANGE_S, first=True):
            raise Fail("rosenpass mac pair: the genuine InitHello got no RespHello")
        passed.append("rosenpass mac deny")
        print("\nPASS [rosenpass mac: one flipped byte refused at ingress, the genuine bytes answered]")
        # A forwarded replay would be answered one decapsulation later.
        if resp_hellos(2 * cost):
            raise Fail("rosenpass bucket: a replay within the source's interval was answered")
        passed.append("rosenpass bucket deny")
        print("\nPASS [rosenpass bucket: a replay inside the source interval drew no RespHello]")
    finally:
        s.close()


# ---------------------------------------------------------------- the Rosenpass cookie gate (M3b plan C6)

RP_HELLO, RP_RESP_HELLO, RP_CONF, RP_EMPTY, RP_COOKIE_REPLY = 0x81, 0x82, 0x83, 0x84, 0x86
# The MCE-COST spread between the maximum and the median handshake
# (16.1 - 8.5 = 7.6 s) plus pq's and hs's 1 Hz ticks, rounded up [T15].
RP_SLACK_S = 10.0
RP_BACKOFF_CAP_S = 10.0        # upstream's retransmission cap (constants.rs)
RP_MCE_MAX_S = 16.1            # MCE-COST maximum InitHello cost at pq's budget
# Fixed client ports, so each client is one endpoint to the gateway.
RP_CLIENT_PORTS = (42001, 42002, 42003)
RP_SPOOF_PORT = 42999          # the per-IP spoofer's port at the victim's address
RP_SPOOF_RATE = 1.0            # per second: keeps the victim's per-IP token at zero [T3]
# rp latency's spoof rate: it holds load (the global InitHello meter refills
# one per 10 s) and stays under ingress's budgeted rate under TCG (about
# 70 InitHellos/s on z1mn). At 200/s the NIC dropped ~60 % of all frames,
# the peer's initiations with them, so the case judged RX overflow luck
# (post-M6 deviation log).
RP_LATENCY_SPOOF_RATE = 20.0


def rp_frames(sniffer: Sniffer, i0: int, *, outgoing=None, sport=None, dport=None, kind=None, src=None, dst=None):
    """Sniffed Rosenpass datagrams since `i0`: (time, payload, src ip, sport,
    dst ip, dport). `outgoing` is the tap's view: True for frames sent to
    the gateway."""
    out = []
    for when, f, og in sniffer.since(i0):
        u = udp_fields(f)
        if u is None:
            continue
        sip, sp, dip, dp, p = u
        if ((outgoing is not None and og != outgoing) or (sport is not None and sp != sport)
                or (dport is not None and dp != dport) or (kind is not None and (not p or p[0] != kind))
                or (src is not None and sip != src) or (dst is not None and dip != dst)):
            continue
        out.append((when, p, sip, sp, dip, dp))
    return out


def rp_attribute_cookie(sniffer: Sniffer, i0: int, port: int, spkm: bytes, what: str):
    """The cookie path end to end for the client at `port` [T8]: a
    CookieReply to its port opens with the public cookie key and the mac of
    one of its InitHellos; a later InitHello from it carries the cookie
    field for that value; a RespHello to its port follows that InitHello.
    (RpCookieAccepted is coalesced, so within a boot only its first line is
    printed; the RespHello is the per-client proof.)"""
    hellos = rp_frames(sniffer, i0, outgoing=True, sport=port, dport=RP_PORT, kind=RP_HELLO)
    replies = rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT, dport=port, kind=RP_COOKIE_REPLY)
    if not replies:
        raise Fail(f"{what}: no CookieReply reached the client's port")
    for rt, reply, *_ in replies:
        for _, hello, *_ in hellos:
            try:
                value = rp_cookie.open_cookie_reply(spkm, reply, hello)
            except Exception:
                continue
            for ht, h2, *_ in hellos:
                if ht > rt and rp_cookie.cookie_ok(h2, value):
                    # The RespHello names the initiator's sidi (sidr ||
                    # sidi after the header), so it answers this InitHello
                    # and not another initiation from the same port.
                    answered = rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT, dport=port, kind=RP_RESP_HELLO)
                    if any(at > ht and r[8:12] == h2[4:8] for at, r, *_ in answered):
                        return
                    raise Fail(f"{what}: the cookied InitHello got no RespHello naming its sidi")
            raise Fail(f"{what}: the client never resent with the cookie it was given")
    raise Fail(f"{what}: no CookieReply to the client opens for one of its InitHellos")


class Spoof:
    """Spoofed frames at `rate` per second, cycling through `frames`, on
    the tap by a helper thread (the shape of `Flood`). A case that relies
    on the attack calls `verify` at its judgment point: an attack that
    stopped or fell short fails the case instead of passing it vacuously."""

    # Delivered frames below this share of the scheduled ones fail
    # `verify`.
    MIN_DELIVERED = 0.9

    def __init__(self, tap: Tap, frames: list, rate: float):
        self.frames = frames
        self.tap, self.rate = tap, rate
        # `due` counts scheduled sends, `sent` only those the tap took.
        self.due, self.sent, self.dropped = 0, 0, 0
        self.t0 = time.monotonic()
        self.stopped = False
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        start_without_stop_signals(self.thread)

    def _run(self):
        try:
            while not self.stopped:
                due = int((time.monotonic() - self.t0) * self.rate) - self.due
                for _ in range(min(due, 256)):
                    try:
                        self.tap.send(self.frames[self.due % len(self.frames)])
                        self.sent += 1
                    except OSError as e:
                        if e.errno != errno.ENOBUFS:
                            raise
                        self.dropped += 1
                    self.due += 1
                time.sleep(0.005)
        except BaseException as e:
            self.error = e

    def wait_delivered(self, n: int, what: str):
        """Blocks until `n` datagrams went out (or the spoofer failed), so a
        slow-rate attack is under way before what it is meant to overlap
        starts. Bounded by the time `n` sends take at the rate."""
        deadline = time.monotonic() + n / self.rate + LINE_TIMEOUT_S
        while self.sent < n:
            if self.error is not None or not self.thread.is_alive() or time.monotonic() > deadline:
                raise Fail(f"{what}: the spoofer delivered {self.sent} of the first {n} datagrams")
            time.sleep(0.05)

    def verify(self, what: str):
        """The attack is still running and delivered at its rate so far."""
        if self.error is not None:
            raise Fail(f"{what}: the spoofer failed: {self.error!r}")
        if not self.thread.is_alive():
            raise Fail(f"{what}: the spoofer stopped before the judgment")
        scheduled = int((time.monotonic() - self.t0) * self.rate)
        if scheduled == 0 or self.sent < self.MIN_DELIVERED * scheduled:
            raise Fail(f"{what}: the spoofer delivered {self.sent} of {scheduled} datagrams "
                       f"({self.dropped} dropped)")

    def close(self):
        # Teardown also calls this: it never raises (verify reports).
        self.stopped = True
        self.thread.join(timeout=5)


class RpSpoof(Spoof):
    """Datagrams to the Rosenpass port from (ip, port) sources, cycling
    payloads and sources."""

    def __init__(self, tap: Tap, payloads: list, sources: list, rate: float):
        super().__init__(tap, [ipv4_udp(ip, GW_IP, port, RP_PORT, payloads[i % len(payloads)])
                               for i, (ip, port) in enumerate(sources)], rate)


def spoof_ips(n: int) -> list:
    return [(bytes([172, 17, i // 250, 1 + i % 250]), 30000 + i) for i in range(n)]


def spoof_answers_bounded(con: Console, sniffer: Sniffer, i0: int, mark, spoofed, what: str, pending: int = 0):
    """Under load a spoofed InitHello reaches `pq` only as the one legacy
    probe after each clearance (M3b deviation, "trigger 4"), so the
    RespHellos to spoofed sources (`spoofed(ip, port)`), each one InitHello
    `pq` processed for a spoofer, are at most the RpLoadCleared lines since
    `mark` (never coalesced) plus `pending`, the spoofs already forwarded
    when load engaged. Returns the CookieReplies to spoofed sources."""
    answers = [f for f in rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT) if spoofed(f[4], f[5])]
    resp = sum(1 for f in answers if f[1][0] == RP_RESP_HELLO)
    cleared = len(con.count(r"audit: src=ingress RpLoadCleared total=\d+ ", since=mark))
    if resp > cleared + pending:
        raise Fail(f"{what}: {resp} RespHellos to spoofed sources under load, {cleared} clearances")
    return sum(1 for f in answers if f[1][0] == RP_COOKIE_REPLY)


def no_sync_death(con: Console, what: str):
    """I9 at the integration level [T14]: the pq completion protocol never
    broke for an honest pq."""
    for line in ("RpPqSyncDead", "RpPqRecordStuck"):
        if con.count(rf"audit: src=(?:ingress|pq) {line} "):
            raise Fail(f"{what}: {line} logged with an honest pq")


def rp_exchange(rp: Rosenpass, budget: float, what: str) -> bytes:
    try:
        return rp.wait_key(time.monotonic() + budget)
    except Fail as e:
        raise Fail(f"{what}: {e}") from e


RP_KINDS = {RP_HELLO: "InitHello", RP_RESP_HELLO: "RespHello", RP_CONF: "InitConf",
            RP_EMPTY: "EmptyData", RP_COOKIE_REPLY: "CookieReply"}


def rp_kind(p: bytes) -> str:
    return RP_KINDS.get(p[0], f"0x{p[0]:02x}") if p else "empty"


def rp_spoof_diag(con: Console, sniffer: Sniffer, diag: dict):
    """P2 [T7]: what the failed spoof case saw, as one block of "DIAG "
    lines. Times are host monotonic seconds after the case start (t0) and
    after i0 was taken (ti0); a console time is when the host read the
    line, which lags the guest under load (VE13)."""
    try:
        t0, s0, mark = diag["t0"], diag["s0"], diag["mark"]
        i0, ti0 = diag.get("i0", (None, None))

        def at(t):
            return f"t0+{t - t0:8.3f}" + (f" ti0{t - ti0:+8.3f}" if ti0 is not None else "")

        out = [f"case start: sniffer index s0={s0}, console mark={mark}"]
        if "seen" in diag:
            off, t = diag["seen"]
            out.append(f"RpUnderLoad matched: console offset {off}, line read {at(con.time_at(off))}, "
                       f"wait_for returned {at(t)}")
        else:
            out.append("RpUnderLoad matched: never")
        if "engaged" in diag:
            off, t = diag["engaged"]
            out.append(f"engaged: console offset {off}, taken {at(t)}")
        if i0 is not None:
            out.append(f"i0: sniffer index {i0}, taken {at(ti0)}")
        if "pending" in diag:
            out.append(f"pending (RP_HELLO_IN_FLIGHT): {diag['pending']}")

        spoofs, answers, victim = [], [], []
        for n, (when, f, og) in enumerate(sniffer.since(s0), s0):
            u = udp_fields(f)
            if u is None:
                continue
            sip, sp, dip, dp, p = u
            row = f"#{n} {'' if i0 is None else 'pre-i0 ' if n < i0 else 'post-i0'} {at(when)} {rp_kind(p)}"
            if og and (sip, sp, dp) == (PEER_IP, RP_SPOOF_PORT, RP_PORT):
                spoofs.append(row)
            elif not og and (dip, dp, sp) == (PEER_IP, RP_SPOOF_PORT, RP_PORT):
                answers.append(row)
            elif RP_CLIENT_PORTS[0] in (sp, dp):
                victim.append(f"{row} {'victim->gw' if og else 'gw->victim'}")
        for title, rows in (("spoofed frames from the spoof endpoint", spoofs),
                            ("gateway frames to the spoof endpoint", answers),
                            (f"victim exchange frames (port {RP_CLIENT_PORTS[0]})", victim)):
            out.append(f"sniffer: {title}: {len(rows)}")
            out.extend(f"  {r}" for r in rows)

        with con.lock:
            text = con.text[mark:]
        edges = list(re.finditer(r"audit: src=\w+ (RpUnderLoad|RpLoadCleared) total=(\d+) ", text))
        out.append(f"console: RpUnderLoad / RpLoadCleared lines since mark: {len(edges)}")
        for e in edges:
            off = mark + e.end()
            side = "" if "engaged" not in diag else "pre-engaged " if off <= diag["engaged"][0] else "post-engaged"
            out.append(f"  {e.group(1)} total={e.group(2)} offset {off} {side} read {at(con.time_at(off))}")
        latest = {}
        for e in re.finditer(r"audit: src=\w+ (RpCookieReplySent|\w*Suppressed) total=(\d+) ", text):
            latest[e.group(1)] = (e.group(2), mark + e.end())
        if "RpCookieReplySent" not in latest:
            out.append("console: RpCookieReplySent: no line since mark")
        for name, (total, off) in latest.items():
            out.append(f"console: latest {name} total={total} offset {off} read {at(con.time_at(off))}")
        print("\nDIAG rp spoof BEGIN\n" + "".join(f"DIAG {line}\n" for line in out) + "DIAG rp spoof END", flush=True)
    except Exception as e:
        # Diagnosis only: the case's own Fail is what must propagate.
        print(f"\nDIAG rp spoof: diagnostics failed: {e!r}", flush=True)


def rp_spoof_case(con, tap, sniffer, deploy, spkm, endpoint, hello, rps):
    """S-3 [T3, T10]: one victim's address spoofed once per second with a
    replay of its own InitHello. The per-IP token stays at zero, so the
    victim's next exchange needs the cookie path. The spoof goes on after
    the victim completes, and a CookieReply to the spoofed endpoint must be
    sniffed before the console shows this load's clearance (post-M6 plan
    P2: a victim faster than the spoof period left the old window, which
    ended at its completion, holding no spoof). Deny side: selftest
    rp-cookie-gate, the gate never holding."""
    wait_rp_load_clear(con)
    mark = con.mark()
    diag = {"t0": time.monotonic(), "s0": len(sniffer.since(0)), "mark": mark}
    spoof = RpSpoof(tap, [hello], [(PEER_IP, RP_SPOOF_PORT)], RP_SPOOF_RATE)
    rps.append(spoof)
    spoofed = lambda ip, port: (ip, port) == (PEER_IP, RP_SPOOF_PORT)  # noqa: E731
    try:
        m = con.wait_for(r"audit: src=ingress RpUnderLoad total=(\d+) ", since=mark, timeout=10 * RP_SPOOF_RATE + LINE_TIMEOUT_S)
        diag["seen"] = (mark + m.end(), time.monotonic())
        engaged = con.mark()
        diag["engaged"] = (engaged, time.monotonic())
        i0 = len(sniffer.since(0))
        diag["i0"] = (i0, time.monotonic())
        victim = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
        rps.append(victim)
        try:
            victim.wait_key(time.monotonic() + RP_EXCHANGE_S + RP_BACKOFF_CAP_S)
        except Fail as e:
            raise Fail("rp spoof: the victim's exchange did not complete under the spoof") from e
        spoof.verify("rp spoof")
        rp_attribute_cookie(sniffer, i0, RP_CLIENT_PORTS[0], spkm, "rp spoof")
        victim.stop()
        # Within load's hold: the spoof is no trigger under load (I1), so
        # this load clears RP_UNDER_LOAD_AFTER_NS after its last trigger at
        # the latest. Its clearance is the RpLoadCleared whose total reaches
        # the RpUnderLoad total matched above (both never coalesced, so they
        # alternate), read from the totals, not from times across channels
        # (VE13). The console is read before the sniffer, so a CookieReply
        # found by the sniffer read after it is not judged late.
        entered = int(m.group(1))
        hold = rust_usize(INGRESS_CORE, "RP_UNDER_LOAD_AFTER_NS") / 1e9
        liveness = hold + RP_SLACK_S + LINE_TIMEOUT_S
        deadline = time.monotonic() + liveness
        while True:
            cleared = max(map(int, con.count(r"audit: src=ingress RpLoadCleared total=(\d+) ", since=mark)), default=0)
            replies = [f for f in rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT, kind=RP_COOKIE_REPLY)
                       if spoofed(f[4], f[5])]
            if replies:
                break
            if cleared >= entered:
                raise Fail("rp spoof: load cleared without a CookieReply to the spoofed endpoint")
            if time.monotonic() > deadline:
                raise Fail(f"rp spoof: neither a CookieReply to the spoofed endpoint nor load's clearance "
                           f"within {liveness:.0f} s (liveness)")
            time.sleep(0.2)
        spoof.verify("rp spoof")
        # The spoofs forwarded before load engaged may still be answered.
        pending = rust_usize(INGRESS_CORE, "RP_HELLO_IN_FLIGHT")
        diag["pending"] = pending
        spoof_answers_bounded(con, sniffer, i0, engaged, spoofed, "rp spoof", pending)
    except Fail:
        rp_spoof_diag(con, sniffer, diag)
        raise
    finally:
        spoof.close()


# The rotating spoof (post-M6 plan P1/A1, T1-T3): the closed loop's margins.
RP_ROT_INTERVAL_MARGIN_S = 1.0  # spoof period above RP_HELLO_GLOBAL_INTERVAL_NS: the meter never drops
RP_ROT_GAP_MIN_S = 0.5
RP_ROT_MODEL_CYCLES = 3        # measured periods before the bound is judged
RP_ROT_AFTER = 3               # spoofs after engagement, for the bound under load
RP_ROT_DRAIN_SLACK_S = 1.0     # from the last datagram towards the gateway to its forward


def rp_unfinished_s() -> tuple:
    """(RP_UNFINISHED_INTERVAL_NS, the unfinished meter's capacity
    RP_UNFINISHED_BURST x RP_UNFINISHED_INTERVAL_NS), in seconds."""
    interval = rust_usize(INGRESS_CORE, "RP_UNFINISHED_INTERVAL_NS") / 1e9
    return interval, rust_usize(INGRESS_CORE, "RP_UNFINISHED_BURST") * interval


def wait_rp_credit_full(sniffer: Sniffer, tap: Tap):
    """Until the unfinished meter is full whatever it was (F-m2, A1): its
    capacity of refill after the last forward, which is no later than the
    last datagram towards the gateway, sniffed or injected on the tap, plus
    RP_ROT_DRAIN_SLACK_S. Nothing may be sent meanwhile."""
    last = max([when for when, _, og in sniffer.since(0) if og] + [tap.last_send])
    left = last + RP_ROT_DRAIN_SLACK_S + rp_unfinished_s()[1] - time.monotonic()
    if left > 0:
        time.sleep(left)


def rp_unfinished_n(periods: list, interval: float, cap: float) -> int:
    """N: the spoof after whose spend a host-side copy of the unfinished
    meter is first below one interval. The copy starts full at `cap`, each
    spoof spends `interval` (saturating at 0), and it refills 1 s per s up
    to `cap` over the measured periods, then their mean repeated. Every
    period is below `interval` (checked by the caller), so this ends."""
    mean = sum(periods) / len(periods)
    credit, n = cap, 0
    while True:
        n += 1
        credit = max(0.0, credit - interval)
        if credit < interval:
            return n
        credit = min(cap, credit + (periods[n - 1] if n <= len(periods) else mean))


def rp_rotating_spoof_case(con, tap, sniffer, hello):
    """P1/A1 [T1-T3, F-M4]: a closed-loop spoofer sends a mac-valid
    InitHello from a fresh source only after the previous one's RespHello
    is sniffed, plus a gap: one InitHello in flight (RingReserved cannot
    fire) and a period above RP_HELLO_GLOBAL_INTERVAL_NS (the below-half
    trigger cannot fire). None of them completes, so only the unfinished
    trigger can engage load. Judged from the sniffer and the cumulative
    totals (VE13):
    1. the measured period is below RP_UNFINISHED_INTERVAL_NS, or the case
       fails as vacuous;
    2. verdict: the first CookieReply to a spoofed source comes within
       ceil(1.5 x N) + 2 spoofed RespHellos, N from the constants and the
       measured periods (one-sided, generous);
    3. attribution: the engaging RpUnderLoad is followed by RpUnfinishedLoad
       and no RpRateLimited total (ring refusals included) moved before it;
    4. after engagement, RespHellos to spoofed sources stay within the
       clearances (spoof_answers_bounded).
    The meter is full at the start (it is drained to idle, F-m2) and left
    full at the end. Deny side: selftest rp-rotating-spoof."""
    what = "rp rotating spoof"
    wait_rp_gate_off(con)
    wait_rp_credit_full(sniffer, tap)
    unfinished, cap = rp_unfinished_s()
    interval = rust_usize(INGRESS_CORE, "RP_HELLO_GLOBAL_INTERVAL_NS") / 1e9
    cost = rust_usize(PQKEY_CORE, "PQ_HANDSHAKE_COST_NS") / 1e9
    answer_timeout = cost + RP_SLACK_S + LINE_TIMEOUT_S
    cycle_max = answer_timeout + interval + RP_ROT_INTERVAL_MARGIN_S
    sources = spoof_ips(256)
    spoofed = set(sources)
    mark = con.mark()
    start = time.monotonic()

    def send_and_answer(k: int):
        """Spoof `k`'s InitHello: (send time, answer frame). The sniffer does
        not see frames injected on the tap, so the send time is the host's
        monotonic clock just before the injection, the clock the sniffer
        stamps its frames with."""
        ip, port = sources[k]
        i = len(sniffer.since(0))
        sent = time.monotonic()
        tap.send(ipv4_udp(ip, GW_IP, port, RP_PORT, hello))
        deadline = sent + answer_timeout
        answer = None
        while answer is None:
            answer = next((f for f in rp_frames(sniffer, i, outgoing=False, sport=RP_PORT, dst=ip, dport=port)
                           if f[1][:1] in (bytes([RP_RESP_HELLO]), bytes([RP_COOKIE_REPLY]))), None)
            if answer is None and time.monotonic() > deadline:
                raise Fail(f"{what}: spoof {k} got neither a RespHello nor a CookieReply within {answer_timeout:.0f} s")
            if answer is None:
                time.sleep(0.05)
        return sent, answer

    def judged(periods: list) -> int:
        """The measured period's precondition, then the verdict's bound."""
        if max(periods) >= unfinished:
            raise Fail(f"{what}: spoof period {max(periods):.1f} s not below RP_UNFINISHED_INTERVAL_NS "
                       f"({unfinished:.0f} s): case vacuous")
        return math.ceil(1.5 * rp_unfinished_n(periods, unfinished, cap)) + 2

    periods, resp, k, sent_prev = [], 0, 0, None
    while True:
        if k >= len(sources):
            raise Fail(f"{what}: {k} fresh sources used up before a verdict")
        sent, answer = send_and_answer(k)
        if sent_prev is not None:
            periods.append(sent - sent_prev)
        if answer[1][0] == RP_COOKIE_REPLY:
            break
        resp += 1
        sent_prev = sent
        if len(periods) >= RP_ROT_MODEL_CYCLES:
            bound = judged(periods)
            if resp > bound:
                raise Fail(f"{what}: no unfinished engagement within {bound} spoofed RespHellos "
                           f"(N from {len(periods)} periods)")
            if time.monotonic() - start > (bound + 2) * cycle_max:
                raise Fail(f"{what}: liveness: {time.monotonic() - start:.0f} s for {resp} spoofed RespHellos")
        k += 1
        time.sleep(max(RP_ROT_GAP_MIN_S, interval + RP_ROT_INTERVAL_MARGIN_S - (answer[0] - sent)))
    # Engaged at spoof k: its CookieReply is the first. Before
    # RP_ROT_MODEL_CYCLES the loop judged nothing; judge what there is.
    if not periods:
        raise Fail(f"{what}: the first spoof drew a CookieReply: load held before the attack")
    bound = judged(periods)
    if resp > bound:
        raise Fail(f"{what}: no unfinished engagement within {bound} spoofed RespHellos (N from {len(periods)} periods)")
    print(f"\n{what}: engaged after {resp} spoofed RespHellos, bound {bound}, "
          f"mean period {sum(periods) / len(periods):.1f} s", flush=True)

    # Attribution, from the console's own order and its totals.
    try:
        con.wait_for(r"audit: src=ingress RpUnfinishedLoad total=\d+ ", since=mark, timeout=RP_SLACK_S + LINE_TIMEOUT_S)
    except Fail as e:
        raise Fail(f"{what}: load engaged with no RpUnfinishedLoad audited") from e
    with con.lock:
        before, text = con.text[:mark], con.text[mark:]
    entered = re.search(r"audit: src=ingress RpUnderLoad total=\d+ ", text)
    if entered is None:
        raise Fail(f"{what}: RpUnfinishedLoad without RpUnderLoad")
    edge = re.search(r"audit: src=ingress (RpUnderLoad|RpUnfinishedLoad) total=\d+ ", text[entered.end():])
    if edge is None or edge.group(1) != "RpUnfinishedLoad":
        raise Fail(f"{what}: the engaging RpUnderLoad was not the unfinished trigger's (no RpUnfinishedLoad after it)")
    # RpRateLimited is coalesced, so a line shows only every 64th refusal;
    # per spoof, a refused one draws no answer and fails send_and_answer.
    limited = r"audit: src=ingress RpRateLimited total=(\d+) "
    totals = [max(map(int, re.findall(limited, t)), default=0) for t in (before, before + text[:entered.start()])]
    if totals[0] != totals[1]:
        raise Fail(f"{what}: RpRateLimited total moved from {totals[0]} to {totals[1]} before engagement")
    engaged = mark + entered.end()

    # Under load each spoof is cookied, not served (I1).
    i_engaged = len(sniffer.since(0))
    for k in range(k + 1, k + 1 + RP_ROT_AFTER):
        time.sleep(RP_ROT_GAP_MIN_S)
        send_and_answer(k)
    if not spoof_answers_bounded(con, sniffer, i_engaged, engaged, lambda ip, port: (ip, port) in spoofed, what):
        raise Fail(f"{what}: no CookieReply to the {RP_ROT_AFTER} spoofs after engagement")
    wait_rp_credit_full(sniffer, tap)


def rp_nat_case(con, sniffer, deploy, spkm, endpoint, rps):
    """F3: two clients behind one address start together; both export, the
    second through the cookie path."""
    wait_rp_load_clear(con)
    i0 = len(sniffer.since(0))
    clients = [Rosenpass(deploy, p, endpoint, listen_port=RP_CLIENT_PORTS[p]) for p in (0, 1)]
    rps.extend(clients)
    deadline = time.monotonic() + RP_EXCHANGE_S + RP_BACKOFF_CAP_S
    for c in clients:
        try:
            c.wait_key(deadline)
        except Fail as e:
            raise Fail(f"rp nat: client {c.peer} behind the shared address did not export") from e
    cookied = [p for p in (0, 1) if rp_frames(sniffer, i0, outgoing=False, dport=RP_CLIENT_PORTS[p], kind=RP_COOKIE_REPLY)]
    if not cookied:
        raise Fail("rp nat: neither client took the cookie path; the per-IP refusal never engaged the gate")
    for p in cookied:
        rp_attribute_cookie(sniffer, i0, RP_CLIENT_PORTS[p], spkm, f"rp nat client {p}")
    for c in clients:
        c.stop()


def rp_fan_in_case(con, deploy, endpoint, rps):
    """F1, T8: three clients start together; one InitHello exceeds the cap of
    two in flight and is resent on upstream's backoff. All complete within
    three maximal handshakes, one backoff and the slack (T12). The 8-peer
    bound is derived (I4), not measured."""
    wait_rp_load_clear(con)
    start = time.monotonic()
    clients = [Rosenpass(deploy, p, endpoint, listen_port=RP_CLIENT_PORTS[p]) for p in (0, 1, 2)]
    rps.extend(clients)
    budget = 3 * RP_MCE_MAX_S + RP_BACKOFF_CAP_S + RP_SLACK_S
    for c in clients:
        try:
            c.wait_key(start + budget)
        except Fail as e:
            raise Fail(f"rp fan-in: client {c.peer} not done within {budget:.0f} s") from e
    for c in clients:
        c.stop()


def rp_global_drain_case(con, tap, sniffer, deploy, endpoint, hello, rps):
    """Spoofed InitHellos from rotating addresses at 0.2/s while a client
    exchanges, under load (engaged first by a per-IP spoof): `pq` sees no
    spoof but the legacy probe after each clearance (`RpInitHello` rises
    only by the client's exchanges and those probes, observed as
    RespHellos to spoofed addresses), the spoofs get CookieReplies, and the
    client completes."""
    wait_rp_load_clear(con)
    mark = con.mark()
    engage = RpSpoof(tap, [hello], [(PEER_IP, RP_SPOOF_PORT)], 10.0)
    rps.append(engage)
    try:
        con.wait_for(r"audit: src=ingress RpUnderLoad total=\d+ ", since=mark)
    finally:
        engage.close()
    engaged = con.mark()
    i0 = len(sniffer.since(0))
    sources = spoof_ips(64)
    spoof = RpSpoof(tap, [hello], sources, 0.2)
    rps.append(spoof)
    try:
        # At 0.2/s the first spoof is due after 5 s, and an exchange can
        # finish sooner (it does with mce460896): start the client once the
        # attack is under way, or it overlaps nothing.
        spoof.wait_delivered(1, "rp global drain")
        client = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
        rps.append(client)
        rp_exchange(client, RP_EXCHANGE_S + RP_BACKOFF_CAP_S, "rp global drain")
        spoof.verify("rp global drain")
        client.stop()
    finally:
        spoof.close()
    spoofed = {ip for ip, _ in sources}
    if not spoof_answers_bounded(con, sniffer, i0, engaged, lambda ip, _: ip in spoofed, "rp global drain"):
        raise Fail("rp global drain: no spoofed source got a CookieReply")


# Free stack required below each McEliece PD's deepest use (M4 plan C8):
# the scrub writes SCRUB_DEPTH below its root wherever the root is called.
STACK_HEADROOM_MIN = 16 * 1024
# Below this, `policy`'s mark cannot include a verification (M8 plan C10).
POLICY_STACK_FLOOR = 4 * 1024


def system_stack_size(pd: str) -> int:
    """`stack_size` of `pd`, read as XML (as microkit and laws read it)."""
    root = ET.parse(os.path.join(ROOT, "system/kozane.system")).getroot()
    sizes = [e.get("stack_size") for e in root.iter("protection_domain") if e.get("name") == pd]
    if len(sizes) != 1 or not sizes[0]:
        raise Fail(f"no single stack_size for {pd} in system/kozane.system")
    return int(sizes[0].replace("_", ""), 0)


def mce_const(name: str) -> int:
    """`pub const <name>: usize = <a> * 1024;` from mce460896."""
    text = open(os.path.join(ROOT, "crates/mce460896/src/lib.rs")).read()
    m = re.search(rf"pub const {name}: usize = (\d+) \* 1024;", text)
    if not m:
        raise Fail(f"{name} not found in crates/mce460896/src/lib.rs")
    return int(m.group(1)) * 1024


def pd_stack_const(pd: str) -> int:
    """`const STACK_SIZE` in the PD's main.rs, the size its probe paints."""
    text = open(os.path.join(ROOT, f"crates/pds/{pd}/src/main.rs")).read()
    m = re.search(r"^const STACK_SIZE: usize = (0x[0-9a-f_]+);", text, re.M)
    if not m:
        raise Fail(f"no STACK_SIZE in crates/pds/{pd}/src/main.rs")
    return int(m.group(1).replace("_", ""), 16)


def stack_headroom_case(con):
    """C8: pq and pqkey paint their free stack at init (cpu::StackProbe).
    pq reports each deeper mark as an audit record, `StackHighWater
    bytes=N`; pqkey, which has no audit ring and no console (M5 plan C6),
    hands its mark after the boot KAT to pq (PQ_STACK_MARK), which audits
    it once as `KeyStackHighWater bytes=N`. Each must leave
    STACK_HEADROOM_MIN free at the stack_size the
    system file gives it, which its STACK_SIZE (the size it paints) must
    equal.

    The mark must also reach the PD's own scrub (pqkey's decaps, pq's
    encaps): a shallower one means the probe is not measuring. Every
    report must parse: a garbled one would drop the deepest figure."""
    # Several PDs report `StackHighWater` (pq, and tls since M6), so a
    # garbled report is any occurrence of the name that is not a whole
    # line of some producer; each PD's marks are then its own lines.
    reports = {
        "pq": (r"\bStackHighWater", r"audit: src=[a-z_]+ StackHighWater bytes=\d+ ",
               r"audit: src=pq StackHighWater bytes=(\d+) ", 10),
        "pqkey": (r"KeyStackHighWater", r"audit: src=pq KeyStackHighWater bytes=\d+ ",
                  r"audit: src=pq KeyStackHighWater bytes=(\d+) ", 10),
    }
    for pd, (any_line, whole_line, line, base) in reports.items():
        every = len(con.count(any_line))
        whole = len(con.count(whole_line))
        marks = [int(h, base) for h in con.count(line)]
        if not marks:
            raise Fail(f"{pd}: no stack high-water report; the probe reported nothing")
        if every != whole:
            raise Fail(f"{pd}: {every - whole} of {every} stack high-water reports garbled")
        size = system_stack_size(pd)
        if pd_stack_const(pd) != size:
            raise Fail(f"{pd}: STACK_SIZE {pd_stack_const(pd)} paints other than the system file's {size}")
        hw = max(marks)
        floor = mce_const("SCRUB_DEPTH" if pd == "pqkey" else "SCRUB_DEPTH_ENCAPS")
        if hw < floor:
            raise Fail(f"{pd}: stack high-water {hw} B is below its own scrub depth {floor}; the probe is not measuring")
        print(f"\n{pd}: stack high-water {hw} B of {size} B, {size - hw} B free", flush=True)
        if size - hw < STACK_HEADROOM_MIN:
            raise Fail(f"{pd}: {size - hw} B of stack free, want at least {STACK_HEADROOM_MIN}")


def rp_conf_share_case(con, tap, deploy, endpoint, hello, conf, rps):
    """S-3, I5: a spoofed InitConf flood at the conf-global rate plus an
    InitHello flood while a client exchanges; its InitConf still lands (a
    fresh key_out opens a handshake)."""
    wait_rp_load_clear(con)
    sources = spoof_ips(128)
    confs = RpSpoof(tap, [conf], sources, 1e9 / rust_usize(INGRESS_CORE, "RP_CONF_GLOBAL_INTERVAL_NS"))
    hellos = RpSpoof(tap, [hello], sources[::-1], 2.0)
    rps.extend([confs, hellos])
    try:
        # Both floods under way before the client starts, or a fast
        # exchange overlaps nothing (the 2/s one, as in rp global drain).
        confs.wait_delivered(1, "rp conf share: InitConf flood")
        hellos.wait_delivered(1, "rp conf share: InitHello flood")
        client = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
        rps.append(client)
        rp_exchange(client, RP_EXCHANGE_S + RP_BACKOFF_CAP_S, "rp conf share")
        confs.verify("rp conf share: InitConf flood")
        hellos.verify("rp conf share: InitHello flood")
        client.stop()
    finally:
        confs.close()
        hellos.close()


def rp_combined_flood_case(con, tap, gw_pub, deploy, endpoint, hello, rps):
    """S2: the WireGuard band flood plus spoofed InitHellos at a high rate
    under load; a master client still completes. Tier-2 suppressions are
    printed for the deviation log."""
    wait_rp_load_clear(con)
    mark = con.mark()
    flood = Flood(tap, gw_pub)
    rps.append(flood)
    flood.set_rate(BAND_RATE * arrival_refill())
    spoof = RpSpoof(tap, [hello], spoof_ips(256), 200.0)
    rps.append(spoof)
    try:
        client = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
        rps.append(client)
        rp_exchange(client, RP_EXCHANGE_S + RP_BACKOFF_CAP_S, "rp combined flood")
        spoof.verify("rp combined flood")
        client.stop()
    finally:
        spoof.close()
        flood.close()
    suppressed = [int(n) for n in con.count(r"audit: src=ingress RpCookieSuppressed total=(\d+) ", since=mark)]
    print(f"\nrp combined flood: RpCookieSuppressed total up to {max(suppressed, default=0)} (coalesced)", flush=True)


def rx_overflow(con, mark: int, what: str):
    """A precondition, not a verdict: the outside NIC dropped no frames for
    want of a buffer since `mark` (coalesced, so up to 63 drops go unseen).
    A flood above ingress's rate drops honest frames with the spoofed ones,
    and no gate can see what the NIC dropped."""
    if con.count(r"audit: src=eth_out RxNoBuffer total=\d+ ", since=mark):
        raise Fail(f"{what}: precondition: the outside NIC dropped frames (RxNoBuffer), "
                   "so the flood exceeded ingress's rate on this host")


def wg_trace(sniffer: Sniffer, con, mark: int, what: str, tries: list, t0: float):
    """Failure diagnostics, in seconds from `t0`: the client's tries, the
    WireGuard frames on the tap (to the gateway is "in"), and the
    ingress/hs/pq/data audit lines since `mark`."""
    names = {1: "initiation", 2: "response", 3: "cookie", 4: "transport"}
    frames = sniffer.since(0)
    print(f"\n{what} diag: {len(tries)} tries, {len(frames)} WireGuard frames", flush=True)
    for t, event in tries:
        print(f"  {t - t0:+8.3f} try: {event}", flush=True)
    for t, f, outgoing in frames:
        kind = f[42] if len(f) > 42 else -1
        print(f"  {t - t0:+8.3f} {'in ' if outgoing else 'out'} {names.get(kind, kind)} {len(f) - 42} B", flush=True)
    for line in con.count(r"audit: src=(?:ingress|hs|pq|data) [^\n]*", since=mark):
        print(f"  {line}", flush=True)


def rp_latency_case(con, tap, gw_pub, deploy, endpoint, hello, rps):
    """Both directions: a WireGuard handshake under a Rosenpass flood, and a
    Rosenpass exchange under the WireGuard band flood, each in its budget."""
    wait_rp_load_clear(con)
    client = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
    rps.append(client)
    rp_exchange(client, RP_EXCHANGE_S, "rp latency setup")
    mark = con.mark()
    spoof = RpSpoof(tap, [hello], spoof_ips(256), RP_LATENCY_SPOOF_RATE)
    rps.append(spoof)
    budget = 3 * REKEY_ATTEMPT_S + HANDSHAKE_SLACK_S
    wg_sniff = Sniffer(WG_PORT)
    tries, start = [], time.monotonic()
    try:
        # The handshake is judged under load, which the spoof engages or
        # holds, with the spoof under way: verify's share is meaningless over
        # a few datagrams of a just-started thread.
        wait_rp_loaded(con, "rp latency")
        spoof.wait_delivered(int(RP_LATENCY_SPOOF_RATE), "rp latency")
        conf0 = open(os.path.join(deploy, "peer-0.conf")).read()
        start = time.monotonic()
        peer = py_installed(conf0, gw_pub, client, start + budget, tries)
        peer.close()
        spoof.verify("rp latency")
    except Fail as e:
        rx_overflow(con, mark, "rp latency")
        wg_trace(wg_sniff, con, mark, "rp latency", tries, start)
        raise Fail(f"rp latency: no WireGuard handshake within {budget:.0f} s under a Rosenpass flood: {e}") from e
    finally:
        wg_sniff.close()
        spoof.close()
        client.stop()
    rx_overflow(con, mark, "rp latency")
    wait_rp_load_clear(con)
    flood = Flood(tap, gw_pub)
    rps.append(flood)
    flood.set_rate(BAND_RATE * arrival_refill())
    try:
        client.start()
        rp_exchange(client, RP_EXCHANGE_S, "rp latency: a Rosenpass exchange under the WireGuard band flood")
        client.stop()
    finally:
        flood.close()


def rp_old_client_case(con, tap, deploy, endpoint, hello, rps):
    """VE13 [T11]: with load held (engaged by a per-IP spoof), a 0.2.3 client
    gets no RespHello; once the gate clears (RpLoadCleared since the mark)
    it completes."""
    wait_rp_load_clear(con)
    mark = con.mark()
    spoof = RpSpoof(tap, [hello], [(PEER_IP, RP_SPOOF_PORT)], 10.0)
    rps.append(spoof)
    con.wait_for(r"audit: src=ingress RpUnderLoad total=\d+ ", since=mark)
    spoof.close()
    old = Rosenpass(deploy, 2, endpoint, RP_023, listen_port=RP_CLIENT_PORTS[2])
    rps.append(old)
    hold = rust_usize(INGRESS_CORE, "RP_UNDER_LOAD_AFTER_NS") / 1e9
    con.wait_for(r"audit: src=ingress RpLoadCleared total=\d+ ", since=mark, timeout=hold + RP_SLACK_S + LINE_TIMEOUT_S)
    if old.osk() is not None:
        raise Fail("rp 0.2.3: the old client exported while the gate held")
    rp_exchange(old, RP_EXCHANGE_S, "rp 0.2.3 after load")
    old.stop()


def test_rp_gate(pkg: "Package", deploy: str, passed: list):
    """Boot "rp gate" (M3b plan C6): the Rosenpass cookie gate under its
    attacks, each case after the previous one's load has cleared."""
    tap = Tap()
    inside = Wire()
    host = InsideHost(inside)
    try:
        child, con = boot(pkg, tap.netdev(), inside.netdev())
    except BaseException:
        tap.close()
        raise
    sniffer = None
    rps = []
    try:
        start_without_stop_signals(host)
        sniffer = Sniffer(RP_PORT)
        wait_tap_ready(tap, con)
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        gw_pub = b64(cfg["gateway"]["public_key"])
        spkm = open(os.path.join(deploy, cfg["gateway"]["rp_pub_path"]), "rb").read()
        endpoint = f"{ip_str(GW_IP)}:{RP_PORT}"
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        # Prelude: one clean exchange, whose InitHello and InitConf the
        # spoofers replay (mac-valid; the mac key is public).
        prelude = Rosenpass(deploy, 0, endpoint, listen_port=RP_CLIENT_PORTS[0])
        rps.append(prelude)
        rp_exchange(prelude, RP_EXCHANGE_S, "rp gate prelude")
        prelude.stop()
        port0 = RP_CLIENT_PORTS[0]
        hello = rp_frames(sniffer, 0, outgoing=True, sport=port0, dport=RP_PORT, kind=RP_HELLO)[0][1]
        conf = rp_frames(sniffer, 0, outgoing=True, sport=port0, dport=RP_PORT, kind=RP_CONF)[0][1]
        cases = [
            ("rp spoof (S-3)", lambda: rp_spoof_case(con, tap, sniffer, deploy, spkm, endpoint, hello, rps)),
            # After rp spoof, so the gate-never-holding red-proof (rp-cookie-gate)
            # still fails there; it drains the credit to idle first (F-m2).
            ("rp rotating spoof", lambda: rp_rotating_spoof_case(con, tap, sniffer, hello)),
            ("rp nat (F3)", lambda: rp_nat_case(con, sniffer, deploy, spkm, endpoint, rps)),
            ("rp fan-in", lambda: rp_fan_in_case(con, deploy, endpoint, rps)),
            ("rp global drain", lambda: rp_global_drain_case(con, tap, sniffer, deploy, endpoint, hello, rps)),
            ("rp conf share", lambda: rp_conf_share_case(con, tap, deploy, endpoint, hello, conf, rps)),
            ("rp combined flood", lambda: rp_combined_flood_case(con, tap, gw_pub, deploy, endpoint, hello, rps)),
            ("rp latency", lambda: rp_latency_case(con, tap, gw_pub, deploy, endpoint, hello, rps)),
            ("rp 0.2.3 after load", lambda: rp_old_client_case(con, tap, deploy, endpoint, hello, rps)),
            # Last: the mark covers the boot KAT and every exchange above.
            ("stack headroom (C8)", lambda: stack_headroom_case(con)),
        ]
        for name, fn in cases:
            fn()
            sniffer.check_drops()
            no_sync_death(con, name)
            passed.append(name)
            print(f"\nPASS [{name}]", flush=True)
    finally:
        try:
            with signals_held():
                host.stop = True
                close_all(sniffer, *rps)
                kill(child)
                tap.close()
        except SystemExit:
            host.stop = True
            close_all(sniffer, *rps)
            kill(child)
            tap.close()
            raise


def test_cookie_a(pkg: "Package", deploy: str, passed: list):
    """Boot "cookie-a": Rosenpass 0.2.3 interop (peer 2) and ingress's
    Rosenpass pairs, then the keepalive case and the paired cookie case
    (peer 1)."""
    tap = Tap()
    inside = Wire()
    host = InsideHost(inside)
    try:
        child, con = boot(pkg, tap.netdev(), inside.netdev())
    except BaseException:
        tap.close()
        raise
    py = py2 = sniffer = None
    rps = []
    try:
        start_without_stop_signals(host)
        sniffer = Sniffer(RP_PORT)
        wait_tap_ready(tap, con)
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        gw_pub = b64(cfg["gateway"]["public_key"])
        endpoint = f"{ip_str(GW_IP)}:{RP_PORT}"
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        # 0.2.3 as its own peer, before the boot's first flood [R3-T-M6].
        mark = con.mark()
        rp2 = Rosenpass(deploy, 2, endpoint, RP_023)
        rps.append(rp2)
        osk2 = exported(con, rp2, mark, "rosenpass 0.2.3 interop: ")
        peer2 = open(os.path.join(deploy, "peer-2.conf")).read()
        py2 = py_installed(peer2, gw_pub, rp2, time.monotonic() + RP_EXCHANGE_S)
        if py2.init.psk != osk2:
            raise Fail("rosenpass 0.2.3 interop: the accepted handshake used another key than the export's")
        if not py_ping(py2, 3, ident=0x3233, src=PEER2_IP):
            raise Fail("rosenpass 0.2.3 interop: no ping reply through peer 2's session")
        rp2.stop()
        passed.append("rosenpass interop (0.2.3)")
        print("\nPASS [rosenpass 0.2.3 interop: the gateway's OSK is the client's key_out, ping through]")
        rp_deny_cases(con, sniffed_init_hello(sniffer), passed)

        # Peer 1 for the cases below; its client stops once hs has the PSK,
        # which both cases finish well within REJECT_AFTER_TIME of.
        rp1 = Rosenpass(deploy, 1, endpoint)
        rps.append(rp1)
        peer1 = open(os.path.join(deploy, "peer-1.conf")).read()
        py = py_installed(peer1, gw_pub, rp1, time.monotonic() + RP_EXCHANGE_S)
        rp1.stop()
        keepalive_case(con, py)
        passed.append("passive keepalive")
        print("\nPASS [passive keepalive: one empty message 10-13 s after unanswered data, none after a reply]")
        paired_case(con, tap, peer1, gw_pub, py.init.psk)
        passed.append("cookie path, paired")
        print("\nPASS [cookie path, paired: port B denied, port A allowed, load cleared in its window]")
    finally:
        try:
            with signals_held():
                host.stop = True
                close_all(py, py2, sniffer, *rps)
                kill(child)
                tap.close()
        except SystemExit:
            host.stop = True
            close_all(py, py2, sniffer, *rps)
            kill(child)
            tap.close()
            raise


def attribute_wireguard_go(sniffer: Sniffer, con: Console, gw_pub: bytes, deadline: float):
    """Flood step 1's attribution, judged before the ping: a cookie reply to
    wireguard-go's port answers one of its sniffed initiations and opens
    with the public cookie key; then wireguard-go sends an initiation whose
    mac2 is made from that cookie; then WgMac2Accepted total=1 appears. By
    exclusion it is wireguard-go's: nothing else in this boot has sent a
    mac2 yet."""
    inits, cookies = [], []
    mac2_at = None
    seen = 0
    while mac2_at is None:
        frames = sniffer.since(seen)
        seen += len(frames)
        for t, f, outgoing in frames:
            u = udp_fields(f)
            if u is None:
                continue
            _, sport, _, dport, p = u
            if outgoing and (sport, dport) == (WG_LISTEN_PORT, WG_PORT) and len(p) == 148 and p[0] == 1:
                if any(wg_mod.with_mac2(p, c) == p for c in cookies):
                    mac2_at = t
                    break
                inits.append(p)
            elif not outgoing and (sport, dport) == (WG_PORT, WG_LISTEN_PORT) and len(p) == 64 and p[0] == 3:
                for i in inits:
                    if i[4:8] != p[4:8]:
                        continue
                    try:
                        cookies.append(wg_mod.open_cookie_reply(gw_pub, p, i))
                        break
                    except Exception:
                        continue
        sniffer.check_drops()
        if mac2_at is None and time.monotonic() > deadline:
            if not inits:
                raise Fail("cookie attribution failed: no initiation from wireguard-go sniffed")
            if not cookies:
                raise Fail("cookie attribution failed: no cookie reply to wireguard-go's port opens for its initiations")
            raise Fail("cookie attribution failed: wireguard-go sent no initiation with a mac2 under the cookie")
        time.sleep(0.05)
    left = max(0.0, deadline - time.monotonic()) + LINE_TIMEOUT_S
    m = con.wait_for(r"audit: src=ingress WgMac2Accepted total=1 ", timeout=left)
    if con.time_at(m.end()) < mac2_at:
        raise Fail("cookie attribution failed: WgMac2Accepted total=1 came before wireguard-go's mac2 initiation")


def wg_go_conf(deploy: str) -> str:
    """Peer 0 straight at the gateway's outside address, from a fixed port."""
    conf = open(os.path.join(deploy, "peer-0.conf")).read()
    conf = re.sub(r"^Endpoint = .*$", f"Endpoint = {ip_str(GW_IP)}:{WG_PORT}", conf, flags=re.M)
    conf = conf.replace("[Interface]\n", f"[Interface]\nListenPort = {WG_LISTEN_PORT}\n", 1)
    path = os.path.join(deploy, "wg-cookie.conf")
    with open(path, "w") as f:
        f.write(conf)
    os.chmod(path, 0o600)
    return path


def flood_case(con: Console, tap: Tap, sniffer: Sniffer, deploy: str, gw_pub: bytes, cfg: dict, opened: list):
    """Cookie under flood [M1, M2, R2-S-N2, R3-F-F3, R3-T-P1]. `opened`
    collects what the caller's teardown must close."""
    refill = arrival_refill()
    flood = Flood(tap, gw_pub)
    opened.append(flood)
    band = BAND_RATE * refill
    # C first, from an over-capacity probe; the band flood follows without a
    # gap, so load holds from WgUnderLoad total=1 on.
    c, _ = probe_capacity(con, tap, flood, after_rate=band)
    try:
        con.wait_for(r"audit: src=ingress WgUnderLoad total=1 ")
    except Fail:
        raise Fail("precondition: WgUnderLoad total=1 did not appear before any peer traffic")
    lo1, hi1 = BAND_LOW * refill, BAND_HIGH * c
    # The below-capacity survival ratio, from this band flood.
    _, before = cookie_totals(con)
    pre = flood.snapshot()
    time.sleep(PRECONDITION_S)
    post = flood.snapshot()
    time.sleep(0.2)
    after, _ = cookie_totals(con)
    late = flood.snapshot()
    check_band("precondition flood", pre, post, lo1, hi1)
    # Conservative: line totals bound the counts from the safe side, and
    # what was sent while the lines settled is not credited.
    s1 = min(1.0, max(0.0, (after - before - (late[0] - post[0])) / (post[0] - pre[0])))
    attempts = 1 + tries_for(s1 * s1)
    hs_deadline = attempts * REKEY_ATTEMPT_S + HANDSHAKE_SLACK_S
    ping1 = max(3, tries_for(s1))
    # Over capacity a frame survives about C / rate. The ratio is the fixed
    # STEP2_RATE, so s2 is a constant; step 2 measures its own survival.
    rate2 = STEP2_RATE * c
    s2 = SURVIVAL_MARGIN * c / rate2
    ping2 = tries_for(s2)
    print(f"\nbudgets: below capacity survival {s1:.3f} -> wireguard-go deadline {hs_deadline:.1f} s "
          f"({attempts} attempts), {ping1} ping tries; step 2 survival {s2:.3f} -> {ping2} ping tries "
          f"({ping_budget(ping2):.0f} s)", flush=True)

    # WireGuard after a flood waits for a fresh PSK, under a named budget
    # [R3-T-M7]; Rosenpass has its own meters, so it completes under the
    # band flood. Peer 0's is the boot's first export, so it is printed.
    endpoint = f"{ip_str(GW_IP)}:{RP_PORT}"
    mark = con.mark()
    rp0 = Rosenpass(deploy, 0, endpoint)
    opened.append(rp0)
    exported(con, rp0, mark, "PSK went stale during flood: ")

    # Flood step 1, below capacity: wireguard-go (re)started on a fixed port.
    # The probe saturates ingress, where the reserve does bind, so this
    # boot's first WgCookieSuppressed is the probe's; the paired case's
    # fresh-boot total=1 check is the authoritative one. Here: no new line
    # during step 1, which is blind to as many suppressions as fit before
    # the next coalesced line [code review T3].
    suppressed = [int(n) for n in con.count(r"audit: src=ingress WgCookieSuppressed total=(\d+) ")]
    blind = 63 if suppressed else 0
    print(f"\nflood step 1: highest WgCookieSuppressed total before it {max(suppressed, default=0)}; "
          f"up to {blind} suppressions in step 1 would print no line", flush=True)
    step1 = flood.snapshot()
    step1_mark = con.mark()
    wg = WgGo(wg_go_conf(deploy), "10.200.0.2/32", cfg["gateway"]["inside_prefix"], rp0)
    opened.append(wg)
    try:
        before_hs = wg.latest_handshake()
        trigger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        trigger.sendto(b"x", (ip_str(HOST_IP), 9))
        trigger.close()
        started = time.monotonic()
        attribute_wireguard_go(sniffer, con, gw_pub, started + hs_deadline)
        print(f"\nflood step 1: wireguard-go's mac2 accepted {time.monotonic() - started:.1f} s after its start",
              flush=True)
        deadline = time.monotonic() + REKEY_ATTEMPT_S
        while wg.latest_handshake() == before_hs:
            if time.monotonic() > deadline:
                raise Fail("cookie attribution failed: wireguard-go reports no new handshake")
            time.sleep(0.1)
        if con.count(r"audit: src=ingress WgLoadCleared "):
            raise Fail("flood step 1: WgLoadCleared between WgUnderLoad and the handshake: load did not hold")
        ping(tries=ping1)
        if con.count(r"audit: src=ingress WgCookieSuppressed ", since=step1_mark):
            raise Fail("flood step 1: WgCookieSuppressed during step 1: the TX reserve bound below capacity")
    except Fail as e:
        check_low_band_first("flood step 1", step1, flood.snapshot(), lo1, e)
        raise
    check_band("flood step 1", step1, flood.snapshot(), lo1, hi1)
    sniffer.check_drops()
    print("\nPASS [cookie flood step 1: wireguard-go drew a cookie, handshook with mac2 and pinged below capacity]",
          flush=True)
    wg.close()
    opened.remove(wg)

    # The Python peer's session, made under load through the cookie path
    # right before step 2, once its fresh PSK is installed: until then hs
    # has none for peer 1 and refuses, so the handshake is retried with the
    # current key_out.
    peer1 = open(os.path.join(deploy, "peer-1.conf")).read()
    rp1 = Rosenpass(deploy, 1, endpoint)
    opened.append(rp1)
    deadline = time.monotonic() + RP_EXCHANGE_S
    py = None
    while py is None:
        psk = rp1.wait_key(deadline)
        py = PyPeer(peer1, gw_pub, psk)
        if not cookie_handshake(py, tries_for(s1 * s1) + 1):
            py.close()
            py = None
            if time.monotonic() > deadline:
                raise Fail(f"PSK went stale during flood: no handshake for peer 1 within {RP_EXCHANGE_S:.0f} s "
                           "of its rosenpass start")
    opened.append(py)
    if not py_ping(py, ping1, ident=0x4642):
        raise Fail("precondition: no Python-peer session under load through the cookie path")
    budget2 = STEP2_WARMUP_S + ping_budget(ping2)
    age = time.monotonic() - py.established
    if age + budget2 >= rust_const(WG_CORE, "REJECT_AFTER_TIME_NS") / NS:
        raise Fail(f"precondition: session age {age:.0f} s leaves no room for step 2's {budget2:.0f} s budget")

    # Flood step 2, over capacity, running until the ping assertion concludes.
    before2, _ = cookie_totals(con)
    step2 = flood.set_rate(rate2)
    time.sleep(STEP2_WARMUP_S)
    ok = py_ping(py, ping2, ident=0x4643)
    print(f"\nflood step 2: ping reply on try {ok} of {ping2}", flush=True)
    if not flood.running():
        raise Fail("flood step 2: the flood was not running when the ping assertion concluded")
    end2 = flood.set_rate(0)
    check_band("flood step 2", step2, end2, STEP2_BAND[0] * c, STEP2_BAND[1] * c)
    # Step 2's own survival, as probe_capacity counts it: what ingress
    # answered until an ARP round trip proves the queues drained, over what
    # was sent; the upper bound, so a shortfall is never overstated.
    if arp_round_trip(tap, LINE_TIMEOUT_S) is None:
        raise Fail("flood step 2: no ARP reply after the flood; the queues did not drain")
    time.sleep(PROBE_SETTLE_S)
    _, after2 = cookie_totals(con)
    s2m = (after2 - before2) / (end2[0] - step2[0])
    print(f"\nflood step 2: measured survival {s2m:.3f} (budget assumed {s2:.3f})", flush=True)
    if not ok and s2m < s2:
        raise Fail(f"flood step 2: measured survival {s2m:.3f} below the budget's assumption {s2:.3f}; "
                   f"{ping2} failed ping tries not judged")
    if not ok:
        raise Fail(f"flood step 2: no ping reply through the established session in {ping2} tries over capacity")
    sniffer.check_drops()


def test_cookie_b(pkg: "Package", deploy: str, passed: list):
    """Boot "cookie-b": the flood case."""
    tap = Tap()
    inside = Wire()
    host = InsideHost(inside)
    try:
        child, con = boot(pkg, tap.netdev(), inside.netdev())
    except BaseException:
        tap.close()
        raise
    sniffer = None
    opened = []
    try:
        start_without_stop_signals(host)
        sniffer = Sniffer(WG_LISTEN_PORT)
        wait_tap_ready(tap, con)
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        flood_case(con, tap, sniffer, deploy, b64(cfg["gateway"]["public_key"]), cfg, opened)
        passed.append("cookie under flood")
        print("\nPASS [cookie under flood: step 1 attributed below capacity, step 2 ping over capacity]")
    finally:
        try:
            with signals_held():
                host.stop = True
                close_all(*opened, sniffer)
                kill(child)
                tap.close()
        except SystemExit:
            host.stop = True
            close_all(*opened, sniffer)
            kill(child)
            tap.close()
            raise


# ---------------------------------------------------------------- https (M6)


HTTPS_PORT = 443
HTTPS_WAIT_S = 10.0             # one client's connect, handshake and response
TLS_CONN = "crates/tls-core/src/conn.rs"
TLS_HANDSHAKE = "crates/tls-core/src/handshake.rs"
HTTP_WIRE = "crates/http-wire/src/lib.rs"
LIMITS = "crates/limits/src/lib.rs"
# The probe (M6 plan C10, D3): sequential handshakes, the slowest of which
# must stay within a third of the Rust handshake timeout (the canary).
PROBE_HANDSHAKES = 20
# An address the residue boot uses for nothing but its barrier SYNs.
BARRIER_IP = bytes([10, 0, 2, 77])
BARRIER_SYN_TRIES = 10
# The reset-and-reuse case (M6 code review F1): two more addresses the
# residue boot uses for nothing else, and their ports.
INHERIT_SOURCES = ((bytes([10, 0, 2, 78]), 52000), (bytes([10, 0, 2, 79]), 52001))
BARRIER_SYN_WAIT_S = 0.5
# Slowloris: one byte per interval, well inside the handshake timeout.
SLOWLORIS_INTERVAL_S = 1.0
SLOWLORIS_SLACK_S = 2 * TIMER_TICK_S + 3.0
# The https boots' inside NIC (M6 plan T10): a second tap whose kernel end
# is the backend host (neighbors[0], the configured backend), reached only
# through `inner`.
INSIDE_TAP = "tapi0"
BACKEND_PORT = 8080
# POST bodies up to this are echoed; a larger one is answered with its
# SHA-256 (the backend log is what proves the body exact).
ECHO_MAX = 16 * 1024
# The https-flood boot's client addresses on the tap (M6 plan cases 10 and
# 12, the concurrent probe), each its own source to the per-source cap:
# MAX_CONNS / MAX_PER_SOURCE of them fill every slot, one more is the
# ninth connection's (checked against the Rust constants).
CLIENT_IPS = [bytes([10, 0, 2, 101 + i]) for i in range(5)]
# Case 10: requests run through the one free slot while the others are
# held, and the body each held response streams (one byte per cycle).
RECYCLE_CYCLES = 9
HELD_BODY_LEN = 64
HELD_FIRST = 16
# Case 9: spoofed SYNs from SPOOF_SOURCES addresses, each source well under
# its own SYN refill (so the refusals are the global bucket's), the total
# far over the global one; the coalesced line awaited is the first after 64
# refusals (audit prints totals 1, 65, 129, ...).
SYN_FLOOD_RATE = 200.0
SYN_GLOBAL_POINT = 65
FLOOD_PING_TRIES = 3


def rust_size(rel: str, name: str) -> int:
    """`pub const NAME: usize = <integer expression>;` (digits, `*`, `+`,
    `<<`) from a Rust source."""
    m = re.search(rf"pub const {name}: usize = ([^;]+);", open(os.path.join(ROOT, rel)).read())
    if not m or not re.fullmatch(r"[0-9_ *+<]+", m.group(1)):
        raise Fail(f"{name} not found in {rel} as a plain integer expression")
    return int(eval(m.group(1)))  # digits and operators only, checked above


def backend_body() -> bytes:
    """What the backend answers a GET with: binary, and six of `tls`'s
    server records long (several backend chunks, more than the backend
    socket's receive buffer), so its FIN arrives while bytes before it
    still wait for room on the client socket."""
    return hashlib.shake_256(b"kozane backend body").digest(6 * rust_size(TLS_HANDSHAKE, "MAX_SERVER_RECORD") + 123)


def backend_response(data: bytes):
    """The backend's answer once `data` holds a complete request (head and
    Content-Length body bytes), else None: the GET body, or the POST body
    echoed (its SHA-256 above ECHO_MAX)."""
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return None
    head = data[:end + 4]
    m = re.search(rb"\r\ncontent-length: *(\d+)\r\n", head, re.I)
    length = int(m.group(1)) if m else 0
    if len(data) < end + 4 + length:
        return None
    if head.startswith(b"POST "):
        body = data[end + 4:end + 4 + length]
        payload = body if length <= ECHO_MAX else hashlib.sha256(body).hexdigest().encode()
    else:
        payload = backend_body()
    return (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n"
            b"Connection: close\r\n\r\n" % len(payload)) + payload


def forwarded_head(lines: list) -> bytes:
    """What `rewrite` must send the backend for a head whose kept lines are
    `lines` (request line first), from a client on the tap's address."""
    return (b"".join(line + b"\r\n" for line in lines) + b"X-Forwarded-For: " + ip_str(PEER_IP).encode()
            + b"\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n")


class BackendConn:
    """One connection the raw backend accepted: its peer, every byte it
    received, and how it ended ("eof", "reset" when the peer aborted it,
    "closed" when the test reset it). A thread owns the socket; the test's
    sends run on that thread, in order."""

    def __init__(self, sock: socket.socket, peer: tuple, auto: bool):
        self.sock, self.peer, self.auto = sock, peer, auto
        self.data = bytearray()
        # time.monotonic() of the first chunk received (M6 plan C13's
        # receipt, recorded data).
        self.first = None
        self.ended = None
        self.stopped = False
        self.lock = threading.Lock()
        self.ops = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        start_without_stop_signals(self.thread)

    def _run(self):
        answered = False
        try:
            while self.ended is None and not self.stopped:
                self._run_ops()
                if self.ended is not None:
                    break
                if not select.select([self.sock], [], [], 0.05)[0]:
                    continue
                try:
                    chunk = self.sock.recv(65536)
                except ConnectionResetError:
                    self.ended = "reset"
                    break
                if not chunk:
                    self.ended = "eof"
                    break
                with self.lock:
                    if self.first is None:
                        self.first = time.monotonic()
                    self.data += chunk
                if self.auto and not answered:
                    response = backend_response(bytes(self.data))
                    if response is not None:
                        answered = True
                        self.sock.sendall(response)
                        self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            self.ended = self.ended or "error"
        finally:
            if self.ended != "closed":
                self.sock.close()
            with self.lock:
                for _, _, done in self.ops:
                    done.set()

    def _run_ops(self):
        with self.lock:
            ops, self.ops = self.ops, []
        for op, payload, done in ops:
            try:
                self.sock.sendall(payload)
                if op == "finish":
                    self.sock.shutdown(socket.SHUT_WR)
                elif op == "reset":
                    # SO_LINGER 0: close sends RST, not FIN.
                    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.sock.close()
                    self.ended = "closed"
            finally:
                done.set()

    def _do(self, op: str, payload: bytes, what: str):
        done = threading.Event()
        with self.lock:
            if self.ended is not None:
                raise Fail(f"{what}: the backend connection already ended ({self.ended})")
            self.ops.append((op, payload, done))
        if not done.wait(HTTPS_WAIT_S) or self.ended == "error":
            raise Fail(f"{what}: the backend could not send")

    def send(self, payload: bytes, what: str):
        self._do("send", payload, what)

    def finish(self, payload: bytes, what: str):
        """`payload`, then FIN."""
        self._do("finish", payload, what)

    def reset(self, payload: bytes, what: str):
        """`payload`, then RST (SO_LINGER 0)."""
        self._do("reset", payload, what)

    def snapshot(self) -> tuple:
        with self.lock:
            return bytes(self.data), self.ended

    def wait(self, pred, what: str, timeout: float = HTTPS_WAIT_S) -> bytes:
        """Until pred(data, ended) holds; the data."""
        deadline = time.monotonic() + timeout
        while True:
            data, ended = self.snapshot()
            if pred(data, ended):
                return data
            if time.monotonic() > deadline:
                raise Fail(f"{what}: the backend did not see it ({len(data)} bytes so far, ended: {ended})")
            time.sleep(0.02)

    def close(self):
        self.stopped = True
        self.thread.join(1.0)


class Backend:
    """The raw-capture backend (M6 plan T10) on the inside tap: a TCP
    listener at the configured backend address that logs each connection's
    peer and raw bytes and answers a complete request with
    `backend_response`, then FIN, unless the test holds the connection
    (`hold_next`) to answer it itself."""

    def __init__(self):
        self.conns = []
        self.held = 0
        self.lock = threading.Lock()
        self.alive = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind((ip_str(HOST_IP), BACKEND_PORT))
            self.sock.listen(16)
            self.sock.settimeout(0.2)
        except BaseException:
            self.sock.close()
            raise
        self.thread = threading.Thread(target=self._accept, daemon=True)
        start_without_stop_signals(self.thread)

    def _accept(self):
        while self.alive:
            try:
                sock, peer = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            sock.setblocking(True)
            with self.lock:
                auto = self.held == 0
                self.held = max(0, self.held - 1)
                self.conns.append(BackendConn(sock, peer, auto))

    def hold_next(self, n: int = 1):
        """The next `n` connections are answered by the test."""
        with self.lock:
            self.held += n

    def count(self) -> int:
        with self.lock:
            return len(self.conns)

    def first_chunk(self, marker: bytes):
        """The first-chunk time of the connection whose bytes hold `marker`,
        or None."""
        with self.lock:
            conns = list(self.conns)
        for c in conns:
            with c.lock:
                if marker in c.data:
                    return c.first
        return None

    def conn(self, i: int, what: str, timeout: float = HTTPS_WAIT_S) -> BackendConn:
        """Connection number `i` (from 0), once accepted."""
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                if len(self.conns) > i:
                    return self.conns[i]
            if time.monotonic() > deadline:
                raise Fail(f"{what}: no backend connection number {i} (the backend saw {self.count()})")
            time.sleep(0.02)

    def close(self):
        self.alive = False
        self.thread.join(1.0)
        self.sock.close()
        with self.lock:
            conns = list(self.conns)
        for c in conns:
            c.close()


class InsideTap:
    """The inside NIC on a second tap in the test netns (the https boots;
    the VPN boots keep the dgram inside host): the kernel end is the backend
    host with the configured neighbour address, and the gateway's inside MAC
    is static, as the outside tap's router side is."""

    def __init__(self):
        sh("ip", "tuntap", "add", "dev", INSIDE_TAP, "mode", "tap")
        try:
            sh("ip", "link", "set", INSIDE_TAP, "address", HOST_MAC.hex(":"))
            sh("ip", "addr", "add", f"{ip_str(HOST_IP)}/24", "dev", INSIDE_TAP)
            sh("ip", "link", "set", INSIDE_TAP, "up")
            sh("ip", "neigh", "replace", ip_str(INSIDE_IP), "lladdr", INSIDE_MAC.hex(":"), "dev", INSIDE_TAP,
               "nud", "permanent")
        except BaseException:
            self.close()
            raise

    def netdev(self) -> str:
        return f"tap,ifname={INSIDE_TAP},script=no,downscript=no"

    def close(self):
        subprocess.run(["ip", "link", "del", INSIDE_TAP], capture_output=True)


def tls_client(ca: str, timeout: float = HTTPS_WAIT_S, source: bytes = None) -> ssl.SSLSocket:
    """A verified TLS 1.3 connection from Python (OpenSSL 3.5's default
    groups offer X25519MLKEM768 first), for requests whose bytes must be
    exact; from `source` (one of CLIENT_IPS) if given, else the tap's
    address."""
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    raw = socket.create_connection((ip_str(GW_IP), HTTPS_PORT), timeout=timeout,
                                   source_address=(ip_str(source), 0) if source else None)
    try:
        return ctx.wrap_socket(raw, server_hostname=ip_str(GW_IP))
    except BaseException:
        raw.close()
        raise


def read_to_end(s: ssl.SSLSocket) -> bytes:
    got = bytearray()
    while True:
        chunk = s.recv(65536)
        if not chunk:
            return bytes(got)
        got += chunk


def tls_exchange(ca: str, request: bytes, what: str, timeout: float = HTTPS_WAIT_S) -> bytes:
    """`request` over a fresh verified connection, then everything the
    server sends until its close_notify."""
    try:
        with tls_client(ca, timeout) as s:
            s.sendall(request)
            return read_to_end(s)
    except OSError as e:
        raise Fail(f"{what}: {type(e).__name__}: {e}") from e


def https_url(host: str = None) -> str:
    return f"https://{host or ip_str(GW_IP)}:{HTTPS_PORT}/"


def curl(cacert: str, *args: str) -> subprocess.CompletedProcess:
    """curl offering X25519MLKEM768 only, verifying against `cacert`."""
    return subprocess.run(["curl", "--silent", "--show-error", "--max-time", str(HTTPS_WAIT_S),
                           "--curves", "X25519MLKEM768", "--cacert", cacert, *args],
                          capture_output=True, timeout=HTTPS_WAIT_S + 5)


CURLE_PEER_FAILED_VERIFICATION = 60


def verification_failed(what: str, r: subprocess.CompletedProcess):
    """A curl run that must have failed on certificate verification: exit
    60, or the verification error in stderr; any other failure (refused,
    reset, timed out) proves nothing about verification."""
    err = r.stderr.decode(errors="replace").strip()
    if r.returncode != CURLE_PEER_FAILED_VERIFICATION and not re.search(
            r"certificate verify failed|SSL certificate problem|no alternative certificate subject name", err):
        raise Fail(f"https {what}: curl failed with exit {r.returncode}, not on certificate verification "
                   f"(want {CURLE_PEER_FAILED_VERIFICATION}): {err}")


def curl_get(cacert: str) -> tuple:
    """A verified GET: (body, time_appconnect - time_connect in s)."""
    r = curl(cacert, "--write-out", "\n@@%{time_connect} %{time_appconnect}", https_url())
    if r.returncode != 0:
        raise Fail(f"https: curl failed ({r.returncode}): {r.stderr.decode(errors='replace').strip()}")
    body, _, timing = r.stdout.rpartition(b"\n@@")
    connect, appconnect = (float(x) for x in timing.split())
    return body, appconnect - connect


def s_client(*args: str, data: bytes = b"") -> str:
    """One s_client run to its end: `data` sent, then (with -ign_eof) its
    output until the server closes."""
    try:
        r = subprocess.run(["openssl", "s_client", "-connect", f"{ip_str(GW_IP)}:{HTTPS_PORT}", "-ign_eof", *args],
                           input=data, capture_output=True, timeout=HTTPS_WAIT_S + 5)
    except subprocess.TimeoutExpired as e:
        raise Fail(f"https: s_client {' '.join(args)} did not finish") from e
    return (r.stdout + r.stderr).decode(errors="replace")


def request_head(extra: str = "") -> bytes:
    return f"GET / HTTP/1.1\r\nHost: {ip_str(GW_IP)}\r\n{extra}\r\n".encode()


class SClient:
    """An interactive s_client (commands on: `k`/`K` send KeyUpdate), its
    output read by a helper thread; killed by close()."""

    def __init__(self, *args: str):
        self.out = b""
        self.lock = threading.Lock()
        self.proc = subprocess.Popen(DIE_WITH_PARENT + ["openssl", "s_client", "-connect",
                                                        f"{ip_str(GW_IP)}:{HTTPS_PORT}", *args],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        start_without_stop_signals(threading.Thread(target=self._drain, daemon=True))

    def _drain(self):
        while True:
            try:
                chunk = os.read(self.proc.stdout.fileno(), 65536)
            except OSError:
                return
            if not chunk:
                return
            with self.lock:
                self.out += chunk

    def wait_for(self, pattern: bytes, what: str, timeout: float = HTTPS_WAIT_S) -> re.Match:
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                m = re.search(pattern, self.out)
            if m:
                return m
            if time.monotonic() > deadline:
                raise Fail(f"{what}: s_client did not print {pattern!r}")
            time.sleep(0.05)

    def handshake(self, what: str):
        m = self.wait_for(rb"Verify return code: (\d+)", what)
        if m.group(1) != b"0":
            raise Fail(f"{what}: s_client verify return code {m.group(1).decode()}")

    def send(self, data: bytes):
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def key_update(self, cmd: bytes, what: str):
        """One KeyUpdate (s_client reads a command per stdin read, so each
        waits for the previous one's KEYUPDATE line)."""
        with self.lock:
            n = self.out.count(b"KEYUPDATE")
        self.send(cmd + b"\n")
        deadline = time.monotonic() + HTTPS_WAIT_S
        while True:
            with self.lock:
                if self.out.count(b"KEYUPDATE") > n:
                    return
            if time.monotonic() > deadline:
                raise Fail(f"{what}: s_client did not send it")
            time.sleep(0.05)

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        with contextlib.suppress(OSError):
            self.proc.stdin.close()


def hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
    """RFC 8446 section 7.1 with SHA-256, empty context; one HMAC block is
    every output this suite needs."""
    full = b"tls13 " + label
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:length]


# RFC 8448 section 3, "{server} derive write traffic keys for handshake
# data": the server handshake traffic secret (the PRK) and the AES-128-GCM
# key and IV the trace expands from it.
RFC8448_SERVER_HS = bytes.fromhex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
RFC8448_SERVER_HS_KEY = bytes.fromhex("3fce516009c21727d0f2e4e86ee403bc")
RFC8448_SERVER_HS_IV = bytes.fromhex("5d313eb2671276ee13000b30")
# tls-core's keylog fixture: OpenSSL's ChaCha20-Poly1305 secrets with their
# keys and IVs, under which its recorded records decrypt (tls-core's tests).
KEYLOG_FIXTURE = os.path.join(ROOT, "crates/tls-core/src/testdata/keylog.txt")


def check_secret_forms():
    """The positive control for the residue needles' key and IV forms (M6
    code review T10): `hkdf_expand_label` reproduces RFC 8448's key and IV,
    and every 32-byte ChaCha20 key and IV of the keylog fixture, so a needle
    derived wrongly cannot pass for one that is absent."""
    if (hkdf_expand_label(RFC8448_SERVER_HS, b"key", 16), hkdf_expand_label(RFC8448_SERVER_HS, b"iv", 12)) != \
            (RFC8448_SERVER_HS_KEY, RFC8448_SERVER_HS_IV):
        raise Fail("residue: hkdf_expand_label differs from RFC 8448's handshake key and IV")
    fixture = {}
    for line in open(KEYLOG_FIXTURE):
        f = line.split()
        if f and f[0] in ("SECRET", "KEY", "IV"):
            fixture[f[0], f[1]] = bytes.fromhex(f[2])
    names = [n for kind, n in fixture if kind == "SECRET"]
    if not names:
        raise Fail(f"residue: {KEYLOG_FIXTURE} has no secrets; the key and IV forms are unchecked")
    for n in names:
        forms = secret_forms(n, fixture["SECRET", n])
        if (forms[f"{n} key"], forms[f"{n} iv"]) != (fixture["KEY", n], fixture["IV", n]):
            raise Fail(f"residue: the key or IV derived from {n} differs from the keylog fixture's")


def keylog(path: str) -> dict:
    """label -> secrets (in order) from an SSLKEYLOGFILE of one connection."""
    out = {}
    for line in open(path):
        parts = line.split()
        if len(parts) == 3 and not line.startswith("#"):
            out.setdefault(parts[0], []).append(bytes.fromhex(parts[2]))
    return out


def secret_forms(name: str, secret: bytes) -> dict:
    """A traffic secret and the ChaCha20-Poly1305 record key and IV it gives
    (RFC 8446 section 7.3): every stored form `tls` derives from it."""
    return {name: secret, f"{name} key": hkdf_expand_label(secret, b"key", 32),
            f"{name} iv": hkdf_expand_label(secret, b"iv", 12)}


def scan_snapshot(mon: Monitor, scratch: str, what: str, absent: dict, present: dict, counts: dict = None):
    """One snapshot of all of guest RAM: each `absent` needle occurs nowhere,
    each `present` one (the controls: the scan covers the memory that would
    hold the needles) occurs, and each `counts` needle exactly as often as
    given."""
    base, size = GUEST_RAM
    ram = mon.pmem(base, size, scratch)
    try:
        for name, needle in present.items():
            if ram.find(needle) < 0:
                raise Fail(f"{what}: {name} not found in guest RAM; the scan proves nothing")
        for name, (needle, want) in (counts or {}).items():
            n = ram.count(needle)
            if n != want:
                raise Fail(f"{what}: {name} occurs {n} time(s) in guest RAM, want exactly {want}")
        for name, needle in absent.items():
            at = ram.find(needle)
            if at >= 0:
                raise Fail(f"{what}: {name} still in guest RAM at {base + at:#x}")
    finally:
        del ram


def https_handshake_cases(con: Console, deploy: str, other_ca: str, backend: Backend, passed: list):
    """M6 plan C7 integration and strategy cases 1, 3 and 4: s_client and
    curl complete X25519MLKEM768 handshakes and get the backend's response
    through the proxy, curl's body byte for byte, curl verifying the chain
    and the IP name, the backend's peer the inside address; a wrong CA or
    name fails curl; a classical-only client gets handshake_failure and the
    NoPqGroup audit (L14); a TLS 1.2-only client protocol_version."""
    ca = os.path.join(deploy, "devca.pem")
    before = backend.count()
    out = s_client("-groups", "X25519MLKEM768", "-CAfile", ca, "-verify_return_error", data=request_head())
    if not re.search(r"Negotiated TLS1\.3 group: X25519MLKEM768\n", out):
        raise Fail(f"https: s_client did not negotiate X25519MLKEM768:\n{out[-2000:]}")
    if "Verify return code: 0 (ok)" not in out or "HTTP/1.1 200 OK\r\n" not in out:
        raise Fail(f"https: s_client did not verify the chain or got no response:\n{out[-2000:]}")
    body, _ = curl_get(ca)
    if body != backend_body():
        raise Fail(f"https: curl got a body of {len(body)} bytes, want the backend's {len(backend_body())} "
                   "byte for byte")
    peers = {backend.conn(i, "https").peer[0] for i in range(before, before + 2)}
    if peers != {ip_str(INSIDE_IP)}:
        raise Fail(f"https: the backend saw peers {sorted(peers)}, want only the inside address {ip_str(INSIDE_IP)}")
    passed.append("https tls handshake")
    print("\nPASS [https: s_client and curl complete X25519MLKEM768, chain and IP name verified, the backend's "
          "body through the proxy]")

    wrong_ca = curl(other_ca, https_url())
    if wrong_ca.returncode == 0:
        raise Fail("https: curl accepted the server against another deployment's CA")
    verification_failed("a wrong CA", wrong_ca)
    wrong_name = curl(ca, "--resolve", f"gateway.example:{HTTPS_PORT}:{ip_str(GW_IP)}", https_url("gateway.example"))
    if wrong_name.returncode == 0:
        raise Fail("https: curl accepted the certificate for a name it does not carry")
    verification_failed("a wrong name", wrong_name)
    passed.append("https wrong ca or name")
    print("\nPASS [https: a wrong CA and a wrong name each fail curl's verification]")

    mark = con.mark()
    out = s_client("-groups", "X25519", data=request_head())
    if not re.search(r"alert handshake failure|SSL alert number 40\b", out):
        raise Fail(f"https: a classical-only client did not get handshake_failure:\n{out[-2000:]}")
    con.wait_for(r"audit: src=tls TlsRefused\(NoPqGroup\) total=1 lost=\d+", since=mark)
    passed.append("https no pq group")
    print("\nPASS [https: -groups X25519 gets handshake_failure, TlsRefused(NoPqGroup) audited (L14)]")

    mark = con.mark()
    out = s_client("-tls1_2", data=request_head())
    if not re.search(r"alert protocol version|SSL alert number 70\b", out):
        raise Fail(f"https: a TLS 1.2-only client did not get protocol_version:\n{out[-2000:]}")
    con.wait_for(r"audit: src=tls TlsRefused\(NoTls13\) total=1 lost=\d+", since=mark)
    passed.append("https tls 1.2 refused")
    print("\nPASS [https: a TLS 1.2-only client gets protocol_version, TlsRefused(NoTls13) audited]")


def backend_exchange(ca: str, backend: Backend, request: bytes, what: str,
                     timeout: float = HTTPS_WAIT_S) -> tuple:
    """`request` through the proxy as one backend connection: (what the
    backend received, what the client received)."""
    before = backend.count()
    got = tls_exchange(ca, request, what, timeout)
    conn = backend.conn(before, what)
    data = conn.wait(lambda d, ended: ended is not None, f"{what}: the backend connection's end")
    if backend.count() != before + 1:
        raise Fail(f"{what}: the backend saw {backend.count() - before} connections, want 1")
    return data, got, conn


def https_rewrite_case(con: Console, deploy: str, backend: Backend, passed: list):
    """Strategy case 2 (C9, C10): the backend receives exactly `rewrite`'s
    bytes — every hop-by-hop and forwarding field gone, X-Forwarded-For the
    client's address, X-Forwarded-Proto https, Connection: close — from the
    inside address and a TLS_PORTS port, and the client exactly the
    backend's response; POST bodies of 0, 1 and MAX_BODY bytes arrive
    exactly, nothing after them; MAX_BODY + 1 is refused with 413 at head
    time, before any backend connection."""
    ca = os.path.join(deploy, "devca.pem")
    tls_ports = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))["gateway"]["tls_ports"]
    host = b"Host: " + ip_str(GW_IP).encode()
    request = (b"GET /path?q=1 HTTP/1.1\r\n" + host + b"\r\nUser-Agent: kozane-it\r\nX-Custom: kept\r\n"
               b"Connection: keep-alive, X-Hop\r\nX-Hop: dropped\r\nKeep-Alive: timeout=5\r\nTE: trailers\r\n"
               b"Trailer: X-T\r\nProxy-Authorization: Basic eA==\r\nProxy: http://198.51.100.1/\r\n"
               b"Forwarded: for=198.51.100.6\r\nX-Forwarded-For: 198.51.100.6\r\nX-Forwarded-Proto: http\r\n"
               b"X-Real-IP: 198.51.100.6\r\n\r\n")
    want = forwarded_head([b"GET /path?q=1 HTTP/1.1", host, b"User-Agent: kozane-it", b"X-Custom: kept"])
    data, got, conn = backend_exchange(ca, backend, request, "https rewrite")
    if data != want:
        raise Fail(f"https rewrite: the backend received {data!r}, want exactly {want!r}")
    if conn.peer[0] != ip_str(INSIDE_IP) or not 0 <= conn.peer[1] - tls_ports["start"] < tls_ports["count"]:
        raise Fail(f"https rewrite: the backend's peer is {conn.peer}, want {ip_str(INSIDE_IP)} from TLS_PORTS")
    if got != backend_response(want):
        raise Fail(f"https rewrite: the client received {len(got)} bytes, want the backend's response exactly")
    passed.append("https proxy rewrite")
    print("\nPASS [https rewrite: the backend received exactly rewrite's bytes from the inside address]")

    max_body = rust_size(HTTP_WIRE, "MAX_BODY")
    lifetime = rust_const(TLS_CONN, "LIFETIME_NS") / NS
    for length in (0, 1, max_body):
        body = secrets.token_bytes(length)
        head = [b"POST /up HTTP/1.1", host, b"Content-Length: %d" % length]
        # Bytes after the body (a pipelined request) must never go on.
        request = b"".join(line + b"\r\n" for line in head) + b"\r\n" + body + b"GET /smuggled HTTP/1.1\r\n\r\n"
        start, before = time.monotonic(), backend.count()
        try:
            data, got, _ = backend_exchange(ca, backend, request, f"https post {length}", timeout=lifetime)
        except Fail as e:
            # The body stalled: the backend holds the head and part of the
            # body, and the exchange failed (the client reset by the idle
            # timeout, or a wait ran out). Any other failure is its own.
            seen = backend.conns[before].snapshot()[0] if backend.count() > before else b""
            fwd = forwarded_head(head)
            if length > 0 and seen.startswith(fwd) and len(seen) < len(fwd) + length:
                raise Fail(f"https post: the POST body of {length} bytes stalled after {len(seen) - len(fwd)} bytes "
                           f"at the backend ({e})") from e
            raise
        if data != forwarded_head(head) + body:
            raise Fail(f"https post: the POST body of {length} bytes reached the backend as {len(data)} bytes, "
                       "not exactly rewrite's head and the body")
        if got != backend_response(forwarded_head(head) + body):
            raise Fail(f"https post: the response to the POST of {length} bytes is not the backend's")
        print(f"\nhttps post: {length} bytes in {time.monotonic() - start:.1f} s", flush=True)
    passed.append("https post bodies")
    print(f"\nPASS [https post: bodies of 0, 1 and {max_body} bytes reached the backend exactly]")

    before, mark = backend.count(), con.mark()
    big = os.path.join(deploy, "post-over-max.bin")
    with open(big, "wb") as f:
        f.write(b"x" * (max_body + 1))
    try:
        r = curl(ca, "-H", "Expect:", "--data-binary", f"@{big}", "--output", "/dev/null",
                 "--write-out", "%{http_code}", https_url())
    finally:
        os.unlink(big)
    # curl may also report its upload cut short once the server closed.
    if r.stdout != b"413":
        raise Fail(f"https post: MAX_BODY + 1 got status {r.stdout!r} (curl exit {r.returncode}), want 413")
    con.wait_for(r"audit: src=tls HttpRefused\(413\) total=1 lost=\d+", since=mark)
    if backend.count() != before:
        raise Fail("https post: MAX_BODY + 1 reached the backend; 413 must be decided at head time")
    passed.append("https body 413 at head time")
    print("\nPASS [https post: MAX_BODY + 1 refused with 413 at head time, no backend connection]")


def https_smuggling_cases(deploy: str, backend: Backend, passed: list):
    """Strategy case 5 (C9): each smuggling or header form gets its status
    and never reaches the backend: after each, a valid request makes the
    backend's log grow by exactly that one connection (the barrier). A
    spoofed Forwarded is not refused: it is forwarded with the field gone."""
    ca = os.path.join(deploy, "devca.pem")
    host = b"Host: " + ip_str(GW_IP).encode() + b"\r\n"
    refused = [
        ("TE+CL", b"POST / HTTP/1.1\r\n" + host + b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n", 501),
        ("duplicate CL", b"POST / HTTP/1.1\r\n" + host + b"Content-Length: 4\r\nContent-Length: 4\r\n\r\n", 400),
        ("obs-fold", b"GET / HTTP/1.1\r\n" + host + b"X-A: a\r\n b\r\n\r\n", 400),
        ("Connection: content-length", b"GET / HTTP/1.1\r\n" + host + b"Connection: content-length\r\n\r\n", 400),
        ("underscore name", b"GET / HTTP/1.1\r\n" + host + b"X_Forwarded_For: 198.51.100.6\r\n\r\n", 400),
    ]
    valid = b"GET /barrier HTTP/1.1\r\n" + host + b"\r\n"
    for name, request, status in refused:
        before = backend.count()
        got = tls_exchange(ca, request, f"https smuggling {name}")
        if not got.startswith(b"HTTP/1.1 %d " % status):
            raise Fail(f"https smuggling: {name} got {got[:40]!r}, want status {status}")
        data, _, _ = backend_exchange(ca, backend, valid, f"https smuggling {name} barrier")
        if backend.count() != before + 1 or not data.startswith(b"GET /barrier "):
            raise Fail(f"https smuggling: {name} reached the backend")
    spoofed = b"GET /fwd HTTP/1.1\r\n" + host + b"Forwarded: for=198.51.100.6;proto=http\r\n\r\n"
    data, got, _ = backend_exchange(ca, backend, spoofed, "https smuggling spoofed Forwarded")
    if not got.startswith(b"HTTP/1.1 200 ") or b"198.51.100.6" in data or b"orwarded:" in data:
        raise Fail(f"https smuggling: a spoofed Forwarded reached the backend as {data!r}")
    passed.append("https smuggling refused")
    print("\nPASS [https smuggling: TE+CL, duplicate CL, obs-fold, Connection: content-length and an underscore "
          "name refused before the backend; a spoofed Forwarded stripped]")


def head_of(length: int) -> bytes:
    """A complete request head of exactly `length` bytes."""
    start = b"GET / HTTP/1.1\r\nHost: " + ip_str(GW_IP).encode() + b"\r\nX-Pad: "
    return start + b"a" * (length - len(start) - 4) + b"\r\n\r\n"


def https_head_limit_case(con: Console, deploy: str, backend: Backend, passed: list):
    """Strategy case 6 (C9): a head of 8 KiB + 1 is refused with 431 before
    any backend connection; one of exactly 8 KiB reaches the backend."""
    ca = os.path.join(deploy, "devca.pem")
    max_head = rust_size(HTTP_WIRE, "MAX_HEAD")
    before, mark = backend.count(), con.mark()
    got = tls_exchange(ca, head_of(max_head + 1), "https head limit")
    if not got.startswith(b"HTTP/1.1 431 "):
        raise Fail(f"https head limit: a head of {max_head + 1} bytes got {got[:40]!r}, want 431")
    con.wait_for(r"audit: src=tls HttpRefused\(431\) total=1 lost=\d+", since=mark)
    data, got, _ = backend_exchange(ca, backend, head_of(max_head), "https head limit (allow side)")
    if backend.count() != before + 1 or not got.startswith(b"HTTP/1.1 200 ") or not data.startswith(b"GET / "):
        raise Fail(f"https head limit: a head of exactly {max_head} bytes did not reach the backend alone")
    passed.append("https head 431")
    print(f"\nPASS [https head limit: {max_head + 1} bytes refused with 431, {max_head} bytes proxied]")


def https_backend_reset_case(con: Console, deploy: str, backend: Backend, sniffer: Sniffer, passed: list):
    """Strategy case 13 (C10, T-R3-9, T-N8): the backend resets the
    connection (SO_LINGER 0) mid-response: s_client sees no close_notify
    and its read fails with ECONNRESET, and the sniffer sees the server's
    RST. Then a client's FIN before the response ends: the backend sees
    its connection aborted."""
    ca = os.path.join(deploy, "devca.pem")
    what = "https backend reset"
    i, start = backend.count(), len(sniffer.since(0))
    backend.hold_next()
    c = SClient("-msg", "-groups", "X25519MLKEM768", "-CAfile", ca, "-verify_return_error")
    try:
        c.handshake(what)
        port = client_port(sniffer, start, what)
        c.send(request_head())
        conn = backend.conn(i, what)
        conn.wait(lambda d, _: d.endswith(b"\r\n\r\n"), f"{what}: the request head")
        conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\npartial-response", what)
        c.wait_for(rb"partial-response", f"{what}: the response's start")
        conn.reset(b"", what)
        end = c.wait_for(rb"read:errno=(\d+)|<<< [^\n]*Alert[^\n]*close_notify", f"{what}: s_client's read ending")
        if end.group(1) is None:
            raise Fail(f"{what}: s_client received close_notify after the backend's RST; the truncation is hidden")
        if int(end.group(1)) != errno.ECONNRESET:
            raise Fail(f"{what}: s_client's read failed with errno {end.group(1).decode()}, want ECONNRESET")
        wait_server_rst(sniffer, start, port, HTTPS_WAIT_S, what)
    finally:
        c.close()
    con.wait_for(r"audit: src=tls TlsClosed\(BackendRst\) total=1 lost=\d+")
    passed.append("https backend reset truncates")
    print("\nPASS [https backend reset: no close_notify, ECONNRESET at the client, the server's RST seen]")

    what = "https client fin"
    i = backend.count()
    backend.hold_next()
    try:
        s = tls_client(ca)
    except OSError as e:
        raise Fail(f"{what}: {type(e).__name__}: {e}") from e
    with s:
        s.sendall(request_head())
        conn = backend.conn(i, what)
        conn.wait(lambda d, _: d.endswith(b"\r\n\r\n"), f"{what}: the request head")
        conn.send(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\npartial-response", what)
        got = b""
        while b"partial-response" not in got:
            chunk = s.recv(65536)
            if not chunk:
                raise Fail(f"{what}: the connection ended before the response's start")
            got += chunk
        # A TCP FIN without close_notify (the TLS layer dropped first).
        s.shutdown(socket.SHUT_WR)
        conn.wait(lambda _, ended: ended == "reset", f"{what}: the backend's connection aborted")
    passed.append("https client fin aborts backend")
    print("\nPASS [https client fin: the backend's connection aborted]")


def https_probe_case(con: Console, deploy: str, passed: list):
    """The probe (M6 plan C10, D3) and its canary (T-R3-8, T-N14): every
    handshake of PROBE_HANDSHAKES within a third of the Rust handshake
    timeout, so an eroded margin on a slower host fails by name rather than
    as a flaky timeout. Records the times and `tls`'s TlsSign high-water
    (the SIGN_COST_NS measurement)."""
    ca = os.path.join(deploy, "devca.pem")
    limit = rust_const(TLS_CONN, "HANDSHAKE_TIMEOUT_NS") / NS / 3
    mark = con.mark()
    times = []
    for _ in range(PROBE_HANDSHAKES):
        body, t = curl_get(ca)
        if body != backend_body():
            raise Fail(f"https probe: curl got a body of {len(body)} bytes, want the backend's")
        times.append(t)
    # A high-water line is emitted only when a sign exceeds every earlier
    # one, so the probe's own signs may print none; the boot's last line is
    # the maximum over all of them, the probe's included (code review T9).
    signs = [int(us) for us in con.count(r"audit: src=tls TlsSignHighWater us=(\d+) ")]
    print(f"\nhttps probe: handshake (appconnect - connect) s: {', '.join(f'{t:.3f}' for t in times)}; "
          f"max {max(times):.3f}, limit {limit:.3f}; TlsSignHighWater us: {signs}", flush=True)
    if not signs:
        raise Fail("https probe: tls never audited TlsSignHighWater")
    if max(times) > limit:
        raise Fail(f"https probe: probe margin exceeded: a handshake took {max(times):.3f} s, "
                   f"above a third of HANDSHAKE_TIMEOUT_NS ({limit:.3f} s)")
    if con.count(r"audit: src=tls unknown code", since=mark):
        raise Fail("https probe: tls raised an audit code audit cannot name")
    passed.append("https probe canary")
    print("\nPASS [https probe: every handshake within a third of the handshake timeout]")


def tls_scalar_count_case(mon: Monitor, deploy: str, passed: list):
    """M6 plan T8, F21, C12: after handshakes the client observed (the
    probe's), the TLS scalar occurs exactly once big-endian (`tlskey`'s
    plaintext) and never little-endian (HACL's limbs) in guest RAM; `key`'s
    blob holds none by construction."""
    with open(os.path.join(deploy, "tls-secrets.bin"), "rb") as f:
        scalar = f.read()[TLS_BLOB_TLS_PRIVATE]
    if not any(scalar):
        raise Fail("tls scalar count: the needle is all zero")
    scan_snapshot(mon, os.path.join(deploy, "pmem-tls.bin"), "tls scalar count", {}, {},
                  {"the TLS scalar (big-endian)": (scalar, 1), "the TLS scalar (little-endian)": (scalar[::-1], 0)})
    passed.append("tls scalar count")
    print("\nPASS [tls scalar: once big-endian, never little-endian in guest RAM]")


def tls_stack_headroom_case(con: Console, passed: list):
    """The C8 headroom rule (M4) for `tls`: after the probe's handshakes its
    StackHighWater reaches at least the exchange's scrub depth (else the
    probe is not measuring) and leaves STACK_HEADROOM_MIN of the system
    file's stack_size free. Marks are audited on timer ticks."""
    text = open(os.path.join(ROOT, "crates/tls-core/src/hybrid.rs")).read()
    m = re.search(r"pub const SCRUB_DEPTH_EXCHANGE: usize = (\d+) \* 1024;", text)
    if not m:
        raise Fail("SCRUB_DEPTH_EXCHANGE not found in crates/tls-core/src/hybrid.rs")
    floor, size = int(m.group(1)) * 1024, system_stack_size("tls")
    deadline = time.monotonic() + 3 * TIMER_TICK_S
    while True:
        marks = [int(b) for b in con.count(r"audit: src=tls StackHighWater bytes=(\d+) ")]
        if marks and max(marks) >= floor:
            break
        if time.monotonic() > deadline:
            raise Fail(f"tls: stack high-water {max(marks, default=0)} B is below its scrub depth {floor}; "
                       "the probe is not measuring")
        time.sleep(0.1)
    hw = max(marks)
    print(f"\ntls: stack high-water {hw} B of {size} B, {size - hw} B free", flush=True)
    if size - hw < STACK_HEADROOM_MIN:
        raise Fail(f"tls: {size - hw} B of stack free, want at least {STACK_HEADROOM_MIN}")
    passed.append("tls stack headroom")
    print("\nPASS [tls stack: reaches the exchange scrub, headroom kept]")


def test_https(pkg: "Package", deploy: str, other_ca: str, passed: list):
    """Boot "https" (M6 plan C3, C7, C9, C10): `tls` on the outside tap,
    proxying to the raw backend on the inside tap."""
    tap = Tap()
    inside = backend = sniffer = None
    monitor = os.path.join(deploy, "monitor.sock")
    try:
        inside = InsideTap()
        backend = Backend()
        child, con = boot(pkg, tap.netdev(), inside.netdev(), monitor)
    except BaseException:
        close_all(backend, inside, tap)
        raise
    try:
        sniffer = Sniffer(HTTPS_PORT, proto=6)
        wait_tap_ready(tap, con)
        con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        mon = Monitor(monitor)
        https_handshake_cases(con, deploy, other_ca, backend, passed)
        https_rewrite_case(con, deploy, backend, passed)
        https_smuggling_cases(deploy, backend, passed)
        https_head_limit_case(con, deploy, backend, passed)
        https_backend_reset_case(con, deploy, backend, sniffer, passed)
        https_probe_case(con, deploy, passed)
        tls_stack_headroom_case(con, passed)
        tls_scalar_count_case(mon, deploy, passed)
    finally:
        try:
            with signals_held():
                close_all(sniffer)
                kill(child)
                close_all(backend, inside, tap)
        except SystemExit:
            close_all(sniffer)
            kill(child)
            close_all(backend, inside, tap)
            raise


def tcp_fields(frame: bytes):
    """(src ip, sport, dst ip, dport, flags, seq) of an IPv4/TCP frame, or
    None."""
    if len(frame) < 54 or frame[12:14] != b"\x08\x00" or frame[23] != 6:
        return None
    t = 14 + (frame[14] & 0xF) * 4
    sport, dport, seq, _, _, flags = struct.unpack("!HHIIBB", frame[t:t + 14])
    return frame[26:30], sport, frame[30:34], dport, flags, seq


def tcp_payload(frame: bytes) -> bytes:
    """The payload of an IPv4/TCP frame (tcp_fields accepted it)."""
    total = struct.unpack("!H", frame[16:18])[0]
    t = 14 + (frame[14] & 0xF) * 4
    return frame[t + (frame[t + 12] >> 4) * 4:14 + total]


def barrier_tcp(src_ip: bytes, sport: int, flags: int, seq: int, ack: int = 0) -> bytes:
    """A segment from `src_ip` (an address the boot uses for nothing else)
    to the HTTPS port, framed as the router would."""
    seg = struct.pack("!HHIIBBHHH", sport, HTTPS_PORT, seq, ack, 5 << 4, flags, 65535, 0, 0)
    c = csum(src_ip + GW_IP + struct.pack("!BBH", 0, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("!H", c) + seg[18:]
    return eth(GW_MAC, PEER_MAC, 0x0800, ip_hdr(src_ip, GW_IP, 6, len(seg)) + seg)


def wait_server_rst(sniffer: "Sniffer", start: int, port: int, timeout: float, what: str, dst: bytes = None):
    """The server's RST to the client's `port` (at `dst`, if given), seen
    on the tap after `start`."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sniffer.check_drops()
        for _, f, outgoing in sniffer.since(start):
            t = tcp_fields(f)
            if (not outgoing and t and t[0] == GW_IP and t[1] == HTTPS_PORT and t[3] == port
                    and t[4] & TCP_RST and dst in (None, t[2])):
                return
        time.sleep(0.05)
    raise Fail(f"{what}: no RST from the server to port {port}")


def barrier_syn(tap: Tap, sniffer: "Sniffer", what: str):
    """The C8 barrier (T-R3-3, T-R5-3): a SYN to the HTTPS port from an
    address the boot uses for nothing else, retried a bounded number of
    times, answered (SYN-ACK or RST). `tls` handles it in a later pass than
    the one that sent the abort RST, so that socket's release (storage
    wiped) is done. A SYN-ACK is reset so the listener is free again."""
    for i in range(BARRIER_SYN_TRIES):
        start = len(sniffer.since(0))
        sport, isn = 50000 + i, secrets.randbits(32)
        tap.send(barrier_tcp(BARRIER_IP, sport, TCP_SYN, isn))
        deadline = time.monotonic() + BARRIER_SYN_WAIT_S
        while time.monotonic() < deadline:
            sniffer.check_drops()
            for _, f, outgoing in sniffer.since(start):
                t = tcp_fields(f)
                if not outgoing and t and t[2] == BARRIER_IP and t[3] == sport and t[4] & (TCP_SYN | TCP_RST):
                    if t[4] & TCP_SYN:
                        tap.send(barrier_tcp(BARRIER_IP, sport, TCP_RST, (isn + 1) & 0xFFFFFFFF))
                    return
            time.sleep(0.02)
    raise Fail(f"{what}: barrier SYN unanswered")


def client_port(sniffer: "Sniffer", start: int, what: str) -> int:
    """The source port of the first SYN to the HTTPS port from the tap's
    address after `start`."""
    for _, f, outgoing in sniffer.since(start):
        t = tcp_fields(f)
        if outgoing and t and t[0] == PEER_IP and t[3] == HTTPS_PORT and t[4] & (TCP_SYN | TCP_ACK) == TCP_SYN:
            return t[1]
    raise Fail(f"{what}: no SYN from the client seen")


def connect_diagnosis(con: Console, sniffer: "Sniffer", start: int) -> str:
    """What a failed connect to the HTTPS port left behind (M6 code review
    T4): whether its SYNs crossed the tap and what the gateway answered,
    the sniffer's drops, and the TcpLimited and TlsClosed audits since
    boot. Read once, after the failure: no retry, no wait."""
    syns, answers = [], []
    for _, f, outgoing in sniffer.since(start):
        t = tcp_fields(f)
        if not t:
            continue
        names = "|".join(n for n, bit in (("SYN", TCP_SYN), ("ACK", TCP_ACK), ("RST", TCP_RST), ("FIN", TCP_FIN))
                         if t[4] & bit) or "none"
        if outgoing and t[0] == PEER_IP and t[3] == HTTPS_PORT:
            syns.append(f"{names} from port {t[1]}")
        elif not outgoing and t[0] == GW_IP and t[1] == HTTPS_PORT:
            answers.append(f"{names} to port {t[3]}")
    try:
        sniffer.check_drops()
        drops = "no sniffer drops"
    except Fail as e:
        drops = str(e)
    audits = con.count(r"audit: src=\w+ (?:TcpLimited|TlsClosed)\(\w+\) total=\d+ lost=\d+")
    return (f"segments to the HTTPS port on the tap: {syns or 'none'}; the gateway's answers: {answers or 'none'}; "
            f"{drops}; TcpLimited/TlsClosed audits since boot: {audits or 'none'}")


def slowloris_case(con: Console, sniffer: "Sniffer", passed: list):
    """M6 plan case 11 (T12, T-N2, T-R3-1), first in its boot so no earlier
    case raises the code: one byte of a ClientHello record per interval,
    shorter than the handshake timeout, until past it; the connection ends
    (EOF or RST) no later than the timeout plus slack (bounded from above
    only), and the TlsTimeout(Handshake) line has total=1. A connect that
    fails names what the tap and the audit saw of it."""
    timeout = rust_const(TLS_CONN, "HANDSHAKE_TIMEOUT_NS") / NS
    # A ClientHello record header announcing 512 bytes, then its handshake
    # header and filler: never complete at this rate.
    trickle = bytes([22, 3, 1, 2, 0, 1, 0, 1, 252]) + b"\0" * 64
    sniffed = len(sniffer.since(0))
    try:
        s = socket.create_connection((ip_str(GW_IP), HTTPS_PORT), timeout=HTTPS_WAIT_S)
    except OSError as e:
        raise Fail(f"slowloris: no TCP connection to port {HTTPS_PORT}: {e}; "
                   f"{connect_diagnosis(con, sniffer, sniffed)}") from e
    start = time.monotonic()
    ended = False
    with s:
        s.settimeout(SLOWLORIS_INTERVAL_S)
        for b in trickle:
            if time.monotonic() - start > timeout + SLOWLORIS_SLACK_S:
                break
            try:
                s.send(bytes([b]))
                if s.recv(1) == b"":
                    ended = True
                    break
            except socket.timeout:
                continue
            except OSError:
                # RST (ECONNRESET) or a send after it (EPIPE).
                ended = True
                break
    if not ended:
        raise Fail(f"slowloris: still open {time.monotonic() - start:.1f} s after connecting "
                   f"(handshake timeout {timeout:.0f} s)")
    con.wait_for(r"audit: src=tls TlsTimeout\(Handshake\) total=1 lost=\d+", timeout=LINE_TIMEOUT_S)
    passed.append("https slowloris")
    print(f"\nPASS [slowloris: closed after {time.monotonic() - start:.1f} s, TlsTimeout(Handshake) total=1]")


def https_rst_inherit_case(con: Console, tap: Tap, sniffer: "Sniffer", backend: Backend, passed: list):
    """M6 code review F1: a connection reset in SYN-RECEIVED, then another
    client's SYN. p1's SYN is answered (admitted: its slot, source and
    per-source count held); then p1's RST (seq ISN + 1) and p2's SYN, from
    another address, back to back. Whether QEMU hands both to one ingress
    batch is timing, so the case judges what holds either way: p1's slot
    ends with TlsClosed(PeerReset) (inherited, it would end only at the
    handshake timeout), and no backend connection opens. One batch: p2 is
    aborted (a RST to it). Two: p2 is a fresh admission, answered, and is
    reset here. The decision itself is red-proved at unit level
    (`client_left_retarget`). Second in its boot, after slowloris, so its PeerReset
    is the boot's first (total=1, an emitted line)."""
    what = "https rst inherit"
    (ip1, port1), (ip2, port2) = INHERIT_SOURCES
    isn1, isn2 = secrets.randbits(32), secrets.randbits(32)
    mark, start, conns = con.mark(), len(sniffer.since(0)), backend.count()
    tap.send(barrier_tcp(ip1, port1, TCP_SYN, isn1))
    deadline = time.monotonic() + HTTPS_WAIT_S
    while not any(not outgoing and t and t[2] == ip1 and t[3] == port1 and t[4] & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK
                  for _, f, outgoing in sniffer.since(start) for t in (tcp_fields(f),)):
        if time.monotonic() > deadline:
            raise Fail(f"{what}: p1's SYN unanswered")
        sniffer.check_drops()
        time.sleep(0.02)
    burst = len(sniffer.since(0))
    tap.send(barrier_tcp(ip1, port1, TCP_RST, (isn1 + 1) & 0xFFFFFFFF))
    tap.send(barrier_tcp(ip2, port2, TCP_SYN, isn2))
    try:
        con.wait_for(r"audit: src=tls TlsClosed\(PeerReset\) total=\d+ lost=\d+", since=mark)
    except Fail as e:
        raise Fail(f"{what}: p1's slot did not end on its reset (p2 inherited it?): {e}") from e

    def to_p2(flags: int) -> bool:
        return any(not outgoing and t and t[2] == ip2 and t[3] == port2 and t[4] & flags == flags
                   for _, f, outgoing in sniffer.since(burst) for t in (tcp_fields(f),))
    deadline = time.monotonic() + HTTPS_WAIT_S
    while not (to_p2(TCP_RST) or to_p2(TCP_SYN | TCP_ACK)):
        if time.monotonic() > deadline:
            raise Fail(f"{what}: p2's SYN got neither a RST nor a SYN-ACK")
        sniffer.check_drops()
        time.sleep(0.02)
    batch = "one batch, p2 aborted" if to_p2(TCP_RST) else "two batches, p2 admitted afresh"
    if not to_p2(TCP_RST):
        tap.send(barrier_tcp(ip2, port2, TCP_RST, (isn2 + 1) & 0xFFFFFFFF))
    if backend.count() != conns:
        raise Fail(f"{what}: a backend connection opened for the reset client's listener")
    passed.append("https rst inherit")
    print(f"\nPASS [https rst inherit: p1's slot ended on its reset, no backend connection ({batch})]")


def https_residue_case(con: Console, mon: Monitor, tap: Tap, sniffer: "Sniffer", backend: Backend, deploy: str,
                       passed: list):
    """M6 plan C8 cases 1-3 (T6, T7, T-N2, T-N3, T-R3-2, T-N4), one
    connection A whose barriers are the backend's log: a POST head with
    Content-Length and a `Keep-Alive` marker (a field `rewrite` drops, so
    only `tls` ever holds it) and part of the body, logged by the backend
    (the server verified the client Finished and decrypted application
    data): both handshake secrets gone, CLIENT_TRAFFIC_SECRET_0 present,
    the marker already gone (the head is wiped once rewritten). Then `k`
    and more body, logged: client secret 0 gone, client secret 1 present.
    Then `K` and the rest of the body, logged, and the backend's first
    response bytes, which `tls` sends after its own KeyUpdate: server
    secret 0 and client secret 1 gone, server secret 1 and client secret 2
    present. Then the backend finishes: close_notify, the abort RST, a
    fresh SYN from an unused address answered (the socket released, its
    storage wiped); every secret of A, its record keys and IVs, and the
    marker are gone, while a live connection B, held in response streaming
    by the backend, has its CLIENT_TRAFFIC_SECRET_0 present (the control)
    and its own marker gone (rewritten). Neither marker reaches the
    backend."""
    check_secret_forms()
    ca = os.path.join(deploy, "devca.pem")
    marker, marker_b = secrets.token_hex(16), secrets.token_hex(16)
    log_a, log_b = (os.path.join(deploy, f"keylog-{n}.txt") for n in "ab")
    pmem = os.path.join(deploy, "pmem-residue.bin")
    idle = rust_const(TLS_CONN, "IDLE_TIMEOUT_NS") / NS
    for p in (log_a, log_b):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(p)
    # Three body parts; s_client takes a write starting with a command
    # letter (k, K, Q, R, ...) as a command, so none does.
    parts = [b"x" * 100, b"y" * 100, b"z" * 100]
    a = b = None
    try:
        i, start = backend.count(), len(sniffer.since(0))
        backend.hold_next()
        a = SClient("-groups", "X25519MLKEM768", "-CAfile", ca, "-verify_return_error", "-keylogfile", log_a)
        a.handshake("residue: connection A")
        port = client_port(sniffer, start, "residue: connection A")
        head = (f"POST /residue HTTP/1.1\r\nHost: {ip_str(GW_IP)}\r\nKeep-Alive: {marker}\r\n"
                f"Content-Length: {sum(map(len, parts))}\r\n\r\n").encode()
        a.send(head + parts[0])
        conn_a = backend.conn(i, "residue: connection A")
        conn_a.wait(lambda d, _: b"\r\n\r\n" in d and d.endswith(parts[0]), "residue: connection A's head logged")
        logged = keylog(log_a)
        need = ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0",
                "SERVER_TRAFFIC_SECRET_0")
        if any(len(logged.get(k, [])) != 1 for k in need):
            raise Fail(f"residue: connection A's keylog lacks one of {need}: {sorted(logged)}")
        c0, s0 = logged["CLIENT_TRAFFIC_SECRET_0"][0], logged["SERVER_TRAFFIC_SECRET_0"][0]
        c1 = hkdf_expand_label(c0, b"traffic upd", 32)
        c2 = hkdf_expand_label(c1, b"traffic upd", 32)
        s1 = hkdf_expand_label(s0, b"traffic upd", 32)
        handshake = {}
        for name, label in (("client handshake secret", "CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
                            ("server handshake secret", "SERVER_HANDSHAKE_TRAFFIC_SECRET")):
            handshake.update(secret_forms(f"connection A's {name}", logged[label][0]))
        scan_snapshot(mon, pmem, "residue after the head", {"marker": marker.encode(), **handshake},
                      {"connection A's client secret 0 (live)": c0})
        passed.append("https residue handshake secrets")
        print("\nPASS [https residue: after the head, the handshake secrets and the marker gone, client secret 0 "
              "held]")

        a.key_update(b"k", "residue: connection A's KeyUpdate")
        a.send(parts[1])
        conn_a.wait(lambda d, _: d.endswith(parts[0] + parts[1]), "residue: connection A's body after k logged")
        scan_snapshot(mon, pmem, "residue after k", secret_forms("connection A's client secret 0", c0),
                      {"connection A's client secret 1 (live)": c1})
        passed.append("https residue client key update")
        print("\nPASS [https residue: after k, client secret 0 gone, client secret 1 held]")

        a.key_update(b"K", "residue: connection A's requested KeyUpdate")
        a.send(parts[2])
        conn_a.wait(lambda d, _: d.endswith(b"".join(parts)), "residue: connection A's body after K logged")
        conn_a.send(b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\n\r\nresidue-part-1", "residue: connection A")
        a.wait_for(rb"residue-part-1", "residue: connection A's response start (sent under server secret 1)")
        scan_snapshot(mon, pmem, "residue after K",
                      {**secret_forms("connection A's server secret 0", s0),
                       **secret_forms("connection A's client secret 1", c1)},
                      {"connection A's server secret 1 (live)": s1, "connection A's client secret 2 (live)": c2})
        passed.append("https residue server key update")
        print("\nPASS [https residue: after K, server secret 0 and client secret 1 gone, server secret 1 and "
              "client secret 2 held]")
        # OpenSSL logs the updated secrets too: the derivation checked.
        logged = keylog(log_a)
        if logged.get("CLIENT_TRAFFIC_SECRET_N") != [c1, c2] or logged.get("SERVER_TRAFFIC_SECRET_N") != [s1]:
            raise Fail("residue: the traffic upd derivation differs from OpenSSL's keylog")

        # The control, held in response streaming while A closes.
        j = backend.count()
        backend.hold_next()
        b = SClient("-groups", "X25519MLKEM768", "-CAfile", ca, "-verify_return_error", "-keylogfile", log_b)
        b.handshake("residue: connection B")
        b.send(request_head(f"Keep-Alive: {marker_b}\r\n"))
        conn_b = backend.conn(j, "residue: connection B")
        conn_b.wait(lambda d, _: d.endswith(b"\r\n\r\n"), "residue: connection B's head logged")
        conn_b.send(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nresidue-held", "residue: connection B")
        b.wait_for(rb"residue-held", "residue: connection B's response start")
        b_since = time.monotonic()
        control = keylog(log_b).get("CLIENT_TRAFFIC_SECRET_0", [None])[0]
        if control is None:
            raise Fail("residue: connection B's keylog has no CLIENT_TRAFFIC_SECRET_0")

        conn_a.finish(b"-residue-part-2-", "residue: connection A")
        wait_server_rst(sniffer, start, port, rust_const(TLS_CONN, "CLOSE_LINGER_NS") / NS + HTTPS_WAIT_S,
                        "residue: connection A's abort")
        barrier_syn(tap, sniffer, "residue")
        a.close()
        a = None
        absent = {"marker": marker.encode(), "connection B's marker (rewritten)": marker_b.encode()}
        for name, secret in (("client secret 0", c0), ("client secret 1", c1), ("client secret 2", c2),
                             ("server secret 0", s0), ("server secret 1", s1)):
            absent.update(secret_forms(f"connection A's {name}", secret))
        absent.update(handshake)
        if time.monotonic() - b_since >= idle:
            raise Fail("residue: connection B idled past the idle timeout before the scan; the control "
                       "would prove nothing")
        scan_snapshot(mon, pmem, "residue", absent, {"connection B's CLIENT_TRAFFIC_SECRET_0 (live)": control})
        for name, conn, m in (("A", conn_a, marker), ("B", conn_b, marker_b)):
            if m.encode() in conn.snapshot()[0]:
                raise Fail(f"residue: connection {name}'s Keep-Alive marker reached the backend")
    finally:
        close_all(a, b)
        for p in (log_a, log_b):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(p)
    passed.append("https residue closed connection")
    print("\nPASS [https residue: a closed connection's secrets, keys and marker gone; a live one's secret held, "
          "its marker gone]")


def test_https_residue(pkg: "Package", deploy: str, passed: list):
    """Boot "https-residue" (M6 plan C8, T-N2): slowloris first, the
    reset-and-reuse case (code review F1), then the residue cases."""
    tap = Tap()
    inside = backend = sniffer = None
    monitor = os.path.join(deploy, "monitor.sock")
    try:
        inside = InsideTap()
        backend = Backend()
        child, con = boot(pkg, tap.netdev(), inside.netdev(), monitor)
    except BaseException:
        close_all(backend, inside, tap)
        raise
    try:
        sniffer = Sniffer(HTTPS_PORT, proto=6)
        wait_tap_ready(tap, con)
        con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        mon = Monitor(monitor)
        slowloris_case(con, sniffer, passed)
        https_rst_inherit_case(con, tap, sniffer, backend, passed)
        https_residue_case(con, mon, tap, sniffer, backend, deploy, passed)
    finally:
        try:
            with signals_held():
                close_all(sniffer)
                kill(child)
                close_all(backend, inside, tap)
        except SystemExit:
            close_all(sniffer)
            kill(child)
            close_all(backend, inside, tap)
            raise


def per_source_layout() -> tuple:
    """(MAX_CONNS, MAX_PER_SOURCE) from tls-core; CLIENT_IPS must fill every
    slot at the cap and have one source more."""
    conns, per = rust_usize(TLS_CONN, "MAX_CONNS"), rust_usize(TLS_CONN, "MAX_PER_SOURCE")
    if conns % per or len(CLIENT_IPS) < conns // per + 1:
        raise Fail(f"CLIENT_IPS has {len(CLIENT_IPS)} sources; MAX_CONNS {conns} at MAX_PER_SOURCE {per} needs "
                   f"{conns // per + 1} that fill the table exactly")
    return conns, per


def add_client_ips():
    """CLIENT_IPS on the tap (removed with it): the gateway answers every
    address through the router MAC, so kernel sockets bound to these are
    clients from distinct sources."""
    for ip in CLIENT_IPS:
        sh("ip", "addr", "add", f"{ip_str(ip)}/32", "dev", TAP)


def route_tunnel_replies():
    """The inside tap's host answers pings from peer 1's tunnel address
    through the gateway's inside NIC (removed with the inside tap)."""
    sh("ip", "route", "add", f"{ip_str(PEER1_IP)}/32", "via", ip_str(INSIDE_IP), "dev", INSIDE_TAP)


class HeldConn:
    """A connection from `source` held in response streaming (M6 plan case
    10): the backend logged its request and answered a head announcing
    HELD_BODY_LEN body bytes with the first HELD_FIRST of them, and the
    client read that much. `tick` sends one more body byte (activity, so
    the idle timeout does not end it); `finish` sends the rest and FIN, and
    the client must receive the whole response; `released` waits for the
    server's abort RST that ends the slot's release."""

    def __init__(self, ca: str, backend: Backend, sniffer: Sniffer, source: bytes, what: str):
        self.what, self.source = what, source
        self.head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % HELD_BODY_LEN
        self.body = secrets.token_bytes(HELD_BODY_LEN)
        self.at = HELD_FIRST
        self.start = len(sniffer.since(0))
        i = backend.count()
        backend.hold_next()
        try:
            self.s = tls_client(ca, source=source)
        except OSError as e:
            raise Fail(f"{what} from {ip_str(source)}: {type(e).__name__}: {e}") from e
        try:
            self.port = self.s.getsockname()[1]
            self.opened = time.monotonic()
            self.s.sendall(request_head())
            self.conn = backend.conn(i, what)
            self.conn.wait(lambda d, _: d.endswith(b"\r\n\r\n"), f"{what}: the request head")
            self.conn.send(self.head + self.body[:HELD_FIRST], what)
            self.got = self._read(len(self.head) + HELD_FIRST)
            self.last = time.monotonic()
        except BaseException:
            self.s.close()
            raise

    def _read(self, n: int) -> bytes:
        got = b""
        try:
            while len(got) < n:
                chunk = self.s.recv(65536)
                if not chunk:
                    raise Fail(f"{self.what}: the connection ended after {len(got)} of {n} bytes")
                got += chunk
        except OSError as e:
            raise Fail(f"{self.what}: {type(e).__name__}: {e}") from e
        return got

    def tick(self, idle: float):
        gap = time.monotonic() - self.last
        if gap >= idle:
            raise Fail(f"{self.what}: went {gap:.1f} s without a byte, past the idle timeout; the case would "
                       "prove nothing")
        self.conn.send(self.body[self.at:self.at + 1], self.what)
        self.at += 1
        self.last = time.monotonic()

    def finish(self, lifetime: float):
        age = time.monotonic() - self.opened
        if age >= lifetime:
            raise Fail(f"{self.what}: {age:.0f} s old, past the connection lifetime; the case would prove nothing")
        self.conn.finish(self.body[self.at:], self.what)
        try:
            got = self.got + read_to_end(self.s)
        except OSError as e:
            raise Fail(f"{self.what} did not survive: {type(e).__name__}: {e}") from e
        if got != self.head + self.body:
            raise Fail(f"{self.what} received {len(got)} bytes, want its response of "
                       f"{len(self.head) + HELD_BODY_LEN} bytes byte for byte")
        self.s.close()

    def released(self, sniffer: Sniffer, linger: float):
        wait_server_rst(sniffer, self.start, self.port, linger + HTTPS_WAIT_S, f"{self.what}: the slot's release",
                        dst=self.source)

    def close(self):
        self.s.close()


def https_recycling_case(con: Console, deploy: str, backend: Backend, sniffer: Sniffer, passed: list):
    """M6 plan case 10, slot recycling and the ninth connection (F4, T-N6,
    T-R3-4, T-R4-2), first in its boot: MAX_CONNS - 1 connections from four
    sources held in response streaming; the free slot then serves
    RECYCLE_CYCLES full requests from the fourth source, each closed by the
    server (the backend's FIN, close_notify, the abort RST, after which the
    slot is released) and each accepted on its first SYN, the backend
    sending every held connection one body byte between cycles so none
    reaches its idle timeout. With that slot held too, a connection from a
    fifth source gets the server's RST. Then every held connection, within
    its idle timeout and lifetime (read from the Rust source), receives its
    whole response."""
    ca = os.path.join(deploy, "devca.pem")
    conns, per = per_source_layout()
    idle = rust_const(TLS_CONN, "IDLE_TIMEOUT_NS") / NS
    lifetime = rust_const(TLS_CONN, "LIFETIME_NS") / NS
    linger = rust_const(TLS_CONN, "CLOSE_LINGER_NS") / NS
    what = "https slot recycling"
    want = backend_response(request_head())
    held = []
    try:
        for k in range(conns - 1):
            held.append(HeldConn(ca, backend, sniffer, CLIENT_IPS[k // per], f"{what}: held connection {k + 1}"))
        source = CLIENT_IPS[(conns - 1) // per]
        took = []
        for c in range(1, RECYCLE_CYCLES + 1):
            cycle = f"{what}: cycle {c} of {RECYCLE_CYCLES}"
            start, t0 = len(sniffer.since(0)), time.monotonic()
            try:
                s = tls_client(ca, source=source)
            except ConnectionRefusedError as e:
                raise Fail(f"{cycle} was refused; the server-closed slot did not return to listening") from e
            except OSError as e:
                raise Fail(f"{cycle}: {type(e).__name__}: {e}") from e
            with s:
                port = s.getsockname()[1]
                try:
                    s.sendall(request_head())
                    got = read_to_end(s)
                except OSError as e:
                    raise Fail(f"{cycle}: {type(e).__name__}: {e}") from e
            if got != want:
                raise Fail(f"{cycle}: the client received {len(got)} bytes, want the backend's response exactly")
            wait_server_rst(sniffer, start, port, linger + HTTPS_WAIT_S, f"{cycle}: the server's abort", dst=source)
            took.append(time.monotonic() - t0)
            for h in held:
                h.tick(idle)
        print(f"\nhttps slot recycling: cycles took {', '.join(f'{t:.1f}' for t in took)} s", flush=True)

        held.append(HeldConn(ca, backend, sniffer, source, f"{what}: held connection {conns}"))
        ninth = CLIENT_IPS[conns // per]
        start, before = len(sniffer.since(0)), backend.count()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with s:
            s.settimeout(HTTPS_WAIT_S)
            s.bind((ip_str(ninth), 0))
            port = s.getsockname()[1]
            try:
                s.connect((ip_str(GW_IP), HTTPS_PORT))
            except ConnectionRefusedError:
                pass
            else:
                raise Fail(f"https ninth connection: a connection from a fifth source was accepted with all "
                           f"{conns} slots held")
        wait_server_rst(sniffer, start, port, HTTPS_WAIT_S, "https ninth connection", dst=ninth)
        if backend.count() != before:
            raise Fail("https ninth connection: the refused connection reached the backend")
        passed.append("https ninth connection refused")
        print(f"\nPASS [https ninth connection: with {conns} held from {conns // per} sources, a fifth source gets RST]")

        for h in held:
            h.finish(lifetime)
        for h in held:
            h.released(sniffer, linger)
    finally:
        close_all(*held)
    passed.append("https slot recycling")
    print(f"\nPASS [https slot recycling: {RECYCLE_CYCLES} server-closed requests through the free slot, each "
          f"accepted; the {conns - 1} held connections alive and answered]")


def https_source_cap_case(con: Console, deploy: str, backend: Backend, sniffer: Sniffer, passed: list):
    """M6 plan case 10, the per-source cap with free slots: two connections
    from source A held, a third from A refused (the server's RST, audited
    TlsClosed(PerSource), nothing reaches the backend), one from B accepted
    and answered (the allow pair)."""
    ca = os.path.join(deploy, "devca.pem")
    _, per = per_source_layout()
    linger = rust_const(TLS_CONN, "CLOSE_LINGER_NS") / NS
    what = "https per-source cap"
    a, b = CLIENT_IPS[0], CLIENT_IPS[1]
    held = []
    try:
        for k in range(per):
            held.append(HeldConn(ca, backend, sniffer, a, f"{what}: held connection {k + 1} from A"))
        start, before, mark = len(sniffer.since(0)), backend.count(), con.mark()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        with s:
            s.settimeout(HTTPS_WAIT_S)
            s.bind((ip_str(a), 0))
            port = s.getsockname()[1]
            try:
                s.connect((ip_str(GW_IP), HTTPS_PORT))
                # Connected: the RST may still follow the SYN-ACK, before
                # any TLS; a completed handshake is the cap's failure.
                ctx = ssl.create_default_context(cafile=ca)
                with ctx.wrap_socket(s, server_hostname=ip_str(GW_IP)):
                    pass
            except (ConnectionRefusedError, ConnectionResetError, ssl.SSLEOFError):
                pass
            else:
                raise Fail(f"{what}: a connection from a source holding {per} completed a handshake; the cap did not "
                           "refuse it")
        wait_server_rst(sniffer, start, port, HTTPS_WAIT_S, f"{what}: the refusal", dst=a)
        con.wait_for(r"audit: src=tls TlsClosed\(PerSource\) total=1 lost=\d+", since=mark)
        if backend.count() != before:
            raise Fail(f"{what}: the refused connection reached the backend")

        start = len(sniffer.since(0))
        try:
            with tls_client(ca, source=b) as s:
                port = s.getsockname()[1]
                s.sendall(request_head())
                got = read_to_end(s)
        except OSError as e:
            raise Fail(f"{what}: source B: {type(e).__name__}: {e}") from e
        if got != backend_response(request_head()):
            raise Fail(f"{what}: source B received {len(got)} bytes, want the backend's response exactly")
        wait_server_rst(sniffer, start, port, linger + HTTPS_WAIT_S, f"{what}: source B's release", dst=b)
        for h in held:
            h.finish(rust_const(TLS_CONN, "LIFETIME_NS") / NS)
        for h in held:
            h.released(sniffer, linger)
    finally:
        close_all(*held)
    passed.append("https per-source cap")
    print(f"\nPASS [https per-source cap: a third connection from a source holding {per} refused with RST and "
          "TlsClosed(PerSource), another source accepted]")


def probe_port_events(frames: list, src: bytes, port: int) -> dict:
    """What crossed the tap for the client at `src`:`port` (M6 plan C13):
    its SYN; the server's first ServerHello, the first crossing of the
    server's segment at its ISN + 1 whose payload starts a handshake record
    holding ServerHello (`16 03 03 .. .. 02`), so retransmits are ignored;
    the client's Finished (R2 amendment A1), its first segment with payload
    after that ServerHello at a sequence number past the end of the client
    payload that crossed before it (the ClientHello, however many segments
    it took), so a retransmitted ClientHello does not count; the server's
    first RST, and whether server payload crossed before it; and every
    segment, for the diagnosis."""
    ev = {"syn": None, "hello": None, "finished": None, "rst": None, "payload": False, "segments": []}
    isn = None
    # The client's sequence numbers relative to its first payload byte, and
    # the end of its payload before the first ServerHello.
    first_seq, hello_end = None, 0
    for ts, f, outgoing in frames:
        t = tcp_fields(f)
        if not t:
            continue
        if outgoing and (t[0], t[1], t[3]) == (src, port, HTTPS_PORT):
            if t[4] & TCP_SYN and ev["syn"] is None:
                ev["syn"] = ts
            payload = tcp_payload(f)
            if payload:
                if first_seq is None:
                    first_seq = t[5]
                rel = (t[5] - first_seq) & 0xFFFFFFFF
                if ev["hello"] is None:
                    hello_end = max(hello_end, rel + len(payload))
                elif ev["finished"] is None and hello_end <= rel < 1 << 31:
                    ev["finished"] = ts
        elif not outgoing and (t[0], t[1], t[2], t[3]) == (GW_IP, HTTPS_PORT, src, port):
            payload = tcp_payload(f)
            if t[4] & TCP_SYN and isn is None:
                isn = t[5]
            if t[4] & TCP_RST and ev["rst"] is None:
                ev["rst"] = ts
            if payload and ev["rst"] is None:
                ev["payload"] = True
            if (ev["hello"] is None and isn is not None and t[5] == (isn + 1) & 0xFFFFFFFF
                    and payload[:3] == b"\x16\x03\x03" and payload[5:6] == b"\x02"):
                ev["hello"] = ts
        else:
            continue
        names = "|".join(n for n, bit in (("S", TCP_SYN), ("A", TCP_ACK), ("R", TCP_RST), ("F", TCP_FIN)) if t[4] & bit)
        ev["segments"].append((ts, f"{'c>s' if outgoing else 's>c'} {names} seq={t[5]} len={len(tcp_payload(f))}"))
    return ev


def https_concurrent_probe(con: Console, deploy: str, backend: Backend, sniffer: Sniffer, passed: list):
    """The concurrent probe (M6 plan C10, Re-plan R2's C13, RM6-8):
    MAX_CONNS handshakes started together from four sources, each then
    sending a request marked `X-Probe: <client port>` (forwarded unchanged)
    and reading the backend's response. Judged only from what the tap and
    the backend observe, the ordering predicate first (R2 amendment A1):
    with the admitted ports in the order their first ServerHello crossed
    the tap, at least 2 of them, each port's Finished crossed before the
    next port's first ServerHello. Under C13 a sign separates every two
    flights (one hello turn per pass); under the lockstep a pass serving
    two or more ClientHellos sends their flights in one egress,
    milliseconds apart, before either client can answer: a round trip
    against signs of 0.4 s or more. Not independent of host load: the
    sniffer stamps frames in userspace, and a loaded host delays both the
    client's answer and the stamps (M11's closing self-test failed the
    order beside 16 other self-test instances, and passed alone). Then,
    per port from the sniffer, refused (a server RST with no server payload
    before it, less than HANDSHAKE_TIMEOUT_NS after the SYN) or admitted:
    a refusal before the SYN-ACK fails the client's connect with
    ConnectionRefusedError, accepted only for a port the sniffer counts as
    refused (any other connect failure fails the probe); every admitted
    port got a flight and completed; at least min(HS_CAP, MAX_CONNS)
    admitted; refused + admitted = MAX_CONNS; a refusal only when
    MAX_CONNS > HS_CAP, and at least one then (so expected at HS_CAP 3);
    TlsClosed(HandshakeCap) total=1 since the
    start if and only if the sniffer counted a refusal (the probe is the
    boot's first HandshakeCap producer: case 12's flood runs after it); no
    TlsTimeout(Handshake) since the start. The times (first ServerHello,
    Finished and completion per port, the gaps between first ServerHellos,
    the last completion, the sign high-water) are printed as RM6-8 data on
    the passing and the failing path, before any verdict; no time is
    asserted. The backend's receipt per port is recorded data only. An
    admitted port that did not complete gets the diagnosis lines: its
    phase, its segments and the backend's receipt. Every admitted port's
    release RST is awaited; a refused port's RST was its refusal."""
    ca = os.path.join(deploy, "devca.pem")
    conns, per = per_source_layout()
    cap = rust_usize(TLS_CONN, "HS_CAP")
    timeout = rust_const(TLS_CONN, "HANDSHAKE_TIMEOUT_NS") / NS
    linger = rust_const(TLS_CONN, "CLOSE_LINGER_NS") / NS
    want = backend_response(request_head())
    # (status, port, detail, phase, handshake completed at)
    results = [None] * conns
    go = threading.Event()
    start, mark = len(sniffer.since(0)), con.mark()

    def one(k: int):
        src = CLIENT_IPS[k // per]
        try:
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError as e:
            results[k] = ("socket", 0, repr(e), "connect", None)
            return
        with raw:
            go.wait()
            try:
                raw.settimeout(timeout + HTTPS_WAIT_S)
                raw.bind((ip_str(src), 0))
                port = raw.getsockname()[1]
            except OSError as e:
                results[k] = ("socket", 0, f"{type(e).__name__}: {e}", "connect", None)
                return
            # The bound port is kept on a failed connect: a HandshakeCap
            # refusal's RST before the SYN-ACK is ConnectionRefusedError,
            # judged against that port's segments below.
            try:
                raw.connect((ip_str(GW_IP), HTTPS_PORT))
            except ConnectionRefusedError as e:
                results[k] = ("connect refused", port, f"{type(e).__name__}: {e}", "connect", None)
                return
            except OSError as e:
                results[k] = ("connect", port, f"{type(e).__name__}: {e}", "connect", None)
                return
            ctx = ssl.create_default_context(cafile=ca)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            phase, done = "handshake", None
            try:
                with ctx.wrap_socket(raw, server_hostname=ip_str(GW_IP)) as s:
                    done = time.monotonic()
                    phase = "request write"
                    s.sendall(request_head(f"X-Probe: {port}\r\n"))
                    phase = "response read"
                    ok = read_to_end(s) == want
                results[k] = ("ok" if ok else "body", port, "", "", done)
            except OSError as e:
                results[k] = ("failed", port, f"{type(e).__name__}: {e}", phase, done)

    threads = [threading.Thread(target=one, args=(k,), daemon=True) for k in range(conns)]
    try:
        for t in threads:
            start_without_stop_signals(t)
        # The times printed are from here.
        origin = time.monotonic()
        go.set()
    finally:
        go.set()
        deadline = time.monotonic() + 2 * (timeout + HTTPS_WAIT_S)
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
    if any(t.is_alive() for t in threads) or None in results:
        raise Fail("https concurrent probe: a client thread did not finish with a result")
    sniffer.check_drops()
    frames = sniffer.since(start)
    events = [probe_port_events(frames, CLIENT_IPS[k // per], r[1]) for k, r in enumerate(results)]
    receipts = [backend.first_chunk(f"X-Probe: {r[1]}\r\n".encode()) if r[1] else None for r in results]
    refused = [ev["rst"] is not None and not ev["payload"] and ev["syn"] is not None
               and ev["rst"] - ev["syn"] < timeout for ev in events]
    hellos = sorted(ev["hello"] for ev in events if ev["hello"] is not None)
    crossed = sorted((k for k in range(conns) if not refused[k] and events[k]["hello"] is not None),
                     key=lambda k: events[k]["hello"])
    gaps = [b - a for a, b in zip(hellos, hellos[1:])]
    completions = [r[4] for k, r in enumerate(results) if r[0] == "ok" and not refused[k]]
    signs = [int(us) for us in con.count(r"audit: src=tls TlsSignHighWater us=(\d+) ", since=mark)]
    rel = lambda t: "-" if t is None else f"{t - origin:.3f}"

    def classified(k: int) -> str:
        if refused[k]:
            return "refused"
        return "admitted" if results[k][0] == "ok" else f"admitted, failed in {results[k][3]}"

    print(f"\nhttps concurrent probe (RM6-8): HS_CAP {cap}; " + "; ".join(
        f"{ip_str(CLIENT_IPS[k // per])}:{r[1]} {classified(k)} hello {rel(events[k]['hello'])} s finished "
        f"{rel(events[k]['finished'])} s done {rel(r[4])} s "
        f"receipt {rel(receipts[k])} s{' ' + r[2] if r[2] else ''}" for k, r in enumerate(results))
          + f"; first ServerHello gaps {', '.join(f'{g:.3f}' for g in gaps)} s; last completion "
          f"{rel(max(completions) if completions else None)} s; TlsSignHighWater us since: {signs}", flush=True)
    for k, r in enumerate(results):
        if refused[k] or r[0] == "ok":
            continue
        segs = "; ".join(f"{rel(ts)} {seg}" for ts, seg in events[k]["segments"])
        print(f"\nhttps concurrent probe diagnosis: client {k + 1} port {r[1]} failed in {r[3]} ({r[2]}); backend "
              f"receipt {rel(receipts[k])} s; {len(events[k]['segments'])} segments: {segs}", flush=True)
    # Judged first: it covers whatever was observed.
    if len(crossed) < 2:
        raise Fail(f"https concurrent probe: {len(crossed)} admitted port(s) with a first ServerHello on the tap, "
                   "the ordering predicate needs at least 2")
    for x, y in zip(crossed, crossed[1:]):
        if events[x]["finished"] is None or events[x]["finished"] >= events[y]["hello"]:
            raise Fail(f"https concurrent probe: a server flight left before the previous client's Finished (port "
                       f"{results[x][1]} Finished {rel(events[x]['finished'])} s, port {results[y][1]} first "
                       f"ServerHello {rel(events[y]['hello'])} s)")
    for k, r in enumerate(results):
        if r[0] == "socket" or r[0] == "connect" or (r[0] == "connect refused" and not refused[k]):
            raise Fail(f"https concurrent probe: client {k + 1} got no TCP connection ({r[2]})")
    for k, r in enumerate(results):
        if not refused[k] and events[k]["hello"] is None:
            raise Fail(f"https concurrent probe: client {k + 1} admitted but got no server flight")
    for k, r in enumerate(results):
        if refused[k]:
            continue
        if r[0] == "failed":
            raise Fail(f"https concurrent probe: client {k + 1} admitted but failed in {r[3]} ({r[2]})")
        if r[0] == "body":
            raise Fail(f"https concurrent probe: client {k + 1} did not receive the backend's response exactly")
    admitted = sum(1 for k, r in enumerate(results) if not refused[k] and r[0] == "ok")
    n_refused = sum(refused)
    if n_refused != conns - admitted:
        raise Fail(f"https concurrent probe: {admitted} admitted and {n_refused} refused of {conns}")
    if admitted < min(cap, conns):
        raise Fail(f"https concurrent probe: {admitted} of {conns} admitted, below min(HS_CAP {cap}, {conns})")
    if n_refused and conns <= cap:
        raise Fail(f"https concurrent probe: {n_refused} refused with {conns} connections under HS_CAP {cap}")
    if not n_refused and conns > cap:
        raise Fail(f"https concurrent probe: none of {conns} connections refused over HS_CAP {cap}")
    if con.count(r"audit: src=tls TlsTimeout\(Handshake\) total=\d+ ", since=mark):
        raise Fail("https concurrent probe: TlsTimeout(Handshake) audited since the start")
    if n_refused:
        con.wait_for(r"audit: src=tls TlsClosed\(HandshakeCap\) total=1 lost=\d+", since=mark)
    elif con.count(r"audit: src=tls TlsClosed\(HandshakeCap\) ", since=mark):
        raise Fail("https concurrent probe: TlsClosed(HandshakeCap) audited with no refusal on the tap")
    for k, r in enumerate(results):
        if refused[k]:
            continue
        wait_server_rst(sniffer, start, r[1], linger + HTTPS_WAIT_S, f"https concurrent probe: client {k + 1}'s release",
                        dst=CLIENT_IPS[k // per])
    passed.append("https concurrent probe")
    print(f"\nPASS [https concurrent probe: {conns} handshakes from {conns // per} sources at once, each server "
          f"flight after the previous client's Finished, {admitted} admitted and completed, {n_refused} refused, times recorded]")


def capture_client_hello(ca: str, sniffer: Sniffer, what: str) -> bytes:
    """An OpenSSL ClientHello record as it crossed the tap (M6 plan case
    12): one verified exchange from the tap's address, its client's first
    record reassembled from the sniffed segments."""
    start = len(sniffer.since(0))
    try:
        with tls_client(ca) as s:
            port = s.getsockname()[1]
            s.sendall(request_head())
            read_to_end(s)
    except OSError as e:
        raise Fail(f"{what}: the capture exchange failed: {type(e).__name__}: {e}") from e
    sniffer.check_drops()
    segments, first = {}, None
    for _, f, outgoing in sniffer.since(start):
        t = tcp_fields(f)
        if outgoing and t and t[0] == PEER_IP and t[1] == port and t[3] == HTTPS_PORT:
            payload = tcp_payload(f)
            if payload:
                segments.setdefault(t[5], payload)
                first = t[5] if first is None else first
    stream, seq = b"", first
    while seq in segments and (len(stream) < 5 or len(stream) < 5 + struct.unpack("!H", stream[3:5])[0]):
        stream += segments[seq]
        seq = (seq + len(segments[seq])) & 0xFFFFFFFF
    if len(stream) < 6 or stream[0] != 22 or stream[5] != 1:
        raise Fail(f"{what}: no ClientHello record among the client's sniffed segments")
    length = 5 + struct.unpack("!H", stream[3:5])[0]
    if len(stream) < length:
        raise Fail(f"{what}: the sniffed ClientHello is incomplete ({len(stream)} of {length} bytes)")
    return stream[:length]


class HelloFlood:
    """One ClientHello replayed over fresh TCP connections, `per_source` at
    a time from each of `sources` (kernel sockets, so each completes its
    TCP handshake), by helper threads. A connection counts a flight once
    the server's first byte arrives as a handshake record: `tls` builds the
    whole flight, CertificateVerify's signature included, before sending
    any of it. A connection the handshake cap refuses (the server's RST
    after the TCP handshake; M6 plan C13) counts as ended. Each connection
    is then reset (SO_LINGER 0) so its slot frees at once. close() shuts any open socket down so the threads end
    promptly."""

    def __init__(self, hello: bytes, sources: list, per_source: int, wait: float):
        self.hello, self.wait = hello, wait
        self.lock = threading.Lock()
        self.flights = self.refused = self.ended = 0
        self.socks = set()
        self.stopped = False
        self.error = None
        self.threads = [threading.Thread(target=self._run, args=(src,), daemon=True)
                        for src in sources for _ in range(per_source)]
        for t in self.threads:
            start_without_stop_signals(t)

    def _count(self, field: str):
        with self.lock:
            setattr(self, field, getattr(self, field) + 1)

    def _run(self, src: bytes):
        try:
            while not self.stopped:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                with self.lock:
                    self.socks.add(s)
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    s.settimeout(self.wait)
                    s.bind((ip_str(src), 0))
                    try:
                        s.connect((ip_str(GW_IP), HTTPS_PORT))
                    except ConnectionRefusedError:
                        # Its previous slot still closing (the per-source
                        # cap), or every slot taken.
                        self._count("refused")
                        continue
                    s.sendall(self.hello)
                    self._count("flights" if s.recv(1) == b"\x16" else "ended")
                except (ConnectionResetError, BrokenPipeError, socket.timeout):
                    # The handshake timeout's RST, or close() below.
                    self._count("ended")
                finally:
                    with self.lock:
                        self.socks.discard(s)
                    s.close()
        except OSError as e:
            if not self.stopped:
                self.error = e

    def counts(self) -> tuple:
        with self.lock:
            return self.flights, self.refused, self.ended

    def verify(self, what: str):
        if self.error is not None:
            raise Fail(f"{what}: the ClientHello flood failed: {self.error!r}")
        if not all(t.is_alive() for t in self.threads):
            raise Fail(f"{what}: the ClientHello flood stopped before the judgment")

    def wait_flights(self, n: int, timeout: float, what: str):
        deadline = time.monotonic() + timeout
        while self.counts()[0] < n:
            self.verify(what)
            if time.monotonic() > deadline:
                raise Fail(f"{what}: the ClientHello flood drew {self.counts()[0]} server flights, not {n}, within "
                           f"{timeout:.0f} s")
            time.sleep(0.05)

    def close(self):
        self.stopped = True
        with self.lock:
            socks = list(self.socks)
        for s in socks:
            with contextlib.suppress(OSError):
                s.shutdown(socket.SHUT_RDWR)
        for t in self.threads:
            t.join(self.wait + 1)


def key_waits(con: Console, since: int = 0) -> list:
    return [int(us) for us in con.count(r"audit: src=hs KeyWaitHighWater us=(\d+) ", since=since)]


def https_hello_flood_case(con: Console, deploy: str, sniffer: Sniffer, gw_pub: bytes, rp: Rosenpass, passed: list):
    """M6 plan case 12 as amended by Re-plan R1 (positive only; R2-T N5,
    R2-F N3): a WireGuard handshake completes while a replayed OpenSSL
    ClientHello floods `tls` from four sources, two connections each, so
    that every one costs a full exchange and a signature. The flood is
    under way (MAX_CONNS server flights drawn) before the handshake starts
    and still drawing flights after it completes. KeyWaitHighWater is
    recorded, not asserted (drivers at 150 preempt `key`)."""
    ca = os.path.join(deploy, "devca.pem")
    conns, per = per_source_layout()
    timeout = rust_const(TLS_CONN, "HANDSHAKE_TIMEOUT_NS") / NS
    what = "https clienthello flood"
    peer1 = open(os.path.join(deploy, "peer-1.conf")).read()
    py = py2 = flood = None
    try:
        # Unloaded first: pq's key reached hs (the baseline wait printed).
        py = py_installed(peer1, gw_pub, rp, time.monotonic() + RP_EXCHANGE_S)
        baseline = key_waits(con)
        hello = capture_client_hello(ca, sniffer, what)
        flood = HelloFlood(hello, CLIENT_IPS[:conns // per], per, timeout + HTTPS_WAIT_S)
        # Each flight at most a third of the handshake timeout (the probe's
        # gate), one after another through `tls`.
        flood.wait_flights(conns, conns * timeout / 3 + LINE_TIMEOUT_S, what)
        mark = con.mark()
        py2 = py_installed(peer1, gw_pub, rp, time.monotonic() + RP_EXCHANGE_S)
        after = flood.counts()[0]
        flood.wait_flights(after + 1, timeout + LINE_TIMEOUT_S, what)
        flood.verify(what)
        flights, refused, ended = flood.counts()
        print(f"\nhttps clienthello flood: a {len(hello)}-byte ClientHello, {flights} flights, {refused} refused, "
              f"{ended} ended without one; KeyWaitHighWater us before {baseline}, during {key_waits(con, mark)}",
              flush=True)
    finally:
        close_all(flood, py, py2)
    passed.append("https clienthello flood")
    print("\nPASS [https clienthello flood: a WireGuard handshake completes while replayed ClientHellos load tls]")


def https_syn_flood_case(con: Console, tap: Tap, deploy: str, gw_pub: bytes, rp: Rosenpass, passed: list):
    """M6 plan case 9 (S4, T11, T-N5, T-R3-1), last in its boot: spoofed
    SYNs to the HTTPS port from SPOOF_SOURCES addresses until the
    TcpLimited(SynGlobal) total crosses a printed point (that line awaited
    first), then, the flood still running, a WireGuard handshake and a ping
    through it. Positive availability: HTTPS may refuse new clients
    meanwhile (RM6-7)."""
    what = "https syn flood"
    src_refill = NS / rust_const(INGRESS_CORE, "SYN_SRC_INTERVAL_NS")
    global_refill = NS / rust_const(LIMITS, "SYN_GLOBAL_INTERVAL_NS")
    if SYN_FLOOD_RATE / SPOOF_SOURCES >= src_refill or SYN_FLOOD_RATE <= 2 * global_refill:
        raise Fail(f"{what}: SYN_FLOOD_RATE {SYN_FLOOD_RATE:.0f}/s does not keep each source under its "
                   f"{src_refill:.0f}/s and the total over twice the global {global_refill:.0f}/s")
    peer1 = open(os.path.join(deploy, "peer-1.conf")).read()
    frames = [barrier_tcp(ip, port, TCP_SYN, secrets.randbits(32)) for ip, port in spoof_ips(SPOOF_SOURCES)]
    mark = con.mark()
    spoof = py = None
    try:
        spoof = Spoof(tap, frames, SYN_FLOOD_RATE)
        # The first second's frames on the tap before any judgment: `verify`
        # right after the start would see none scheduled yet.
        spoof.wait_delivered(int(SYN_FLOOD_RATE), what)
        deadline = time.monotonic() + SYN_GLOBAL_POINT / (SYN_FLOOD_RATE - global_refill) + LINE_TIMEOUT_S
        while True:
            totals = [int(t) for t in con.count(r"audit: src=ingress TcpLimited\(SynGlobal\) total=(\d+) lost=\d+\r*\n",
                                                since=mark)]
            if totals and max(totals) >= SYN_GLOBAL_POINT:
                break
            spoof.verify(what)
            if time.monotonic() > deadline:
                raise Fail(f"{what}: TcpLimited(SynGlobal) never reached total={SYN_GLOBAL_POINT} (lines: {totals}); "
                           "the flood did not cross the global SYN bucket")
            time.sleep(0.05)
        py = py_installed(peer1, gw_pub, rp, time.monotonic() + RP_EXCHANGE_S)
        if not py_ping(py, FLOOD_PING_TRIES, ident=0x5359):
            raise Fail(f"{what}: no ping reply through the tunnel during the flood")
        spoof.verify(what)
    finally:
        close_all(py, spoof)
    passed.append("https syn flood")
    print(f"\nPASS [https syn flood: TcpLimited(SynGlobal) crossed {SYN_GLOBAL_POINT}; a WireGuard handshake and a ping "
          "through it during the flood]")


def test_https_flood(pkg: "Package", deploy: str, passed: list):
    """Boot "https flood" (M6 plan cases 9, 10, 12 and the concurrent probe,
    RM6-4, RM6-7, RM6-8): HTTPS clients from CLIENT_IPS on the outside tap,
    the raw backend on the inside tap, which also answers pings from peer
    1's tunnel address. Case 10 first (fresh slots), the probe, then
    Rosenpass for peer 1, case 12, and the SYN flood last (its spoofed SYNs
    hold listeners until their timeout). The probe precedes case 12, so it
    is the boot's first TlsClosed(HandshakeCap) producer (C13)."""
    tap = Tap()
    inside = backend = sniffer = rp = None
    try:
        add_client_ips()
        inside = InsideTap()
        route_tunnel_replies()
        backend = Backend()
        child, con = boot(pkg, tap.netdev(), inside.netdev())
    except BaseException:
        close_all(backend, inside, tap)
        raise
    try:
        sniffer = Sniffer(HTTPS_PORT, proto=6)
        wait_tap_ready(tap, con)
        con.wait_for(r"tls: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        https_recycling_case(con, deploy, backend, sniffer, passed)
        https_source_cap_case(con, deploy, backend, sniffer, passed)
        https_concurrent_probe(con, deploy, backend, sniffer, passed)
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        gw_pub = b64(cfg["gateway"]["public_key"])
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        rp = Rosenpass(deploy, 1, f"{ip_str(GW_IP)}:{RP_PORT}")
        https_hello_flood_case(con, deploy, sniffer, gw_pub, rp, passed)
        https_syn_flood_case(con, tap, deploy, gw_pub, rp, passed)
    finally:
        try:
            with signals_held():
                close_all(sniffer, rp)
                kill(child)
                close_all(backend, inside, tap)
        except SystemExit:
            close_all(sniffer, rp)
            kill(child)
            close_all(backend, inside, tap)
            raise


def test_tls_key_failure(pkg: "Package", deploy: str, passed: list):
    """M6 plan case 8 (C12, C11, S-N3, R1-T T11, T12): the image with a TLS
    blob whose scalar is valid but not the certificate's. `tlskey` is
    Unavailable: `tls`'s boot-seed call at init is answered with its
    Mismatch code, `tls` audits KeyUnavailable and halts before it listens
    (it never prints ready), so HTTPS is refused; `key` and `pqkey` are
    untouched and the VPN completes a handshake. The rejected scalar occurs
    nowhere in guest RAM (`tlskey` wiped its plaintext), while the gateway
    key `key` holds for `hs` does (the control). Every key PD finished, so
    PCR 8 reads as capped."""
    with open(os.path.join(deploy, "tls-secrets-mismatch.bin"), "rb") as f:
        rejected = f.read()[TLS_BLOB_TLS_PRIVATE]
    with open(os.path.join(deploy, "tls-secrets.bin"), "rb") as f:
        if f.read()[TLS_BLOB_TLS_PRIVATE] == rejected:
            raise Fail("tls key failure: the mismatch blob carries the deployment's own TLS scalar")
    with open(os.path.join(deploy, "secrets.bin"), "rb") as f:
        gateway_private = f.read()[KEY_BLOB_GATEWAY_PRIVATE]
    if not any(rejected) or not any(gateway_private):
        raise Fail("tls key failure: a needle is all zero; the scan would prove nothing")
    code, reason = boot_code("tlskey-core", "Mismatch"), halt_reason("tls", "KEY_UNAVAILABLE")
    image, desc = pkg.read("published.img"), pkg.read("boot.desc")
    capped = measure.extend(measure.expected_pcr8(desc, image), cap_digest())
    tap = Tap()
    inside = Wire()
    monitor = os.path.join(deploy, "monitor.sock")
    try:
        child, con = boot(pkg, tap.netdev(), inside.netdev(), monitor)
    except BaseException:
        tap.close()
        raise
    rp = py = None
    try:
        wait_tap_ready(tap, con)
        # Failure-only: tls ready means it listened with tlskey Unavailable.
        m = con.wait_for(r"audit: src=tls KeyUnavailable code=(\d+) lost=\d+\r*\n|tls: ready\r*\n",
                         timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if m.group(1) is None:
            raise Fail("tls key failure: tls became ready (it listens) with tlskey Unavailable")
        if int(m.group(1)) != code:
            raise Fail(f"tls key failure: tls audited KeyUnavailable code={m.group(1)}, want Mismatch ({code})")
        h = con.wait_for(r"audit: src=tls Halted reason=(\d+) lost=\d+\r*\n", since=m.end())
        if int(h.group(1)) != reason:
            raise Fail(f"tls key failure: tls halted with reason={h.group(1)}, want KEY_UNAVAILABLE ({reason})")
        no_supervisor_record(con, "tls key failure")
        r = curl(os.path.join(deploy, "devca.pem"), https_url())
        if r.returncode == 0:
            raise Fail("tls key failure: HTTPS completed with tlskey Unavailable")
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        mark = con.mark()
        rp = Rosenpass(deploy, 0, f"{ip_str(GW_IP)}:{RP_PORT}")
        py = py_installed(open(os.path.join(deploy, "peer-0.conf")).read(), b64(cfg["gateway"]["public_key"]), rp,
                          time.monotonic() + RP_EXCHANGE_S)
        con.wait_for(r"audit: src=hs HandshakeOk total=1 ", since=mark)
        scan_snapshot(Monitor(monitor), os.path.join(deploy, "pmem-tls-key.bin"), "tls key failure",
                      {"the rejected TLS scalar": rejected, "the rejected TLS scalar (little-endian)": rejected[::-1]},
                      {"the gateway key key holds for hs": gateway_private})
        # QEMU killed (no CMD_SHUTDOWN reaches swtpm), its TPM kept: the cap
        # came once tlskey sent Failed, after key and pqkey.
        kill_qemu(child)
        got = read_pcr8(child.tpm)
        if got != capped:
            state = "uncapped" if got == measure.expected_pcr8(desc, image) else "unexpected"
            raise Fail(f"tls key failure: PCR 8 is {got.hex()} ({state}), want the capped {capped.hex()}")
        passed.append("tls key failure")
        print("\nPASS [tls key failure: tls halted before listening, HTTPS refused, the VPN handshakes, PCR 8 capped]")
    finally:
        try:
            with signals_held():
                close_all(rp, py)
                kill(child)
                tap.close()
        except SystemExit:
            close_all(rp, py)
            kill(child)
            tap.close()
            raise


# ---------------------------------------------------------------- M9 suites: test-kvm (C6), test-kzc (C11)

# Which suite this run is: "" for `make test`, "kvm" for `make test-kvm`
# (every boot under KVM, gx10), "kzc" for `make test-kzc` (kzc on kernel
# WireGuard under TCG). Each suite builds its own deployment, prints its own
# count (KVM-CASES, KZC-CASES and INTEGRATION-ORACLE-CASES) and never prints
# INTEGRATION-CASES.
SUITE = os.environ.get("KOZANE_SUITE", "")
SUITES = ("", "kvm", "kzc")
# The KVM device test-kvm requires (a seam, for the precondition's
# red-proof): without it the gate fails, never skips.
KVM_DEV = os.environ.get("KOZANE_KVM_DEV", "/dev/kvm")
# The test-seams builds `make kzc-seams` and `make vm-seams` make.
KZC_BIN = os.path.join(ROOT, "build/client/target/debug/kzc")
KZC_PSK_BIN = os.path.join(ROOT, "build/client/target/debug/kzc-psk")
VM_SEAMS_BIN = os.path.join(ROOT, "build/host/target/debug/kozane-vm")
# Every service user is the namespace's one uid (VE26).
KZC_USERS = "kozane-psk=0,kozane-net=0"
KZC_IF = "kz0"
# The kzc client's tunnel address (its bundle allowed_ips) and its ports:
# Rosenpass from a fixed port, so the gateway sees one endpoint across
# restarts (the cookie case attributes by it).
KZC_IP = bytes([10, 200, 0, 10])
KZC_RP_PORT = 42010
KZC_WG_PORT = 51830
# The oracle cases (D4): upstream as responder on loopback, kzc's
# WireGuard endpoint a port nobody listens on (only the PSK is judged), and
# allowed_ips apart from every other route.
ORACLE_RP_PORT = 47001
ORACLE_WG_PORT = 47002
ORACLE_ALLOWED = "10.98.0.0/24"
ORACLE_EXCHANGE_S = 60.0       # host-only: one McEliece exchange on each side
KZC_READY_S = 20.0             # kzc-psk's READY=1
KZC_PING_TRIES = 10            # a kernel WireGuard handshake retries every 5 s
# The tick-rate case (T2.12, T3.11): two Heartbeat lines against the host's
# monotonic clock. The console is read in chunks as it arrives, so a line's
# time is late by at most a read; over HEARTBEAT_S that is well inside this.
TICK_TOLERANCE = 0.02
HTTPS_RATE_REQUESTS = 20
# The WireGuard throughput baseline: iperf3 from kz0 to a server on the
# inside host, which lives in a nested netns on the inside tap.
IPERF_PORT = 5201
IPERF_S = 10
# The release boot through the launcher locks guest RAM (mem-lock=on, the
# launcher form only): 86 s on gx10 under memory pressure (deviation D-8).
LAUNCHER_BOOT_S = 300.0
LAUNCHER_STOP_S = 30.0
VM_OUTSIDE_BRIDGE, VM_INSIDE_BRIDGE = "kzbr-out", "kzbr-in"

BASELINES = []


def baseline(name: str, value: float, unit: str):
    """A measured value (C6's baselines): printed and written to
    KOZANE_BASELINES; never gated. Five fields, so check-manifest never
    reads one as a count."""
    line = f"baseline {ACCEL} {name} {value:.3f} {unit}"
    BASELINES.append(line)
    print(f"\n{line}", flush=True)


def write_baselines():
    path = os.environ.get("KOZANE_BASELINES")
    if path:
        with open(path, "w") as f:
            f.write("".join(f"{line}\n" for line in BASELINES))


def check_kvm_device():
    """C6: test-kvm without /dev/kvm fails here, before anything is built."""
    try:
        os.close(os.open(KVM_DEV, os.O_RDWR | os.O_CLOEXEC))
    except OSError as e:
        raise Fail(f"test-kvm: no /dev/kvm ({KVM_DEV}: {e.strerror}); KVM runs on gx10 only (VE21)") from None


def seams_build(binary: str):
    r = subprocess.run([binary, "--build-info"], capture_output=True, text=True)
    if r.returncode != 0 or "SEAMS=1" not in r.stdout.split():
        raise Fail(f"{binary}: not a test-seams build ({r.stdout.strip()}); `make kzc-seams vm-seams` builds them")


def kzc_dir(tmp: str) -> str:
    return os.path.join(tmp, "kzc")


def kzc_keygen(tmp: str) -> dict:
    """C11 [T2.10, F3.6]: the kzc client's keys from `kzc keygen` itself,
    under its root prefix, as root of a user namespace (keygen runs as
    root). Returns its peers.toml entry; the printed digest is checked
    against an independent blake2s over rp.pub."""
    root = os.path.join(kzc_dir(tmp), "root")
    for d in ("etc/kozane", "var/lib", "run/kozane-psk"):
        os.makedirs(os.path.join(root, d), 0o755)
    os.chmod(os.path.join(root, "run/kozane-psk"), 0o750)
    # NEWUSER with NEWNET: the seccomp profile allows exactly that pair.
    r = subprocess.run(["unshare", "-rn", KZC_BIN, "--root-prefix", root, "--user-map", KZC_USERS, "keygen"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"kzc keygen: {r.stdout}{r.stderr}")
    wg_pub = re.search(r'^wg_pub = "([A-Za-z0-9+/=]{44})"$', r.stdout, re.M)
    digest = re.search(r"^# rp_digest = ([0-9a-f]{64})$", r.stdout, re.M)
    rp_pub = os.path.join(root, "var/lib/kozane-net/rp.pub")
    if not wg_pub or not digest:
        raise Fail(f"kzc keygen printed no wg_pub or rp_digest: {r.stdout}")
    if hashlib.blake2s(open(rp_pub, "rb").read()).hexdigest() != digest.group(1):
        raise Fail("kzc keygen: the printed rp_digest is not blake2s over rp.pub")
    # "perf": the iperf3 baseline's TCP port on the inside host (C6).
    return {"wg_pub": wg_pub.group(1), "rp_pub_path": rp_pub, "allowed_ips": [f"{ip_str(KZC_IP)}/32"],
            "groups": ["inside", "perf"],
            "rules": {"perf": [("tcp", f"{ip_str(HOST_IP)}/32", IPERF_PORT, IPERF_PORT)]}}


def mksecrets_bin() -> str:
    r = subprocess.run(["cargo", "build", "--locked", "-q", "-p", "mksecrets", "--message-format=json"], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"building mksecrets: {r.stderr[-2000:]}")
    for line in r.stdout.splitlines():
        msg = json.loads(line)
        if msg.get("reason") == "compiler-artifact" and msg.get("executable") and msg["target"]["name"] == "mksecrets":
            return msg["executable"]
    raise Fail("building mksecrets: cargo named no executable")


def kzc_client_confs(tmp: str, deploy: str):
    """C11: mksecrets writes the client's client.conf, and nothing else of
    the client: one for the gateway on the tap (10.0.2.15), one for the
    oracle cases' upstream responder on loopback. The gateway's pinned
    Rosenpass key, and the oracle's (mksecrets client 0's key pair, which
    upstream reads), go under the root prefix's /etc/kozane."""
    d, root = kzc_dir(tmp), os.path.join(kzc_dir(tmp), "root")
    tool = mksecrets_bin()
    gw = f"{ip_str(GW_IP)}"
    for name, wg, rp, allowed, pub in (
            ("gw", f"{gw}:{WG_PORT}", f"{gw}:{RP_PORT}", None, "gw-rp.pub"),
            ("oracle", f"127.0.0.1:{ORACLE_WG_PORT}", f"127.0.0.1:{ORACLE_RP_PORT}", ORACLE_ALLOWED, "oracle-rp.pub")):
        r = subprocess.run([tool, "client-conf", "--gateway", os.path.join(deploy, "gateway.toml"),
                            "--address", f"{ip_str(KZC_IP)}/32", "--wg-endpoint", wg, "--rp-endpoint", rp,
                            "--wg-listen-port", str(KZC_WG_PORT), "--rp-listen-port", str(KZC_RP_PORT),
                            "--gw-rp-pub-path", f"/etc/kozane/{pub}", "--interface", KZC_IF,
                            *(["--allowed-ips", allowed] if allowed else []),
                            "--out", os.path.join(d, f"client-{name}.conf")], capture_output=True, text=True)
        if r.returncode != 0:
            raise Fail(f"mksecrets client-conf {name}: {r.stdout}{r.stderr}")
    for src, dst in (("gateway.rp.pk", "gw-rp.pub"), ("peer-0.rp.pk", "oracle-rp.pub")):
        shutil.copyfile(os.path.join(deploy, src), os.path.join(root, "etc/kozane", dst))
        os.chmod(os.path.join(root, "etc/kozane", dst), 0o644)


def build_suite(tmp: str):
    """The suites' one deployment, A: one mksecrets client (P, the upstream
    client every suite's liveness barrier and the oracle's responder key
    pair) and the `kzc keygen` client K, both in A's v0 bundle; v1 revokes
    K (signed through tools/policy, M8 plan C13). Its swtpm state is
    provisioned at v0. The kvm suite also releases the package (the
    launcher boots the release's files) and packages the net fault-inject
    variant (the supervisor reset)."""
    use_swtpm_key(tmp, create=True)
    deploy = os.path.join(tmp, "a")
    subprocess.run(["cargo", "run", "--locked", "-q", "-p", "mksecrets", "--", "--template",
                    os.path.join(ROOT, "config/gateway.toml"), "--clients", "1", "--out", deploy], check=True, cwd=ROOT)
    os.mkdir(kzc_dir(tmp), 0o700)
    kzc_peer = kzc_keygen(tmp)
    fixtures = PolicyFixtures(os.path.join(tmp, "policy"))
    fleet = fixtures.fleet(deploy, "a", extra=(kzc_peer,))
    printed = {}
    _, srk = provision_tpm(tmp, "a", lambda tcti: printed.update(fixtures.provision(tcti, fleet, deploy, "a")))
    fixtures.configure(deploy, fleet, printed)
    revoked = os.path.join(deploy, "peers-kzc-revoked.toml")
    with open(revoked, "w") as f:
        f.write(peers_toml(deploy, fleet.fleet_id, False, only=[0]))
    fixtures.sign_next(fleet, fleet.dir, revoked, os.path.join(kzc_dir(tmp), "v1.bin"))
    shutil.copy2(fleet.v0, os.path.join(kzc_dir(tmp), "v0.bin"))
    kzc_client_confs(tmp, deploy)
    env = {**os.environ, "KOZANE_CONFIG": os.path.join(deploy, "gateway.toml")}
    secrets_args = [f"SECRETS={deploy}/secrets.bin", f"PQ_SECRETS={deploy}/pqkey-secrets.bin",
                    f"TLS_SECRETS={deploy}/tls-secrets.bin", f"AUDIT_SECRETS={deploy}/audit-secrets.bin",
                    f"SRK_PUBLIC={srk}"]
    make("image", env=env)
    make("package", *secrets_args, f"OUT={deploy}/pkg", env=env)
    pkgs = ["a/pkg"]
    if SUITE == "kvm":
        keys = os.path.join(tmp, "release-keys")
        release_logged(keys, f"{deploy}/pkg", f"{deploy}/release")
        make("package-fault-inject-net", *secrets_args, f"OUT={deploy}/pkg-fi-net", env=env)
        pkgs.append("a/pkg-fi-net")
    for pkg in pkgs:
        if sorted(os.listdir(os.path.join(tmp, pkg))) != sorted(PACKAGE_OUTPUTS):
            raise Fail(f"{pkg} holds {sorted(os.listdir(os.path.join(tmp, pkg)))}, want {sorted(PACKAGE_OUTPUTS)}")
        check_oracle_not_in_image(os.path.join(tmp, pkg, "published.img"))


class Kzc:
    """`kzc-psk` and `kzc` (the test-seams builds) under the run's root
    prefix, one uid for every service user (VE26). `kzc-psk` owns kz0;
    `kzc up` talks Rosenpass from KZC_RP_PORT. Their stderr goes to the
    run's logs, appended across starts."""

    def __init__(self, tmp: str):
        self.dir = kzc_dir(tmp)
        self.root = os.path.join(self.dir, "root")
        self.psk = self.kzc = None
        self.notify = None

    def seams(self) -> list:
        return ["--root-prefix", self.root, "--user-map", KZC_USERS]

    def configure(self, variant: str):
        """client.conf for `variant` (mksecrets' gw or oracle file), in
        place before either binary starts."""
        dst = os.path.join(self.root, "etc/kozane/client.conf")
        shutil.copyfile(os.path.join(self.dir, f"client-{variant}.conf"), dst + ".new")
        os.chmod(dst + ".new", 0o644)
        os.replace(dst + ".new", dst)

    def log(self, name: str) -> str:
        try:
            return open(os.path.join(self.dir, f"{name}.log"), errors="replace").read()
        except FileNotFoundError:
            return ""

    def _spawn(self, binary: str, args: list, name: str, env: dict = None) -> subprocess.Popen:
        log = open(os.path.join(self.dir, f"{name}.log"), "a")
        try:
            return subprocess.Popen(DIE_WITH_PARENT + [binary, *self.seams(), *args], stdout=subprocess.DEVNULL,
                                    stderr=log, env={**os.environ, **(env or {})})
        finally:
            log.close()

    def start_psk(self) -> bytes:
        """kzc-psk, READY: its interface's one peer holds a random PSK,
        returned."""
        path = os.path.join(self.root, "notify")
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.notify.bind(path)
        self.notify.settimeout(KZC_READY_S)
        self.psk = self._spawn(KZC_PSK_BIN, [], "kzc-psk", {"NOTIFY_SOCKET": path})
        try:
            ready = self.notify.recv(64)
        except socket.timeout:
            raise Fail(f"kzc-psk: no READY=1 within {KZC_READY_S:.0f} s: {self.log('kzc-psk')[-2000:]}") from None
        if ready != b"READY=1":
            raise Fail(f"kzc-psk: notified {ready!r}")
        psk = self.psk_now()
        if psk is None or psk == bytes(32):
            raise Fail(f"kzc-psk: zero psk installed ({psk!r})")
        return psk

    def start_kzc(self):
        self.kzc = self._spawn(KZC_BIN, ["up"], "kzc")

    def psk_now(self):
        r = subprocess.run(["wg", "show", KZC_IF, "preshared-keys"], capture_output=True, text=True)
        if r.returncode != 0:
            return None
        lines = r.stdout.split("\n")
        fields = lines[0].split("\t") if lines[0] else []
        if len([x for x in lines if x]) != 1 or len(fields) != 2:
            raise Fail(f"kzc-psk: {KZC_IF} has other than one peer: {r.stdout!r}")
        return None if fields[1] == "(none)" else b64(fields[1])

    def handshake(self) -> int:
        out = sh("wg", "show", KZC_IF, "latest-handshakes").stdout.split()
        return int(out[1]) if len(out) >= 2 else 0

    def wait_psk(self, other_than: tuple, timeout: float, what: str) -> bytes:
        """The PSK once it is none of `other_than` (and not zero)."""
        deadline = time.monotonic() + timeout
        while True:
            for name, p in (("kzc", self.kzc), ("kzc-psk", self.psk)):
                if p is not None and p.poll() is not None:
                    raise Fail(f"{what}: {name} exited ({p.returncode}): {self.log(name)[-2000:]}")
            psk = self.psk_now()
            if psk is not None and psk not in other_than:
                if psk == bytes(32):
                    raise Fail("kzc-psk: zero psk installed")
                return psk
            if time.monotonic() > deadline:
                raise Fail(f"{what} within {timeout:.0f} s; kzc log: {self.log('kzc')[-1500:]}")
            time.sleep(0.1)

    def stop(self, which: str, sig=signal.SIGTERM) -> int:
        p = getattr(self, which)
        setattr(self, which, None)
        if p is None:
            return 0
        if p.poll() is None:
            p.send_signal(sig)
        try:
            return p.wait(timeout=LINE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            raise Fail(f"{which} ignored {signal.Signals(sig).name}") from None

    def close(self):
        """Both stopped (kzc first, so kzc-psk scrubs, then deletes kz0),
        and a marked leftover removed."""
        try:
            self.stop("kzc")
        finally:
            try:
                self.stop("psk")
            finally:
                subprocess.run(DIE_WITH_PARENT + [KZC_PSK_BIN, *self.seams(), "cleanup"], capture_output=True)
                if self.notify is not None:
                    self.notify.close()
                    self.notify = None
        if subprocess.run(["ip", "link", "show", KZC_IF], capture_output=True).returncode == 0:
            raise Fail("kzc-psk: interface left after exit")


class RpBlock:
    """The gateway's Rosenpass port unreachable from the netns (a policy
    rule, no iptables in the image): WireGuard stays reachable. A rule after
    the local table, so loopback is never blocked."""

    RULE = ["pref", "100", "ipproto", "udp", "dport", str(RP_PORT), "blackhole"]

    def __enter__(self):
        sh("ip", "rule", "add", *self.RULE)
        return self

    def __exit__(self, *_):
        subprocess.run(["ip", "rule", "del", *self.RULE], capture_output=True)


def kzc_ping(tries: int = KZC_PING_TRIES) -> bool:
    """A ping from kz0's address to the inside host, through the tunnel."""
    for _ in range(tries):
        if subprocess.run(["ping", "-c", "1", "-W", "2", "-I", ip_str(KZC_IP), ip_str(HOST_IP)],
                          capture_output=True).returncode == 0:
            return True
    return False


def kzc_session(con: Console, sniffer: Sniffer, kzc: Kzc, scrubbed: bytes, i0: int, what: str) -> bytes:
    """kzc's exchange with the gateway, its OSK in kz0 (installed only once
    the gateway exported its PSK: the ping proves the two agree). Records
    the handshake latency: from the InitHello the gateway answered to its
    RespHello, and to the install."""
    osk = kzc.wait_psk((scrubbed,), RP_EXCHANGE_S, f"{what}: kzc: no OSK installed")
    installed = time.monotonic()
    hellos = rp_frames(sniffer, i0, outgoing=True, sport=KZC_RP_PORT, dport=RP_PORT, kind=RP_HELLO)
    resps = rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT, dport=KZC_RP_PORT, kind=RP_RESP_HELLO)
    if not resps:
        raise Fail(f"{what}: an OSK installed without a RespHello to kzc's port")
    rt, resp = resps[-1][0], resps[-1][1]
    answered = [h for h in hellos if h[0] < rt and h[1][4:8] == resp[8:12]]
    if answered:
        baseline("kzc-exchange-inithello-to-resphello", rt - answered[-1][0], "s")
        baseline("kzc-exchange-inithello-to-install", installed - answered[-1][0], "s")
    if not kzc_ping():
        raise Fail(f"{what}: no ping reply through kz0 on the OSK")
    return osk


def tap_boot(pkg: Package, slots: tuple = None):
    """The outside NIC on the tap (the netns plays the router; kzc and
    upstream reach the gateway at 10.0.2.15), the inside on a dgram wire
    the inside host answers pings on: (child, con, tap, host, sniffer)."""
    tap = Tap()
    inside = Wire()
    host = InsideHost(inside)
    p = pkg if slots is None else Package(pkg.dir, pkg.state, slots)
    try:
        child, con = boot(p, tap.netdev(), inside.netdev())
    except BaseException:
        tap.close()
        inside.sock.close()
        raise
    try:
        start_without_stop_signals(host)
        sniffer = Sniffer(RP_PORT)
    except BaseException:
        host.stop = True
        stop(child)
        tap.close()
        raise
    return child, con, tap, host, sniffer


def tap_teardown(child, tap, host, sniffer, *others):
    try:
        with signals_held():
            host.stop = True
            close_all(*others, sniffer)
            kill(child)
            tap.close()
    except SystemExit:
        host.stop = True
        close_all(*others, sniffer)
        kill(child)
        tap.close()
        raise


def ready_baseline(con: Console, name: str = "time-to-pq-ready"):
    """Waits for `pq: ready`; records its time from QEMU's start."""
    con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
    m = re.search(r"pq: ready\r*\n", con.text)
    if m:
        baseline(name, con.time_at(m.end()) - con.started, "s")


def test_kzc_boot(pkg: Package, deploy: str, kzc: Kzc, passed: list):
    """C11's kzc cases on one boot, in order: the startup scrub (kzc's first
    action, before any InitHello can reach the gateway), the session, a
    rotation, and expiry (the gateway's Rosenpass port blocked: at the
    bound kzc-psk re-adds the peer with a random PSK and the session ends)."""
    child, con, tap, host, sniffer = tap_boot(pkg)
    try:
        wait_tap_ready(tap, con)
        ready_baseline(con)
        kzc.configure("gw")
        p0 = kzc.start_psk()
        with RpBlock():
            kzc.start_kzc()
            p1 = kzc.wait_psk((p0,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
        passed.append("kzc startup scrub")
        print("\nPASS [kzc startup scrub: kz0's PSK replaced before any exchange]", flush=True)

        osk = kzc_session(con, sniffer, kzc, p1, 0, "kzc session")
        con.wait_for(r"audit: src=pq RpPskExported total=1 ", timeout=LINE_TIMEOUT_S)
        passed.append("kzc session")
        print("\nPASS [kzc session: kz0 holds the exchange's OSK, ping through]", flush=True)

        rekey = rust_const("crates/rosenpass-core/src/initiator_state.rs", "REKEY_AFTER_TIME_INITIATOR_NS") / NS
        osk2 = kzc.wait_psk((osk,), rekey + RP_EXCHANGE_S, "kzc rotation: wg show preshared-keys did not change")
        if not kzc_ping():
            raise Fail("kzc rotation: no ping reply through kz0 after the rekey")
        passed.append("kzc rotation")
        print("\nPASS [kzc rotation: the rekey's OSK replaced the PSK, ping through]", flush=True)

        bound = rust_const(WG_CORE, "REJECT_AFTER_TIME_NS") / NS
        resps = rp_frames(sniffer, 0, outgoing=False, sport=RP_PORT, dport=KZC_RP_PORT, kind=RP_RESP_HELLO)
        if not resps:
            raise Fail("kzc expiry: no RespHello to kzc's port was sniffed")
        last = resps[-1][0]
        with RpBlock():
            if not kzc_ping():
                raise Fail("kzc expiry: WireGuard unreachable with only the Rosenpass port blocked")
            left = last + bound + EXPIRY_SLACK_S - time.monotonic()
            scrub = kzc.wait_psk((osk2,), max(left, 0.0), "client: no scrub at bound")
            at = time.monotonic() - last
            if at < bound - EXPIRY_SLACK_S:
                raise Fail(f"client: unexpected scrub {at:.1f} s after the last RespHello, before the bound {bound:.0f} s")
            if scrub == osk:
                raise Fail("kzc expiry: the scrub re-installed an earlier OSK")
            if subprocess.run(["ping", "-c", "1", "-W", "2", "-I", ip_str(KZC_IP), ip_str(HOST_IP)],
                              capture_output=True).returncode == 0:
                raise Fail("kzc: session survived scrub")
            if kzc.handshake() != 0:
                raise Fail("kzc: session survived scrub (latest-handshakes kept)")
        baseline("kzc-scrub-after-last-resphello", at, "s")
        passed.append("kzc expiry")
        print(f"\nPASS [kzc expiry: scrubbed {at:.1f} s after the last RespHello, the session gone]", flush=True)
        sniffer.check_drops()
    finally:
        try:
            kzc.close()
        finally:
            tap_teardown(child, tap, host, sniffer)


def test_kzc_cookie(pkg: Package, deploy: str, kzc: Kzc, passed: list):
    """C11 [T2.11, T3.5]: kzc under the S-3 load (its own address spoofed
    once a second with a replay of its own InitHello, so the per-IP token
    stays at zero): its exchange completes only through the cookie path.
    Evidence: ingress's RpCookieReplySent and RpCookieAccepted lines (both
    coalesced: the boot's first of each), and, since this load engaged, on
    the wire a CookieReply to kzc's endpoint, then kzc's InitHello with
    that cookie from the same endpoint, answered by a RespHello."""
    child, con, tap, host, sniffer = tap_boot(pkg)
    spoof = None
    try:
        wait_tap_ready(tap, con)
        con.wait_for(r"pq: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
        spkm = open(os.path.join(deploy, cfg["gateway"]["rp_pub_path"]), "rb").read()
        kzc.configure("gw")
        p0 = kzc.start_psk()
        kzc.start_kzc()
        p1 = kzc.wait_psk((p0,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
        osk = kzc.wait_psk((p1,), RP_EXCHANGE_S, "kzc cookie prelude: kzc: no OSK installed")
        hellos = rp_frames(sniffer, 0, outgoing=True, sport=KZC_RP_PORT, dport=RP_PORT, kind=RP_HELLO)
        if not hellos:
            raise Fail("kzc cookie prelude: no InitHello from kzc's port was sniffed")
        hello = hellos[0][1]
        kzc.stop("kzc")
        scrubbed = kzc.wait_psk((osk,), LINE_TIMEOUT_S, "kzc: psk survived exit")
        wait_rp_load_clear(con)
        mark = con.mark()
        spoof = RpSpoof(tap, [hello], [(PEER_IP, RP_SPOOF_PORT)], RP_SPOOF_RATE)
        con.wait_for(r"audit: src=ingress RpUnderLoad total=\d+ ", since=mark, timeout=10 * RP_SPOOF_RATE + LINE_TIMEOUT_S)
        i0 = len(sniffer.since(0))
        kzc.start_kzc()
        rescrubbed = kzc.wait_psk((scrubbed,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
        try:
            kzc.wait_psk((rescrubbed,), RP_EXCHANGE_S + RP_BACKOFF_CAP_S, "kzc's exchange under the load")
            spoof.verify("kzc cookie")
            rp_attribute_cookie(sniffer, i0, KZC_RP_PORT, spkm, "kzc cookie")
            # Both lines are coalesced (a boot prints each kind's first
            # only), so they are judged over the boot; the attribution to
            # kzc's endpoint, after this load engaged, is the wire's.
            for line in ("RpCookieReplySent", "RpCookieAccepted"):
                if not con.count(rf"audit: src=ingress {line} "):
                    raise Fail(f"no {line} line in the boot")
        except Fail as e:
            raise Fail(f"kzc-cookie: no cookie path: {e}") from e
        if not kzc_ping():
            raise Fail("kzc cookie: no ping reply through kz0 after the cookied exchange")
        sniffer.check_drops()
        passed.append("kzc cookie")
        print("\nPASS [kzc cookie: under load kzc's exchange took the cookie path from its endpoint]", flush=True)
    finally:
        try:
            if spoof is not None:
                spoof.close()
            kzc.close()
        finally:
            tap_teardown(child, tap, host, sniffer)


def test_kzc_revocation(pkg: Package, deploy: str, tmp: str, kzc: Kzc, passed: list):
    """C11: a bundle update revokes kzc (M8 plan C13): slot A v0, slot B v1
    without K, on the provisioned state. `policy` accepts v1; client P's
    upstream exchange and WireGuard handshake still succeed (the liveness
    barrier), while kzc's InitHellos are refused by pq (HandshakeOther), no
    RespHello reaches it, and kz0 keeps its random PSK."""
    v0, v1 = (open(os.path.join(kzc_dir(tmp), f"v{n}.bin"), "rb").read() for n in (0, 1))
    what = "kzc revocation"
    with PolicyCase(tmp, "kzc-revocation", pkg.state, policy_names(deploy), 0) as case:
        slots = write_slots(case.dir, v0, v1)
        child, con, tap, host, sniffer = tap_boot(Package(pkg.dir, case.dir, slots))
        rp = py = None
        try:
            policy_outcome(con, what, "accepted version=1 slot=B", set(), (v0, v1))
            m = re.search(POLICY_OUTCOME, con.text)
            if m:
                baseline("policy-verdict-after-qemu-start", con.time_at(m.end()) - con.started, "s")
            barrier_serves(con, what)
            wait_tap_ready(tap, con)
            cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
            rp = Rosenpass(deploy, 0, f"{ip_str(GW_IP)}:{RP_PORT}")
            py = py_installed(peer_conf(deploy, 0), b64(cfg["gateway"]["public_key"]), rp,
                              time.monotonic() + RP_EXCHANGE_S)
            rp.stop()
            kzc.configure("gw")
            p0 = kzc.start_psk()
            mark, i0 = con.mark(), len(sniffer.since(0))
            kzc.start_kzc()
            scrubbed = kzc.wait_psk((p0,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
            con.wait_for(r"audit: src=pq HandshakeOther ", since=mark, timeout=RP_EXCHANGE_S)
            if rp_frames(sniffer, i0, outgoing=False, sport=RP_PORT, dport=KZC_RP_PORT, kind=RP_RESP_HELLO):
                raise Fail(f"{what}: the revoked kzc got a RespHello")
            if kzc.psk_now() != scrubbed:
                raise Fail(f"{what}: the revoked kzc's PSK changed after its startup scrub")
            if not rp_frames(sniffer, i0, outgoing=True, sport=KZC_RP_PORT, dport=RP_PORT, kind=RP_HELLO):
                raise Fail(f"{what}: kzc sent no InitHello")
            if kzc_ping(1):
                raise Fail(f"{what}: a ping crossed kz0 for the revoked kzc")
            passed.append("kzc revocation")
            print("\nPASS [kzc revocation: v1 accepted from slot B; P still serves, kzc refused]", flush=True)
        finally:
            try:
                kzc.close()
            finally:
                tap_teardown(child, tap, host, sniffer, py, rp)


def oracle_case(kzc: Kzc, binary: str, label: str, oracle: list):
    """D4: kzc against upstream rosenpass as responder (`label`), host-only,
    upstream with no endpoint for kzc's peer, so it only responds. Upstream
    holds mksecrets client 0's key pair, which kzc pins. The PSK kzc-psk
    installs in kz0 must be upstream's key_out; the equality is printed."""
    d = os.path.join(kzc.dir, f"oracle-{label}")
    os.mkdir(d, 0o700)
    deploy = os.path.join(os.path.dirname(kzc.dir), "a")
    conf = os.path.join(d, "responder.toml")
    with open(conf, "w") as f:
        f.write(f'public_key = "{deploy}/peer-0.rp.pk"\nsecret_key = "{deploy}/peer-0.rp.sk"\n'
                f'listen = ["127.0.0.1:{ORACLE_RP_PORT}"]\nverbosity = "Quiet"\n\n'
                f'[[peers]]\npublic_key = "{kzc.root}/var/lib/kozane-net/rp.pub"\nkey_out = "{d}/osk"\n'
                f'protocol_version = "V02"\n')
    proc = subprocess.Popen(DIE_WITH_PARENT + [binary, "exchange-config", conf], cwd=d, stdout=subprocess.DEVNULL,
                            stderr=open(os.path.join(d, "responder.log"), "w"))
    try:
        kzc.configure("oracle")
        p0 = kzc.start_psk()
        kzc.start_kzc()
        p1 = kzc.wait_psk((p0,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
        deadline = time.monotonic() + ORACLE_EXCHANGE_S
        key = None
        while key is None:
            with contextlib.suppress(FileNotFoundError, ValueError):
                k = base64.b64decode(open(os.path.join(d, "osk")).read().strip(), validate=True)
                key = k if len(k) == 32 else None
            if proc.poll() is not None:
                raise Fail(f"oracle {label}: upstream exited ({proc.returncode})")
            if time.monotonic() > deadline:
                raise Fail(f"oracle {label}: upstream wrote no key_out within {ORACLE_EXCHANGE_S:.0f} s; "
                           f"kzc log: {kzc.log('kzc')[-1500:]}")
            time.sleep(0.1)
        got = kzc.wait_psk((p0, p1), LINE_TIMEOUT_S, f"oracle {label}: kzc installed no PSK")
        if got != key:
            raise Fail(f"oracle {label}: kz0's PSK is not upstream's key_out")
        print(f"\nORACLE-EQUAL kzc upstream-{label}: kz0's PSK equals upstream's key_out "
              f"(sha256 {hashlib.sha256(key).hexdigest()[:16]})", flush=True)
        oracle.append(f"kzc oracle {label}")
    finally:
        try:
            kzc.close()
        finally:
            proc.kill()
            proc.wait()


# ---- test-kvm (C6)

class LogConsole(Console):
    """The launcher's console log (root/var/log/kozane/console.log, written
    by its serial reader) read as it grows, with Console's waits."""

    def __init__(self, path: str):
        self.path = path
        self.stopped = False
        super().__init__(None)

    def _drain(self):
        f = None
        try:
            while not self.stopped:
                if f is None:
                    try:
                        f = open(self.path, encoding="utf-8", errors="replace", newline="")
                    except FileNotFoundError:
                        time.sleep(0.05)
                        continue
                s = f.read(4096)
                if not s:
                    time.sleep(0.05)
                    continue
                sys.stdout.write(s)
                sys.stdout.flush()
                with self.lock:
                    self._commit(s)
                    self.ends.append(len(self.text))
                    self.times.append(time.monotonic())
        finally:
            if f is not None:
                f.close()
            with self.lock:
                self._commit("", final=True)
            self.alive = False

    def close(self):
        self.stopped = True


def children_of(pid: int) -> list:
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            with contextlib.suppress(OSError):
                stat = open(f"/proc/{p}/stat").read()
                if int(stat.rsplit(")", 1)[1].split()[1]) == pid:
                    out.append(int(p))
    return out


def kvm_vm_fd(pid: int) -> bool:
    for fd in os.listdir(f"/proc/{pid}/fd"):
        with contextlib.suppress(OSError):
            if os.readlink(f"/proc/{pid}/fd/{fd}") == "anon_inode:kvm-vm":
                return True
    return False


def launcher_qemu(launcher: subprocess.Popen, qemu: str, what: str) -> int:
    """The QEMU the launcher started, and C6's proof that it runs under KVM
    without QMP: its fds hold an anon_inode:kvm-vm."""
    deadline = time.monotonic() + LAUNCHER_BOOT_S
    while True:
        pids = [p for p in children_of(launcher.pid)
                if os.path.realpath(f"/proc/{p}/exe") == os.path.realpath(qemu)] if launcher.poll() is None else []
        if pids and kvm_vm_fd(pids[0]):
            return pids[0]
        if launcher.poll() is not None:
            raise Fail(f"{what}: the launcher exited ({launcher.returncode}) before QEMU ran")
        if time.monotonic() > deadline:
            raise Fail(f"kvm: not enabled: the launcher's QEMU {pids} holds no anon_inode:kvm-vm fd "
                       f"within {LAUNCHER_BOOT_S:.0f} s")
        time.sleep(0.2)


def swtpm_state_encrypted(state: str, scratch: str):
    """C4 [T2.20, T3.15]: the provisioned state is encrypted. On a copy,
    swtpm without --key fails CMD_INIT (swtpm_ioctl -i) or TPM2_Startup;
    with the run's key the same sequence succeeds."""
    results = {}
    for keyed in (False, True):
        d = tempfile.mkdtemp(prefix="swtpm-enc-", dir=scratch)
        shutil.copy2(os.path.join(state, SWTPM_PERMALL), d)
        ctrl, data = os.path.join(d, "ctrl.sock"), os.path.join(d, "data.sock")
        argv = ["swtpm", "socket", "--tpm2", "--tpmstate", f"dir={d}", "--ctrl", f"type=unixio,path={ctrl},mode=0600",
                "--server", f"type=unixio,path={data},mode=0600"]
        if keyed:
            argv += ["--key", f"file={swtpm_key},mode=aes-256-cbc"]
        proc = subprocess.Popen(DIE_WITH_PARENT + argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + SWTPM_SOCKET_WAIT_S
            for sock in (ctrl, data):
                wait_listening(sock, proc, deadline,
                               f"swtpm-state: swtpm ({'with' if keyed else 'without'} key) opened no sockets")
            init = subprocess.run(["swtpm_ioctl", "--unix", ctrl, "-i"], capture_output=True, text=True)
            started = False
            if init.returncode == 0:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.settimeout(LINE_TIMEOUT_S)
                    s.connect(data)
                    tpm_command(s, 0x8001, CC_STARTUP, struct.pack(">H", 0))
                    started = True
                except (Fail, OSError):
                    started = False
                finally:
                    s.close()
            results[keyed] = (init.returncode, started, init.stdout + init.stderr)
        finally:
            proc.kill()
            proc.wait()
            shutil.rmtree(d, ignore_errors=True)
    if results[False][0] == 0 and results[False][1]:
        raise Fail("swtpm-state: plaintext: a copy of the state starts without the key")
    if results[True][0] != 0 or not results[True][1]:
        raise Fail(f"swtpm-state: the run's key does not start the state: {results[True]}")


def https_rate(ca: str, what: str):
    """HTTPS_RATE_REQUESTS sequential verified GETs, each a fresh TLS 1.3
    handshake (X25519MLKEM768): their rate, a baseline."""
    t0 = time.monotonic()
    for _ in range(HTTPS_RATE_REQUESTS):
        body, _ = curl_get(ca)
        if body != backend_body():
            raise Fail(f"{what}: HTTPS returned {len(body)} bytes, not the backend's body")
    baseline("https-sequential-requests", HTTPS_RATE_REQUESTS / (time.monotonic() - t0), "req/s")


def test_kvm_launcher(pkg: Package, deploy: str, tmp: str, passed: list):
    """C6, C4's acceptance: the release boots through `kozane-vm` (the
    test-seams build, --root-prefix and --user-map), with the real QEMU and
    swtpm: the release's u-boot.bin pinned, its image and descriptor and
    the package's envelopes and node slots as the node's media, the
    provisioned swtpm state with the run's key. Its taps join two bridges
    the netns plays the router and the backend on. The launcher has no
    QMP: KVM is proved by QEMU's kvm-vm fd. The console is the launcher's
    root-only log. First the encrypted-state check on the provisioned
    state; after the boot, HTTPS end to end, and a clean stop on SIGTERM."""
    scratch = tempfile.mkdtemp(prefix="swtpm-enc-", dir=tmp)
    try:
        swtpm_state_encrypted(pkg.state, scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    passed.append("kvm swtpm state encrypted")
    print("\nPASS [kvm swtpm state: a copy without the key does not start; with it, it does]", flush=True)
    release = os.path.join(deploy, "release")
    fields = manifest_fields(release)
    root = tempfile.mkdtemp(prefix="kozane-vm-root-", dir=tmp)
    node = os.path.join(root, "var/lib/kozane/node")
    for d in ("etc/kozane", "var/lib/kozane/node", "var/lib/kozane/swtpm", "var/log/kozane"):
        os.makedirs(os.path.join(root, d), 0o700)
    qemu, swtpm = shutil.which("qemu-system-aarch64"), shutil.which("swtpm")

    def put(rel: str, data: bytes, mode: int):
        path = os.path.join(root, rel)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
            f.write(data)
        os.chmod(path, mode)
    put("etc/kozane/vm.conf", f"inside_bridge={VM_INSIDE_BRIDGE}\noutside_bridge={VM_OUTSIDE_BRIDGE}\n"
        f"qemu={qemu}\nswtpm={swtpm}\n".encode(), 0o644)
    # The M10 pin (plan C5): the firmware and the media, from the manifest.
    put("etc/kozane/firmware.pin", "".join(f"{k}={fields[k]}\n" for k in (
        "boot_desc_sha256", "firmware_sha256", "loader_img_sha256", "release_seq")).encode(), 0o600)
    put("etc/kozane/swtpm.key", open(swtpm_key, "rb").read(), 0o600)
    files = {"u-boot.bin": os.path.join(release, "u-boot.bin"), "published.img": os.path.join(release, "published.img"),
             "boot.desc": os.path.join(release, "boot.desc"),
             **{n: pkg.path(n) for n in ENVELOPE_FILES}, "slot-a.bin": pkg.slots[0], "slot-b.bin": pkg.slots[1]}
    for name, src in files.items():
        put(f"var/lib/kozane/node/{name}", open(src, "rb").read(), 0o644)
    for name in ("u-boot.bin", "published.img", "boot.desc"):
        key = {"u-boot.bin": "firmware_sha256", "published.img": "loader_img_sha256", "boot.desc": "boot_desc_sha256"}
        if file_sha256(os.path.join(node, name)) != fields[key[name]]:
            raise Fail(f"kvm release boot: {name} is not the manifest's")
    shutil.copy2(os.path.join(pkg.state, SWTPM_PERMALL), os.path.join(root, "var/lib/kozane/swtpm"))
    seams_build(VM_SEAMS_BIN)
    bridges = []
    launcher = con = backend = None
    log = os.path.join(tmp, "kozane-vm.log")
    try:
        for br, mac, ip, peer, peer_mac in ((VM_OUTSIDE_BRIDGE, PEER_MAC, PEER_IP, GW_IP, GW_MAC),
                                            (VM_INSIDE_BRIDGE, HOST_MAC, HOST_IP, INSIDE_IP, INSIDE_MAC)):
            sh("ip", "link", "add", br, "type", "bridge")
            bridges.append(br)
            sh("ip", "link", "set", br, "address", mac.hex(":"))
            sh("ip", "addr", "add", f"{ip_str(ip)}/24", "dev", br)
            sh("ip", "link", "set", br, "up")
            sh("ip", "neigh", "replace", ip_str(peer), "lladdr", peer_mac.hex(":"), "dev", br, "nud", "permanent")
        backend = Backend()
        con = LogConsole(os.path.join(root, "var/log/kozane/console.log"))
        with open(log, "w") as f:
            launcher = subprocess.Popen(DIE_WITH_PARENT + [VM_SEAMS_BIN, "--root-prefix", root, "--user-map"],
                                        stdout=f, stderr=subprocess.STDOUT)
        started = time.monotonic()
        launcher_qemu(launcher, qemu, "kvm release boot")
        for pd in ("hs", "pq", "tls"):
            con.wait_for(rf"{pd}: ready", timeout=LAUNCHER_BOOT_S, strip_ready=True)
        m = re.search(r"pq: ready\r*\n", con.text)
        if m:
            baseline("launcher-time-to-pq-ready", con.time_at(m.end()) - started, "s")
        no_supervisor_record(con, "kvm release boot")
        if con.count(r"KeyUnavailable"):
            raise Fail("kvm release boot: a key PD was Unavailable")
        ca = os.path.join(deploy, "devca.pem")
        body, _ = curl_get(ca)
        if body != backend_body():
            raise Fail(f"kvm https: HTTPS returned {len(body)} bytes, not the backend's body: {body[:64]!r}")
        https_rate(ca, "kvm https")
        passed.append("kvm https")
        print("\nPASS [kvm https: a verified request through the launcher's node reaches the backend]", flush=True)
        launcher.send_signal(signal.SIGTERM)
        try:
            rc = launcher.wait(timeout=LAUNCHER_STOP_S)
        except subprocess.TimeoutExpired:
            raise Fail(f"kvm release boot: kozane-vm did not stop within {LAUNCHER_STOP_S:.0f} s of SIGTERM") from None
        if rc != 0:
            raise Fail(f"kvm release boot: kozane-vm exited {rc} on SIGTERM: {open(log).read()[-2000:]}")
        passed.append("kvm release boot via kozane-vm")
        print("\nPASS [kvm release boot: the release's files boot through kozane-vm under KVM, stop clean]", flush=True)
    finally:
        # A stop signal on the way in must not skip any of it: the launcher,
        # its children and the bridges would outlive the case (the same
        # teardown runs on both paths, as in tap_teardown).
        try:
            with signals_held():
                if launcher is not None and launcher.poll() is None:
                    kids = children_of(launcher.pid)
                    launcher.kill()
                    launcher.wait()
                    for c in kids:
                        with contextlib.suppress(ProcessLookupError):
                            os.kill(c, signal.SIGKILL)
                close_all(backend, con)
                for br in bridges:
                    subprocess.run(["ip", "link", "del", br], capture_output=True)
                shutil.rmtree(root, ignore_errors=True)
        except SystemExit:
            if launcher is not None and launcher.poll() is None:
                kids = children_of(launcher.pid)
                launcher.kill()
                launcher.wait()
                for c in kids:
                    with contextlib.suppress(ProcessLookupError):
                        os.kill(c, signal.SIGKILL)
            close_all(backend, con)
            for br in bridges:
                subprocess.run(["ip", "link", "del", br], capture_output=True)
            shutil.rmtree(root, ignore_errors=True)
            raise
        print(f"\nkozane-vm log:\n{open(log).read()[-3000:] if os.path.exists(log) else ''}", flush=True)


def test_kvm_sealed(pkg: Package, passed: list):
    """C6: a seal and an unseal under KVM. The package's envelopes (sealed
    to the release image's PCRs at packaging) open: the three key PDs'
    callers become ready, and PCR 8 is the twin's plus the cap."""
    image, desc = pkg.read("published.img"), pkg.read("boot.desc")
    want = measure.extend(measure.expected_pcr8(desc, image), cap_digest())
    child, con = sealed_boot(pkg)
    try:
        for pd in ("hs", "pq", "tls"):
            con.wait_for(rf"{pd}: ready", timeout=BOOT_TIMEOUT_S, strip_ready=True)
        if con.count(r"KeyUnavailable"):
            raise Fail("kvm seal and unseal: a key PD was Unavailable")
        kill_qemu(child)
        got = read_pcrs(child.tpm)[8]
    finally:
        stop(child)
    if got != want:
        raise Fail(f"kvm seal and unseal: PCR 8 is {got.hex()}, want the twin plus the cap {want.hex()}")
    passed.append("kvm seal and unseal")
    print("\nPASS [kvm seal and unseal: the envelopes open, PCR 8 capped]", flush=True)


class InsideNetns:
    """The inside NIC on a tap that moves, once QEMU holds it, into a nested
    netns of its own (`unshare -rn`, a child of the run's), whose kernel is
    the inside host: it answers pings and runs one iperf3 server (C6's
    WireGuard throughput, between the outside netns and an inside netns on
    the inside tap). Its route back to kzc's address is the gateway's
    inside address."""

    def __init__(self):
        self.proc = None
        sh("ip", "tuntap", "add", "dev", INSIDE_TAP, "mode", "tap")
        try:
            sh("ip", "link", "set", INSIDE_TAP, "address", HOST_MAC.hex(":"))
        except BaseException:
            self.close()
            raise

    def netdev(self) -> str:
        return f"tap,ifname={INSIDE_TAP},script=no,downscript=no"

    def enter(self):
        script = (f"echo up; read x; ip link set lo up; ip addr add {ip_str(HOST_IP)}/24 dev {INSIDE_TAP}; "
                  f"ip link set {INSIDE_TAP} up; ip neigh replace {ip_str(INSIDE_IP)} lladdr {INSIDE_MAC.hex(':')} "
                  f"dev {INSIDE_TAP} nud permanent; ip route add {ip_str(KZC_IP)}/32 via {ip_str(INSIDE_IP)}; "
                  f"echo configured; exec iperf3 -s -1 -B {ip_str(HOST_IP)} -p {IPERF_PORT}")
        self.proc = subprocess.Popen(DIE_WITH_PARENT + ["unshare", "-rn", "sh", "-c", script], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if self.proc.stdout.readline().strip() != "up":
            raise Fail("inside netns: the nested namespace did not start")
        sh("ip", "link", "set", INSIDE_TAP, "netns", str(self.proc.pid))
        self.proc.stdin.write("go\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline().strip()
        if line != "configured":
            raise Fail(f"inside netns: configuring {INSIDE_TAP} failed: {line} {self.proc.stdout.read()[-500:]}")

    def close(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait()
            self.proc = None
        subprocess.run(["ip", "link", "del", INSIDE_TAP], capture_output=True)


def iperf3_baseline(what: str):
    """C6: WireGuard throughput, kz0 to the inside netns's iperf3 server."""
    r = subprocess.run(["iperf3", "-c", ip_str(HOST_IP), "-p", str(IPERF_PORT), "-B", ip_str(KZC_IP), "-t",
                        str(IPERF_S), "-J"], capture_output=True, text=True, timeout=IPERF_S + 30)
    try:
        bps = json.loads(r.stdout)["end"]["sum_received"]["bits_per_second"]
    except (ValueError, KeyError) as e:
        raise Fail(f"{what}: iperf3 through kz0 failed (rc {r.returncode}): {r.stdout[-500:]}{r.stderr[-500:]}") from e
    baseline("wireguard-iperf3-tcp", bps / 1e6, "Mbit/s")


def test_kvm_kzc(pkg: Package, kzc: Kzc, passed: list):
    """C6: a kzc session under KVM (the EL1 entry path production runs),
    the inside host a nested netns; then the WireGuard throughput."""
    tap = Tap()
    inside = sniffer = None
    try:
        inside = InsideNetns()
        child, con = boot(pkg, tap.netdev(), inside.netdev())
    except BaseException:
        close_all(inside, tap)
        raise
    try:
        inside.enter()
        sniffer = Sniffer(RP_PORT)
        wait_tap_ready(tap, con)
        ready_baseline(con)
        kzc.configure("gw")
        p0 = kzc.start_psk()
        kzc.start_kzc()
        p1 = kzc.wait_psk((p0,), LINE_TIMEOUT_S, "kzc: send before scrub (no startup scrub)")
        kzc_session(con, sniffer, kzc, p1, 0, "kvm kzc session")
        passed.append("kvm kzc session")
        print("\nPASS [kvm kzc session: the OSK in kz0, ping through]", flush=True)
        iperf3_baseline("kvm kzc session")
    finally:
        try:
            kzc.close()
        finally:
            try:
                with signals_held():
                    close_all(sniffer)
                    kill(child)
                    close_all(inside, tap)
            except SystemExit:
                kill(child)
                close_all(inside, tap)
                raise


def test_kvm_policy(pkg: Package, deploy: str, tmp: str, passed: list):
    """C6: a policy-update boot under KVM: v1 advances from slot B."""
    v0, v1 = (open(os.path.join(kzc_dir(tmp), f"v{n}.bin"), "rb").read() for n in (0, 1))
    with PolicyCase(tmp, "kvm-policy", pkg.state, policy_names(deploy), 0) as case:
        child, con = sealed_boot(Package(pkg.dir, case.dir, write_slots(case.dir, v0, v1)))
        try:
            policy_outcome(con, "kvm policy update", "accepted version=1 slot=B", set(), (v0, v1))
            m = re.search(POLICY_OUTCOME, con.text)
            if m:
                baseline("policy-verdict-after-qemu-start", con.time_at(m.end()) - con.started, "s")
            barrier_serves(con, "kvm policy update")
        finally:
            stop(child)
    passed.append("kvm policy update")
    print("\nPASS [kvm policy update: v1 accepted from slot B, the barrier PDs serve]", flush=True)


def test_kvm_supervisor(fi_net: Package, passed: list):
    """C6: one supervisor reset under KVM (C3 row 1: PSCI SYSTEM_RESET
    through KVM): inject A's fault, one record, QMP's SHUTDOWN guest-reset."""
    child, con, w = fault_boot(fi_net)
    try:
        mark = con.mark()
        w.send(ipv4_udp(PEER_IP, GW_IP, 40000, WG_PORT, FAULT_FRAME_A))
        r = con.wait_for(SUPERVISOR_RECORD, since=mark)
        if r.group(1) != "ingress" or r.group(3) != "0":
            raise Fail(f"kvm supervisor reset: the record is {r.group(0).strip()}, want pd=ingress lost=0")
        reset_after_one_record(child, con, mark, "kvm supervisor reset")
    finally:
        stop(child)
    passed.append("kvm supervisor reset")
    print("\nPASS [kvm supervisor reset: the fault is recorded and resets through PSCI]", flush=True)


def test_kvm_tick(pkg: Package, passed: list):
    """C6 [T2.12, T3.11, T4.3]: the tick rate under KVM. The `ticks=` of two
    consecutive Heartbeat lines against the host's monotonic clock between
    their arrivals, within TICK_TOLERANCE; the headroom is printed. The
    waits allow a timer at half the rate to show (the red-proof)."""
    every = rust_const("crates/layout/src/lib.rs", "HEARTBEAT_S")
    pattern = r"audit: Heartbeat ticks=(\d+)\r*\n"
    child, con = sealed_boot(pkg)
    try:
        seen = []
        since = 0
        for _ in range(2):
            m = con.wait_for(pattern, since=since, timeout=3 * every + BOOT_TIMEOUT_S)
            since += m.end()
            seen.append((int(m.group(1)), con.time_at(since)))
    finally:
        stop(child)
    (t1, a1), (t2, a2) = seen
    rate = (t2 - t1) / (a2 - a1)
    err = abs(rate - 1.0)
    print(f"\nkvm-tick: ticks {t1}..{t2} in {a2 - a1:.3f} s: {rate:.5f} ticks/s; |error| {err:.5f} of "
          f"tolerance {TICK_TOLERANCE} (headroom {TICK_TOLERANCE - err:.5f})", flush=True)
    baseline("tick-rate", rate, "ticks/s")
    if t2 - t1 != every or err > TICK_TOLERANCE:
        raise Fail(f"kvm-tick: rate outside tolerance: {t2 - t1} ticks in {a2 - a1:.3f} s ({rate:.4f}/s)")
    passed.append("kvm tick rate")
    print("\nPASS [kvm tick rate]", flush=True)


def in_netns_suite(tmp: str) -> int:
    """The suite's cases, inside the netns (as in_netns)."""
    guard_thread_starts()
    use_swtpm_key(tmp)
    deploy = os.path.join(tmp, "a")
    pkg = Package(os.path.join(deploy, "pkg"), os.path.join(tmp, "tpm-a"),
                  tuple(os.path.join(deploy, f) for f in SLOT_FILES))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    kzc = Kzc(tmp)
    passed, oracle = [], []
    if SUITE == "kvm":
        fi_net = Package(os.path.join(deploy, "pkg-fi-net"), pkg.state, pkg.slots)
        cases = [("kvm release boot", lambda: test_kvm_launcher(pkg, deploy, tmp, passed)),
                 ("kvm seal and unseal", lambda: test_kvm_sealed(pkg, passed)),
                 ("kvm kzc session", lambda: test_kvm_kzc(pkg, kzc, passed)),
                 ("kvm policy update", lambda: test_kvm_policy(pkg, deploy, tmp, passed)),
                 ("kvm supervisor reset", lambda: test_kvm_supervisor(fi_net, passed)),
                 ("kvm tick rate", lambda: test_kvm_tick(pkg, passed))]
        key = "KVM-CASES"
    else:
        cases = [("kzc oracle master", lambda: oracle_case(kzc, RP_MASTER, "master", oracle)),
                 ("kzc oracle 0.2.3", lambda: oracle_case(kzc, RP_023, "0.2.3", oracle)),
                 ("kzc boot", lambda: test_kzc_boot(pkg, deploy, kzc, passed)),
                 ("kzc cookie", lambda: test_kzc_cookie(pkg, deploy, kzc, passed)),
                 ("kzc revocation", lambda: test_kzc_revocation(pkg, deploy, tmp, kzc, passed))]
        key = "KZC-CASES"
    only = [b for b in os.environ.get("KOZANE_IT_BOOTS", "").split(",") if b]
    if only:
        unknown = sorted(set(only) - {name for name, _ in cases})
        if unknown:
            print(f"\nFAIL [setup]: KOZANE_IT_BOOTS names no boot: {unknown}", file=sys.stderr)
            return 1
        cases = [c for c in cases if c[0] in only]
    try:
        for name, fn in cases:
            try:
                fn()
            except (Fail, pexpect.TIMEOUT, pexpect.EOF, subprocess.CalledProcessError, OSError) as e:
                print(f"\nFAIL [{name}]: {type(e).__name__}: {e}", file=sys.stderr)
                return 1
            print(f"\nPASS [{name}]")
    finally:
        write_baselines()
    partial = "-PARTIAL" if only else ""
    print(f"{key}{partial} {len(passed)}")
    if SUITE == "kzc":
        print(f"INTEGRATION-ORACLE-CASES{partial} {len(oracle)}")
    return 0


# ---------------------------------------------------------------- driver


ORACLE_PINS = os.path.join(os.path.dirname(__file__), "rosenpass-oracle.sha256")
ORACLE_BINS = {"/opt/rosenpass-master/rosenpass", "/opt/rosenpass-023/rosenpass"}


def check_rosenpass_oracle():
    """VE9: the upstream rosenpass binaries baked into the dev image are the
    ones the repo pins (both builds are bit-reproducible, so a mismatch means
    a stale image or a changed Dockerfile stage)."""
    pins = dict(reversed(line.split()) for line in open(ORACLE_PINS) if line.strip())
    if set(pins) != ORACLE_BINS:
        raise Fail(f"{ORACLE_PINS} must pin exactly {sorted(ORACLE_BINS)}, has {sorted(pins)}")
    for path, want in sorted(pins.items()):
        try:
            got = hashlib.sha256(open(path, "rb").read()).hexdigest()
        except FileNotFoundError:
            raise Fail(f"rebuild the image: {path} is missing (VE9 oracle)") from None
        if got != want:
            raise Fail(f"rebuild the image: {path} has sha256 {got}, the repo pins {want}")


def check_oracle_not_in_image(loader: str):
    """VE9: the oracle never enters an seL4 image. Each binary's ELF and
    program headers (its entry point and segment layout, unique to it) must
    not occur in the published image. Code or tables could match by
    accident: the oracle links some of the same crates."""
    image = open(loader, "rb").read()
    for path in sorted(ORACLE_BINS):
        data = open(path, "rb").read()
        if data[:256] in image:
            raise Fail(f"{loader} contains part of {path}")


def preflight():
    check_rosenpass_oracle()
    missing = [t for t in ("unshare", "setpriv", "wireguard-go", "wg", "ip", "ping", "qemu-system-aarch64", "swtpm",
                           "tpm2_createprimary", "tpm2_readpublic", "openssl", "curl")
               if not shutil.which(t)]
    for firmware in (FIRMWARE, FIRMWARE_MEASURE):
        if not os.path.isfile(firmware):
            raise Fail(f"{firmware} is missing; `make firmware` builds it")
    if missing:
        raise Fail(f"missing tools: {missing}")
    if not os.path.exists("/dev/net/tun"):
        raise Fail("/dev/net/tun not available")
    # M6 (T21): the HTTPS cases' clients must speak X25519MLKEM768.
    groups = subprocess.run(["openssl", "list", "-tls-groups"], capture_output=True, text=True)
    if groups.returncode != 0 or "X25519MLKEM768" not in groups.stdout.split(":"):
        raise Fail(f"openssl has no X25519MLKEM768 group: {groups.stdout.strip()} {groups.stderr.strip()}")
    curl = subprocess.run(["curl", "--version"], capture_output=True, text=True)
    if curl.returncode != 0 or not re.search(r"\bOpenSSL/3\.([5-9]|\d{2,})\.", curl.stdout):
        raise Fail(f"curl does not link OpenSSL 3.5 or later: {curl.stdout.splitlines()[:1]}")
    import cryptography  # noqa: F401  (fail, never skip)
    # The seccomp profile allows exactly CLONE_NEWUSER|CLONE_NEWNET (M2 review T14).
    if subprocess.run(["unshare", "-rn", "true"], capture_output=True).returncode != 0:
        raise Fail("unshare -rn refused (seccomp profile not applied?)")
    # CLONE_NEWUTS needs no mount step, so a refusal here is the unshare
    # syscall itself being filtered, not a later mount(2) failing.
    r = subprocess.run(["unshare", "-r", "--uts", "true"], capture_output=True, text=True)
    if r.returncode == 0 or "unshare failed" not in r.stderr:
        raise Fail(f"unshare(NEWUSER|NEWUTS) not refused by the filter: rc={r.returncode} {r.stderr.strip()}")
    # VE8: the cookie boots need a tap and AF_PACKET inside the netns.
    r = subprocess.run(["unshare", "-rn", "ip", "tuntap", "add", "dev", "tapcheck", "mode", "tap"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"cannot create a tap device inside unshare -rn (VE8): {r.stderr.strip()}")
    r = subprocess.run(["unshare", "-rn", sys.executable, "-c",
                        "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0).close()"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"cannot open an AF_PACKET socket inside unshare -rn (VE8): {r.stderr.strip()[-300:]}")


# Every image this suite packages and boots is a release one (M5 plan C7).
MAKE_CONFIG = "MICROKIT_CONFIG=release"


def make(*args, env=None):
    r = subprocess.run(["make", "-C", ROOT, MAKE_CONFIG, *args], env=env, capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"make {' '.join(args)} failed:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")


def ek_ca(root: str) -> str:
    """The run's EK CA (M7 plan C5): a swtpm-localca configuration whose root
    and intermediate are made under `root` on first use (removed with the
    run's directory), and the swtpm_setup configuration that uses it."""
    ca = os.path.join(root, "ek-ca")
    setup = os.path.join(root, "swtpm-setup.conf")
    if not os.path.exists(setup):
        os.mkdir(ca, 0o700)
        with open(os.path.join(root, "swtpm-localca.conf"), "w") as f:
            f.write(f"statedir = {ca}\nsigningkey = {ca}/signkey.pem\nissuercert = {ca}/issuercert.pem\n"
                    f"certserial = {ca}/certserial\n")
        with open(setup, "w") as f:
            f.write("create_certs_tool= /usr/bin/swtpm_localca\n"
                    f"create_certs_tool_config = {root}/swtpm-localca.conf\n"
                    "create_certs_tool_options = /etc/swtpm-localca.options\nactive_pcr_banks = sha256\n")
    return ca


@contextlib.contextmanager
def swtpm_server(state: str):
    """swtpm on `state` with a data socket for tpm2-tools: yields its TCTI,
    then kills it (nothing volatile is saved, so a boot's TPM2_Startup
    finds a fresh TPM) and checks only the TPM's own state is left."""
    # tpm2-tss's swtpm TCTI finds the control socket at the data path + ".ctrl".
    data = os.path.join(state, "tpm.sock")
    ctrl = data + ".ctrl"
    # A killed run leaves its sockets in `state`: never take them for this
    # swtpm's (the finally below removes them on every other path).
    for path in (ctrl, data):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    # vm.swtpm's argv (the run's key, M9 plan C1) plus the data socket only
    # provisioning has.
    proc = subprocess.Popen(DIE_WITH_PARENT + ["swtpm", *vm.swtpm(state, swtpm_key, ctrl), "--server",
                                               f"type=unixio,path={data}", "--flags", "not-need-init,startup-clear"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        wait_listening(data, proc, time.monotonic() + SWTPM_SOCKET_WAIT_S,
                       "swtpm did not open its data socket for provisioning")
        yield f"swtpm:path={data}"
    finally:
        proc.kill()
        proc.wait()
        # swtpm's lock file goes too: only the TPM's own state is copied.
        for path in (ctrl, data, os.path.join(state, ".lock")):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
    if sorted(os.listdir(state)) != [SWTPM_PERMALL]:
        raise Fail(f"provisioned swtpm state holds {sorted(os.listdir(state))}, want {SWTPM_PERMALL} alone")


def read_srk(state: str, out: str, ca: str, then=None):
    """Provisions the swtpm state `state` with tools/provision against the
    run's EK CA `ca` (M7 plan C5: the SRK public is written only once
    activated against the certified EK), then runs `then(tcti)` on the same
    TPM if given (M8 plan C3: the NV step, after the Clear)."""
    with swtpm_server(state) as tcti:
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/provision"), "--tcti", tcti,
                            "--ek-root", os.path.join(ca, "swtpm-localca-rootca-cert.pem"),
                            "--ek-intermediates", os.path.join(ca, "issuercert.pem"), "--out", out],
                           capture_output=True, text=True, cwd=ROOT)
        if r.returncode != 0:
            raise Fail(f"provisioning {state}: {r.stdout}{r.stderr}")
        if then is not None:
            then(tcti)


def provision_tpm(root: str, name: str, nv=None) -> tuple:
    """One deployment's TPM (C14): a swtpm state initialised once and its
    SRK public read, then `nv(tcti)` (M8 plan C3: the anti-rollback indices
    and the first bundle) on the same TPM; (state directory, SRK public
    file). Every boot runs on a copy of the state. Provisioning clears the
    TPM first (M8 plan D5, S18), so provisioning a copy again must give
    another SRK (deviation D-7)."""
    state = os.path.join(root, f"tpm-{name}")
    os.mkdir(state, 0o700)
    ca = ek_ca(root)
    # The TPM's manufacture: an EK and its certificate from the run's CA.
    # Encrypted under the run's key from its first write (M9 plan C1, H2),
    # with the cipher vm.swtpm names.
    r = subprocess.run(["swtpm_setup", "--tpm2", "--tpmstate", state, "--create-ek-cert", "--overwrite", "--config",
                        os.path.join(root, "swtpm-setup.conf"), "--keyfile", swtpm_key, "--cipher", "aes-256-cbc"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise Fail(f"swtpm_setup {name}: {r.stdout}{r.stderr}")
    srk = os.path.join(root, f"tpm-{name}.srk.pub")
    read_srk(state, srk, ca, nv)
    copy = tempfile.mkdtemp(prefix=f"tpm-{name}-copy-", dir=root)
    again = copy + ".srk.pub"
    try:
        shutil.copy2(os.path.join(state, SWTPM_PERMALL), copy)
        read_srk(copy, again, ca)
        if open(again, "rb").read() == open(srk, "rb").read():
            raise Fail(f"TPM {name}: provisioning a copy again kept the SRK (no TPM2_Clear)")
    finally:
        shutil.rmtree(copy)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(again)
    return state, srk


# ---------------------------------------------------------------- peer policy (M8 plan C2, C3, C13)

# This run's tools/policy, its genesis-roster pin compiled in from the run's
# roster (a build-time input, deviation D-4; never a run-time flag), in its
# own target directory: tests/tools/test_policy.py pins another roster into
# build/policy/target-pinned.
POLICY_TARGET = "build/policy/target-it"
POLICY_APPROVERS = ("alice", "bob")
# The ML-DSA-65 public key [policy] names, beside gateway.toml.
POLICY_MLDSA65_PUB = "policy-mldsa65.pub"
# The Sigsum submitter's public key (M10 plan D4): in every fleet's keys
# directory, and beside gateway.toml for [transparency].
SUBMITTER_PUB = "sigsum-submitter.pub"
TEST_POLICY = os.path.join(ROOT, "crates/sigsum-wire/policy/test.policy")
SLOT_FILES = ("slot-a.bin", "slot-b.bin")
# TPMA_NV_POLICY_DELETE: the attribute the C3 wrong-Name fixture drops.
NV_POLICY_DELETE = 0x00000400


def policy_build(pin: str = "") -> str:
    env = {k: v for k, v in os.environ.items() if k != "KOZANE_POLICY_GENESIS_PIN"}
    if pin:
        env["KOZANE_POLICY_GENESIS_PIN"] = pin
    # The test log's trust policy (M10 plan C4): the seams build, in this
    # run's own target directory.
    r = subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", "tools/policy/Cargo.toml",
                        "--features", "test-seams", "--target-dir", POLICY_TARGET], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"building tools/policy failed:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    return os.path.join(ROOT, POLICY_TARGET, "release/policy")


def policy_tool(binary: str, *args) -> str:
    r = subprocess.run([binary, *map(str, args)], cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"tools/policy {args[0]} failed: {r.stdout}{r.stderr}")
    return r.stdout


def openssl(*args):
    r = subprocess.run(["openssl", *map(str, args)], capture_output=True)
    if r.returncode:
        raise Fail(f"openssl {args[0]} failed: {r.stderr.decode(errors='replace')}")
    return r.stdout


class Fleet:
    """One deployment's fleet: its ID, signing keys (dev keys, public and
    private in one directory), fleet file, ledger and signed v0 bundle."""

    def __init__(self, root: str, fleet_id: str):
        self.dir, self.fleet_id = root, fleet_id
        self.keys = os.path.join(root, "keys")
        self.fleet_file = os.path.join(root, "fleet.toml")
        self.ledger = os.path.join(root, "ledger")
        self.v0 = os.path.join(root, "v0.bin")


class PolicyFixtures:
    """The run's peer-policy fixtures (M8 plan C13 Fixtures, F40), all under
    `root` in the run's temp dir, never in the repo: two approver keys and
    their roster, tools/policy pinned to that roster, two operator record
    keys and two operator delete keys. tools/provision reads its record
    keys only from its pinned file; the run points that at its own file
    through the test hook tests/tools/test_provision.py documents (the
    module global, set by a launcher), never a flag."""

    def __init__(self, root: str):
        self.root = root
        os.mkdir(root, 0o700)
        base = policy_build()
        roster = []
        for a in POLICY_APPROVERS:
            policy_tool(base, "approver-keygen", "--dir", os.path.join(root, a), "--forbid", ROOT)
            pub = open(os.path.join(root, a, "ed25519.pub")).read().strip()
            roster.append(f'[[approver]]\nid = "{a}"\ned25519_pub = "{pub}"\n')
        self.roster = os.path.join(root, "roster.toml")
        with open(self.roster, "w") as f:
            f.write("\n".join(roster))
        self.bin = policy_build(policy_tool(base, "roster-digest", self.roster).strip())
        self.record_keys = [os.path.join(root, f"record-{n}.pem") for n in (1, 2)]
        for key in self.record_keys:
            openssl("genpkey", "-algorithm", "ed25519", "-out", key)
        self.delete_keys, self.delete_pub = [], []
        for n in (1, 2):
            key, pub = os.path.join(root, f"delete-{n}.pem"), os.path.join(root, f"delete-{n}.pub.pem")
            openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key)
            openssl("ec", "-in", key, "-pubout", "-out", pub)
            self.delete_keys.append(key)
            self.delete_pub.append(pub)
        self.pinned = os.path.join(root, "record-keys")
        with open(self.pinned, "w") as f:
            f.write("# this run's fleets\n")

    def fleet(self, deploy: str, name: str, swap_rp: bool = False, extra: tuple = ()) -> Fleet:
        """A fleet of the one node `deploy`, and its v0 bundle: the clients
        mksecrets wrote (clients.toml) in the groups peers_toml gives them
        (C8), and `extra`'s peers, rendered, approved by both approvers and
        signed."""
        fleet = Fleet(os.path.join(self.root, name), secrets.token_hex(16))
        os.mkdir(fleet.dir, 0o700)
        policy_tool(self.bin, "keygen", "--dir", fleet.keys, "--forbid", ROOT)
        with open(os.path.join(fleet.keys, SUBMITTER_PUB), "w") as f:
            f.write(testlog("submitter", "--ssh"))
        policy_tool(self.bin, "fleet", "--out", fleet.fleet_file, "--fleet-id", fleet.fleet_id,
                    os.path.join(deploy, "gateway.toml"))
        policy_tool(self.bin, "ledger", "init", "--dir", fleet.ledger, "--genesis-roster", self.roster)
        peers = os.path.join(deploy, "peers.toml")
        with open(peers, "w") as f:
            f.write(peers_toml(deploy, fleet.fleet_id, swap_rp, extra=extra))
        self.sign_next(fleet, fleet.dir, peers, fleet.v0)
        with open(self.pinned, "a") as f:
            for key in self.record_keys:
                f.write(f"{fleet.fleet_id} {openssl('pkey', '-in', key, '-pubout', '-outform', 'DER')[-32:].hex()}\n")
        return fleet

    def sign_next(self, fleet: Fleet, ledger_dir: str, peers: str, out: str):
        """The next version of the ledger in `ledger_dir` (its `ledger`, and
        each approver's recorded head beside it): `peers` rendered against
        that head, approved by both approvers and signed into `out`."""
        ledger = os.path.join(ledger_dir, "ledger")
        draft = out + ".draft"
        policy_tool(self.bin, "render", "--input", peers, "--fleet", fleet.fleet_file, "--ledger", ledger,
                    "--out", draft)
        approvals = []
        # What each approver read: `diff`'s digest goes back into `approve`.
        reviewed = re.search(r"^diff_sha256=([0-9a-f]{64})$",
                             policy_tool(self.bin, "diff", "--ledger", ledger, "--draft", draft), re.M).group(1)
        for a in POLICY_APPROVERS:
            approvals.append(f"{out}.{a}.approval")
            policy_tool(self.bin, "approve", "--ledger", ledger, "--draft", draft, "--diff-sha256", reviewed, "--approver-key",
                        os.path.join(self.root, a, "ed25519.key"), "--approver-id", a, "--head",
                        os.path.join(ledger_dir, f"{a}.head"), "--out", approvals[-1])
        signed = policy_tool(self.bin, "sign", "--ledger", ledger, "--draft", draft, "--approvals", *approvals,
                             "--keys", fleet.keys, "--out", out)
        self.log(fleet, ledger, int(re.search(r"signed version (\d+) ", signed).group(1)), out)

    def log(self, fleet: Fleet, ledger: str, version: int, out: str):
        """M10 plan C3, C4: the signed entry logged in the test log, its proof
        attached to the ledger, and `out` replaced by the slot `slot`
        composes: every bundle the run boots carries a proof."""
        entry = open(out, "rb").read()
        proof = f"{out}.proof"
        with open(proof, "w") as f:
            f.write(testlog("proof", "--message", bundle_message(entry).hex()))
        policy_tool(self.bin, "log-attach", "--ledger", ledger, "--keys-pub", fleet.keys, "--version", version,
                    "--proof", proof)
        os.unlink(out)
        policy_tool(self.bin, "slot", "--ledger", ledger, "--keys-pub", fleet.keys, "--version", version, "--out", out)

    def fork(self, fleet: Fleet, to: str) -> str:
        """A copy of the fleet's ledger as it is now, with the approvers'
        recorded heads: a second body for the next version is signed from
        it, which the fleet's own ledger refuses (M8 plan C13 Fixtures)."""
        os.mkdir(to, 0o700)
        shutil.copytree(fleet.ledger, os.path.join(to, "ledger"))
        for a in POLICY_APPROVERS:
            shutil.copy2(os.path.join(fleet.dir, f"{a}.head"), to)
        return to

    def c13_bundles(self, fleet: Fleet, deploy: str) -> str:
        """M8 plan C13's bundles beyond v0, each through render / approve /
        sign, into `c13/`: v1, v2 and v3 on the fleet's ledger (client 1,
        "R", alone: client 0, "P", is revoked); from a fork at v0, v1p (v1
        with min_release = RELEASE_SEQ + 1) and then v2p (prev v1p, the
        floor lowered to 0); from another fork at v0, v1pp (clients 0 and
        1, floor within RELEASE_SEQ)."""
        out = os.path.join(self.root, "c13")
        os.mkdir(out, 0o700)
        release = rust_usize("crates/release-seq/src/lib.rs", "RELEASE_SEQ")

        def peers(name: str, clients: list, floor: int) -> str:
            path = os.path.join(deploy, f"peers-{name}.toml")
            with open(path, "w") as f:
                f.write(peers_toml(deploy, fleet.fleet_id, False, clients, floor))
            return path
        forks = {n: self.fork(fleet, os.path.join(out, f"fork-{n}")) for n in ("v1p", "v1pp")}
        for name, ledger_dir, clients, floor in (("v1", fleet.dir, [1], 0), ("v2", fleet.dir, [1], 0),
                                                 ("v3", fleet.dir, [1], 0), ("v1p", forks["v1p"], [1], release + 1),
                                                 ("v2p", forks["v1p"], [1], 0), ("v1pp", forks["v1pp"], [0, 1], 0)):
            self.sign_next(fleet, ledger_dir, peers(name, clients, floor), os.path.join(out, f"{name}.bin"))
        shutil.copy2(fleet.v0, os.path.join(out, "v0.bin"))
        return out

    def wrong_name_state(self, tmp: str, state: str, c13: str):
        """M8 plan C3's test-only fixture [T14, T42]: a copy of the
        provisioned state `state`, without a Clear (the SRK and the seals
        survive), whose counter is deleted with both operators' delete
        authorizations (tools/provision's own NV_UndefineSpaceSpecial) and
        redefined without POLICY_DELETE, then incremented once (an NV_Read
        needs it written). Its Name is no longer the one the image compiles
        in. The copy is tpm-a-wrong-name; its counter's Name and logical
        version go to c13/wrong-name.json."""
        copy = os.path.join(tmp, "tpm-a-wrong-name")
        os.mkdir(copy, 0o700)
        shutil.copy2(os.path.join(state, SWTPM_PERMALL), copy)
        src = os.path.join(ROOT, "tools/provision")
        g = {"__file__": src, "__name__": "provision"}
        exec(compile(open(src).read(), src, "exec"), g)
        scratch = pathlib.Path(tempfile.mkdtemp(prefix="wrong-name-", dir=tmp))
        attrs = measure.NV_CTR_ATTRS & ~NV_POLICY_DELETE
        ctr = f"{measure.NV_POLICY_CTR:#x}"
        try:
            with swtpm_server(copy) as tcti:
                env = g["tpm_env"](tcti)
                ref = scratch / "delete.ref"
                ref.write_bytes(measure.NV_DELETE_REF)
                op_ctx, names = [], []
                for n, pub in enumerate(self.delete_pub):
                    ctx, name = scratch / f"op{n}.ctx", scratch / f"op{n}.name"
                    g["run"]("delete key", ["tpm2_loadexternal", "-Q", "-C", "n", "-G", "ecc", "-u", pub, "-c",
                                            str(ctx), "-n", str(name)], env)
                    subprocess.run(["tpm2_flushcontext", "-t"], env=env, capture_output=True)
                    op_ctx.append(ctx)
                    names.append(name.read_bytes())
                policy = measure.delete_policy(names)
                (scratch / "delete.policy").write_bytes(policy)
                g["undefine_special"](env, measure.NV_POLICY_CTR, op_ctx, self.delete_keys, ref, scratch)
                g["run"]("NV define", ["tpm2_nvdefine", ctr, "-C", "p", "-s", str(measure.NV_SIZE), "-L",
                                       str(scratch / "delete.policy"), "-a", f"{attrs:#x}"], env)
                g["run"]("NV increment", ["tpm2_nvincrement", ctr, "-C", ctr], env)
                name = g["nv_name_now"](env, measure.NV_POLICY_CTR)
                logical = (g["nv_read_u64"](env, measure.NV_POLICY_CTR, scratch)
                           - g["nv_read_u64"](env, measure.NV_POLICY_BASE, scratch)) % 2**64
        except g["Refused"] as e:
            raise Fail(f"wrong-name fixture: {e}") from None
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        if name != measure.nv_name(measure.NV_POLICY_CTR, attrs | measure.NV_WRITTEN, policy) \
                or name == measure.expected_nv_names(policy)[0]:
            raise Fail(f"wrong-name fixture: the redefined counter's Name {name.hex()} is not the twin's")
        with open(os.path.join(c13, "wrong-name.json"), "w") as f:
            json.dump({"nv_ctr_name": name.hex(), "logical": logical}, f)

    def provision(self, tcti: str, fleet: Fleet, deploy: str, node: str) -> dict:
        """tools/provision's NV step on a TPM just cleared (M8 plan C3): the
        record read from this TPM, both record keys' signatures, then the
        indices at v0 = the ledger head and slot A. Returns what it printed
        (the NV Names)."""
        sys.path.insert(0, os.path.join(ROOT, "tests/tools"))
        import test_provision  # noqa: E402  (its launcher: the record-key test hook)

        def tool(*args) -> str:
            rc, text = test_provision.tool(self.pinned, *args)
            if rc:
                raise Fail(f"tools/provision {args[0]} for {node}: {text}")
            return text
        record = os.path.join(fleet.dir, f"{node}.record")
        tool("record", "--tcti", tcti, "--ledger", fleet.ledger, "--keys-pub", fleet.keys, "--node", node,
             "--out", record, "--policy-bin", self.bin)
        sigs = [os.path.join(fleet.dir, f"{node}.record.sig{n}") for n in (1, 2)]
        for key, sig in zip(self.record_keys, sigs):
            tool("record-sign", "--record", record, "--key", key, "--out", sig)
        slot_a = os.path.join(deploy, SLOT_FILES[0])
        text = tool("nv", "--tcti", tcti, "--ledger", fleet.ledger, "--keys-pub", fleet.keys, "--node", node,
                    "--record", record, "--record-sigs", *sigs, "--delete-pub", *self.delete_pub,
                    "--slot-a", slot_a, "--policy-bin", self.bin)
        printed = dict(line.split("=", 1) for line in text.splitlines() if re.fullmatch(r"[a-z_]+=\w+", line))
        if open(slot_a, "rb").read() != open(fleet.v0, "rb").read():
            raise Fail(f"{node}: slot A is not the signed v0 bundle")
        return printed

    def configure(self, deploy: str, fleet: Fleet, printed: dict):
        """[policy] for the image (M8 plan C3, C7), from the fleet and the
        Names provisioning printed; slot B stays empty."""
        if not all(re.fullmatch(r"000b[0-9a-f]{64}", printed.get(k, "")) for k in ("nv_ctr_name", "nv_base_name")):
            raise Fail(f"{deploy}: provisioning printed no NV Names: {printed}")
        with open(os.path.join(deploy, POLICY_MLDSA65_PUB), "wb") as f:
            f.write(bytes.fromhex(open(os.path.join(fleet.keys, "ml-dsa-65.pub")).read().strip()))
        ed25519 = open(os.path.join(fleet.keys, "ed25519.pub")).read().strip()
        shutil.copy2(os.path.join(fleet.keys, SUBMITTER_PUB), os.path.join(deploy, SUBMITTER_PUB))
        with open(os.path.join(deploy, "gateway.toml"), "a") as f:
            f.write(f'\n[policy]\nfleet_id = "{fleet.fleet_id}"\ned25519_pub = "{ed25519}"\n'
                    f'mldsa65_pub = "{POLICY_MLDSA65_PUB}"\nnv_ctr_name = "{printed["nv_ctr_name"]}"\n'
                    f'nv_base_name = "{printed["nv_base_name"]}"\n'
                    f'\n[transparency]\npolicy = "{TEST_POLICY}"\nsubmitter = "{SUBMITTER_PUB}"\n')
        with open(os.path.join(deploy, SLOT_FILES[1]), "wb") as f:
            f.write(bytes(measure.BUNDLE_MAX))


def peers_toml(deploy: str, fleet_id: str, swap_rp: bool, only: list = None, min_release: int = 0,
               extra: tuple = ()) -> str:
    """tools/policy's peers.toml from mksecrets' clients.toml (in client
    order), with `swap_rp` trading clients 0 and 1's Rosenpass keys; `only`
    keeps those clients alone (M8 plan C13). `extra` adds peers of its own,
    each a dict of peers.toml's fields (M9 plan C11: the `kzc keygen`
    clients), and `rules` for groups of its own."""
    clients = tomllib.load(open(os.path.join(deploy, "clients.toml"), "rb"))["peers"]
    if swap_rp:
        clients[0]["rp_pub_path"], clients[1]["rp_pub_path"] = clients[1]["rp_pub_path"], clients[0]["rp_pub_path"]
    inside = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))["gateway"]["inside_prefix"]
    host = f"{ip_str(HOST_IP)}/32"
    # M8 plan C8 [T15]: every client pings and sends UDP inside ("inside");
    # TCP reaches only the inside host's port P for client 0 ("web") and
    # port R for client 1 ("ops").
    groups = {0: ["inside", "web"], 1: ["inside", "ops"]}
    rules = {"inside": [("icmp", inside, 0, 0), ("udp", inside, 0, 65535)],
             "ops": [("tcp", host, IT_PORT_R, IT_PORT_R)],
             "web": [("tcp", host, IT_PORT_P, IT_PORT_P)]}
    out = [f'fleet_id = "{fleet_id}"', f"min_release = {min_release}", ""]
    for i, c in enumerate(clients):
        if only is not None and i not in only:
            continue
        member = ", ".join(f'"{g}"' for g in groups.get(i, ["inside"]))
        out += ["[[peers]]", f'wg_pub = "{c["wg_pub"]}"', f'rp_pub_path = "{c["rp_pub_path"]}"',
                "allowed_ips = [" + ", ".join(f'"{a}"' for a in c["allowed_ips"]) + "]", f"groups = [{member}]", ""]
    rules.update({n: r for c in extra for n, r in c.get("rules", {}).items()})
    for c in extra:
        out += ["[[peers]]", f'wg_pub = "{c["wg_pub"]}"', f'rp_pub_path = "{c["rp_pub_path"]}"',
                "allowed_ips = [" + ", ".join(f'"{a}"' for a in c["allowed_ips"]) + "]",
                "groups = [" + ", ".join(f'"{g}"' for g in c["groups"]) + "]", ""]
    for name, group in rules.items():
        out += ["[[groups]]", f'name = "{name}"']
        for proto, dst, lo, hi in group:
            out += ["[[groups.rules]]", f'dst = "{dst}"', f'proto = "{proto}"', f"port_lo = {lo}", f"port_hi = {hi}"]
    return "\n".join(out) + "\n"


def bundle_peers(slot: bytes) -> list:
    """A signed bundle's peers as (wg_pub, rp_pub, allowed IPs), in the
    bundle's canonical order (ascending raw wg_pub, M8 plan C1): a peer's
    index here is its peer id on the device."""
    return bundle_walk(slot)[0]


# policy-wire's RULE_LEN: a prefix (4 + 1), proto, port_lo, port_hi.
BUNDLE_RULE_LEN = 10


def trailer_end(slot: bytes, sig_start: int) -> int:
    """Where a slot's Sigsum proof trailer ends (M10 plan D3): after the
    signatures, `proof_len` (big-endian u16) and that many proof bytes."""
    at = sig_start + 64 + 3309
    return at + 2 + int.from_bytes(slot[at:at + 2], "big")


def bundle_message(slot: bytes) -> bytes:
    """D2's Sigsum message for a bundle: SHA-256 of the domain and the
    slot up to the end of its ML-DSA-65 signature."""
    return hashlib.sha256(b"kozane-bundle-v2\0" + slot[:bundle_walk(slot)[1] + 64 + 3309]).digest()


def testlog(*args) -> str:
    """tools/sigsum-testlog (M10 plan C7): the test log, its witnesses and
    the test submitter, all from its committed seed."""
    r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "tools/sigsum-testlog"), *map(str, args)],
                       capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"sigsum-testlog {args[0]} failed: {r.stderr}")
    return r.stdout


def bundle_walk(slot: bytes) -> tuple:
    """A signed bundle's peers (as bundle_peers gives them) and where its
    signatures start, after the groups (M8 plan C1): its body's length."""
    src = open(os.path.join(ROOT, "crates/policy-wire/src/lib.rs")).read()
    m = re.search(r"^const PEER_COUNT_AT: usize = (\d+);$", src, re.M)
    spk = rust_usize("crates/limits/src/lib.rs", "SPK_LEN")
    if not m or slot[:4] != b"KZPP":
        raise Fail("bundle_peers: not a bundle, or policy-wire's PEER_COUNT_AT moved")
    pos = int(m.group(1))
    count, groups, pos = slot[pos], slot[pos + 1], pos + 2
    peers = []
    for _ in range(count):
        wg, rp = slot[pos:pos + 32], slot[pos + 32:pos + 32 + spk]
        pos += 32 + spk + 1
        n, pos = slot[pos], pos + 1
        allowed = [f"{'.'.join(map(str, slot[pos + 5 * k:pos + 5 * k + 4]))}/{slot[pos + 5 * k + 4]}" for k in range(n)]
        pos += 5 * n
        peers.append((wg, rp, allowed))
    for _ in range(groups):
        pos += 1 + BUNDLE_RULE_LEN * slot[pos]
    return peers, pos


def peer_id(deploy: str, client: int) -> int:
    """mksecrets client `client`'s peer id: its index in the deployment's
    bundle (slot A), found by its wg_pub."""
    wg = b64(tomllib.load(open(os.path.join(deploy, "clients.toml"), "rb"))["peers"][client]["wg_pub"])
    ids = [i for i, (w, _, _) in enumerate(bundle_peers(open(os.path.join(deploy, SLOT_FILES[0]), "rb").read()))
           if w == wg]
    if len(ids) != 1:
        raise Fail(f"client {client} is {len(ids)} peers of {deploy}'s bundle, not one")
    return ids[0]


def build(tmp: str):
    """Three deployments, each package sealed to a provisioned TPM: A
    (three clients: the third is the Rosenpass 0.2.3 client's), B (only its
    `key` blob, packaged with A's on A's image, TPM and slots for the
    mismatch case) and C (two clients whose bundle pairs each WireGuard key
    with the other's Rosenpass key, its own fleet, image and TPM: the peer
    binding case). A is packaged a second time, sealed to a third TPM that
    never boots (the foreign-TPM case).

    M8 plan C13: A and C are each a fleet with its own signing keys and
    ledger; their peers come only from a v0 bundle `tools/policy` rendered,
    two approvers approved and it signed, which `tools/provision nv` wrote
    into slot A over NV state at v0 (slot B empty); the [policy] the image
    compiles in names that fleet, its keys and the NV Names."""
    use_swtpm_key(tmp, create=True)
    for name, clients, extra in (("a", "3", ["--tls-mismatch-blob"]), ("b", "0", []), ("c", "2", [])):
        subprocess.run(["cargo", "run", "--locked", "-q", "-p", "mksecrets", "--", "--template",
                        os.path.join(ROOT, "config/gateway.toml"), "--clients", clients, "--out",
                        os.path.join(tmp, name), *extra], check=True, cwd=ROOT)
    fixtures = PolicyFixtures(os.path.join(tmp, "policy"))
    fleets = {"a": fixtures.fleet(os.path.join(tmp, "a"), "a"),
              # Deployment C [S8, R3-T-M5]: clients 0 and 1 trade their
              # Rosenpass keys in the bundle, {wg0, rp1} and {wg1, rp0}.
              "c": fixtures.fleet(os.path.join(tmp, "c"), "c", swap_rp=True)}
    srks = {}
    for name, fleet in fleets.items():
        deploy = os.path.join(tmp, name)
        printed = {}
        _, srks[name] = provision_tpm(tmp, name, lambda tcti, f=fleet, d=deploy, n=name, out=printed:
                                      out.update(fixtures.provision(tcti, f, d, n)))
        fixtures.configure(deploy, fleet, printed)
    # M8 plan C13: A's later bundles, signed once A's NV state holds v0.
    c13 = fixtures.c13_bundles(fleets["a"], os.path.join(tmp, "a"))
    fixtures.wrong_name_state(tmp, os.path.join(tmp, "tpm-a"), c13)
    _, srk_foreign = provision_tpm(tmp, "foreign")
    srk_a, srk_c = srks["a"], srks["c"]
    env = {**os.environ, "KOZANE_CONFIG": os.path.join(tmp, "a/gateway.toml")}
    make("image", env=env)
    make("package", f"SECRETS={tmp}/a/secrets.bin", f"PQ_SECRETS={tmp}/a/pqkey-secrets.bin",
         f"TLS_SECRETS={tmp}/a/tls-secrets.bin", f"AUDIT_SECRETS={tmp}/a/audit-secrets.bin",
         f"SRK_PUBLIC={srk_a}", f"OUT={tmp}/a/pkg",
         # M9 plan D13: the shipped package alone writes TIMER-SCAN-PDS.
         "timer_scan_counts=1", env=env)
    # Only `key`'s blob mismatches: pqkey and tlskey keep A's, so only `key` is
    # Unavailable.
    make("package", f"SECRETS={tmp}/b/secrets.bin", f"PQ_SECRETS={tmp}/a/pqkey-secrets.bin",
         f"TLS_SECRETS={tmp}/a/tls-secrets.bin", f"AUDIT_SECRETS={tmp}/a/audit-secrets.bin",
         f"SRK_PUBLIC={srk_a}", f"OUT={tmp}/b/pkg", env=env)
    make("package", f"SECRETS={tmp}/a/secrets.bin", f"PQ_SECRETS={tmp}/a/pqkey-secrets.bin",
         f"TLS_SECRETS={tmp}/a/tls-secrets.bin", f"AUDIT_SECRETS={tmp}/a/audit-secrets.bin",
         f"SRK_PUBLIC={srk_foreign}", f"OUT={tmp}/a/pkg-foreign", env=env)
    # Only the TLS blob's scalar differs (M6 plan case 8, C12): `key` and
    # `pqkey` stay Ready, `tlskey` is Unavailable.
    make("package", f"SECRETS={tmp}/a/secrets.bin", f"PQ_SECRETS={tmp}/a/pqkey-secrets.bin",
         f"TLS_SECRETS={tmp}/a/tls-secrets-mismatch.bin", f"AUDIT_SECRETS={tmp}/a/audit-secrets.bin",
         f"SRK_PUBLIC={srk_a}", f"OUT={tmp}/a/pkg-tls-mismatch", env=env)
    env_c = {**os.environ, "KOZANE_CONFIG": os.path.join(tmp, "c/gateway.toml")}
    make("package", f"SECRETS={tmp}/c/secrets.bin", f"PQ_SECRETS={tmp}/c/pqkey-secrets.bin",
         f"TLS_SECRETS={tmp}/c/tls-secrets.bin", f"AUDIT_SECRETS={tmp}/c/audit-secrets.bin",
         f"SRK_PUBLIC={srk_c}", f"OUT={tmp}/c/pkg", env=env_c)
    # M8 plan C2: each package's node digest is its own fleet's node, and
    # not the other fleet's (a package and a fleet file of different nodes).
    for name, other in (("a", "c"), ("c", "a")):
        digest = f"{tmp}/{name}/pkg/node.sha256"
        policy_tool(fixtures.bin, "verify", "--fleet", fleets[name].fleet_file, "--package-node", digest)
        r = subprocess.run([fixtures.bin, "verify", "--fleet", fleets[other].fleet_file, "--package-node", digest],
                           cwd=ROOT, capture_output=True, text=True)
        if r.returncode == 0 or "is no node's in the fleet file" not in r.stderr:
            raise Fail(f"{name}'s package node digest passed against fleet {other}: {r.stdout}{r.stderr}")
    # M7 plan C11: A's package released and verified as a deployer would,
    # each envelope's policy checked against the signed PCRs.
    keys = os.path.join(tmp, "release-keys")
    release_logged(keys, f"{tmp}/a/pkg", f"{tmp}/a/release")
    for envelope, kind in zip(ENVELOPE_FILES, ("key", "pq", "tls", "audit"), strict=True):
        release_py("verify", "--pub", keys, "--release", f"{tmp}/a/release", "--allow-dirty",
                   "--envelope", f"{tmp}/a/pkg/{envelope}", "--kind", kind, "--release-bin", RELEASE_BIN)
    # M7 plan C8: the fault-inject selftest variants of A's package.
    for variant in FAULT_INJECT_VARIANTS:
        make(f"package-fault-inject-{variant}", f"SECRETS={tmp}/a/secrets.bin",
             f"PQ_SECRETS={tmp}/a/pqkey-secrets.bin", f"TLS_SECRETS={tmp}/a/tls-secrets.bin",
             f"AUDIT_SECRETS={tmp}/a/audit-secrets.bin", f"SRK_PUBLIC={srk_a}", f"OUT={tmp}/a/pkg-fi-{variant}", env=env)
    for pkg in ("a/pkg", "b/pkg", "a/pkg-foreign", "a/pkg-tls-mismatch", "c/pkg",
                *(f"a/pkg-fi-{v}" for v in FAULT_INJECT_VARIANTS)):
        if sorted(os.listdir(os.path.join(tmp, pkg))) != sorted(PACKAGE_OUTPUTS):
            raise Fail(f"{pkg} holds {sorted(os.listdir(os.path.join(tmp, pkg)))}, want {sorted(PACKAGE_OUTPUTS)}")
        check_oracle_not_in_image(os.path.join(tmp, pkg, "published.img"))


# M10 plan C5: the test-seams verifier, which compiles in the test log's
# policy the packages here are configured with (`make release-seams`).
RELEASE_BIN = os.path.join(ROOT, "build/release-seams/target/release/release")


def release_tool(*args) -> str:
    r = subprocess.run([RELEASE_BIN, *args], cwd=ROOT, capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"release {args[0]} failed: {r.stdout}{r.stderr}")
    return r.stdout


def release_py(*args):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/release.py"), *args], cwd=ROOT,
                       capture_output=True, text=True)
    if r.returncode:
        raise Fail(f"tools/release.py {args[0]} failed: {r.stdout}{r.stderr}")


def release_logged(keys: str, pkg: str, out: str):
    """A release of `pkg` as the owner makes one (M10 plan C5), against the
    test log: fresh release keys with the test submitter's public key,
    `make` (offline), a test-log proof for D2's release message, and
    `attach-proof`, which sigsum-verify cross-checks."""
    make("release-seams")
    release_tool("keygen", "--dir", keys, "--forbid", ROOT)
    with open(os.path.join(keys, SUBMITTER_PUB), "w") as f:
        f.write(testlog("submitter", "--ssh"))
    # The launcher recorded apart from the keys, as keyhost-docker's
    # launcher stage does (M11 D18 split); make takes it in, never runs it.
    launcher = os.path.join(os.path.dirname(out), "launcher")
    shutil.rmtree(launcher, ignore_errors=True)
    release_py("launcher-record", "--dir", launcher)
    release_py("make", "--keys", keys, "--pkg", pkg, "--out", out, "--kozane-vm", os.path.join(launcher, "kozane-vm"),
               "--launcher-record", os.path.join(launcher, "launcher.record"), "--allow-dirty",
               "--release-bin", RELEASE_BIN)
    signed = open(os.path.join(out, "manifest"), "rb").read() + open(os.path.join(out, "manifest.sig"), "rb").read()
    message = hashlib.sha256(b"kozane-release-v1\0" + signed).hexdigest()
    proof = os.path.join(os.path.dirname(out), "release.proof")
    r = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "tools/sigsum-testlog"), "proof", "--message", message],
                       capture_output=True)
    if r.returncode:
        raise Fail(f"sigsum-testlog proof failed: {r.stderr.decode()}")
    with open(proof, "wb") as f:
        f.write(r.stdout)
    release_py("attach-proof", "--pub", keys, "--release", out, "--proof", proof, "--release-bin", RELEASE_BIN)


# What tools/package writes: no image with a secret in it (M5 plan C8 F2),
# and since M8 (plan C10) the audit key's public half.
PACKAGE_OUTPUTS = ("published.img", "boot.desc", *ENVELOPE_FILES, "u-boot.bin", "pcrs", "audit.pub", "node.sha256")


def packages(tmp: str) -> dict:
    """The packages build() made, with the TPM state each boots on and its
    node's bundle slots (A's for every package on A's image)."""
    slots, slots_c = (tuple(os.path.join(tmp, d, f) for f in SLOT_FILES) for d in ("a", "c"))
    return {"good": Package(os.path.join(tmp, "a/pkg"), os.path.join(tmp, "tpm-a"), slots),
            "mismatched": Package(os.path.join(tmp, "b/pkg"), os.path.join(tmp, "tpm-a"), slots),
            "binding": Package(os.path.join(tmp, "c/pkg"), os.path.join(tmp, "tpm-c"), slots_c),
            "foreign": Package(os.path.join(tmp, "a/pkg-foreign"), os.path.join(tmp, "tpm-foreign"), slots),
            "tls_mismatch": Package(os.path.join(tmp, "a/pkg-tls-mismatch"), os.path.join(tmp, "tpm-a"), slots),
            **{f"fi_{v}": Package(os.path.join(tmp, f"a/pkg-fi-{v}"), os.path.join(tmp, "tpm-a"), slots)
               for v in FAULT_INJECT_VARIANTS}}


def check_harness_matches_config(deploy: str):
    """Every address the harness plays or expects comes from the generated
    config (the template) or the deployment's bundle (mksecrets' client
    addresses, M8 plan C7); fail by name before any boot if one moves."""
    cfg = tomllib.load(open(os.path.join(deploy, "gateway.toml"), "rb"))
    peers = bundle_peers(open(os.path.join(deploy, SLOT_FILES[0]), "rb").read())
    bundle = lambda client: peers[peer_id(deploy, client)]  # noqa: E731
    g = cfg["gateway"]
    ip = lambda b: ".".join(map(str, b))  # noqa: E731
    mac = lambda b: b.hex(":")  # noqa: E731
    expected = {
        "gateway.outside_ip": (g["outside_ip"], ip(GW_IP)),
        "gateway.outside_mac": (g["outside_mac"], mac(GW_MAC)),
        "gateway.outside_router_mac": (g["outside_router_mac"], mac(PEER_MAC)),
        "gateway.listen_port": (g["listen_port"], WG_PORT),
        "gateway.rp_port": (g["rp_port"], RP_PORT),
        "gateway.https_port": (g["https_port"], HTTPS_PORT),
        "gateway.inside_ip": (g["inside_ip"], ip(INSIDE_IP)),
        "gateway.inside_mac": (g["inside_mac"], mac(INSIDE_MAC)),
        "neighbors[0].ip": (cfg["neighbors"][0]["ip"], ip(HOST_IP)),
        # The https boots' raw backend plays neighbors[0] on the inside tap.
        "gateway.backend": (g["backend"], {"ip": ip(HOST_IP), "port": BACKEND_PORT}),
        "neighbors[0].mac": (cfg["neighbors"][0]["mac"], mac(HOST_MAC)),
        # Client i is peer-i.conf; its bundle peer is found by its wg_pub.
        "client 0 allowed_ips": (bundle(0)[2], ["10.200.0.2/32"]),
        # Case 4 sends from 10.200.0.99 as client 1, which must not own it.
        "client 1 allowed_ips": (bundle(1)[2], ["10.200.0.3/32"]),
        # The Rosenpass 0.2.3 client's, pinged from as client 2.
        "client 2 allowed_ips": (bundle(2)[2], [ip(PEER2_IP) + "/32"]),
        "bundle peers": (len(peers), 3),
    }
    for client in range(3):
        with open(os.path.join(deploy, f"peer-{client}.rp.pk"), "rb") as f:
            expected[f"client {client} rp_pub"] = (bundle(client)[1] == f.read(), True)
    wrong = [f"{k}={got!r} (harness uses {want!r})" for k, (got, want) in expected.items() if got != want]
    if wrong:
        raise Fail("the generated config or bundle no longer matches the harness: " + "; ".join(wrong))


def in_netns(tmp: str) -> int:
    guard_thread_starts()
    use_swtpm_key(tmp)
    pkgs = packages(tmp)
    good, mismatched, binding, foreign = pkgs["good"], pkgs["mismatched"], pkgs["binding"], pkgs["foreign"]
    tls_mismatch = pkgs["tls_mismatch"]
    fi_net, fi_timer = pkgs["fi_net"], pkgs["fi_timer"]
    release = os.path.join(tmp, "a/release")
    deploy = os.path.join(tmp, "a")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    try:
        check_harness_matches_config(deploy)
    except Fail as e:
        print(f"\nFAIL [setup]: {e}", file=sys.stderr)
        return 1
    # Each case appends to `passed` only once its assertions held; the
    # count printed is what ran, not a constant (code review T1).
    passed = []

    def single(name, fn):
        def run():
            fn()
            passed.append(name)
        return run

    cases = [("reason list in sync", single("reason list", check_reason_list_matches_rust)),
             ("key code tables apart", single("key code tables", check_key_code_tables_apart)),
             ("raw frames", single("raw frames", lambda: test_raw(good))),
             ("wireguard", lambda: test_wireguard(good, deploy, passed)),
             ("cookie boot a", lambda: test_cookie_a(good, deploy, passed)),
             ("cookie boot b", lambda: test_cookie_b(good, deploy, passed)),
             ("rp gate boot", lambda: test_rp_gate(good, deploy, passed)),
             ("peer binding", lambda: test_peer_binding(binding, os.path.join(os.path.dirname(deploy), "c"), passed)),
             ("mismatched blob halts key", single("mismatched blob", lambda: test_mismatched_blob(mismatched))),
             ("measured boot", lambda: test_measured_boot(good.dir, good.slot_bytes(), passed)),
             ("sealed boot", lambda: test_sealed(good, foreign, passed)),
             ("tpm proxy", lambda: test_tpm_proxy(good, passed)),
             ("tpm startup", lambda: test_tpm_startup(good, passed)),
             ("no rng", lambda: test_no_rng(good, passed)),
             ("tpm cap failure", lambda: test_tpm_cap_failure(good, deploy, passed)),
             ("https", lambda: test_https(good, deploy, os.path.join(os.path.dirname(deploy), "b", "devca.pem"),
                                         passed)),
             ("https residue", lambda: test_https_residue(good, deploy, passed)),
             ("https flood", lambda: test_https_flood(good, deploy, passed)),
             ("tls key failure", lambda: test_tls_key_failure(tls_mismatch, deploy, passed)),
             ("supervisor", lambda: test_supervisor(fi_net, fi_timer, passed)),
             ("release boot", lambda: test_release_boot(good, release, deploy,
                                                        {v: pkgs[f"fi_{v}"] for v in FAULT_INJECT_VARIANTS}, passed)),
             ("audit export", lambda: test_audit_export(good, fi_net, os.path.join(tmp, "policy/a/a.record"), passed)),
             *policy_cases(good, pkgs["fi_policy"], deploy, tmp, passed)]
    # check-selftest's red-proofs need only the boot their injection breaks:
    # KOZANE_IT_BOOTS names those (comma-separated), or a group: `policy`
    # is every M8 plan C13 case. A filtered run never prints
    # INTEGRATION-CASES, so it can never pass `make check`'s manifest.
    groups = {"policy": {name for name, _ in cases if name.startswith("policy ")}}
    only = [b for b in os.environ.get("KOZANE_IT_BOOTS", "").split(",") if b]
    if only:
        unknown = sorted(set(only) - {name for name, _ in cases} - set(groups))
        if unknown:
            print(f"\nFAIL [setup]: KOZANE_IT_BOOTS names no boot: {unknown}", file=sys.stderr)
            return 1
        only = set(only).union(*(groups.get(b, set()) for b in only))
        cases = [c for c in cases if c[0] in only]
    for name, fn in cases:
        try:
            fn()
        except (Fail, pexpect.TIMEOUT, pexpect.EOF, subprocess.CalledProcessError, OSError) as e:
            print(f"\nFAIL [{name}]: {type(e).__name__}: {e}", file=sys.stderr)
            return 1
        print(f"\nPASS [{name}]")
    print(f"INTEGRATION-CASES{'-PARTIAL' if only else ''} {len(passed)}")
    return 0


# Resolved at import: preexec_fn runs between fork and exec, where importing
# (and its lock) is unsafe once other threads exist.
_LIBC = ctypes.CDLL(None, use_errno=True)
PR_SET_PDEATHSIG = 1


# Children of the (multi-threaded) netns harness get PR_SET_PDEATHSIG from
# setpriv rather than a preexec_fn, which is unsafe once threads exist. For
# wireguard-go (subprocess) that removes Python code from the fork child; for
# QEMU, pexpect still runs a little Python between fork and exec (accepted).
DIE_WITH_PARENT = ["setpriv", "--pdeathsig", "KILL", "--"]


def die_with_parent():
    """SIGKILL this process when its parent dies (PR_SET_PDEATHSIG): used by
    the netns harness on itself right after exec. Together with setpriv for
    QEMU and wireguard-go this closes the orphan race at the harness level
    (each child still has a fork-to-prctl window)."""
    if _LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")


STOP_SIGNALS = {signal.SIGTERM, signal.SIGHUP, signal.SIGINT}


def ignore_signals():
    """Once the run is ending: no further signal may cut the teardown short.
    Blocked in one call first, so the per-signal loop has no window."""
    signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    for s in STOP_SIGNALS:
        signal.signal(s, signal.SIG_IGN)


@contextlib.contextmanager
def signals_held():
    """Blocks stop signals for a teardown in the middle of the run; one that
    arrives meanwhile is delivered when the teardown has finished.

    A handler already pending can also run while this is being entered,
    before its own try: callers wrap it in `try: ... except SystemExit:`
    repeating the (idempotent) teardown, as final_teardown's caller does."""
    held = None
    try:
        old = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
    except SystemExit as e:
        # A handler already pending ran inside the blocking call (CPython
        # runs it once the mask is set) and has ignored further signals:
        # still run the teardown, then end the run.
        held = e
        old = None
    try:
        yield
    finally:
        if old is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)
        if held is not None:
            raise held


def exit_on_signal(signum, _frame):
    # Turn SIGTERM/SIGHUP/SIGINT into SystemExit so `finally` blocks run: the
    # temp dir holds private keys and must go on every exit path.
    ignore_signals()
    raise SystemExit(128 + signum)


def main() -> int:
    for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(s, exit_on_signal)
    if sys.argv[1:2] == ["--run"]:
        return run_interactive(*sys.argv[2:])
    if sys.argv[1:2] == ["--netns"]:
        # Re-armed after exec (PDEATHSIG survives unshare's exec, but checking
        # the parent closes the race where it died before this point).
        die_with_parent()
        # Compare with the outer harness's own pid: under a subreaper an
        # orphan is not reparented to 1.
        if str(os.getppid()) != os.environ.get("KOZANE_IT_PARENT"):
            print("\nFAIL [setup]: outer harness already gone", file=sys.stderr)
            return 1
        return in_netns_suite(sys.argv[2]) if SUITE else in_netns(sys.argv[2])
    if SUITE not in SUITES:
        print(f"\nFAIL [setup]: KOZANE_SUITE={SUITE!r} is none of {SUITES}", file=sys.stderr)
        return 1
    # The pre-rename variables (post-M6 plan P7, S7): a stale one must not
    # silently run the defaults (every boot) instead.
    stale = sorted(k for k in os.environ if k.startswith("SECUREOS_")
                   and "KOZANE_" + k.removeprefix("SECUREOS_") not in os.environ)
    if stale:
        print(f"\nFAIL [setup]: {', '.join(stale)} set without its KOZANE_ name: the variables were renamed",
              file=sys.stderr)
        return 1
    tmp = tempfile.mkdtemp(prefix="kozane-it-")
    status = 1
    try:
        if SUITE == "kvm":
            check_kvm_device()
        preflight()
        if SUITE:
            for binary in (KZC_BIN, KZC_PSK_BIN, *([VM_SEAMS_BIN] if SUITE == "kvm" else [])):
                seams_build(binary)
            build_suite(tmp)
        else:
            build(tmp)
        # `unshare` execs the child, so the Popen pid is the netns harness.
        # The outer harness has no threads, so preexec_fn is safe here.
        child = subprocess.Popen(["unshare", "-rn", sys.executable, os.path.abspath(__file__), "--netns", tmp],
                                 preexec_fn=die_with_parent,
                                 env={**os.environ, "KOZANE_IT_PARENT": str(os.getpid())})
        try:
            status = child.wait()
        except BaseException:
            # Let the child run its own teardown (QEMU, wireguard-go, UAPI
            # socket) before the temp dir goes; kill only if it hangs. The
            # child ignores repeated signals, so forwarding cannot interrupt it.
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                print("\nFAIL [teardown]: netns harness ignored SIGTERM; killed", file=sys.stderr)
            raise
    except Fail as e:
        print(f"\nFAIL [setup]: {e}", file=sys.stderr)
    finally:
        # A handler can also run on entry to final_teardown, before its own
        # try: hold that exit here and finish the teardown regardless.
        try:
            removed, held = final_teardown(tmp)
        except SystemExit as e:
            removed, held = final_teardown(tmp)[0], e
        if not removed:
            status = 1
        if held is not None:
            raise held
    return status


def final_teardown(tmp: str):
    """Removes the key-bearing temp dir with stop signals off. A handler
    already pending runs inside ignore_signals' blocking call and raises;
    that exit is held and returned so the removal and its report still
    happen. Returns (removed, held exit or None)."""
    held = None
    try:
        ignore_signals()
    except SystemExit as e:
        held = e
        ignore_signals()
    left = []
    shutil.rmtree(tmp, onexc=lambda _f, p, e: left.append(f"{p}: {e}"))
    if left or os.path.exists(tmp):
        # A key-bearing leftover must fail the run.
        print(f"\nFAIL [teardown]: could not remove {tmp} (holds keys): {left}", file=sys.stderr)
        return False, held
    return True, held

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wg as wg_mod  # noqa: E402
import rp_cookie  # noqa: E402  (the cookie twin, checked by tests/tools/test_rp_cookie_twin.py)

if __name__ == "__main__":
    sys.exit(main())
