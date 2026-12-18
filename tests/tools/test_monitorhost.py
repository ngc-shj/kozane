"""tools/monitorhost (M11 plan C2) under its test seam: a copy of the tree
it runs from, a host tree under --root whose kozane-* accounts are the
test's own uid (--trusted-uid), a stand-in sigsum-monitor (--monitor) that
prints what a case tells it, the real kozane-notify on the real socket,
delivering to the file notifier or, through the production adapter, to a
local HTTP stub of the service (VE44), and for install a fake host on PATH
that keeps /etc/passwd and /etc/group as useradd and groupadd would.

Everything the stand-ins print is SYNTHETIC; the real units under systemd
are C8 leg 7's.

Cases: C2's tick matrix (heartbeat, a new then standing finding, exit 2,
a crash, a signal and an unexpected code, receive failing with the entry
kept and its paired success, count-cap refusals in the next tick, the
notifier failing, hung or missing); the real notification path (stub 2xx,
5xx, hung, refused; kozane-notify hung; the check's UUID in the ping
path, /fail for an alert, and in no process's cmdline or environ; a foreign uid refused, kozane-mon's
accepted; kozane-notify's normalisation; the token file's mode); every
cause code from sigsum-monitor's source reaching the stub as itself
(T103, T110); the payload's bound; the rendered units (systemd-analyze
verify and its unknown-directive deny, OnFailure='s one alert, the budget
pairs, T47, T86, T101; the verify-tag unit's SuccessExitStatus verify-tag's
BLOCKED alone); receive (the key binds the gateway, the count cap,
CAPTURE_MAX, SSH_ORIGINAL_COMMAND, capture-ship's acknowledgement); the
tick's inbox entry hygiene; install's accounts, files, pins and WSL
checks (S41, T42); install --prefix (the rehearsal's loopback, C8 legs 4, 5
and 7): the gate, the rehearsal accounts and the prefix's own passwd and
group, everything under the prefix, the loopback sshd's configuration, the
units, and the key line's forced command and each unit's ExecStart run as
install rendered them, against the prefix it made (the accounts' ids there
replaced by the test's own, as everywhere under the seam; sshd, PAM and
systemd themselves are the rehearsal's). Last, statically: the files the
monitor's tools and suites load parse as python 3.10 and import nothing
3.10 lacks at module level (P8, C8 leg 8).

Usage: python3 tests/tools/test_monitorhost.py
Prints "MONITORHOST-CASES <n>" and exits non-zero on any mismatch.
"""

import ast
import base64
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tokenize
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gate_fixture as GF  # noqa: E402

TREE_FILES = ("tools/monitorhost", "tools/hostspec.py", "tools/safecopy.py", "tools/sigsum-monitor",
              "tools/capture-ship", "tools/host-setup", "crates/layout/src/lib.rs", "tools/xfer.py",
              "tools/verify-tag", "tools/oplock.py", "tools/release.py", "tools/measure.py",
              "crates/limits/src/lib.rs")
UID, GID = os.getuid(), os.getgid()
# A group the caller is in other than its own (the dev image's kvm): what
# /mnt/c can be given without root, a gid of no kozane-* account.
OTHER_GID = next((g for g in os.getgroups() if g != GID), None)
CAPTURE_MAX = 64 << 20
# The inbox's bounds per gateway, written here: 120 entries (twice the 60
# segments a one-minute shipper sends between two hourly ticks) and a share
# of 32 segments' bytes; an entry is counted in 4096-byte blocks.
INBOX_ENTRIES = 120
INBOX_BYTES = 32 * CAPTURE_MAX
INBOX_GATEWAYS = 32
BLOCK = 4096
# The monitor host runs Ubuntu 22.04's python3, 3.10 (P8). These stdlib
# modules came later: imported at module level anywhere the monitor's
# tools or suites load, the import fails there before anything runs (C8
# leg 8: test_policy's tomllib).
PY310_ENTRIES = ("tools/monitorhost", "tools/sigsum-monitor", "tests/tools/test_monitorhost.py",
                 "tests/tools/test_sigsum_monitor.py")
AFTER_PY310 = {"tomllib"}
TOKEN = str(uuid.uuid4())
FID = "0123456789abcdef"

# The stand-in sigsum-monitor: logs its argv; `receive` exits 2 when told
# to fail; `run` prints `out`, then exits `exit` or kills itself.
FAKE_MON = r'''#!/usr/bin/env python3
import json, os, signal, sys
conf = json.load(open(os.environ["FAKE_MON"]))
with open(conf["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
if sys.argv[1] == "receive":
    if conf.get("unlink") and os.path.exists(conf["unlink"]):
        os.unlink(conf["unlink"])
    print("SYNTHETIC receive of", os.path.basename(sys.argv[3]))
    sys.exit(2 if conf.get("fail_receive") or conf.get("fail_entry") == os.path.basename(sys.argv[3]) else 0)
if sys.argv[1] in ("ack", "ledger", "receive-attestation", "clear-tails"):
    if conf.get("kill_ingest"):
        os.kill(os.getpid(), signal.SIGKILL)
    sys.exit(conf.get("ingest", {}).get(sys.argv[1], 0))
if sys.argv[1] == "run" and conf.get("status"):
    state = sys.argv[sys.argv.index("--state") + 1]
    os.makedirs(state, exist_ok=True)
    with open(os.path.join(state, "status.json"), "w") as f:
        f.write(json.dumps(conf["status"]))
sys.stdout.write(conf.get("out", ""))
sys.stdout.flush()
if conf.get("kill"):
    os.kill(os.getpid(), signal.SIGKILL)
sys.exit(conf.get("exit", 0))
'''

# The fake host for install: one script under every command's name.
FAKE_HOST = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
conf = json.load(open(os.environ["FAKE_HOST"]))
root = pathlib.Path(conf["root"])
name, argv = os.path.basename(sys.argv[0]), sys.argv[1:]
with open(conf["log"], "a") as f:
    f.write(" ".join([name, *argv]).replace(conf["root"], "$ROOT") + "\n")
state = pathlib.Path(conf["state"])
s = json.loads(state.read_text()) if state.exists() else {}
def opt(flag):
    return argv[argv.index(flag) + 1]
if name == "groupadd":
    with open(root / "etc/group", "a") as f:
        f.write(f"{argv[-1]}:x:{opt('--gid')}:\n")
elif name == "useradd":
    with open(root / "etc/passwd", "a") as f:
        f.write(f"{argv[-1]}:x:{opt('--uid')}:{opt('--gid')}::{opt('--home-dir')}:{opt('--shell')}\n")
    if "--groups" in argv:
        g = root / "etc/group"
        g.write_text("".join(line + (("," if not line.endswith(":") else "") + argv[-1] if line.split(":")[0] == opt("--groups") else "") + "\n"
                             for line in g.read_text().splitlines()))
elif name == "findmnt":
    sys.exit(0 if s.get("mounted") else 1)
elif name == "systemctl" and argv[:2] == ["enable", "--now"] and argv[2].endswith(".mount"):
    s["mounted"] = not conf.get("mount_fails")
elif name == "systemctl" and argv[:1] == ["start"] and argv[1].endswith("-fs.service"):
    s["mounted"] = not conf.get("mount_fails")
elif name == "fallocate":
    pathlib.Path(argv[-1]).write_bytes(b"")
elif name == "mkfs.ext4":
    sys.exit(conf.get("mkfs", 0))
elif name == "sshd":
    sys.exit(conf.get("sshd", 0))
state.write_text(json.dumps(s))
'''
HOST_COMMANDS = ("groupadd", "useradd", "usermod", "findmnt", "fallocate", "chmod", "mkfs.ext4", "systemctl", "sshd")


def load(path: pathlib.Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def derived_causes() -> tuple:
    """CAUSES as sigsum-monitor's source assigns it (T103, T110)."""
    for node in ast.parse((ROOT / "tools/sigsum-monitor").read_text()).body:
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["CAUSES"]:
            return tuple(ast.literal_eval(node.value))
    return ()


def segment(gateway: str = "gw1", body: bytes = b"line one\nline two\n", gen: int = 0, offset: int = 0) -> bytes:
    return (f"kozane-segment v1 gateway={gateway} gen={gen} nonce={'ab' * 16} offset={offset} "
            f"length={len(body)}\n").encode() + body


class World:
    def __init__(self, base: pathlib.Path, name: str, mon_uid: int = UID, inbox_uid: int = UID):
        self.base = base / name
        self.tree, self.root, self.bin = self.base / "t", self.base / "r", self.base / "bin"
        for rel in TREE_FILES:
            dst = self.tree / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, dst)
            dst.chmod(0o755 if rel.startswith("tools/") and "." not in rel else 0o644)
        for d in ("etc", "var/spool/kozane/inbox/segments", "var/spool/kozane/inbox/state", "var/lib/kozane-mon",
                  "run/kozane-notify", "etc/kozane/notify", "etc/kozane/inbox"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        self.keys("gw1")
        (self.root / "run/kozane-notify").chmod(0o750)
        (self.root / "etc/kozane/notify").chmod(0o700)
        self.bin.mkdir()
        self.passwd(mon_uid, inbox_uid)
        (self.root / "etc/group").write_text(f"kozane-notify-clients:x:{GID}:kozane-mon\n")
        self.mon = self.bin / "fake-monitor"
        self.mon.write_text(FAKE_MON)
        self.mon_conf, self.mon_log = self.base / "mon.json", self.base / "mon.log"
        self.monitor()
        self.notified = self.base / "notified.jsonl"
        self.procs = []

    def passwd(self, mon_uid: int = UID, inbox_uid: int = UID):
        (self.root / "etc/passwd").write_text(f"root:x:0:0::/root:/bin/sh\nkozane-mon:x:{mon_uid}:{GID}::/:/bin/false\n"
                                              f"kozane-notify:x:{UID}:{GID}::/:/bin/false\n"
                                              f"kozane-inbox:x:{inbox_uid}:{GID}::/:/bin/sh\n")

    def keys(self, *gateways: str):
        """The AuthorizedKeysFile as install writes it, one line a gateway."""
        (self.root / "etc/kozane/inbox/authorized_keys").write_text("".join(
            f'restrict,command="/usr/bin/python3 -I {self.tree}/tools/monitorhost receive {g}" '
            f'{" ".join(ed25519_pub(i + 1)[0].split()[:2])} kozane-ship@{g}\n' for i, g in enumerate(gateways)))

    def monitor(self, **conf):
        self.mon_conf.write_text(json.dumps({"log": str(self.mon_log), **conf}))

    def evidence(self) -> list:
        """The ticks' evidence directories, oldest first."""
        top = self.p("/var/lib/kozane-mon/evidence")
        return sorted(p for p in top.iterdir()) if top.is_dir() else []

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")

    def seam(self) -> list:
        return ["--root", str(self.root), "--trusted-uid", str(UID)]

    def mh(self, *args, stdin: bytes = b"", env: dict = None, timeout: float = 120) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/monitorhost"), *map(str, args), *self.seam()],
                           input=stdin, capture_output=True, timeout=timeout,
                           env={**os.environ, "FAKE_MON": str(self.mon_conf), **(env or {})})
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")

    def tick(self, *extra, timeout: float = 30) -> tuple:
        rc, out, err = self.mh("tick", "--monitor", self.mon, "--notify-timeout", timeout, *extra)
        return rc, out + err

    def receive(self, data: bytes, gateway: str = "gw1", **env) -> tuple:
        return self.mh("receive", gateway, stdin=data, env=env)

    def notify(self, *extra, env: dict = None) -> subprocess.Popen:
        """The real kozane-notify, once it listens; `env` in place of this
        process's environment."""
        p = subprocess.Popen([sys.executable, "-B", str(self.tree / "tools/monitorhost"), "notify", *map(str, extra),
                              *self.seam()], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        self.procs.append(p)
        line = p.stdout.readline()
        assert "listening" in line, line + p.stdout.read()
        return p

    def file_notify(self):
        return self.notify("--deliver-file", self.notified)

    def stop(self):
        for p in self.procs:
            p.kill()
            p.wait()
            p.log = p.stdout.read()
            p.stdout.close()
        self.procs = []

    def deliveries(self) -> list:
        return [json.loads(x)["payload"] for x in self.notified.read_text().splitlines()] if self.notified.exists() else []

    def entries(self) -> list:
        return sorted(os.listdir(self.p("/var/spool/kozane/inbox/segments")))

    def put_entry(self, name: str, data: bytes = None, size: int = None) -> pathlib.Path:
        p = self.p("/var/spool/kozane/inbox/segments") / name
        p.write_bytes(segment() if data is None else data)
        if size is not None:
            os.truncate(p, size)
        p.chmod(0o640)
        return p

    def fill(self, n: int, gateway: str = "gw1", size: int = None):
        """`n` entries of `gateway` as earlier receives left them, numbered
        past any the counter gives; `size`: each a sparse file that long."""
        for i in range(n):
            self.put_entry(f"{5000 + len(self.entries()):020d}.{gateway}.seg", segment(gateway), size)

    def mon_calls(self) -> list:
        return [json.loads(x) for x in self.mon_log.read_text().splitlines()] if self.mon_log.exists() else []

    def http_conf(self, url: str, mode: int = 0o400):
        for name, text in (("notify.conf", f"url={url}\n"), ("token", f"{TOKEN}\n")):
            p = self.p(f"/etc/kozane/notify/{name}")
            if p.exists():
                p.chmod(0o600)
            p.write_text(text)
            p.chmod(mode if name == "token" else 0o400)


class Stub:
    """The service: records each POST; answers `status`, or holds the
    request until released, or closes the first `drops` connections
    without an answer. Scans every process's cmdline and environ for the
    token while kozane-notify waits on it."""

    def __init__(self, status: int = 200, hang: bool = False, tls: pathlib.Path = None, drops: int = 0):
        self.requests, self.leaks, self.release, self.status = [], [], threading.Event(), status
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                # The request line's own path: http.server folds a leading
                # `//` into `/` in self.path.
                stub.requests.append((self.requestline.split(" ")[1], dict(self.headers), body.decode()))
                if len(stub.requests) <= drops:
                    self.close_connection = True
                    return
                stub.leaks += token_holders()
                if hang:
                    stub.release.wait(30)
                self.send_response(stub.status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls is not None:
            # A handshake the client refuses ends in accept(), which the
            # server drops: nothing is recorded.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(tls / "leaf.pem", tls / "leaf.key")
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.origin = f"{'https' if tls else 'http'}://127.0.0.1:{self.server.server_port}"
        self.url = f"{self.origin}/hb/kozane"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


def test_ca(d: pathlib.Path) -> pathlib.Path:
    """A CA of this case's own and a leaf it signs for 127.0.0.1: `d`,
    holding ca.pem, leaf.pem and leaf.key."""
    d.mkdir(parents=True)
    (d / "leaf.ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                                "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc"]
    for argv in (["req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "1", "-subj", "/CN=kozane test CA",
                  "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"],
                 ["req", *ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=127.0.0.1"],
                 ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", "leaf.pem", "-days", "1",
                  "-extfile", "leaf.ext"]):
        subprocess.run(["openssl", *argv], cwd=d, check=True, capture_output=True)
    return d


def token_holders() -> list:
    hits = []
    for d in pathlib.Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        for what in ("cmdline", "environ"):
            try:
                if TOKEN.encode() in (d / what).read_bytes():
                    hits.append(f"{d.name}/{what}")
            except OSError:
                pass
    return hits


class HungNotifier:
    """A kozane-notify that accepts and never answers."""

    def __init__(self, path: pathlib.Path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.bind(str(path))
        self.s.listen(1)
        self.conns, self.done = [], threading.Event()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        try:
            conn, _ = self.s.accept()
            self.conns.append(conn)
        except OSError:
            pass
        self.done.wait(30)

    def close(self, path: pathlib.Path):
        self.done.set()
        for c in self.conns:
            c.close()
        self.s.close()
        path.unlink(missing_ok=True)


def kind_of(payload: str) -> str:
    return payload.split("\n", 1)[0]


# ---------------------------------------------------------------- the tick's matrix


def case_matrix(base) -> list:
    out = []
    w = World(base, "matrix")
    try:
        w.file_notify()
        rc, text = w.tick()
        d = w.deliveries()
        out.append(("matrix: monitor exit 0 gives one heartbeat, tick exit 0",
                    rc == 0 and d == ["kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n"], text + repr(d)))

        w.monitor(out=f"FINDING {FID} unaccounted: gateway gw1: a leaf nobody accounts for\n", exit=1)
        rc, text = w.tick()
        d = w.deliveries()[1:]
        out.append(("matrix: exit 1 with a new finding gives one alert marked new, tick exit 0",
                    rc == 0 and d == [f"kozane-monitor v1 kind=alert exit=1 items=1 dropped=0\nfinding {FID} new gw1\n"],
                    text + repr(d)))
        rc, text = w.tick()
        d = w.deliveries()[2:]
        out.append(("matrix: the same finding on the next tick is one alert marked standing",
                    rc == 0 and d == [f"kozane-monitor v1 kind=alert exit=1 items=1 dropped=0\nfinding {FID} standing gw1\n"],
                    text + repr(d)))

        w.monitor(out="CAUSE waiting - gateway gw1: no signed checkpoint for 5 h\n", exit=2)
        rc, text = w.tick()
        d = w.deliveries()[3:]
        out.append(("matrix: exit 2 gives one alert under its own cause code",
                    rc == 0 and d == ["kozane-monitor v1 kind=alert exit=2 items=1 dropped=0\ncause waiting new gw1\n"],
                    text + repr(d)))

        for label, conf in (("a crash (exit 7)", {"exit": 7}), ("a signal (SIGKILL)", {"kill": True}),
                            ("an unexpected code (exit 3)", {"exit": 3})):
            w.monitor(**conf)
            n = len(w.deliveries())
            rc, text = w.tick()
            d = w.deliveries()[n:]
            out.append((f"matrix: {label} gives one alert with code other, tick exit 0",
                        rc == 0 and len(d) == 1 and kind_of(d[0]).startswith("kozane-monitor v1 kind=alert exit=other")
                        and "\ncause other " in d[0], text + repr(d)))

        w.monitor()
        w.put_entry("00000000000000000007.gw1.seg")
        w.monitor(fail_receive=True)
        n = len(w.deliveries())
        rc, text = w.tick()
        d = w.deliveries()[n:]
        out.append(("matrix: receive fails: one alert receive-failed, the inbox file stays",
                    rc == 0 and len(d) == 1 and "exit=2" in d[0] and "\ncause receive-failed new gw1\n" in d[0]
                    and w.entries() == ["00000000000000000007.gw1.seg"], text + repr(d) + repr(w.entries())))
        w.monitor()
        rc, text = w.tick()
        d = w.deliveries()[n + 1:]
        out.append(("matrix: receive succeeds (paired): the inbox file leaves, a heartbeat",
                    rc == 0 and w.entries() == [] and len(d) == 1 and "kind=heartbeat" in d[0]
                    and w.mon_calls()[-2][:2] == ["receive", "gw1"], text + repr(d)))

        # Review 2 F201: an hour of production. The shipper's timer runs
        # it every minute and an idle gateway prints a line a minute.
        results = [w.receive(segment(body=b"audit: Heartbeat ticks=%d seq=%d\n" % (i, i), offset=40 * i))[0]
                   for i in range(60)]
        held = len(w.entries())
        n = len(w.deliveries())
        rc, text = w.tick()
        d = w.deliveries()[n:]
        out.append(("matrix: the 60 segments a one-minute shipper sends between two ticks are stored, and the tick "
                    "is a heartbeat", results == [0] * 60 and held == 60 and rc == 0 and len(d) == 1
                    and "kind=heartbeat" in d[0] and w.entries() == [], repr(results) + text + repr(d)))

        w.fill(INBOX_ENTRIES)
        rc_over, _, err_over = w.receive(segment())
        n = len(w.deliveries())
        rc, text = w.tick()
        d = w.deliveries()[n:]
        out.append(("matrix: a count-cap refusal since the last tick is the next tick's exit-2 alert",
                    rc_over == 1 and rc == 0 and len(d) == 1 and "exit=2" in d[0]
                    and "\ncause inbox-refused new -\n" in d[0] and w.entries() == [], err_over + text + repr(d)))
        rc, text = w.tick()
        d = w.deliveries()[n + 1:]
        out.append(("matrix: refusals already notified are not alerted again",
                    rc == 0 and len(d) == 1 and "kind=heartbeat" in d[0], text + repr(d)))
    finally:
        w.stop()

    rc, text = w.tick()
    out.append(("matrix: the notifier missing: no notification, tick exit non-zero",
                rc != 0 and "kozane-notify" in text, text))
    sock = w.p("/run/kozane-notify/notify.sock")
    sock.unlink(missing_ok=True)
    hung = HungNotifier(sock)
    try:
        n = len(w.deliveries())
        rc, text = w.tick(timeout=1)
        out.append(("matrix: the notifier hung: no notification, tick exit non-zero",
                    rc != 0 and len(w.deliveries()) == n and "timed out" in text, text))
    finally:
        hung.close(sock)
    return out


# ---------------------------------------------------------------- the real path


def case_real_path(base) -> list:
    out = []
    w = World(base, "real")
    stub = Stub()
    try:
        w.http_conf(stub.url)
        first = w.notify()
        rc, text = w.tick()
        req = stub.requests
        out.append(("real path: stub 2xx: the tick exits 0, the payload in the body",
                    rc == 0 and len(req) == 1
                    and req[0][2] == "kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n", text + repr(req)))
        out.append(("real path: a heartbeat goes to the URL's path + /<the check's UUID>, with no other header for it",
                    len(req) == 1 and req[0][0] == f"/hb/kozane/{TOKEN}" and "Authorization" not in req[0][1],
                    repr(req)))
        out.append(("real path: the token is in no process's cmdline or environ while it is delivered",
                    len(req) == 1 and stub.leaks == [], repr(stub.leaks)))
        lines = [x for x in (w.tree / "tools/monitorhost").read_text().splitlines() if "token" in x.lower()]
        out.append(("real path: no line of monitorhost puts the token in an argv list or an env= mapping",
                    lines != [] and not [x for x in lines if re.search(r"env=|subprocess|Popen|argv|\.run\(", x)],
                    "\n".join(lines)))

        w.http_conf(stub.url, mode=0o440)
        rc, text = w.tick()
        out.append(("real path deny: a token file readable by its group is not used, the tick exits non-zero",
                    rc != 0 and len(stub.requests) == 1 and "readable by kozane-notify alone" in text, text))
        w.http_conf(stub.url)
        rc, text = w.tick()
        out.append(("real path: the token file 0400 (paired) is used", rc == 0 and len(stub.requests) == 2, text))
        w.stop()
        out.append(("real path: a first-try delivery says no `notify retried` line (C2)",
                    "monitorhost: notify: kind=heartbeat: " in first.log and "notify retried" not in first.log,
                    first.log))
        w.notify()

        # kozane-notify's own rule over what reaches it (S45).
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(5)
        s.connect(str(w.p("/run/kozane-notify/notify.sock")))
        s.send(f"kozane-tick v1 exit=300 dropped=0\ncause {'x' * 40} new gw1\ncause spool-quota new gw1\n".encode())
        reply = s.recv(64)
        s.close()
        body = stub.requests[-1][2]
        out.append(("real path: an alert goes to the URL's path + /<the check's UUID>/fail",
                    stub.requests[-1][0] == f"/hb/kozane/{TOKEN}/fail", repr(stub.requests[-1])))
        out.append(("real path: kozane-notify normalises an out-of-range exit and an over-long cause to other",
                    reply == b"delivered\n" and body == "kozane-monitor v1 kind=alert exit=other items=2 dropped=0\n"
                                                        "cause other new gw1\ncause spool-quota new gw1\n", body))
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(5)
        s.connect(str(w.p("/run/kozane-notify/notify.sock")))
        s.send(("kozane-tick v1 exit=1 dropped=0\n" + f"finding {FID} new {'g' * 63}\n" * 40).encode())
        reply = s.recv(64)
        s.close()
        body = stub.requests[-1][2]
        out.append(("real path: kozane-notify bounds a request of 40 items to 32 and PAYLOAD_MAX, the rest counted",
                    reply == b"delivered\n" and kind_of(body).endswith("items=32 dropped=8")
                    and body.count("\nfinding ") == 32 and len(body.encode()) <= 4096, body[:300]))
    finally:
        w.stop()
        stub.close()

    for label, status, hang in (("stub 5xx", 503, False), ("stub hung past the shortened timeout", 200, True)):
        w = World(base, f"real-{status}-{hang}")
        stub = Stub(status, hang)
        try:
            w.http_conf(stub.url)
            w.notify("--adapter-timeout", 1)
            rc, text = w.tick()
            out.append((f"real path: {label}: the tick exits non-zero",
                        rc != 0 and len(stub.requests) == 1 and "failed" in text, text))
        finally:
            w.stop()
            stub.close()

    dropping = (
        ("real path: a connection the service drops is made again: delivered (C9)", 2, True),
        ("real path: a service dropping every connection: NOTIFY_TRIES requests, a failed tick (C9)", 100, False))
    for label, drops, delivered in dropping:
        w = World(base, f"real-drops-{drops}")
        stub = Stub(drops=drops)
        try:
            w.http_conf(stub.url)
            p = w.notify()
            rc, text = w.tick()
            ok = (rc == 0 and len(stub.requests) == 3 if delivered
                  else rc != 0 and len(stub.requests) == 3 and "(try 3 of 3)" in text)
            out.append((label, ok, f"{len(stub.requests)} request(s)\n{text}"))
            w.stop()
            retried = [x for x in p.log.splitlines() if "notify retried" in x]
            if delivered:
                out.append(("real path: a delivery after two dropped connections says exactly one `notify retried` line (C2)",
                            retried == ["monitorhost: notify retried after 2"], p.log))
            else:
                out.append(("real path: a delivery never made says no `notify retried` line (C2)", retried == [], p.log))
        finally:
            w.stop()
            stub.close()

    w = World(base, "real-refused")
    # Bound and never listening: the port refuses, and stays this case's.
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    try:
        w.http_conf(f"http://127.0.0.1:{port}/hb")
        w.notify("--adapter-timeout", 2)
        rc, text = w.tick()
        out.append(("real path: connection refused: the tick exits non-zero",
                    rc != 0 and "ConnectionRefusedError" in text, text))
    finally:
        w.stop()
        s.close()

    w = World(base, "real-foreign")
    stub = Stub()
    try:
        w.http_conf(stub.url)
        w.passwd(mon_uid=UID + 1)
        p = w.notify()
        rc, text = w.tick()
        w.stop()
        logged = p.log
        out.append(("real path deny: a foreign uid's connection is refused, nothing delivered",
                    rc != 0 and f"refused a connection from uid {UID}" in logged and stub.requests == [],
                    text + logged))
        w.passwd()
        w.notify()
        rc, text = w.tick()
        out.append(("real path: kozane-mon's uid (paired) is accepted", rc == 0 and len(stub.requests) == 1, text))
    finally:
        w.stop()
        stub.close()
    return out


def case_real_path_tls(base) -> list:
    """T9b-5: https, as Healthchecks.io is reached: the notifier trusts the
    service through the CA store it is given (SSL_CERT_FILE here), and a
    base URL with an empty path or a lone `/` still pings /<UUID>."""
    out = []
    ca = test_ca(base / "tls-ca")
    clean = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "SSL_CERT_DIR")}

    def alert(w: World) -> bytes:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(30)
        s.connect(str(w.p("/run/kozane-notify/notify.sock")))
        s.send(b"kozane-tick v1 exit=2 dropped=0\ncause spool-quota new gw1\n")
        reply = s.recv(64)
        s.close()
        return reply

    for name, path in (("an empty path", ""), ("a lone /", "/")):
        w = World(base, f"tls-{len(path)}")
        stub = Stub(tls=ca)
        try:
            w.http_conf(stub.origin + path)
            w.notify(env={**clean, "SSL_CERT_FILE": str(ca / "ca.pem")})
            rc, text = w.tick()
            reply = alert(w)
            got = [r[0] for r in stub.requests]
            out.append((f"real path TLS: https with {name}, the test CA in SSL_CERT_FILE: the heartbeat at /<UUID>, "
                        "the alert at /<UUID>/fail",
                        rc == 0 and reply == b"delivered\n" and got == [f"/{TOKEN}", f"/{TOKEN}/fail"],
                        text + repr(reply) + repr(got)))
        finally:
            w.stop()
            stub.close()

    w = World(base, "tls-untrusted")
    stub = Stub(tls=ca)
    try:
        w.http_conf(stub.url)
        w.notify("--adapter-timeout", 5, env=clean)
        rc, text = w.tick()
        out.append(("real path TLS deny: a service whose CA the notifier was not given: no delivery, nothing recorded, "
                    "the tick exits non-zero",
                    rc != 0 and "SSLCertVerificationError" in text and stub.requests == [], text))
    finally:
        w.stop()
        stub.close()
    return out


def case_causes(base) -> list:
    out = []
    causes = derived_causes()
    out.append((f"T110: the cause set derived from sigsum-monitor's source ({len(causes)} codes) is non-empty and "
                "holds spool-quota, spool-timeout, conflict-flood and other",
                bool(causes) and {"spool-quota", "spool-timeout", "conflict-flood", "other"} <= set(causes),
                repr(causes)))
    w = World(base, "causes")
    try:
        w.file_notify()
        w.monitor(out="".join(f"CAUSE {c} - gateway gw1: SYNTHETIC\n" for c in causes), exit=2)
        rc, text = w.tick()
        d = w.deliveries()
        got = re.findall(r"^cause (\S+) new gw1$", d[0], re.M) if d else []
        out.append((f"T103: each of the {len(causes)} cause codes reaches the service as itself",
                    rc == 0 and got == list(causes), text + repr(d)))

        w.monitor(out="CAUSE no-such-code - gateway gw1: SYNTHETIC\n", exit=2)
        rc, text = w.tick()
        d = w.deliveries()[1:]
        out.append(("payload: an unknown cause code maps to other",
                    rc == 0 and len(d) == 1 and d[0].endswith("\ncause other new gw1\n"), text + repr(d)))

        w.monitor(out="".join(f"FINDING {i:016x} unaccounted: gateway {'g' * 63}: SYNTHETIC\n" for i in range(100)),
                  exit=1)
        rc, text = w.tick()
        d = w.deliveries()[2:]
        out.append(("payload: 100 findings are bounded to 32 items and 4096 bytes, the rest counted",
                    rc == 0 and len(d) == 1 and kind_of(d[0]).endswith("items=32 dropped=68")
                    and len(d[0].encode()) <= 4096 and d[0].count("\nfinding ") == 32, text + repr(d)[:400]))
    finally:
        w.stop()
    return out


# ---------------------------------------------------------------- the units


def verify_said(text: str, ours) -> list:
    """systemd-analyze verify's lines, less one host's noise: unprivileged,
    it loads the unit graph, and another unit's file that only root may
    read is reported against that unit (ul9c's netplan-ovs-cleanup.service
    under /run, C8 leg 8). A line naming one of ours, as the unit or as
    the file, or saying anything else, is kept."""
    return [line for line in text.strip().splitlines()
            if not ((m := re.fullmatch(r"(\S+): Failed to open (/\S+): Permission denied", line))
                    and m.group(1) not in ours and pathlib.PurePath(m.group(2)).name not in ours)]


def case_units(base) -> list:
    out = []
    w = World(base, "units")
    mh = load(w.tree / "tools/monitorhost", "monitorhost")
    units = mh.unit_files()
    udir = w.base / "units"
    udir.mkdir()
    for name, text in units.items():
        (udir / name).write_text(text)
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        out.append(("T47: systemd-analyze verify on the rendered units", False, "systemd-analyze is not installed"))
    else:
        r = subprocess.run([analyze, "verify", "--man=no", *sorted(map(str, udir.iterdir()))], capture_output=True,
                           text=True, timeout=120)
        out.append(("T47: systemd-analyze verify passes on the rendered units, with nothing to say",
                    r.returncode == 0 and verify_said(r.stdout + r.stderr, units) == [], r.stdout + r.stderr))
        bad = udir / "kozane-monitor.service"
        bad.write_text(units["kozane-monitor.service"].replace("[Service]\n", "[Service]\nBogusDirective=1\n"))
        r = subprocess.run([analyze, "verify", "--man=no", str(bad)], capture_output=True, text=True, timeout=120)
        out.append(("T47 deny: an unknown directive is reported", "Unknown key" in r.stdout + r.stderr,
                    r.stdout + r.stderr))

    noise = "netplan-ovs-cleanup.service: Failed to open /run/systemd/system/netplan-ovs-cleanup.service: Permission denied"
    out.append(("T47: verify's report of another unit's root-only file is not ours (C8 leg 8)",
                verify_said(noise + "\n", units) == [], noise))
    ours = "kozane-monitor.service: Failed to open /run/systemd/system/netplan-ovs-cleanup.service: Permission denied"
    out.append(("T47 deny: the same report against one of ours is kept", verify_said(ours, units) == [ours], ours))
    of_ours = "x.service: Failed to open /run/systemd/system/kozane-monitor.service: Permission denied"
    out.append(("T47 deny: another unit's report of our file is kept", verify_said(of_ours, units) == [of_ours],
                of_ours))
    other = "netplan-ovs-cleanup.service: Unknown key name 'Bogus' in section 'Service', ignoring."
    out.append(("T47 deny: anything else another unit is reported for is kept", verify_said(other, units) == [other],
                other))

    svc, timer = units["kozane-monitor.service"], units["kozane-monitor.timer"]
    out.append(("units: the tick runs as kozane-mon under python3 -I with D7's hardening, an hourly persistent timer",
                all(f"\n{x}\n" in svc for x in ("User=kozane-mon", "PrivateTmp=yes", "ProtectHome=yes",
                                                "NoNewPrivileges=yes", "UMask=0077"))
                and f"ExecStart=/usr/bin/python3 -I {w.tree}/tools/monitorhost tick\n" in svc
                and "\nOnCalendar=hourly\nPersistent=true\n" in timer
                and "\nUser=kozane-notify\nGroup=kozane-notify-clients\n" in units["kozane-notify.service"]
                and "\nRuntimeDirectoryMode=0750\n" in units["kozane-notify.service"], svc + timer))

    failed = re.findall(r"^OnFailure=(\S+)$", svc, re.M)
    handler = units.get(failed[0], "") if len(failed) == 1 else ""
    exe = re.findall(r"^ExecStart=/usr/bin/python3 (.*)$", handler, re.M)
    w.file_notify()
    try:
        argv = exe[0].split() if exe else []
        r = subprocess.run([sys.executable, *[a.replace("-I", "-B") for a in argv[:1]], *argv[1:], *w.seam()],
                           capture_output=True, text=True, timeout=30)
        d = w.deliveries()
    finally:
        w.stop()
    out.append(("units: the rendered OnFailure= handler, as kozane-mon, gives one tick-failed alert",
                "\nUser=kozane-mon\n" in handler and exe and exe[0].endswith("tick --unit-failed") and r.returncode == 0
                and d == ["kozane-monitor v1 kind=alert exit=other items=1 dropped=0\ncause tick-failed new -\n"],
                handler + r.stdout + r.stderr + repr(d)))

    consts = mh.monitor_consts()
    account, spool = consts["ACCOUNT_DEADLINE"], consts["SPOOL_DEADLINE"]
    out.append(("T86: the rendered units hold the budget with sigsum-monitor's deadlines",
                account == 900 and spool == 1800
                and mh.budget_problem(svc, timer, account, spool, mh.NOTIFY_TIMEOUT) is None, ""))
    start = mh.TIMEOUT_START
    with_start = lambda t: re.sub(r"^TimeoutStartSec=\d+$", f"TimeoutStartSec={t}", svc, flags=re.M)  # noqa: E731
    out.append(("T86: a deadline sum one second under TimeoutStartSec is accepted",
                mh.budget_problem(svc, timer, account, spool, start - account - spool - 1) is None, ""))
    why = mh.budget_problem(svc, timer, account, spool, start - account - spool)
    out.append(("T86 deny: a deadline sum equal to TimeoutStartSec is refused",
                why is not None and "is not below TimeoutStartSec" in why, str(why)))
    out.append(("T101: TimeoutStartSec = the period - 1 s is accepted",
                mh.budget_problem(with_start(3599), timer, account, spool, mh.NOTIFY_TIMEOUT) is None, ""))
    why = mh.budget_problem(with_start(3600), timer, account, spool, mh.NOTIFY_TIMEOUT)
    out.append(("T101 deny: TimeoutStartSec equal to the period is refused",
                why is not None and "is not below the timer's period" in why, str(why)))

    # Review 2 F201: the inbox's entries against both rendered timers.
    try:
        ship = mh.ship_timer()
    except mh.Refused as e:
        ship = f"refused: {e}"
    out.append(("F201: the rendered timers (the shipper's every minute, the tick's hourly) hold the inbox's entries",
                "\nOnUnitActiveSec=60s\n" in ship and mh.INBOX_ENTRIES == INBOX_ENTRIES
                and mh.inbox_problem(ship, timer, mh.INBOX_ENTRIES) is None, ship))
    why = mh.inbox_problem(ship, timer, 32)
    out.append(("F201 deny: a one-minute shipper against 32 entries is refused",
                why is not None and "the inbox takes 32 entries of a gateway" in why, str(why)))
    why = mh.inbox_problem(ship, timer, INBOX_ENTRIES - 1)
    out.append(("F201 deny: one entry under twice the shipper's runs between two ticks is refused",
                why is not None and "sends one every 60 s and the ticks are 3600 s apart: not twice the segments" in why,
                str(why)))
    out.append(("F201: a shipper every 30 s needs 240 entries, and has them",
                mh.inbox_problem(ship.replace("=60s\n", "=30s\n"), timer, 240) is None
                and mh.inbox_problem(ship.replace("=60s\n", "=30s\n"), timer, 239) is not None, ""))
    why = [mh.inbox_problem(text, timer, INBOX_ENTRIES) for text in (
        ship.replace("OnUnitActiveSec=60s\n", ""), ship.replace("=60s\n", "=1fortnight\n"),
        ship.replace("=60s\n", "=0\n"))]
    out.append(("F201 deny: a shipper's timer without one period this tool reads is refused",
                all(w is not None and "needs one OnUnitActiveSec=" in w for w in why), repr(why)))

    # Review 3 T302: the shipper's timer is read only where it renders as
    # written: a conversion or a format would render other text.
    real, line = mh.HOST_SETUP, "OnUnitActiveSec={H.SHIP_PERIOD_S}s"
    text = real.read_text()
    try:
        for i, (label, edited) in enumerate((
                ("a conversion (!r)", text.replace(line, "OnUnitActiveSec={H.SHIP_PERIOD_S!r}s")),
                ("a format (:>4)", text.replace(line, "OnUnitActiveSec={H.SHIP_PERIOD_S:>4}s")),
                ("another module's attribute", text.replace(line, "OnUnitActiveSec={X.SHIP_PERIOD_S}s")),
                ("a name hostspec does not define", text.replace(line, "OnUnitActiveSec={H.NO_SUCH_PERIOD}s")),
                ("a bare name", text.replace(line, "OnUnitActiveSec={OTHER}s")),
                ("no SHIP_TIMER_UNIT", text.replace("\nSHIP_TIMER_UNIT = ", "\nSHIP_TIMER_UNITS = ")))):
            copy = w.base / f"host-setup-{i}"
            copy.write_text(edited)
            mh.HOST_SETUP = copy
            try:
                got = mh.ship_timer()
            except mh.Refused as e:
                got = f"refused: {e}"
            out.append((f"F201 deny: host-setup's SHIP_TIMER_UNIT with {label} is refused",
                        edited != text and got.startswith("refused: ")
                        and got.endswith("does not define SHIP_TIMER_UNIT as this tool reads it"), got))
    finally:
        mh.HOST_SETUP = real
    return out


# ---------------------------------------------------------------- receive and the inbox


def case_receive(base) -> list:
    out = []
    w = World(base, "receive")
    seg = segment()
    rc, so, se = w.receive(segment("gw2"))
    out.append(("receive deny: key A (gw1) shipping a segment naming gateway B is refused, no file, counted",
                rc == 1 and "names gateway gw2" in se and w.entries() == []
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n" and so == "", se))
    # C8: the shipper hung up before the refusal was written. Run in a
    # wrapper, so an exception that escapes main is seen, not just exit 1.
    hung = World(base, "receive-hangup")
    wrap = ("import os, runpy, sys\nsys.argv = sys.argv[1:]\nsys.path.insert(0, os.path.dirname(sys.argv[0]))\n"
            "try:\n    runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "except SystemExit as e:\n    print(f'exit={e.code}')\n"
            "except BaseException as e:\n    print(f'raised={type(e).__name__}')\n")
    r, closed = os.pipe()
    os.close(r)
    try:
        p = subprocess.run([sys.executable, "-B", "-c", wrap, str(hung.tree / "tools/monitorhost"), "receive", "gw1",
                            *hung.seam()], input=b"", stdout=subprocess.PIPE, stderr=closed, timeout=120,
                           env={**os.environ, "FAKE_MON": str(hung.mon_conf)})
    finally:
        os.close(closed)
    out.append(("receive deny: a shipper that hung up before the refusal: exit 1, refused and counted, no exception "
                "escapes (C8 crash report)", p.stdout == b"exit=1\n"
                and hung.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n", repr(p.stdout)))
    rc, so, se = w.receive(seg)
    out.append(("receive: key A naming A is stored and acknowledged with exactly `stored <sha256>`",
                rc == 0 and so == f"stored {hashlib.sha256(seg).hexdigest()}\n"
                and w.entries() == ["00000000000000000001.gw1.seg"]
                and (w.p("/var/spool/kozane/inbox/segments") / w.entries()[0]).read_bytes() == seg, so + se))
    names = []
    pwned = w.base / "pwned"
    for value in ("receive gw2", "tick", f"; touch {pwned}", "", f"notify --deliver-file {w.base / 'x'}"):
        rc, so, se = w.receive(seg, SSH_ORIGINAL_COMMAND=value)
        names.append((rc, so == f"stored {hashlib.sha256(seg).hexdigest()}\n"))
    out.append(("receive: each SSH_ORIGINAL_COMMAND variant is ignored (stored for gw1 as without it)",
                names == [(0, True)] * 5 and w.entries() == [f"{n:020d}.gw1.seg" for n in range(1, 7)]
                and not pwned.exists() and not (w.base / "x").exists(), repr(names) + repr(w.entries())))

    # Review 2 F201: the count cap is each gateway's own, whatever the
    # number of gateways (two here).
    w = World(base, "receive-cap")
    w.keys("gw1", "gw2")
    w.fill(INBOX_ENTRIES - 1)
    rc1, so1, se1 = w.receive(segment())
    taken = len(w.entries())
    rc, so, se = w.receive(segment())
    out.append(("receive: the count cap: a gateway's INBOX_ENTRIES-th entry is taken, among two gateways",
                rc1 == 0 and taken == INBOX_ENTRIES, so1 + se1))
    out.append(("receive deny: one over the count cap is refused and counted",
                rc == 1 and f"the most it takes of one ({INBOX_ENTRIES})" in se and len(w.entries()) == INBOX_ENTRIES
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n", se))
    rc, so, se = w.receive(segment("gw2"), "gw2")
    out.append(("receive: the other gateway's segment is stored while the first one's count is full",
                rc == 0 and sum(n.endswith(".gw2.seg") for n in w.entries()) == 1, so + se))

    # Review 1 S5, review 2 F201: with two gateways each has half the
    # inbox's bytes, and a full half leaves the other gateway's alone.
    w = World(base, "receive-share")
    w.keys("gw1", "gw2")
    share = INBOX_BYTES // 2
    w.fill(share // CAPTURE_MAX - 1, size=CAPTURE_MAX)
    w.fill(1, size=CAPTURE_MAX - BLOCK)
    rc1, so1, se1 = w.receive(segment())
    taken = len(w.entries())
    rc, so, se = w.receive(segment())
    out.append(("receive: a gateway's byte share (half the inbox between two gateways) is taken to its last block",
                rc1 == 0 and taken == share // CAPTURE_MAX + 1, so1 + se1))
    out.append(("receive deny: one block over a gateway's byte share is refused and counted",
                rc == 1 and f"past the gateway's share of the inbox ({share} of {INBOX_BYTES} bytes)" in se
                and len(w.entries()) == share // CAPTURE_MAX + 1
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n", se))
    rc, so, se = w.receive(segment("gw2"), "gw2")
    out.append(("receive: the other gateway's segment is stored while the first one's share is full",
                rc == 0 and sum(n.endswith(".gw2.seg") for n in w.entries()) == 1
                and len(w.entries()) == share // CAPTURE_MAX + 2, so + se))
    # Review 3 S302: an entry the tick takes between receive's listing and
    # its count (no lock of the inbox's there) holds nothing; any other
    # error of the count is a refusal that names itself.
    w = World(base, "receive-vanish")
    w.fill(2)
    rc, so, se = w.mh("receive", "gw1", "--test-hook", "vanish", stdin=segment())
    out.append(("receive: an entry that leaves the inbox between the listing and the count is not counted, the "
                "segment stored", rc == 0 and so.startswith("stored ") and len(w.entries()) == 2, so + se))
    segs = w.p("/var/spool/kozane/inbox/segments")
    segs.chmod(0o600)
    rc, so, se = w.receive(segment())
    segs.chmod(0o755)
    out.append(("receive deny: an entry that cannot be measured is refused by name and counted",
                rc == 1 and "cannot be measured (Permission denied)" in se and len(w.entries()) == 2
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n", so + se))
    r = subprocess.run([sys.executable, "-B", str(w.tree / "tools/monitorhost"), "receive", "gw1", "--test-hook",
                        "vanish"], input=segment(), capture_output=True, text=False, timeout=60)
    se = r.stderr.decode(errors="replace")
    out.append(("receive deny: --test-hook is a test seam, refused without --root and --trusted-uid",
                r.returncode == 1 and "--test-hook are test seams" in se and len(w.entries()) == 2, se))

    w = World(base, "receive-keys")
    w.keys("gw2")
    rc, so, se = w.receive(segment())
    w.p("/etc/kozane/inbox/authorized_keys").unlink()
    rc2, so2, se2 = w.receive(segment())
    out.append(("receive deny: a gateway the AuthorizedKeysFile does not name, and a missing file, are refused and "
                "counted", rc == 1 and rc2 == 1 and "is not install's key lines" in se and "authorized_keys" in se2
                and w.entries() == [] and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "2\n", se + se2))

    # Review 1 F13: a temp file a killed receive left.
    w = World(base, "receive-temp")
    segs = w.p("/var/spool/kozane/inbox/segments")
    w.fill(INBOX_ENTRIES - 1)
    (segs / f".{99:020d}.tmp").write_bytes(b"half a segment")
    rc, so, se = w.receive(segment())
    out.append(("receive: a dead receive's temp file is removed and takes no place in the inbox",
                rc == 0 and len(w.entries()) == INBOX_ENTRIES and not any(n.startswith(".") for n in os.listdir(segs)),
                se + repr(os.listdir(segs))))

    w = World(base, "receive-size")
    n = CAPTURE_MAX - (len(segment(body=b"x" * CAPTURE_MAX)) - CAPTURE_MAX)
    exact = segment(body=b"x" * (n - 1) + b"\n")
    rc, so, se = w.receive(exact)
    out.append(("receive: a segment of exactly CAPTURE_MAX bytes is stored",
                len(exact) == CAPTURE_MAX and rc == 0 and len(w.entries()) == 1, se + repr(len(exact))))
    rc, so, se = w.receive(exact + b"x")
    out.append(("receive deny: CAPTURE_MAX + 1 bytes leaves no file and no temp",
                rc == 1 and "more than CAPTURE_MAX" in se and len(w.entries()) == 1
                and not any(n.startswith(".") for n in os.listdir(w.p("/var/spool/kozane/inbox/segments"))), se))

    w = World(base, "receive-ship")
    lib = w.base / "ship"
    (lib / "var/log/kozane").mkdir(parents=True)
    (lib / "etc/kozane/ship").mkdir(parents=True)
    (lib / "var/lib/kozane/ship").mkdir(parents=True)
    for rel, text in (("etc/kozane/ship.conf", "gateway=gw1\nisland=192.0.2.13\nisland_port=22\nhop_user=kozane-hop\n"
                                               "inbox_user=kozane-inbox\ninbox_port=3843\n"),
                      ("etc/kozane/ship/id", "SYNTHETIC key\n"), ("etc/kozane/ship/known_hosts", "SYNTHETIC\n"),
                      ("var/log/kozane/console.log", "SYNTHETIC console line\n")):
        (lib / rel).write_text(text)
        (lib / rel).chmod(0o600)
    ssh = lib / "usr/bin/ssh"
    ssh.parent.mkdir(parents=True)
    ssh.write_text(f"#!/bin/sh\nexec {sys.executable} -B {w.tree}/tools/monitorhost receive gw1 --root {w.root} "
                   f"--trusted-uid {UID}\n")
    ssh.chmod(0o755)
    r = subprocess.run([sys.executable, "-B", str(w.tree / "tools/capture-ship"), "run", "--root", str(lib),
                        "--trusted-uid", str(UID)], capture_output=True, text=True, timeout=60,
                       env={**os.environ, "PATH": f"{w.bin}:{os.environ['PATH']}"})
    stored = [(w.p("/var/spool/kozane/inbox/segments") / n).read_bytes() for n in w.entries()]
    state = (lib / "var/lib/kozane/ship/state").read_text() if (lib / "var/lib/kozane/ship/state").exists() else ""
    out.append(("receive: capture-ship's segment is stored and its acknowledgement accepted (the offset moves)",
                r.returncode == 0 and stored == [segment(body=b"SYNTHETIC console line\n").replace(
                    f"nonce={'ab' * 16}".encode(), f"nonce={'0' * 32}".encode())]
                and json.loads(state or "{}").get("offset") == 23, r.stdout + r.stderr + state))
    return out


def case_hygiene(base) -> list:
    out = []
    for label, make in (
            ("a symlinked entry", lambda w: os.symlink(w.put_entry("elsewhere.data"),
                                                       w.p("/var/spool/kozane/inbox/segments") / "00000000000000000001.gw1.seg")),
            ("a hard-linked entry", lambda w: os.link(w.put_entry("00000000000000000001.gw1.seg"),
                                                      w.base / "second-link")),
            ("a foreign-owned entry", lambda w: (w.put_entry("00000000000000000001.gw1.seg"),
                                                 w.passwd(inbox_uid=UID + 1)))):
        w = World(base, f"hygiene-{label.split()[1]}")
        make(w)
        w.file_notify()
        try:
            rc, text = w.tick()
            d = w.deliveries()
        finally:
            w.stop()
        out.append((f"tick deny: {label} is refused, never handed to sigsum-monitor, and kept",
                    rc == 0 and not any(c[0] == "receive" for c in w.mon_calls())
                    and "00000000000000000001.gw1.seg" in w.entries() and len(d) == 1
                    and "\ncause receive-failed new gw1\n" in d[0], text + repr(d) + repr(w.mon_calls())))
    w = World(base, "hygiene-good")
    w.put_entry("00000000000000000001.gw1.seg")
    w.file_notify()
    try:
        rc, text = w.tick()
        d = w.deliveries()
    finally:
        w.stop()
    out.append(("tick: a regular, single-link entry of kozane-inbox's (paired) is received and removed",
                rc == 0 and [c[:2] for c in w.mon_calls()][:1] == [["receive", "gw1"]] and w.entries() == []
                and d and "kind=heartbeat" in d[0], text + repr(d)))
    return out


# ---------------------------------------------------------------- install


def ed25519_pub(seed: int) -> tuple:
    blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([seed]) * 32
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} root@synthetic\n", fp


class Install:
    def __init__(self, base: pathlib.Path, name: str, host: str = "host"):
        self.w = World(base, name)
        self.root = self.base_root = self.w.base / host
        self.root.mkdir()
        for d in ("etc", "var/lib"):
            (self.root / d).mkdir(parents=True)
        (self.root / "etc/passwd").write_text("root:x:0:0::/root:/bin/bash\n")
        (self.root / "etc/group").write_text("root:x:0:\n")
        self.bin = self.w.base / "hostbin"
        self.bin.mkdir()
        (self.bin / "fakehost").write_text(FAKE_HOST)
        (self.bin / "fakehost").chmod(0o755)
        for c in HOST_COMMANDS:
            os.symlink(self.bin / "fakehost", self.bin / c)
        self.log, self.conf = self.w.base / "host.log", self.w.base / "host.json"
        self.conf.write_text(json.dumps({"root": str(self.root), "log": str(self.log),
                                         "state": str(self.w.base / "host-state.json")}))
        self.key, self.fp = ed25519_pub(3)
        (self.w.base / "gw1.pub").write_text(self.key)
        (self.w.base / "token").write_text(f"{TOKEN}\n")
        for p in (self.w.tree, *self.w.tree.rglob("*")):
            if p.is_dir():
                p.chmod(0o755)

    def run(self, *extra, uid_base: int = 50000, fp: str = None, url: str = "https://hc.example/ping/kozane",
            tree: pathlib.Path = None, trusted: int = UID, wrap: str = None) -> tuple:
        """install from the test's tree, or from `tree` (another checkout);
        `wrap`: python source that runs the tool (argv[1:]) itself."""
        pre = ["-c", wrap] if wrap else []
        r = subprocess.run([sys.executable, "-B", *pre, str((tree or self.w.tree) / "tools/monitorhost"), "install",
                            "--uid-base", str(uid_base), "--notify-url", url, "--notify-token", str(self.w.base / "token"),
                            "--ship-key", "gw1", str(self.w.base / "gw1.pub"), fp or self.fp, *extra,
                            "--root", str(self.root), "--trusted-uid", str(trusted)], capture_output=True, text=True,
                           timeout=120, env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}",
                                             "FAKE_HOST": str(self.conf)})
        return r.returncode, r.stdout + r.stderr

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")

    def calls(self) -> list:
        return self.log.read_text().splitlines() if self.log.exists() else []


def changing(calls: list) -> list:
    return [c for c in calls if not c.startswith("findmnt")]


def case_install(base) -> list:
    out = []
    i = Install(base, "install")
    rc, dry = i.run("--dry-run")
    out.append(("install: --dry-run writes nothing, runs no changing command, and names each owner",
                rc == 0 and changing(i.calls()) == [] and not i.p("/etc/kozane").exists()
                and "would make /var/spool/kozane/inbox/segments (2770, kozane-inbox:kozane-mon)" in dry
                and "would write /etc/kozane/notify/token (0400, kozane-notify:kozane-notify" in dry
                and "would make /var/lib/kozane-mon (0700, kozane-mon:kozane-mon)" in dry, dry))
    rc, text = i.run()
    calls = i.calls()
    passwd = i.p("/etc/passwd").read_text()
    out.append(("install: the accounts with explicit ids; kozane-inbox with /bin/sh, a root-owned home, no group "
                "but its own; kozane-mon the clients group's one member",
                rc == 0 and "kozane-mon:x:50000:50000::/var/lib/kozane-mon:/usr/sbin/nologin" in passwd
                and "kozane-notify:x:50001:50001::/nonexistent:/usr/sbin/nologin" in passwd
                and "kozane-inbox:x:50002:50002::/var/lib/kozane-inbox:/bin/sh" in passwd
                and "kozane-notify-clients:x:50003:kozane-mon\n" in i.p("/etc/group").read_text()
                and oct(i.p("/var/lib/kozane-inbox").stat().st_mode & 0o7777) == "0o755"
                and not any(c.startswith("useradd") and "--groups" in c and c.endswith("kozane-inbox") for c in calls),
                text + passwd + "\n".join(calls)))
    keys = i.p("/etc/kozane/inbox/authorized_keys").read_text() if i.p("/etc/kozane/inbox/authorized_keys").exists() else ""
    out.append(("install: the root-owned AuthorizedKeysFile binds the key to its gateway's forced command",
                keys == f'restrict,command="/usr/bin/python3 -I {i.w.tree}/tools/monitorhost receive gw1" '
                        f'{" ".join(i.key.split()[:2])} kozane-ship@gw1\n'
                and "AuthorizedKeysFile /etc/kozane/inbox/authorized_keys" in i.p(
                    "/etc/ssh/sshd_config.d/60-kozane-inbox.conf").read_text(), keys))
    tok = i.p("/etc/kozane/notify/token")
    out.append(("install: token and URL readable by kozane-notify only, the token in no command's argv",
                tok.exists() and tok.read_text() == f"{TOKEN}\n" and tok.stat().st_mode & 0o777 == 0o400
                and i.p("/etc/kozane/notify/notify.conf").stat().st_mode & 0o777 == 0o400
                and i.p("/etc/kozane/notify").stat().st_mode & 0o777 == 0o700
                and not any(TOKEN in c for c in calls), "\n".join(calls)))
    # Under a tenth of an ext4 image is the filesystem's own and root's:
    # 2413 MiB made leaves kozane-inbox more than these 2112.
    out.append(("install: the inbox's image holds every gateway's share, a segment being written and ext4's own part",
                f"fallocate -l {(INBOX_BYTES + CAPTURE_MAX) * 8 // 7 >> 20}M $ROOT/var/lib/kozane-inbox.img.new" in calls
                and "fallocate -l 2413M " in "\n".join(calls), "\n".join(calls)))
    out.append(("install: the inbox on its own filesystem, its segments setgid, the units enabled",
                "systemctl enable --now var-spool-kozane-inbox.mount" in calls
                and any(c.startswith("mkfs.ext4") for c in calls)
                and i.p("/var/spool/kozane/inbox/segments").stat().st_mode & 0o7777 == 0o2770
                and "systemctl enable --now kozane-notify.service kozane-monitor.timer" in calls
                and i.p("/etc/systemd/system/kozane-monitor.service").exists(), "\n".join(calls)))
    i.log.unlink(missing_ok=True)
    rc, text = i.run()
    out.append(("install: a re-run makes no account, mount or file change",
                rc == 0 and [c for c in changing(i.calls()) if not c.startswith("systemctl enable --now kozane-notify")]
                == [], text + "\n".join(i.calls())))
    (i.w.base / "token").write_text(f"{uuid.uuid4()}\n")
    rc, text = i.run()
    out.append(("install deny: a different token is never written over the pinned one",
                rc == 1 and "token exists and differs" in text and tok.read_text() == f"{TOKEN}\n", text))

    i = Install(base, "install-fp")
    rc, text = i.run(fp=ed25519_pub(4)[1])
    out.append(("install deny: a shipping key off the compared fingerprint, nothing written",
                rc == 1 and "not the compared" in text and changing(i.calls()) == []
                and not i.p("/etc/kozane").exists(), text))
    i = Install(base, "install-url")
    rc, text = i.run(url="http://hc.example/ping")
    out.append(("install deny: a plain-http notifier URL off the loopback, nothing written",
                rc == 1 and "must be https" in text and changing(i.calls()) == [], text))
    return out


# A kill during the key lines' rewrite: the rename of the staged file over
# them kills the process, as a power cut would.
KILL_AT_KEYS = ("import os, runpy, signal, sys\nreal = os.rename\n"
                "def rename(a, b, *k, **kw):\n"
                "    if str(b).endswith('/authorized_keys'):\n"
                "        os.kill(os.getpid(), signal.SIGKILL)\n"
                "    return real(a, b, *k, **kw)\n"
                "os.rename = rename\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name='__main__')\n")


def checkout(i: Install, name: str) -> pathlib.Path:
    """A second checkout of the same tree beside the first (a new tag's)."""
    t2 = i.w.base / name
    shutil.copytree(i.w.tree, t2, symlinks=True)
    for p in (t2, *t2.rglob("*")):
        if p.is_dir() and not p.is_symlink():
            p.chmod(0o755)
    return t2


def case_install_repin(base) -> list:
    """M11 plan C7's re-pin rule on the inbox's key lines: run from a new
    verified checkout, the lines are re-pointed and nothing else changes."""
    out = []
    keys = "/etc/kozane/inbox/authorized_keys"

    def line(i: Install, tree: pathlib.Path, gateway: str = "gw1", key: str = None) -> str:
        return (f'restrict,command="/usr/bin/python3 -I {tree}/tools/monitorhost receive {gateway}" '
                f'{" ".join((key or i.key).split()[:2])} kozane-ship@{gateway}\n')

    i = Install(base, "repin")
    i.run()
    t2 = checkout(i, "t2")
    i.log.unlink(missing_ok=True)
    rc, text = i.run(tree=t2)
    out.append(("install re-pin allow: run from a new checkout, the key lines name it, key and options unchanged",
                rc == 0 and i.p(keys).read_text() == line(i, t2), text + i.p(keys).read_text()))
    rc, text = i.run(tree=t2)
    out.append(("install re-pin: a re-run from the new checkout changes nothing",
                rc == 0 and i.p(keys).read_text() == line(i, t2), text))

    def denied(name: str, needle: str, prepare=lambda i: None, tree_name: str = "t2", **kw) -> tuple:
        i = Install(base, name)
        i.run()
        extra = prepare(i) or ()
        before = i.p(keys).read_bytes()
        t2 = checkout(i, tree_name)
        rc, text = i.run(*extra, tree=t2, **kw)
        return rc == 1 and needle in text and i.p(keys).read_bytes() == before, text

    def new_key(i: Install):
        key, fp = ed25519_pub(5)
        (i.w.base / "gw1.pub").write_text(key)
        i.fp = fp

    out.append(("install re-pin deny: a changed key blob refuses, the lines kept",
                *denied("repin-key", "exists and differs", new_key)))

    def option(i: Install):
        i.p(keys).write_text(i.p(keys).read_text().replace("restrict,command=", "restrict,pty,command="))
    out.append(("install re-pin deny: a changed option refuses, the lines kept", *denied("repin-option", "exists and differs", option)))

    def added(i: Install):
        with open(i.p(keys), "a") as f:
            f.write(line(i, i.w.tree, "gw2", ed25519_pub(6)[0]))
    out.append(("install re-pin deny: a line added refuses, the lines kept", *denied("repin-added", "exists and differs", added)))

    def removed(i: Install):
        key, fp = ed25519_pub(6)
        (i.w.base / "gw2.pub").write_text(key)
        i.p(keys).write_text(line(i, i.w.tree))
        return ("--ship-key", "gw2", str(i.w.base / "gw2.pub"), fp)
    out.append(("install re-pin deny: a line removed refuses, the lines kept", *denied("repin-removed", "exists and differs", removed)))
    quoted = "has a character a forced command or ExecStart= would need quoted"
    out.append(("install re-pin deny: a new checkout whose path holds a quote", *denied("repin-quote", quoted, tree_name='t"2')))
    out.append(("install re-pin deny: a new checkout whose path holds a space", *denied("repin-space", quoted, tree_name="t 2")))

    i = Install(base, "repin-writable")
    i.run()
    before = i.p(keys).read_bytes()
    t2 = checkout(i, "t2")
    (t2 / "tools").chmod(0o777)
    rc, text = i.run(tree=t2)
    out.append(("install re-pin deny: a new checkout that is not verified (others can write its tools/)",
                rc == 1 and "refusing to run from a tree a non-root user can write" in text and i.p(keys).read_bytes() == before,
                text))
    out.append(("install re-pin deny: a new checkout that is not root's",
                *denied("repin-owner", f"is owned by uid {UID}", trusted=UID + 1)))
    i = Install(base, "repin-kill")
    i.run()
    before = i.p(keys).read_bytes()
    t2 = checkout(i, "t2")
    rc, text = i.run(tree=t2, wrap=KILL_AT_KEYS)
    killed = rc == -9 and i.p(keys).read_bytes() == before
    rc2, text2 = i.run(tree=t2)
    out.append(("install re-pin: a kill during the rewrite leaves the old lines intact; the next run re-points them",
                killed and rc2 == 0 and i.p(keys).read_text() == line(i, t2), f"{rc} {text}\n{rc2} {text2}"))
    return out


def case_wsl(base) -> list:
    out = []

    def shape(name: str, make) -> tuple:
        i = Install(base, f"wsl-{name}")
        for d in ("proc/sys/fs/binfmt_misc", "mnt/c", "mnt/wsl"):
            i.p(d).mkdir(parents=True)
        i.p("/mnt/c").chmod(0o700)
        i.p("/mnt/wsl").chmod(0o755)
        (i.p("/proc/sys/fs/binfmt_misc") / "status").write_text("enabled\n")
        uid_base = make(i) or 50000
        return i.run("--dry-run", uid_base=uid_base)

    rc, text = shape("good", lambda i: None)
    out.append(("WSL: interop off, /mnt/c 0700 of a foreign uid, /mnt/wsl 0755 (the good shape) is allowed",
                rc == 0 and "WSL check" not in text, text))
    for name, make, needle in (
            ("interop", lambda i: (i.p("/proc/sys/fs/binfmt_misc/WSLInterop").write_text("enabled\n"), None)[1],
             "binfmt_misc/WSLInterop is present"),
            ("c-mode", lambda i: i.p("/mnt/c").chmod(0o755), "/mnt/c has mode 0755"),
            ("c-owner", lambda i: UID, "/mnt/c is owned by uid"),
            # TA11-6: each half of the owner clause alone: a kozane-* uid
            # beside a group of none, then a kozane-* group of a foreign uid.
            ("c-owner-uid", lambda i: (os.chown(i.p("/mnt/c"), -1, OTHER_GID), UID)[1], "/mnt/c is owned by uid"),
            ("c-owner-gid", lambda i: (kozane_group(i), None)[1], "/mnt/c is owned by uid"),
            ("wsl-mode", lambda i: i.p("/mnt/wsl").chmod(0o777), "/mnt/wsl (uid"),
            ("wsl-owner", lambda i: (i.p("/mnt/c").rmdir(), UID)[1], "/mnt/wsl (uid"),
            ("c-link", lambda i: (i.p("/mnt/c").rmdir(), i.p("/mnt/c").symlink_to(i.p("/mnt/wsl")), None)[2],
             "/mnt/c is a link"),
            # The caller's gid made a kozane-* group's: no chown needed.
            ("wsl-group", lambda i: (i.p("/mnt/wsl").chmod(0o775), kozane_group(i), None)[2], "/mnt/wsl (uid")):
        if name == "c-owner-uid" and OTHER_GID is None:
            # Failed by name (TR12-6): the other rows still run.
            out.append((f"WSL deny: {name} refuses before anything is written", False,
                        "the caller has no supplementary group to give /mnt/c"))
            continue
        rc, text = shape(name, make)
        out.append((f"WSL deny: {name} refuses before anything is written",
                    rc == 1 and needle in text and "would make" not in text, text))
    rc, text = shape("wsl-group-foreign", lambda i: i.p("/mnt/wsl").chmod(0o775))
    out.append(("WSL: /mnt/wsl 0775 of a group no kozane-* account has is allowed",
                rc == 0 and "WSL check" not in text, text))
    return out


def kozane_group(i):
    with open(i.p("/etc/group"), "a") as f:
        f.write(f"kozane-extra:x:{GID}:\n")


def case_notify_url(base) -> list:
    """check_url, one control per URL."""
    mh = load(ROOT / "tools/monitorhost", "monitorhost_url")
    out = []

    def refused(url: str) -> str:
        try:
            mh.check_url(url)
        except mh.Refused as e:
            return str(e)
        return ""

    for name, url, needle in (
            ("notify URL deny: user info", "https://user@hc.example/ping", "must be https"),
            ("notify URL deny: a password alone (TA11-6)", "https://:pw@hc.example/ping", "must be https"),
            ("notify URL deny: a fragment", "https://hc.example/ping#x", "must be https"),
            ("notify URL deny: another scheme", "ftp://hc.example/ping", "must be https"),
            ("notify URL deny: a non-printable character", "https://hc.example/ping\x7f", "must be https"),
            ("notify URL deny: a port out of range", "https://hc.example:99999/ping", "the notifier URL: ")):
        why = refused(url)
        out.append((name, needle in why, repr(url) + " " + why))
    for name, url in (("notify URL allow: https to a host", "https://hc.example/ping/kozane"),
                      ("notify URL allow: http to 127.0.0.1", "http://127.0.0.1:8000/ping"),
                      ("notify URL allow: http to localhost", "http://localhost/ping")):
        why = refused(url)
        out.append((name, why == "" and mh.check_url(url) == url, why))
    return out


def case_inbox_image(base) -> list:
    """F10-4: the image is made as .new and renamed into place."""
    out = []
    i = Install(base, "inbox-stale")
    # A leftover that is a link: made again over it, the link would carry
    # the image's bytes elsewhere and itself become the image.
    elsewhere = i.w.base / "elsewhere"
    elsewhere.write_bytes(b"not the inbox's")
    i.p("/var/lib/kozane-inbox.img.new").symlink_to(elsewhere)
    rc, text = i.run()
    calls = i.calls()
    out.append(("inbox image: a leftover .new is removed and the image made again, then renamed into place",
                rc == 0 and i.p("/var/lib/kozane-inbox.img").is_file() and not i.p("/var/lib/kozane-inbox.img").is_symlink()
                and elsewhere.read_bytes() == b"not the inbox's"
                and not os.path.lexists(i.p("/var/lib/kozane-inbox.img.new"))
                and "mkfs.ext4 -q -F $ROOT/var/lib/kozane-inbox.img.new" in calls, text + "\n".join(calls)))
    i = Install(base, "inbox-interrupted")
    i.conf.write_text(json.dumps({**json.loads(i.conf.read_text()), "mkfs": 1}))
    rc1, text1 = i.run()
    interrupted = os.path.lexists(i.p("/var/lib/kozane-inbox.img"))
    i.conf.write_text(json.dumps({**json.loads(i.conf.read_text()), "mkfs": 0}))
    i.log.unlink(missing_ok=True)
    rc2, text2 = i.run()
    calls = i.calls()
    out.append(("inbox image: a making interrupted before mkfs finished leaves no image; the next run makes it whole",
                rc1 == 1 and not interrupted and rc2 == 0 and "mkfs.ext4 -q -F $ROOT/var/lib/kozane-inbox.img.new" in calls
                and i.p("/var/lib/kozane-inbox.img").exists(), text1 + text2 + "\n".join(calls)))
    i = Install(base, "inbox-complete")
    i.p("/var/lib/kozane-inbox.img").write_bytes(b"a complete image")
    rc, text = i.run()
    calls = i.calls()
    out.append(("inbox image: an existing image is never formatted again, its bytes kept",
                rc == 0 and i.p("/var/lib/kozane-inbox.img").read_bytes() == b"a complete image"
                and not any(c.startswith(("fallocate", "chmod", "mkfs.ext4")) for c in calls),
                text + "\n".join(calls)))
    return out


# ---------------------------------------------------------------- install --prefix (the loopback)

PREFIX = GF.PREFIX
PORT = 2222
LOOP_ACCOUNTS = {"kozane-rehearsal-mon": 50000, "kozane-rehearsal-notify": 50001, "kozane-rehearsal-inbox": 50002,
                 "kozane-rehearsal-notify-clients": 50003, "kozane-rehearsal-hop": 50004}
LOOP_UNITS = ["kozane-rehearsal-monitor-failed.service", "kozane-rehearsal-monitor.service",
              "kozane-rehearsal-notify.service", "kozane-rehearsal-sshd.service"]


class Loopback(Install):
    """A host with the launcher already at the prefix (None: absent), and
    a stand-in monitor under the prefix for --tick-monitor."""

    def __init__(self, base: pathlib.Path, name: str, launcher: bytes | None = b"", prefix: str = PREFIX,
                 host: str = "host"):
        super().__init__(base, name, host)
        self.prefix, self.top = prefix, self.root / prefix.lstrip("/")
        self.marker = self.w.base / "launcher-ran"
        GF.place_launcher(self.root, GF.launcher(marker=self.marker) if launcher == b"" else launcher, prefix)
        self.mon = GF.put(self.root, f"{prefix}/opt/fake-monitor", FAKE_MON.encode(), 0o755)

    def install(self, *extra, port: int | None = PORT, **kw) -> tuple:
        return self.run("--prefix", self.prefix, *(["--sshd-port", str(port)] if port else []), *extra, **kw)

    def at(self, fixed: str) -> pathlib.Path:
        return self.top / fixed.lstrip("/")

    def mode(self, fixed: str) -> int:
        return self.at(fixed).stat().st_mode & 0o7777

    def text(self, fixed: str) -> str:
        return self.at(fixed).read_text() if self.at(fixed).is_file() else ""

    def unit(self, name: str) -> str:
        p = self.p(f"/run/systemd/system/{name}")
        return p.read_text() if p.is_file() else ""

    def rendered(self, line: str, *extra, stdin: bytes = b"", timeout: float = 60) -> subprocess.CompletedProcess:
        """A command line as install rendered it (`/usr/bin/python3 -I ...`),
        run as it is but for the interpreter."""
        argv = line.split()
        if argv[:2] != ["/usr/bin/python3", "-I"]:
            return subprocess.CompletedProcess(argv, 127, b"", f"not a rendered command: {line!r}".encode())
        return subprocess.run([sys.executable, "-B", *argv[2:], *map(str, extra)], input=stdin, capture_output=True,
                              timeout=timeout, env={**os.environ, "FAKE_MON": str(self.w.mon_conf)})

    def units(self) -> list:
        d = self.p("/run/systemd/system")
        return sorted(os.listdir(d)) if d.is_dir() else []

    def exec_start(self, name: str) -> str:
        found = re.findall(r"^ExecStart=(.*)$", self.unit(name), re.M)
        return found[0] if len(found) == 1 else ""

    def own_ids(self, mon_uid: int = UID):
        """The seam's substitution: the prefix's accounts are the test's own
        uid, as World's are (install's chowns landed on it)."""
        self.at("/etc/passwd").write_text(f"kozane-mon:x:{mon_uid}:{GID}::/:/bin/false\n"
                                          f"kozane-notify:x:{UID}:{GID}::/:/bin/false\n"
                                          f"kozane-inbox:x:{UID}:{GID}::/:/bin/sh\n")
        self.at("/etc/group").write_text(f"kozane-notify-clients:x:{GID}:kozane-mon\n")


def outside(i: Loopback) -> dict:
    """Everything under the host's root that is not under the prefix."""
    return {k: v for k, v in GF.snapshot(i.root).items() if not (k + "/").startswith(f"{i.top}/")}


def block(config: str, user: str) -> list:
    """The lines of `Match User <user>`'s block, sorted."""
    found = re.findall(rf"^Match User {re.escape(user)}\n((?:    .*\n)*)", config, re.M)
    return sorted(x.strip() for x in found[0].splitlines()) if len(found) == 1 else []


def case_loopback(base) -> list:
    out = []
    i = Loopback(base, "loop")
    mh = load(i.w.tree / "tools/monitorhost", "monitorhost_loopback")
    # A WSL shape production's check refuses, on the same host.
    i.p("/proc/sys/fs/binfmt_misc").mkdir(parents=True)
    i.p("/proc/sys/fs/binfmt_misc/WSLInterop").write_text("enabled\n")
    before = GF.snapshot(i.root)
    rc, text = i.run("--dry-run")
    out.append(("loopback deny: without --prefix the WSL check still refuses its bad shape (production unchanged)",
                rc == 1 and "binfmt_misc/WSLInterop is present" in text and GF.snapshot(i.root) == before, text))
    rc, dry = i.install("--dry-run")
    out.append(("loopback: --dry-run under a prefix writes nothing, runs no changing command, names the rehearsal owners",
                rc == 0 and GF.snapshot(i.root) == before and i.calls() == []
                and f"would make {PREFIX}/var/spool/kozane/inbox/segments (2770, kozane-rehearsal-inbox:"
                    "kozane-rehearsal-mon)" in dry
                and f"would write {PREFIX}/etc/kozane/notify/token (0400, kozane-rehearsal-notify:"
                    "kozane-rehearsal-notify" in dry, dry))
    i.marker.unlink(missing_ok=True)
    rc, text = i.install("--tick-monitor", f"{PREFIX}/opt/fake-monitor")
    calls = i.calls()
    out.append(("loopback: the gate ran the launcher already at the prefix before anything else",
                rc == 0 and i.marker.exists() and i.marker.read_text() == "--build-info\n", text))
    if rc != 0:
        # Nothing was installed: the cases below would run on a prefix that is not there.
        return out + [("loopback: install --prefix, on which every later loopback case stands", False, text)]
    out.append(("loopback: the WSL check is not run under a prefix, and exactly one line says so and names the prefix",
                rc == 0 and text.splitlines().count(mh.WSL_NOT_RUN + PREFIX) == 1 and "WSL check refuses" not in text
                and mh.WSL_NOT_RUN.startswith("monitorhost: the WSL check"), text))
    rest = sorted(k[len(str(i.root)):] for k in set(outside(i)) - set(before))
    out.append(("loopback: nothing is written outside the prefix but the units: no production path, nothing under /etc/ssh",
                rest == ["/run", "/run/systemd", "/run/systemd/system",
                         *(f"/run/systemd/system/{n}" for n in LOOP_UNITS)]
                and {k: v for k, v in outside(i).items() if k in before and k != str(i.p("/etc/passwd"))
                     and k != str(i.p("/etc/group"))}
                == {k: v for k, v in before.items() if k in outside(i) and k != str(i.p("/etc/passwd"))
                    and k != str(i.p("/etc/group"))}, repr(rest)))
    want = [f"groupadd --system --gid {gid} {name}" for name, gid in LOOP_ACCOUNTS.items()]
    user = "useradd --system --uid {0} --gid {0} --no-create-home --home-dir {1} --shell {2} {3}"
    want += [user.format(50000, f"{PREFIX}/var/lib/kozane-mon", "/usr/sbin/nologin",
                         "--groups kozane-rehearsal-notify-clients kozane-rehearsal-mon"),
             user.format(50001, "/nonexistent", "/usr/sbin/nologin", "kozane-rehearsal-notify"),
             user.format(50002, f"{PREFIX}/var/lib/kozane-inbox", "/bin/sh", "kozane-rehearsal-inbox"),
             user.format(50004, "/nonexistent", "/usr/sbin/nologin", "kozane-rehearsal-hop")]
    got = [c for c in calls if c.startswith(("groupadd", "useradd", "usermod"))]
    out.append(("loopback: the accounts are real ones under the rehearsal names, ids --uid-base to +4, the hop nologin, "
                "the rehearsal mon the clients group's one member",
                sorted(got) == sorted(want) and "\nkozane-mon:" not in i.p("/etc/passwd").read_text()
                and sorted(mh.REHEARSAL_GROUPS) == sorted(LOOP_ACCOUNTS)
                and sorted(mh.REHEARSAL_USERS) == sorted(n for n in LOOP_ACCOUNTS if "clients" not in n),
                "\n".join(got)))
    out.append(("loopback: the prefix's own passwd and group map the production names to the rehearsal accounts' ids",
                i.text("/etc/passwd") == f"kozane-mon:x:50000:50000::{PREFIX}/var/lib/kozane-mon:/usr/sbin/nologin\n"
                                         "kozane-notify:x:50001:50001::/nonexistent:/usr/sbin/nologin\n"
                                         f"kozane-inbox:x:50002:50002::{PREFIX}/var/lib/kozane-inbox:/bin/sh\n"
                and i.text("/etc/group") == "kozane-mon:x:50000:\nkozane-notify:x:50001:\nkozane-inbox:x:50002:\n"
                                            "kozane-notify-clients:x:50003:kozane-mon\n"
                and i.mode("/etc/passwd") == 0o644 and i.mode("/etc/group") == 0o644,
                i.text("/etc/passwd") + i.text("/etc/group")))
    modes = {d: i.mode(d) if i.at(d).exists() else None for d in (
        "/var/spool/kozane/inbox/segments", "/var/spool/kozane/inbox/state", "/var/lib/kozane-inbox",
        "/var/lib/kozane-mon", "/etc/kozane/notify", "/etc/kozane/notify/token", "/etc/kozane/notify/notify.conf",
        "/run/kozane-notify", "/etc/kozane/inbox/authorized_keys", "/etc/kozane/hop/authorized_keys")}
    out.append(("loopback: production's directories and files at the same paths under the prefix, with its modes",
                list(modes.values()) == [0o2770, 0o2750, 0o755, 0o700, 0o700, 0o400, 0o400, 0o750, 0o644, 0o644]
                and i.text("/etc/kozane/notify/token") == f"{TOKEN}\n" and not any(TOKEN in c for c in calls),
                repr({k: v and oct(v) for k, v in modes.items()})))
    out.append(("loopback: the notifier's socket directory is made 0750 (no RuntimeDirectory= under a prefix)",
                modes["/run/kozane-notify"] == 0o750 and "RuntimeDirectory" not in i.unit("kozane-rehearsal-notify.service")
                and f"\nReadWritePaths={i.top}/run/kozane-notify\n" in i.unit("kozane-rehearsal-notify.service"),
                i.unit("kozane-rehearsal-notify.service")))
    out.append(("loopback: the inbox has no filesystem of its own (no image, no mount unit), and one line says so",
                not any(c.startswith(("findmnt", "fallocate", "mkfs.ext4", "chmod")) or ".mount" in c for c in calls)
                and not i.at("/var/lib/kozane-inbox.img").exists() and text.count("no quota under a prefix") == 1,
                "\n".join(calls) + text))
    key = " ".join(i.key.split()[:2])
    out.append(("loopback: the inbox key line's forced command is receive under the prefix's seam, the gateway last",
                i.text("/etc/kozane/inbox/authorized_keys")
                == f'restrict,command="/usr/bin/python3 -I {i.w.tree}/tools/monitorhost receive --root {i.top} '
                   f'--trusted-uid {UID} gw1" {key} kozane-ship@gw1\n', i.text("/etc/kozane/inbox/authorized_keys")))
    out.append(("loopback: the hop's key line permits one forward, to the loopback sshd's port, and nothing else",
                i.text("/etc/kozane/hop/authorized_keys")
                == f'restrict,port-forwarding,permitopen="127.0.0.1:{PORT}" {key} kozane-ship@gw1\n',
                i.text("/etc/kozane/hop/authorized_keys")))

    conf = i.text("/etc/ssh/sshd_config")
    head = conf.split("Match User", 1)[0].splitlines()
    out.append(("loopback: the sshd is the loopback's own: its port on 127.0.0.1, its host key, public key only",
                all(x in head for x in (f"Port {PORT}", "ListenAddress 127.0.0.1", "PidFile none", "UsePAM yes",
                                        f"HostKey {i.top}/etc/ssh/ssh_host_ed25519_key", "PasswordAuthentication no",
                                        "KbdInteractiveAuthentication no", "AuthenticationMethods publickey"))
                and sum(x.startswith(("Port ", "ListenAddress ", "HostKey ")) for x in head) == 3, conf))
    out.append(("loopback: the sshd admits the rehearsal inbox and hop and no other account",
                [x for x in head if x.startswith(("AllowUsers", "AllowGroups"))]
                == ["AllowUsers kozane-rehearsal-inbox kozane-rehearsal-hop"]
                and re.findall(r"^Match (.*)$", conf, re.M) == ["User kozane-rehearsal-inbox", "User kozane-rehearsal-hop"],
                conf))
    prod = [x for x in block(mh.SSHD_TEXT, "kozane-inbox") if not x.startswith("AuthorizedKeysFile ")]
    got = block(conf, "kozane-rehearsal-inbox")
    out.append(("loopback: the rehearsal inbox's sshd restrictions are exactly production's (SSHD_TEXT's)",
                len(prod) == 8 and "AllowTcpForwarding no" in prod and "PermitTTY no" in prod
                and got == sorted([*prod, f"AuthorizedKeysFile {i.top}/etc/kozane/inbox/authorized_keys"]), repr(got)))
    got = block(conf, "kozane-rehearsal-hop")
    out.append(("loopback: the hop may forward to the loopback sshd's port and do nothing else",
                got == sorted([f"AuthorizedKeysFile {i.top}/etc/kozane/hop/authorized_keys", "PermitTTY no",
                               "AllowTcpForwarding local", f"PermitOpen 127.0.0.1:{PORT}", "AllowStreamLocalForwarding no",
                               "AllowAgentForwarding no", "X11Forwarding no", "PermitTunnel no", "PermitUserRC no",
                               "ForceCommand /usr/sbin/nologin"]), repr(got)))
    pub = i.text("/etc/ssh/ssh_host_ed25519_key.pub").split()
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(pub[1])).digest()).decode().rstrip("=") \
        if len(pub) >= 2 else "no host key"
    host_key = i.at("/etc/ssh/ssh_host_ed25519_key").read_bytes() if pub else b""
    out.append(("loopback: the host key is made under the prefix and printed with its fingerprint; sshd -t checks the "
                "configuration; ssh.service is never reloaded",
                f"{mh.HOST_KEY_LINE}ssh-ed25519 {pub[1] if pub else ''} {fp}" in text.splitlines()
                and i.mode("/etc/ssh/ssh_host_ed25519_key") == 0o600
                and [c for c in calls if c.startswith("sshd")] == [f"sshd -t -f $ROOT{PREFIX}/etc/ssh/sshd_config"]
                and not any("reload ssh" in c or "ssh.service" in c for c in calls), text + "\n".join(calls)))

    run = f"/usr/bin/python3 -I {i.w.tree}/tools/monitorhost"
    seam = f"--root {i.top} --trusted-uid {UID}"
    tick, failed, notify = (i.unit(f"kozane-rehearsal-{n}.service") for n in ("monitor", "monitor-failed", "notify"))
    out.append(("loopback: the units are the rehearsal's own four in the runtime unit directory: no timer, no mount, "
                "none in /etc/systemd/system",
                i.units() == LOOP_UNITS == sorted(mh.REHEARSAL_UNITS)
                and not i.p("/etc/systemd").exists() and "var-spool-kozane-inbox.mount" not in tick + failed + notify,
                repr(i.units())))
    out.append(("loopback: no unit is enabled or started; systemd is only told to reload",
                [c for c in calls if c.startswith("systemctl")] == ["systemctl daemon-reload"], "\n".join(calls)))
    out.append(("loopback: the tick unit runs as the rehearsal mon under the prefix's seam with --tick-monitor's monitor, "
                "its OnFailure= the rehearsal's, production's hardening and TimeoutStartSec",
                f"\nExecStart={run} tick {seam} --monitor {i.top}/opt/fake-monitor\n" in tick
                and "\nUser=kozane-rehearsal-mon\nGroup=kozane-rehearsal-mon\n" in tick
                and re.findall(r"^OnFailure=(.*)$", tick, re.M) == ["kozane-rehearsal-monitor-failed.service"]
                and re.findall(r"^After=(.*)$", tick, re.M) == ["kozane-rehearsal-notify.service"]
                and "Requires=" not in tick and f"\nTimeoutStartSec={mh.TIMEOUT_START}\n" in tick
                and f"\nReadWritePaths={i.top}/var/lib/kozane-mon {i.top}/var/spool/kozane/inbox/segments\n" in tick
                and mh.UNIT_HARDENING in tick, tick))
    out.append(("loopback: the OnFailure= unit and the notifier run as the rehearsal accounts under the prefix's seam",
                f"\nExecStart={run} tick --unit-failed {seam}\n" in failed and "\nUser=kozane-rehearsal-mon\n" in failed
                and f"\nExecStart={run} notify {seam}\n" in notify
                and "\nUser=kozane-rehearsal-notify\nGroup=kozane-rehearsal-notify-clients\n" in notify
                and mh.UNIT_HARDENING in failed and mh.UNIT_HARDENING in notify, failed + notify))
    out.append(("loopback: the sshd unit runs /usr/sbin/sshd in the foreground on the prefix's configuration",
                f"\nExecStart=/usr/sbin/sshd -D -e -f {i.top}/etc/ssh/sshd_config\n" in i.unit("kozane-rehearsal-sshd.service")
                and "User=" not in i.unit("kozane-rehearsal-sshd.service"), i.unit("kozane-rehearsal-sshd.service")))
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        out.append(("loopback T47: systemd-analyze verify on the rendered units", False, "systemd-analyze is not installed"))
    else:
        # The image has no sshd for the sshd unit's ExecStart= to name.
        r = subprocess.run([analyze, "verify", "--man=no", *(str(i.p(f"/run/systemd/system/{n}")) for n in LOOP_UNITS
                                                             if "sshd" not in n)],
                           capture_output=True, text=True, timeout=120)
        out.append(("loopback T47: systemd-analyze verify passes on the rendered tick, OnFailure= and notify units",
                    r.returncode == 0 and verify_said(r.stdout + r.stderr, LOOP_UNITS) == [], r.stdout + r.stderr))

    i.log.unlink(missing_ok=True)
    rc, again = i.install("--tick-monitor", f"{PREFIX}/opt/fake-monitor")
    out.append(("loopback: a re-run changes no account or file, runs no command, and keeps the host key",
                rc == 0 and i.calls() == [] and i.at("/etc/ssh/ssh_host_ed25519_key").read_bytes() == host_key
                and [x for x in again.splitlines() if x.startswith(mh.HOST_KEY_LINE)]
                == [x for x in text.splitlines() if x.startswith(mh.HOST_KEY_LINE)] != [], again + "\n".join(i.calls())))
    other, other_fp = ed25519_pub(5)
    (i.w.base / "gw1.pub").write_text(other)
    rc, text = i.install(fp=other_fp)
    out.append(("loopback deny: a different shipping key is never written over the pinned key lines",
                rc == 1 and "authorized_keys exists and differs" in text
                and key in i.text("/etc/kozane/inbox/authorized_keys") and key in i.text("/etc/kozane/hop/authorized_keys"),
                text))
    (i.w.base / "gw1.pub").write_text(i.key)

    # The point of the loopback: the commands run unchanged under the
    # prefix's seam, exactly as install rendered them.
    i.own_ids()
    seg = segment()
    forced = re.findall(r'command="([^"]*)"', i.text("/etc/kozane/inbox/authorized_keys"))
    r = i.rendered(forced[0] if len(forced) == 1 else "", stdin=seg)
    stored = sorted(os.listdir(i.at("/var/spool/kozane/inbox/segments")))
    out.append(("loopback: the key line's forced command, run as rendered, stores the segment in the prefix's inbox",
                r.returncode == 0 and r.stdout.decode() == f"stored {hashlib.sha256(seg).hexdigest()}\n"
                and stored == ["00000000000000000001.gw1.seg"]
                and (i.at("/var/spool/kozane/inbox/segments") / stored[0]).read_bytes() == seg
                and not i.p("/var/spool").exists(), (r.stdout + r.stderr).decode() + repr(stored)))
    notified = i.w.base / "loop-notified.jsonl"
    deliveries = lambda: [json.loads(x)["payload"] for x in notified.read_text().splitlines()] \
        if notified.exists() else []  # noqa: E731
    argv = i.exec_start("kozane-rehearsal-notify.service").split()
    p = subprocess.Popen([sys.executable, "-B", *argv[2:], "--deliver-file", str(notified)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    i.w.procs.append(p)
    try:
        line = p.stdout.readline()
        out.append(("loopback: the notify unit's ExecStart, run as rendered, listens on the prefix's socket",
                    "listening" in line and i.at("/run/kozane-notify/notify.sock").is_socket()
                    and not i.p("/run/kozane-notify").exists(), line))
        r = i.rendered(i.exec_start("kozane-rehearsal-monitor.service"))
        d = deliveries()
        out.append(("loopback: the tick unit's ExecStart, run as rendered, hands the inbox entry to --tick-monitor's "
                    "monitor with the prefix's state, and delivers a heartbeat",
                    r.returncode == 0 and d == ["kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n"]
                    and [c[:2] for c in i.w.mon_calls()] == [["receive", "gw1"], ["run", "--record"]]
                    and i.w.mon_calls()[1][2].startswith(str(i.at("/var/lib/kozane-mon/evidence")) + "/")
                    and i.w.mon_calls()[1][3:] == ["--state", str(i.at("/var/lib/kozane-mon/state"))]
                    and i.w.mon_calls()[0][2:] == [str(i.at("/var/spool/kozane/inbox/segments") / stored[0]), "--state",
                                                   str(i.at("/var/lib/kozane-mon/state"))]
                    and os.listdir(i.at("/var/spool/kozane/inbox/segments")) == []
                    and i.at("/var/lib/kozane-mon/tick.json").is_file(),
                    (r.stdout + r.stderr).decode() + repr(d) + repr(i.w.mon_calls())))
        r = i.rendered(i.exec_start("kozane-rehearsal-monitor-failed.service"))
        d = deliveries()[1:]
        out.append(("loopback: the OnFailure= unit's ExecStart, run as rendered, gives one tick-failed alert",
                    r.returncode == 0
                    and d == ["kozane-monitor v1 kind=alert exit=other items=1 dropped=0\ncause tick-failed new -\n"],
                    (r.stdout + r.stderr).decode() + repr(d)))
    finally:
        i.w.stop()
    # The prefix's passwd is what the commands resolve: another uid as its
    # kozane-mon, and the notifier refuses this one.
    i.own_ids(mon_uid=UID + 1)
    p = subprocess.Popen([sys.executable, "-B", *argv[2:], "--deliver-file", str(notified)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    i.w.procs.append(p)
    try:
        p.stdout.readline()
        r = i.rendered(i.exec_start("kozane-rehearsal-monitor.service"))
    finally:
        i.w.stop()
    out.append(("loopback deny: the prefix's passwd naming another uid as kozane-mon, the notifier refuses the tick",
                r.returncode != 0 and f"refused a connection from uid {UID}" in p.log and len(deliveries()) == 2,
                (r.stdout + r.stderr).decode() + p.log + repr(deliveries())))

    i = Loopback(base, "loop-sshd-t")
    i.conf.write_text(json.dumps({**json.loads(i.conf.read_text()), "sshd": 1}))
    rc, text = i.install()
    out.append(("loopback deny: a configuration sshd -t refuses is removed, no unit written, install refused",
                rc == 1 and "sshd -t refuses" in text and not i.at("/etc/ssh/sshd_config").exists()
                and not i.p("/run/systemd").exists() and not any(c.startswith("systemctl") for c in i.calls()), text))
    i = Loopback(base, "loop-account")
    i.p("/etc/passwd").write_text("root:x:0:0::/root:/bin/bash\nkozane-rehearsal-inbox:x:50002:50002::/home/x:/bin/bash\n")
    before = GF.snapshot(i.root)
    rc, text = i.install()
    out.append(("loopback deny: an existing rehearsal account of another shape refuses, nothing written",
                rc == 1 and "user kozane-rehearsal-inbox exists as" in text and GF.snapshot(i.root) == before
                and i.calls() == [], text))
    return out


def case_loopback_gate(base) -> list:
    out = []
    for name, launcher, prefix, needle in (
            ("no launcher at the prefix", None, PREFIX, "is absent"),
            ("the real release build (SEAMS=0) at the prefix", GF.release_launcher(), PREFIX, "not SEAMS=1"),
            ("a prefix that is no rehearsal prefix", b"", "/srv/other", "must start with kozane-rehearsal")):
        i = Loopback(base, f"gate-{name.split()[1]}", launcher, prefix)
        before = GF.snapshot(i.root)
        rc, text = i.install()
        out.append((f"loopback gate deny: {name} is refused, nothing written, no command run",
                    rc == 1 and needle in text and GF.snapshot(i.root) == before and i.calls() == []
                    and (launcher != b"" or not i.marker.exists()), text + "\n".join(i.calls())))
    i = Loopback(base, "gate-good")
    rc, text = i.install("--dry-run")
    out.append(("loopback gate: the seams launcher at a rehearsal prefix (paired) is allowed", rc == 0, text))
    return out


def case_loopback_flags(base) -> list:
    out = []
    i = Loopback(base, "flags")
    before = GF.snapshot(i.root)
    untouched = lambda: GF.snapshot(i.root) == before and i.calls() == []  # noqa: E731
    for flag, value in (("--sshd-port", str(PORT)), ("--tick-monitor", f"{PREFIX}/opt/fake-monitor")):
        rc, text = i.run(flag, value)
        out.append((f"loopback flags deny: {flag} without --prefix is refused, nothing written",
                    rc == 1 and "need --prefix" in text and untouched(), text))
    rc, text = i.install(port=None)
    out.append(("loopback flags deny: --prefix without --sshd-port is refused, nothing written",
                rc == 1 and "--prefix needs --sshd-port" in text and untouched(), text))
    for port in (22, 65536):
        rc, text = i.install(port=port)
        out.append((f"loopback flags deny: --sshd-port {port} (outside 1024-65535) is refused, nothing written",
                    rc == 1 and f"not {port}" in text and untouched(), text))
    for label, path in (("outside the prefix", "/srv/other/fake-monitor"),
                        ("leaving the prefix by ..", f"{PREFIX}/../other/fake-monitor"),
                        ("the prefix itself", PREFIX), ("relative", "opt/fake-monitor"),
                        ("with a space", f"{PREFIX}/opt/fake monitor")):
        rc, text = i.install("--tick-monitor", path)
        out.append((f"loopback flags deny: --tick-monitor {label} is refused, nothing written",
                    rc == 1 and "is not a plain absolute path under" in text and untouched(), text))
    rc, text = i.install("--dry-run", "--tick-monitor", f"{PREFIX}/opt/fake-monitor")
    out.append(("loopback flags: --tick-monitor under the prefix, with --sshd-port (paired), is allowed", rc == 0, text))
    return out


# ---------------------------------------------------------------- review 1


def case_tick_state_durable(base) -> list:
    """F17: tick.json's bytes, its rename, then its directory, each on
    disk in that order."""
    w = World(base, "durable")
    mh = load(ROOT / "tools/monitorhost", "monitorhost_durable")
    a = type("A", (), {"seam": mh.H.Seam(str(w.root), UID)})()
    calls, fsync, replace = [], os.fsync, os.replace

    def traced_fsync(fd):
        calls.append(("fsync", os.path.basename(os.readlink(f"/proc/self/fd/{fd}"))))
        fsync(fd)

    def traced_replace(src, dst):
        calls.append(("replace", os.path.basename(dst)))
        replace(src, dst)

    os.fsync, os.replace = traced_fsync, traced_replace
    try:
        mh.save_tick_state(a, {"notified": [], "refused": 0})
    finally:
        os.fsync, os.replace = fsync, replace
    return [("tick.json is written, renamed, and its directory synced",
             calls == [("fsync", ".tick.json.new"), ("replace", "tick.json"), ("fsync", "kozane-mon")], repr(calls))]


def case_tick_custodian(base) -> list:
    """F3: an entry the custodian's drop-segment took during the tick is
    skipped, and the gateway's next entry goes on."""
    out = []
    w = World(base, "vanished")
    segs = w.p("/var/spool/kozane/inbox/segments")
    for n in (1, 2, 3):
        w.put_entry(f"{n:020d}.gw1.seg")
    w.monitor(unlink=str(segs / f"{2:020d}.gw1.seg"))
    w.file_notify()
    try:
        rc, text = w.tick()
        d = w.deliveries()
    finally:
        w.stop()
    received = [os.path.basename(c[2]) for c in w.mon_calls() if c[0] == "receive"]
    out.append(("tick: an entry that left the inbox during the tick is skipped, the next one received, no alert",
                rc == 0 and received == [f"{1:020d}.gw1.seg", f"{3:020d}.gw1.seg"] and w.entries() == []
                and "has left the inbox; skipped" in text and d and "kind=heartbeat" in d[0], text + repr(d)))

    # Review 3 (S302's sweep): the entry being received leaves the inbox
    # before the tick removes it.
    w = World(base, "vanished-received")
    segs = w.p("/var/spool/kozane/inbox/segments")
    for n in (1, 2):
        w.put_entry(f"{n:020d}.gw1.seg")
    w.monitor(unlink=str(segs / f"{1:020d}.gw1.seg"))
    w.file_notify()
    try:
        rc, text = w.tick()
        d = w.deliveries()
    finally:
        w.stop()
    received = [os.path.basename(c[2]) for c in w.mon_calls() if c[0] == "receive"]
    out.append(("tick: an entry that left the inbox while it was received is done with, the next one received",
                rc == 0 and received == [f"{1:020d}.gw1.seg", f"{2:020d}.gw1.seg"] and w.entries() == []
                and d and "kind=heartbeat" in d[0], text + repr(d)))
    return out


def case_evidence(base) -> list:
    """F10 (VE45): each tick's evidence directory, its bounds, and what it
    never holds."""
    out = []
    w = World(base, "evidence")
    state = w.p("/var/lib/kozane-mon/state")
    state.mkdir()
    (state / "state.json").write_text('{"SYNTHETIC": "state"}\n')
    w.put_entry(f"{1:020d}.gw1.seg")
    w.monitor(out=f"FINDING {FID} unaccounted: gateway gw1: SYNTHETIC\n", exit=1)
    stub = Stub()
    w.http_conf(stub.url)
    w.notify()
    try:
        rc, text = w.tick()
    finally:
        w.stop()
        stub.close()
    ev = w.evidence()
    files = {p.name: p.read_bytes() for p in ev[0].iterdir() if p.is_file()} if ev else {}
    run = [c for c in w.mon_calls() if c[0] == "run"]
    out.append(("evidence: a tick keeps the state before and after, each receive, the run's output and exit, and "
                "the notification",
                rc == 0 and len(ev) == 1 and re.fullmatch(r"[0-9]{20}", ev[0].name)
                and files.get("state-before.json") == files.get("state-after.json") == b'{"SYNTHETIC": "state"}\n'
                and files.get("receive") == f"{1:020d}.gw1.seg exit=0\nSYNTHETIC receive of {1:020d}.gw1.seg\n".encode()
                and files.get("run.stdout") == f"FINDING {FID} unaccounted: gateway gw1: SYNTHETIC\n".encode()
                and files.get("run.exit") == b"1\n"
                and files.get("notification") == (f"kozane-tick v1 exit=1 dropped=0\nfinding {FID} new gw1\n"
                                                  "answer: delivered\n").encode()
                and ev[0].stat().st_mode & 0o777 == 0o700, text + repr(files)))
    out.append(("evidence: the run is told to record itself under the tick's directory",
                len(run) == 1 and run[0][1:3] == ["--record", str(ev[0] / "run")] if ev else False, repr(run)))
    held = b"".join(p.read_bytes() for d in ev for p in d.rglob("*") if p.is_file())
    out.append(("evidence deny: neither the notifier's token nor its URL is in it (the stub received both)",
                bool(held) and TOKEN.encode() not in held and b"/hb/kozane" not in held
                and stub.requests and stub.requests[0][0] == f"/hb/kozane/{TOKEN}/fail", repr(stub.requests)[:300]))

    def aged(name: str, n: int, size: int = 0) -> World:
        w = World(base, name)
        top = w.p("/var/lib/kozane-mon/evidence")
        top.mkdir()
        for i in range(n):
            (top / f"{i + 1:020d}").mkdir()
            (top / f"{i + 1:020d}" / "run.stdout").write_bytes(b"x" * size)
        (top / "notes").write_text("not a tick's\n")
        return w

    def ticked(w: World, *extra) -> tuple:
        w.file_notify()
        try:
            rc, text = w.tick(*extra)
        finally:
            w.stop()
        return rc, text, [p.name for p in w.evidence()]

    rc, text, names = ticked(aged("evidence-keep", 72))
    out.append(("evidence: with 72 ticks kept, the oldest goes and this tick's is added",
                rc == 0 and len(names) == 73 and f"{1:020d}" not in names and f"{2:020d}" in names and "notes" in names
                and int(names[-2]) > 72, text + repr(names[:3])))
    rc, text, names = ticked(aged("evidence-under", 71))
    out.append(("evidence: with 71 kept (paired), none goes",
                rc == 0 and len(names) == 73 and f"{1:020d}" in names, text + repr(names[:3])))
    rc, text, names = ticked(aged("evidence-bytes", 3, 256 << 10), "--evidence-max", 600 << 10)
    out.append(("evidence: past the byte bound the oldest go until what is left fits, before this tick's is added",
                rc == 0 and [n for n in names if n != "notes"][:-1] == [f"{2:020d}", f"{3:020d}"], text + repr(names)))
    rc, text, names = ticked(aged("evidence-fits", 3, 256 << 10), "--evidence-max", 1 << 20)
    out.append(("evidence: within the byte bound (paired), none goes",
                rc == 0 and [n for n in names if n != "notes"][:-1] == [f"{n:020d}" for n in (1, 2, 3)],
                text + repr(names)))

    w = World(base, "evidence-broken")
    w.p("/var/lib/kozane-mon/evidence").write_text("in the way\n")
    w.file_notify()
    try:
        rc, text = w.tick()
        d = w.deliveries()
    finally:
        w.stop()
    out.append(("evidence deny: evidence that cannot be kept is the tick's alert, and the tick still runs the monitor",
                rc == 0 and len(d) == 1 and "exit=2" in d[0] and "\ncause other new -\n" in d[0]
                and [c[0] for c in w.mon_calls()] == ["run"] and "--record" not in w.mon_calls()[0], text + repr(d)))
    return out


def case_ship_key_file(base) -> list:
    """S10: the shipping key file is read as a bounded copy, no link
    followed."""
    out = []
    i = Install(base, "ship-key-link")
    real = i.w.base / "real.pub"
    real.write_text(i.key)
    (i.w.base / "gw1.pub").unlink()
    (i.w.base / "gw1.pub").symlink_to(real)
    rc, text = i.run()
    out.append(("install deny: a shipping key file that is a link is not followed, nothing written",
                rc == 1 and "--ship-key gw1" in text and changing(i.calls()) == [] and not i.p("/etc/kozane").exists(),
                text))
    i = Install(base, "ship-key-large")
    (i.w.base / "gw1.pub").write_text(i.key.rstrip("\n") + " " * 4096 + "\n")
    rc, text = i.run()
    out.append(("install deny: a shipping key file over 4096 bytes, nothing written",
                rc == 1 and "larger than 4096 bytes" in text and changing(i.calls()) == [], text))
    i = Install(base, "ship-key-bound")
    (i.w.base / "gw1.pub").write_text(i.key.rstrip("\n") + " " * (4096 - len(i.key)) + "\n")
    rc, text = i.run("--dry-run")
    out.append(("install: a shipping key file of exactly 4096 bytes (paired) is read",
                (i.w.base / "gw1.pub").stat().st_size == 4096 and rc == 0, text))
    i = Install(base, "ship-key-many")
    extra = []
    for n in range(INBOX_GATEWAYS):
        key, fp = ed25519_pub(100 + n)
        (i.w.base / f"more{n}.pub").write_text(key)
        extra += ["--ship-key", f"more{n}", str(i.w.base / f"more{n}.pub"), fp]
    rc, text = i.run(*extra)
    out.append(("install deny: more gateways than the inbox's bytes give a whole segment each, nothing written",
                rc == 1 and f"{INBOX_GATEWAYS + 1} gateways" in text and changing(i.calls()) == [], text))
    rc, text = i.run(*extra[:-4], "--dry-run")
    out.append(("install: as many gateways as the inbox's bytes give a whole segment each (paired)", rc == 0, text))
    return out


# ---------------------------------------------------------------- review 1: each guard's own deny


def case_guards(base) -> list:
    """T2: each refusal's own text and no side effect, beside the suite's
    allow cases."""
    out = []
    refused = lambda w: w.p("/var/spool/kozane/inbox/state/refused")  # noqa: E731

    w = World(base, "guard-receive")
    for label, data, gateway, needle in (
            ("no segment header line", b"not a segment\n", "gw1", "does not begin with a kozane-segment v1 header line"),
            ("a header whose length= is one more than the bytes held",
             segment().replace(b"length=18", b"length=19"), "gw1", "its header says length=19 and it holds 18 bytes"),
            ("a gateway argument that is no gateway name", segment(), "GW 1", "is not a gateway name")):
        rc, so, se = w.receive(data, gateway)
        out.append((f"receive deny: {label} is refused, nothing stored", rc == 1 and needle in se and so == ""
                    and w.entries() == [], se))
    out.append(("receive: the two refused segments were counted (the bad gateway name reaches no inbox)",
                refused(w).read_text() == "2\n", refused(w).read_text() if refused(w).exists() else "no count"))

    def ticked(w: World, *extra) -> tuple:
        w.file_notify()
        try:
            rc, text = w.tick(*extra)
            return rc, text, w.deliveries()
        finally:
            w.stop()

    w = World(base, "guard-large")
    big = w.put_entry(f"{1:020d}.gw1.seg")
    os.truncate(big, CAPTURE_MAX + 1)
    rc, text, d = ticked(w)
    out.append(("tick deny: an entry of CAPTURE_MAX + 1 bytes is never handed to sigsum-monitor, and kept",
                rc == 0 and "is more than CAPTURE_MAX bytes; the entry stays" in text and w.mon_calls()[0][0] == "run"
                and w.entries() == [f"{1:020d}.gw1.seg"] and len(d) == 1 and "\ncause receive-failed new gw1\n" in d[0],
                text + repr(d)))
    w = World(base, "guard-size")
    os.truncate(w.put_entry(f"{1:020d}.gw1.seg"), CAPTURE_MAX)
    rc, text, d = ticked(w)
    out.append(("tick: an entry of exactly CAPTURE_MAX bytes (paired) is handed over and removed",
                rc == 0 and [c[0] for c in w.mon_calls()] == ["receive", "run"] and w.entries() == [], text + repr(d)))

    w = World(base, "guard-name")
    w.put_entry("junk")
    rc, text, d = ticked(w)
    out.append(("tick deny: a file in the inbox that is no entry is an alert, never handed over, and kept",
                rc == 0 and "segments/junk is not an inbox entry" in text and [c[0] for c in w.mon_calls()] == ["run"]
                and w.entries() == ["junk"] and len(d) == 1 and "\ncause receive-failed new -\n" in d[0], text + repr(d)))

    w = World(base, "guard-blocked")
    w.keys("gw1", "gw2")
    for n, gw in ((1, "gw1"), (2, "gw1"), (3, "gw2")):
        w.put_entry(f"{n:020d}.{gw}.seg", segment(gw))
    w.monitor(fail_entry=f"{1:020d}.gw1.seg")
    rc, text, d = ticked(w)
    handed = [os.path.basename(c[2]) for c in w.mon_calls() if c[0] == "receive"]
    out.append(("tick deny: a gateway's later entry waits behind its failed one, is not handed over, and stays",
                rc == 0 and f"{2:020d}.gw1.seg" not in handed and w.entries()[:2] == [f"{1:020d}.gw1.seg", f"{2:020d}.gw1.seg"]
                and len(d) == 1 and d[0].count("cause receive-failed") == 1, text + repr(handed) + repr(w.entries())))
    out.append(("tick: another gateway's entry in the same tick (paired) is received and removed",
                handed == [f"{1:020d}.gw1.seg", f"{3:020d}.gw2.seg"] and len(w.entries()) == 2, repr(handed)))

    w = World(base, "guard-exit2")
    w.monitor(out="", exit=2)
    rc, text, d = ticked(w)
    out.append(("tick deny: exit 2 with no CAUSE line is not a heartbeat: one alert, cause other",
                rc == 0 and d == ["kozane-monitor v1 kind=alert exit=2 items=1 dropped=0\ncause other new -\n"],
                text + repr(d)))

    w = World(base, "guard-tickstate")
    w.p("/var/lib/kozane-mon/tick.json").write_text('{"notified": []}')
    rc, text, d = ticked(w)
    out.append(("tick deny: a tick.json of another shape is an alert (other), the monitor not run, the state made anew once delivered",
                rc == 0 and len(d) == 1 and "exit=other" in d[0] and "\ncause other new -\n" in d[0]
                and "is not the tick's state" in text and w.mon_calls() == []
                and w.p("/var/lib/kozane-mon/tick.json").read_text() != '{"notified": []}', text + repr(d)))

    # "An undelivered alert stays new": the tick's state is saved only
    # after `delivered`.
    w = World(base, "guard-undelivered")
    stub = Stub(503)
    try:
        w.http_conf(stub.url)
        w.notify()
        w.monitor(out=f"FINDING {FID} unaccounted: gateway gw1: SYNTHETIC\n", exit=1)
        rc1, text1 = w.tick()
        stub.status = 200
        rc2, text2 = w.tick()
        rc3, text3 = w.tick()
    finally:
        w.stop()
        stub.close()
    bodies = [r[2] for r in stub.requests]
    out.append(("real path deny: an alert the service refused (503) is not marked notified: the next tick says new",
                rc1 != 0 and rc2 == 0 and len(bodies) >= 2 and f"finding {FID} new gw1" in bodies[0]
                and f"finding {FID} new gw1" in bodies[1], text1 + text2 + repr(bodies)))
    out.append(("real path: once delivered (paired), the tick after says standing",
                rc3 == 0 and len(bodies) == 3 and f"finding {FID} standing gw1" in bodies[2], text3 + repr(bodies)))

    w = World(base, "guard-truncated")
    w.file_notify()
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(30)
        s.connect(str(w.p("/run/kozane-notify/notify.sock")))
        s.send(b"kozane-tick v1 exit=0 dropped=0\n" + b"x" * (16 << 10))
        reply = s.recv(64)
        s.close()
        d = w.deliveries()
    finally:
        w.stop()
    out.append(("notify deny: a request cut at REQUEST_MAX is an alert (exit other, cause other), never a heartbeat",
                reply == b"delivered\n"
                and d == ["kozane-monitor v1 kind=alert exit=other items=1 dropped=0\ncause other new -\n"], repr(d)))

    w = World(base, "guard-token-size")
    stub = Stub()
    try:
        w.http_conf(stub.url)
        w.p("/etc/kozane/notify/token").chmod(0o600)
        w.p("/etc/kozane/notify/token").write_text("t" * 1026 + "\n")
        w.p("/etc/kozane/notify/token").chmod(0o400)
        w.notify()
        rc, text = w.tick()
    finally:
        w.stop()
        stub.close()
    out.append(("notify deny: a token file over its bound is not read past it, nothing is sent, the tick exits non-zero",
                rc != 0 and "token is larger than 1025 bytes" in text and stub.requests == [], text))

    def notify_refused(name: str, prepare) -> tuple:
        w = World(base, name)
        prepare(w)
        try:
            r = subprocess.run([sys.executable, "-B", str(w.tree / "tools/monitorhost"), "notify", "--deliver-file",
                                str(w.notified), *w.seam()], capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            # A notifier that was not refused listens for ever; the run has killed it.
            return w, None, "still listening after 10 s"
        return w, r.returncode, r.stdout + r.stderr

    w, rc, text = notify_refused("guard-sockdir", lambda w: w.p("/run/kozane-notify").chmod(0o755))
    out.append(("notify deny: a socket directory that is not 0750 is refused, no socket made",
                rc == 1 and "/run/kozane-notify must be a 0750 directory" in text
                and os.listdir(w.p("/run/kozane-notify")) == [], text))
    w, rc, text = notify_refused("guard-sockfile", lambda w: w.p("/run/kozane-notify/notify.sock").write_text("a file\n"))
    out.append(("notify deny: a file that is no socket at the socket's path is refused and left as it is",
                rc == 1 and "notify.sock exists and is not a socket" in text
                and w.p("/run/kozane-notify/notify.sock").read_text() == "a file\n", text))

    for flag, value, cmd in (("--monitor", "/bin/true", "tick"), ("--monitor-arg", "x", "tick"),
                             ("--notify-timeout", "1", "tick"), ("--evidence-max", "1", "tick"),
                             ("--deliver-file", str(base / "unseamed"), "notify"), ("--adapter-timeout", "1", "notify")):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/monitorhost"), cmd, flag, value],
                           capture_output=True, text=True, timeout=60)
        out.append((f"seam deny: {cmd} {flag} without --root and --trusted-uid is refused before anything runs",
                    r.returncode == 1 and r.stdout == "" and r.stderr == f"monitorhost: {flag} are test seams; they need "
                    "--root and --trusted-uid\n" and not (base / "unseamed").exists(), r.stdout + r.stderr))
    return out


def case_install_guards(base) -> list:
    """T2: install's refusals, each with nothing written and no changing
    command run."""
    out = []

    def refused(name: str, needle: str, prepare=lambda i: None, **kw) -> tuple:
        i = Install(base, name)
        extra = prepare(i) or ()
        rc, text = i.run(*extra, **kw)
        return (rc == 1 and needle in text and changing(i.calls()) == [] and not i.p("/etc/kozane").exists()
                and not i.p("/etc/systemd").exists(), text)

    def group_line(line: str):
        def prepare(i):
            with open(i.p("/etc/group"), "a") as f:
                f.write(line)
        return prepare

    out.append(("install deny: another member in kozane-notify-clients",
                *refused("guard-clients", "only kozane-mon may connect to the notifier",
                         group_line("kozane-notify-clients:x:50003:kozane-mon,mallory\n"))))
    out.append(("install deny: kozane-inbox a member of another group",
                *refused("guard-inbox-group", "kozane-inbox is a member of group adm; it has no group but its own",
                         group_line("adm:x:4:kozane-inbox\n"))))

    def rsa(i):
        (i.w.base / "gw1.pub").write_text("ssh-rsa " + i.key.split()[1] + " root@synthetic\n")

    def short(i):
        blob = base64.b64decode(i.key.split()[1])[:-1]
        (i.w.base / "gw1.pub").write_text(f"ssh-ed25519 {base64.b64encode(blob).decode()} root@synthetic\n")

    out.append(("install deny: a shipping key of another type", *refused("guard-key-type", "is not one ssh-ed25519 public key", rsa)))
    out.append(("install deny: a shipping key one byte short", *refused("guard-key-short", "is not one ssh-ed25519 public key", short)))

    def token(text: str):
        return lambda i: (i.w.base / "token").write_text(text) and None

    uuid_only = "is not one line holding a Healthchecks.io check's UUID"
    out.append(("install deny: a token with a space", *refused("guard-token-space", uuid_only, token("two words\n"))))
    out.append(("install deny: a token that is a whole ping URL", *refused("guard-token-url", uuid_only, token(f"https://hc-ping.com/{TOKEN}\n"))))
    out.append(("install deny: a check's UUID in capitals", *refused("guard-token-upper", uuid_only, token(TOKEN.upper() + "\n"))))
    out.append(("install deny: a check's UUID and a second line", *refused("guard-token-lines", uuid_only, token(f"{TOKEN}\n{TOKEN}\n"))))
    i = Install(base, "guard-token-bound")
    (i.w.base / "token").write_text(f"{TOKEN}\n")
    rc, text = i.run("--dry-run")
    out.append(("install: a check's UUID on one line (paired) is taken", rc == 0, text))

    out.append(("install deny: one key shipping for two gateways",
                *refused("guard-twice", "a gateway or a key is named twice",
                         lambda i: ("--ship-key", "gw2", str(i.w.base / "gw1.pub"), i.fp))))
    for n in (999, 60001):
        out.append((f"install deny: --uid-base {n}", *refused(f"guard-uid-{n}", f"--uid-base {n} is outside 1000-60000", uid_base=n)))
    for n in (1000, 60000):
        i = Install(base, f"guard-uid-{n}")
        rc, text = i.run("--dry-run", uid_base=n)
        out.append((f"install: --uid-base {n} (paired) is taken", rc == 0, text))

    # F6-3: the firmware builds, run in the container, leave links to its
    # /work under build/; the monitor runs nothing from there.
    def work_link(rel: str):
        def prepare(i):
            link = i.w.tree / rel
            link.parent.mkdir(parents=True, exist_ok=True)
            for d in (i.w.tree / "build", *(p for p in link.parents if i.w.tree / "build" in p.parents)):
                d.chmod(0o755)
            link.symlink_to("/work/" + rel)
        return prepare
    i = Install(base, "tree-work-link")
    work_link("build/firmware-shipped/src/tools/fiptool/fiptool")(i)
    rc, text = i.run("--dry-run")
    out.append(("install allow: a tree whose build/ holds a container's /work link outside the checked tops (F6-3)",
                rc == 0, text))
    out.append(("install deny: a container's /work link in a build tree the monitor runs (F6-3)",
                *refused("tree-work-link-top", "release/target/x is a link to /work, outside",
                         work_link("build/release/target/x"))))

    # F7-1: the directories between the tree and a checked top are checked
    # too; whoever can write build/ can swap build/release/target under it.
    def top_parent(mode: int, rel: str = "build"):
        def prepare(i):
            top = i.w.tree / "build/release/target"
            top.mkdir(parents=True)
            for d in (top, *(p for p in top.parents if i.w.tree in p.parents)):
                d.chmod(0o755)
            (i.w.tree / rel).chmod(mode)
        return prepare
    i = Install(base, "tree-top-parent")
    top_parent(0o755)(i)
    rc, text = i.run("--dry-run")
    out.append(("install allow: a checked top under directories only root can write (F7-1)", rc == 0, text))
    for rel in ("build", "build/release"):
        out.append((f"install deny: a tree whose {rel}/ others can write (F7-1)",
                    *refused(f"tree-top-parent-{rel.replace('/', '-')}", f"/{rel} has mode 0777",
                             top_parent(0o777, rel))))

    def slow_spool(i):
        # sigsum-monitor's own deadline, as install reads it from the tree it runs.
        p = i.w.tree / "tools/sigsum-monitor"
        text = p.read_text()
        assert text.count("\nSPOOL_DEADLINE = 1800\n") == 1
        p.write_text(text.replace("\nSPOOL_DEADLINE = 1800\n", "\nSPOOL_DEADLINE = 2520\n"))

    out.append(("install deny (T86): deadlines that sum to TimeoutStartSec refuse the install",
                *refused("guard-budget", "the tick's budget (D5): ACCOUNT_DEADLINE 900 + SPOOL_DEADLINE 2520 + "
                         "NOTIFY_TIMEOUT 120 = 3540 s is not below TimeoutStartSec=3540", slow_spool)))
    def fast_ship(i):
        # The shipper's timer, as install reads it from the tree it runs.
        p = i.w.tree / "tools/host-setup"
        text = p.read_text()
        assert text.count("\nOnUnitActiveSec={H.SHIP_PERIOD_S}s\n") == 1
        p.write_text(text.replace("\nOnUnitActiveSec={H.SHIP_PERIOD_S}s\n", "\nOnUnitActiveSec=20s\n"))

    out.append(("install deny (F201): a shipper that outruns the inbox's entries refuses the install",
                *refused("guard-inbox", "the inbox's entries: the inbox takes 120 entries of a gateway; its shipper "
                         "sends one every 20 s and the ticks are 3600 s apart", fast_ship)))
    i = Loopback(base, "guard-inbox-loop")
    fast_ship(i)
    before = GF.snapshot(i.root)
    rc, text = i.install()
    out.append(("install --prefix deny (F201): the same shipper refuses the loopback's install, nothing written",
                rc == 1 and "the inbox's entries:" in text and i.calls() == []
                and {k: v for k, v in GF.snapshot(i.root).items() if "launcher-ran" not in k}
                == {k: v for k, v in before.items() if "launcher-ran" not in k}, text))
    # Review 2 T202: the refusals no case failed for.
    def no_deadline(i):
        p = i.w.tree / "tools/sigsum-monitor"
        text = p.read_text()
        assert text.count("\nSPOOL_DEADLINE = 1800\n") == 1
        p.write_text(text.replace("\nSPOOL_DEADLINE = 1800\n", "\nSPOOL_DEADLINE_S = 1800\n"))

    out.append(("install deny: a sigsum-monitor whose constants this tool cannot read",
                *refused("guard-consts", "does not define SPOOL_DEADLINE as this tool reads it", no_deadline)))
    out.append(("install deny: a group that exists with another gid",
                *refused("guard-gid", "group kozane-mon exists with gid 4242, not 50000",
                         group_line("kozane-mon:x:4242:\n"))))
    out.append(("install deny: a --ship-key gateway that is no gateway name",
                *refused("guard-ship-name", "--ship-key 'Gw2' is not a gateway name",
                         lambda i: ("--ship-key", "Gw2", str(i.w.base / "gw1.pub"), i.fp))))
    out.append(("install deny: a checkout whose path a forced command would need quoted",
                *refused("guard tree", "has a character a forced command or ExecStart= would need quoted")))
    i = Install(base, "guard-mkdir-link")
    elsewhere = i.w.base / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    i.p("/var/lib/kozane-mon").symlink_to(elsewhere)
    rc, text = i.run()
    out.append(("install deny: a directory to make that is a link is refused, its target left alone",
                rc == 1 and "/var/lib/kozane-mon is not a directory" in text and os.listdir(elsewhere) == []
                and stat.S_IMODE(elsewhere.stat().st_mode) == 0o755 and not i.p("/etc/kozane/notify").exists(), text))
    i = Install(base, "guard-mkdir-file")
    i.p("/var/lib/kozane-inbox").write_text("a file\n")
    rc, text = i.run()
    out.append(("install deny: a directory to make that is a file is refused, the file left alone",
                rc == 1 and "/var/lib/kozane-inbox is not a directory" in text
                and i.p("/var/lib/kozane-inbox").read_text() == "a file\n", text))
    i = Install(base, "guard-mount")
    i.conf.write_text(json.dumps({**json.loads(i.conf.read_text()), "mount_fails": True}))
    rc, text = i.run()
    out.append(("install deny: the inbox not mounted after its unit started: nothing is made inside it",
                rc == 1 and "/var/spool/kozane/inbox is not mounted after var-spool-kozane-inbox.mount started" in text
                and not i.p("/var/spool/kozane/inbox/segments").exists() and not i.p("/etc/kozane").exists(), text))
    i = Loopback(base, "guard-uid-loop")
    rc, text = i.install(uid_base=999)
    out.append(("install --prefix deny: --uid-base 999",
                rc == 1 and "--uid-base 999 is outside 1000-60000" in text and i.calls() == [], text))
    i = Loopback(base, "guard-hostkey-loop")
    for name, data in (("ssh_host_ed25519_key", "not a key\n"), ("ssh_host_ed25519_key.pub", "ssh-rsa AAAA x\n")):
        GF.put(i.root, f"{i.prefix}/etc/ssh/{name}", data.encode(), 0o600)
    rc, text = i.install()
    out.append(("install --prefix deny: a host key that is not one ssh-ed25519 key is refused and left as it is",
                rc == 1 and "are not one ssh-ed25519 host key; remove both to make a new one" in text
                and i.text("/etc/ssh/ssh_host_ed25519_key.pub") == "ssh-rsa AAAA x\n"
                and not any(c.startswith("ssh-keygen") for c in i.calls()), text))
    i = Loopback(base, "guard-prefix-quote", prefix=PREFIX + ",x")
    rc, text = i.install()
    out.append(("install --prefix deny: a prefix with a character outside hostspec's set, refused at the gate",
                rc == 1 and f"{PREFIX + ',x'!r} has a character outside [A-Za-z0-9._/-]" in text
                and i.calls() == [], text))
    # The prefix passes the gate; the root it lies under is this tool's own
    # check, since forced commands and ExecStart= name the two together.
    i = Loopback(base, "guard-root-quote", host="host,x")
    rc, text = i.install()
    out.append(("install --prefix deny: a prefix a forced command would need quoted",
                rc == 1 and "has a character a forced command or ExecStart= would need quoted" in text
                and i.calls() == [], text))
    w = World(base, "guard-count")
    w.p("/var/spool/kozane/inbox/state/refused").write_text("many\n")
    rc, so, se = w.receive(segment("gw2"))
    w.p("/var/spool/kozane/inbox/state/counter").write_text("-1\n")
    rc2, so2, se2 = w.receive(segment())
    out.append(("receive deny: a refusal count, and a counter, that is no count: refused, nothing stored or rewritten",
                rc == 1 and "the inbox's refused is not a count" in se and rc2 == 1
                and "the inbox's counter is not a count" in se2 and w.entries() == []
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "many\n", se + se2))

    i = Loopback(base, "guard-budget-loop")
    slow_spool(i)
    before = GF.snapshot(i.root)
    rc, text = i.install()
    out.append(("install --prefix deny (T86): the same deadlines refuse the loopback's install, nothing written",
                rc == 1 and "the tick's budget (D5)" in text and i.calls() == []
                and {k: v for k, v in GF.snapshot(i.root).items() if "launcher-ran" not in k}
                == {k: v for k, v in before.items() if "launcher-ran" not in k}, text))
    return out


# ---------------------------------------------------------------- the monitor link (ops automation plan C8, C9)

sys.path.insert(0, str(ROOT / "tools"))
import xfer  # noqa: E402  (the link's tar rules, as gx10's link-ship packs)

T0 = 1_800_000_000
WEEK = 7 * 24 * 3600
REL_ID, ATT_ID, BUNDLE_ID = "ab" * 32, "cd" * 32, "4"
LINK_DIRS = ("artifacts/release", "artifacts/bundle", "artifacts/attestation", "artifacts/status-sig",
             "artifacts/.arrived/release", "artifacts/.arrived/bundle", "artifacts/.arrived/attestation",
             "artifacts/.arrived/status-sig", "rejected", "outbox")


def linked(w: World) -> World:
    """The link as install-link leaves it, under the World's root, and
    kozane-link (the test's uid) in its passwd."""
    for d in LINK_DIRS:
        w.p(f"/var/spool/kozane/link/{d}").mkdir(parents=True, exist_ok=True)
    with open(w.p("/etc/passwd"), "a") as f:
        f.write(f"kozane-link:x:{UID}:{GID}::/var/lib/kozane-link:/bin/sh\n")
    return w


def link(w: World, text: str, stdin: bytes = b"", now: int = T0) -> tuple:
    return w.mh("link", "gw1", "--now", now, stdin=stdin, env={"SSH_ORIGINAL_COMMAND": text})


def tree_tar(d: pathlib.Path, files: dict, mtime: int = None) -> bytes:
    """`files` ({relative name: bytes}) as xfer.pack streams them; with
    `mtime`, every member carries it (a sender's clock)."""
    for name, data in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(data)
    with xfer.pack(d) as f:
        data = f.read()
    if mtime is None:
        return data
    import tarfile
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data)) as src, tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as dst:
        for m in src.getmembers():
            m.mtime = mtime
            dst.addfile(m, src.extractfile(m) if m.isfile() else None)
    return out.getvalue()


RELEASE_TREE = {"release/manifest": b"SYNTHETIC manifest\n", "ack.sig": b"SYNTHETIC sig\n"}
ATT_TREE = {"attestation": b"SYNTHETIC\n", "attestation.sig": b"s", "attestation.proof": b"p"}
BUNDLE_TREE = {"ledger/entries/0000000004.bin": b"SYNTHETIC\n", "bundle.sig": b"s"}
STATUS_SIG_TREE = {"status.json": b'{"time": 1}', "status.json.sig": b"s"}


def put(w: World, kind: str, ident: str, files: dict, now: int = T0, mtime: int = None) -> tuple:
    n = len(list(w.base.glob("tree-*")))
    (w.base / f"tree-{n}").mkdir()
    return link(w, f"put {kind} {ident}", tree_tar(w.base / f"tree-{n}", files, mtime), now)


def art(w: World, kind: str, ident: str = None) -> pathlib.Path:
    return w.p(f"/var/spool/kozane/link/artifacts/{kind}" + (f"/{ident}" if ident else ""))


def arrival(w: World, kind: str, ident: str) -> str:
    p = w.p(f"/var/spool/kozane/link/artifacts/.arrived/{kind}/{ident}")
    return p.read_text() if p.exists() else ""


def rejected(w: World) -> list:
    return sorted(n for n in os.listdir(w.p("/var/spool/kozane/link/rejected")) if not n.startswith("."))


def ingest_calls(w: World) -> list:
    return [c[0] for c in w.mon_calls() if c[0] in ("ack", "ledger", "receive-attestation", "clear-tails")]


def case_link(base) -> list:
    out = []
    w = linked(World(base, "link"))
    rc, o, e = put(w, "release", REL_ID, RELEASE_TREE, now=T0)
    out.append(("link allow: put release stores the tree, its arrival the link's clock",
                rc == 0 and o.startswith("stored ") and (art(w, "release", REL_ID) / "release/manifest").exists()
                and arrival(w, "release", REL_ID) == f"{T0}\n", o + e))
    rc, o, e = put(w, "release", REL_ID, RELEASE_TREE, now=T0 + 600)
    out.append(("link: a killed push sent again, an equal tree, is a no-op; the first arrival kept",
                rc == 0 and o.startswith("exists ") and arrival(w, "release", REL_ID) == f"{T0}\n", o + e))
    rc, o, e = put(w, "release", REL_ID, {**RELEASE_TREE, "ack.sig": b"another"})
    out.append(("link deny: another tree under a stored ID", rc == 1 and "stored with another tree" in e, o + e))
    for label, kind, ident in (("link deny: the link key cannot put fleet", "fleet", "ee" * 32),
                               ("link deny: the link key cannot put status", "status", "5"),
                               ("link deny: the link key cannot put pkg-public", "pkg-public", "ab" * 20)):
        rc, o, e = put(w, kind, ident, {"x": b"x"})
        out.append((label, rc == 1 and "the link takes" in e and not art(w, kind).exists(), o + e))
    for label, text in (("link deny: status with an argument refuses", "status now"),
                        ("link deny: status with a trailing space refuses", "status "),
                        ("link deny: get refuses", "get release " + REL_ID),
                        ("link deny: list refuses", "list release")):
        rc, o, e = link(w, text)
        out.append((label, rc == 1 and "the link takes" in e and o == "", o + e))
    rc, o, e = link(w, "put attestation " + ATT_ID, b"not a tar stream")
    out.append(("link deny: a stream that is no tar leaves no entry and no arrival",
                rc == 1 and not art(w, "attestation", ATT_ID).exists() and arrival(w, "attestation", ATT_ID) == "", o + e))
    rc, o, e = link(w, "status")
    out.append(("link deny: status with nothing in the outbox", rc == 1 and "no status" in e, o + e))
    for t, body in ((T0, b'{"time": 1}'), (T0 + 1, b'{"time": 2}')):
        d = w.p(f"/var/spool/kozane/link/outbox/{t}")
        d.mkdir()
        (d / "status.json").write_bytes(body)
        (d / "status.json.monitor-sig").write_bytes(b"sig")
    r = subprocess.run([sys.executable, "-B", str(w.tree / "tools/monitorhost"), "link", "gw1", *w.seam()],
                       capture_output=True, env={**os.environ, "SSH_ORIGINAL_COMMAND": "status"})
    got = w.base / "got"
    try:
        xfer.unpack(io.BytesIO(r.stdout), got)
        names = sorted(p.name for p in got.iterdir())
        body = (got / "status.json").read_bytes()
    except (xfer.Refused, OSError) as ex:
        names, body = [], repr(ex).encode()
    out.append(("link allow: status answers the newest outbox entry, status.json and its signature, as a tar",
                r.returncode == 0 and names == ["status.json", "status.json.monitor-sig"] and body == b'{"time": 2}',
                r.stderr.decode() + repr(names)))
    rc, o, e = w.receive(segment())
    out.append(("link: segment receive still works with the link installed",
                rc == 0 and o.startswith("stored ") and len(w.entries()) == 1, o + e))
    return out


def case_link_kinds(base) -> list:
    """INGESTED tied to xfer.LINK_KINDS at import; ingest_argv names each
    kind it runs (R3)."""
    out = []
    for extra in ((), ("extra",)):
        # monitorhost imported beside an xfer whose LINK_KINDS is `extra` longer.
        prog = ("import importlib.machinery, importlib.util, sys\n"
                f"sys.path.insert(0, {str(ROOT / 'tools')!r})\n"
                f"import xfer\nxfer.LINK_KINDS += {extra!r}\n"
                f"loader = importlib.machinery.SourceFileLoader('mh', {str(ROOT / 'tools/monitorhost')!r})\n"
                "loader.exec_module(importlib.util.module_from_spec(importlib.util.spec_from_loader('mh', loader)))\n")
        r = subprocess.run([sys.executable, "-B", "-c", prog], capture_output=True, text=True, timeout=60)
        out.append(("link kinds deny: a kind xfer adds that INGESTED lacks fails at import" if extra
                    else "link kinds allow: monitorhost imports beside xfer as it is",
                    (r.returncode != 0 and "INGESTED and xfer.LINK_KINDS differ" in r.stderr) if extra
                    else r.returncode == 0, r.stdout + r.stderr))
    mh = load(ROOT / "tools/monitorhost", "monitorhost_kinds")
    copy = base / "link-kinds-copy"
    try:
        argv = mh.ingest_argv("extra", "1", copy)
    except ValueError as e:
        argv = str(e)
    out.append(("link kinds deny: ingest_argv refuses a kind it does not run", argv == "monitorhost: the link stores no kind extra",
                repr(argv)))
    out.append(("link kinds allow: ingest_argv runs receive-attestation for an attestation",
                mh.ingest_argv("attestation", "ab", copy)[:2] == ["receive-attestation", str(copy / "attestation")], ""))
    return out


def ingest_world(base, name: str, **mon) -> World:
    w = linked(World(base, name))
    w.monitor(**mon)
    w.file_notify()
    return w


def tick_at(w: World, now: int) -> tuple:
    return w.tick("--now", now)


def case_ingest(base) -> list:
    out = []
    w = ingest_world(base, "ingest-order")
    try:
        put(w, "attestation", ATT_ID, ATT_TREE, now=T0)
        put(w, "release", REL_ID, RELEASE_TREE, now=T0 + 1)
        rc, text = tick_at(w, T0 + 2)
        out.append(("ingest: an attestation before its release in one tick: release first, both ingested",
                    rc == 0 and ingest_calls(w) == ["ack", "receive-attestation"]
                    and not art(w, "release", REL_ID).exists() and not art(w, "attestation", ATT_ID).exists()
                    and arrival(w, "release", REL_ID) == "" and w.deliveries()[-1].startswith(
                        "kozane-monitor v1 kind=heartbeat"), text + repr(w.mon_calls())))
        call = next((c for c in w.mon_calls() if c[0] == "ack"), [])
        out.append(("ingest: ack --ingest --id gets the private copy, never the link's tree",
                    "--ingest" in call and call[call.index("--id") + 1] == REL_ID
                    and "/var/spool/kozane/link" not in " ".join(call[:3]), repr(call)))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-refused", ingest={"ack": 3})
    try:
        put(w, "release", REL_ID, RELEASE_TREE)
        rc, text = tick_at(w, T0 + 1)
        d = w.deliveries()
        out.append(("ingest: exit 3 moves the entry to rejected/ and alerts artifact-refused",
                    rc == 0 and rejected(w) == [f"{1:020d}.release.{REL_ID}"] and not art(w, "release", REL_ID).exists()
                    and len(d) == 1 and "\ncause artifact-refused new -\n" in d[0], text + repr(d)))
        rc, text = tick_at(w, T0 + 2)
        d = w.deliveries()[1:]
        out.append(("ingest: the next tick without a refusal does not alert artifact-refused",
                    rc == 0 and len(d) == 1 and d[0].startswith("kozane-monitor v1 kind=heartbeat"), text + repr(d)))
    finally:
        w.stop()

    for label, conf in (("ingest: exit 2 (busy, not yet verified) waits: the entry stays, nothing rejected",
                         {"ingest": {"ack": 2}}),
                        ("ingest: a signal-killed command waits: the entry stays, nothing rejected",
                         {"kill_ingest": True}),
                        ("ingest: an unexpected exit (5) waits: the entry stays, nothing rejected",
                         {"ingest": {"ack": 5}})):
        w = ingest_world(base, f"ingest-wait-{len(out)}", **conf)
        try:
            put(w, "release", REL_ID, RELEASE_TREE)
            rc, text = tick_at(w, T0 + 1)
            out.append((label,
                        rc == 0 and art(w, "release", REL_ID).exists() and rejected(w) == []
                        and arrival(w, "release", REL_ID) == f"{T0}\n", text))
        finally:
            w.stop()

    for label, at, refused in (("ingest: a wait from the arrival one second before the bound waits", T0 + WEEK - 1, False),
                               ("ingest: a wait from the arrival at the bound instant refuses", T0 + WEEK, True),
                               ("ingest: a wait from the arrival one second past the bound refuses", T0 + WEEK + 1, True)):
        w = ingest_world(base, f"ingest-bound-{len(out)}", ingest={"ack": 2})
        try:
            put(w, "release", REL_ID, RELEASE_TREE, now=T0)
            rc, text = tick_at(w, at)
            out.append((label,
                        rc == 0 and art(w, "release", REL_ID).exists() is not refused
                        and (rejected(w) != []) is refused, text))
        finally:
            w.stop()

    w = ingest_world(base, "ingest-mtime", ingest={"ack": 2})
    try:
        put(w, "release", REL_ID, RELEASE_TREE, now=T0, mtime=978307200)
        rc, text = tick_at(w, T0 + 1)
        out.append(("ingest: members carrying a 2001 mtime still wait: the arrival is the receiver's",
                    rc == 0 and art(w, "release", REL_ID).exists() and rejected(w) == [], text))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-mismatch", ingest={"receive-attestation": 1})
    try:
        put(w, "attestation", ATT_ID, ATT_TREE)
        rc, text = tick_at(w, T0 + 1)
        out.append(("ingest: receive-attestation's exit 1 (a recorded mismatch) is ingested",
                    rc == 0 and not art(w, "attestation", ATT_ID).exists() and rejected(w) == [], text))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-status-sig")
    try:
        put(w, "status-sig", str(T0 - 60), STATUS_SIG_TREE, now=T0)
        put(w, "release", REL_ID, RELEASE_TREE, now=T0 + 1)
        rc, text = tick_at(w, T0 + 2)
        call = next((c for c in w.mon_calls() if c[0] == "clear-tails"), [])
        out.append(("ingest: a status-sig goes to clear-tails --ingest with the outbox copy of its time, last",
                    rc == 0 and ingest_calls(w) == ["ack", "clear-tails"] and call[call.index("--id") + 1] == str(T0 - 60)
                    and call[call.index("--monitor-status") + 1]
                    == str(w.p(f"/var/spool/kozane/link/outbox/{T0 - 60}/status.json"))
                    and "/var/spool/kozane/link/artifacts" not in call[1]
                    and not art(w, "status-sig", str(T0 - 60)).exists(), text + repr(call)))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-status-sig-refused", ingest={"clear-tails": 3})
    try:
        put(w, "status-sig", str(T0 - 60), STATUS_SIG_TREE)
        rc, text = tick_at(w, T0 + 1)
        d = w.deliveries()
        out.append(("ingest: clear-tails' exit 3 moves the status-sig to rejected/ and alerts artifact-refused",
                    rc == 0 and rejected(w) == [f"{1:020d}.status-sig.{T0 - 60}"]
                    and len(d) == 1 and "\ncause artifact-refused new -\n" in d[0], text + repr(d)))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-bundle")
    try:
        put(w, "bundle", BUNDLE_ID, BUNDLE_TREE)
        rc, text = tick_at(w, T0 + 1)
        call = next((c for c in w.mon_calls() if c[0] == "ledger"), [])
        out.append(("ingest: a bundle goes to ledger --ingest with its ID",
                    rc == 0 and "--ingest" in call and call[call.index("--id") + 1] == BUNDLE_ID
                    and not art(w, "bundle", BUNDLE_ID).exists(), text + repr(call)))
    finally:
        w.stop()

    for label, plant in (("ingest deny: a link in an artifact is refused without the monitor",
                          lambda p: os.symlink("/etc/passwd", p / "release/evil")),
                         ("ingest deny: an artifact holding a FIFO is refused without the monitor",
                          lambda p: os.mkfifo(p / "release/evil"))):
        w = ingest_world(base, f"ingest-plant-{len(out)}")
        try:
            put(w, "release", REL_ID, RELEASE_TREE)
            plant(art(w, "release", REL_ID))
            rc, text = tick_at(w, T0 + 1)
            out.append((label,
                        rc == 0 and ingest_calls(w) == [] and rejected(w) == [f"{1:020d}.release.{REL_ID}"], text))
        finally:
            w.stop()

    w = ingest_world(base, "ingest-arrival-fifo", ingest={"ack": 2})
    try:
        put(w, "release", REL_ID, RELEASE_TREE, now=T0)
        fifo = w.p(f"/var/spool/kozane/link/artifacts/.arrived/release/{REL_ID}")
        fifo.unlink()
        os.mkfifo(fifo)
        try:
            # A hang guard only: the FIFO is never written, so an open
            # that blocks never returns.
            rc, text = tick_at(w, T0 + 1)
        except subprocess.TimeoutExpired:
            rc, text = None, "the tick blocked on the FIFO"
        out.append(("ingest deny: an arrival that is a FIFO does not block the tick; it is re-recorded now",
                    rc == 0 and art(w, "release", REL_ID).exists() and arrival(w, "release", REL_ID) == f"{T0 + 1}\n",
                    text))
    finally:
        w.stop()

    w = ingest_world(base, "ingest-keep", ingest={"ack": 3})
    try:
        rej = w.p("/var/spool/kozane/link/rejected")
        for n in range(1, 17):
            (rej / f"{n:020d}.release.{n:02x}").mkdir()
        (rej / ".counter").write_text("16\n")
        put(w, "release", REL_ID, RELEASE_TREE)
        rc, text = tick_at(w, T0 + 1)
        held = rejected(w)
        out.append(("ingest: rejected/ keeps the newest 16; the 17th removes the oldest, counted",
                    rc == 0 and len(held) == 16 and held[0] == f"{2:020d}.release.02"
                    and held[-1] == f"{17:020d}.release.{REL_ID}" and (rej / ".counter").read_text() == "17\n",
                    text + repr(held)))
    finally:
        w.stop()
    return out


def case_tag_refused(base) -> list:
    out = []
    w = ingest_world(base, "tag-refused")
    oid1, oid2 = "0f" * 20, "0e" * 20
    try:
        log = w.p("/opt/kozane/verify-tag.log")
        log.parent.mkdir(parents=True)

        def logged(line: str) -> tuple:
            with open(log, "a") as f:
                f.write(line)
            n = len(w.deliveries())
            rc, text = w.tick()
            return rc, w.deliveries()[n:], text
        rc, d, text = logged(f"2026-12-17T00:00:00Z refused v0.4.0 {oid1} SYNTHETIC: signature refused\n")
        out.append(("tag-refused: a new refused tag alerts once",
                    rc == 0 and len(d) == 1 and "\ncause tag-refused new -\n" in d[0], text + repr(d)))
        rc, d, text = logged("")
        out.append(("tag-refused: the next tick without a new entry does not alert",
                    rc == 0 and len(d) == 1 and d[0].startswith("kozane-monitor v1 kind=heartbeat"), text + repr(d)))
        rc, d, text = logged(f"2026-12-17T01:00:00Z blocked v0.4.1 {oid2} SYNTHETIC: pre-M11 list refused\n")
        out.append(("tag-refused: a newly blocked tag alerts",
                    rc == 0 and len(d) == 1 and "\ncause tag-refused new -\n" in d[0], text + repr(d)))
        rc, d, text = logged(f"2026-12-17T02:00:00Z blocked v0.4.1 {oid2} SYNTHETIC: pre-M11 list refused\n")
        out.append(("tag-refused: the same blocked tag logged again does not alert again",
                    rc == 0 and len(d) == 1 and d[0].startswith("kozane-monitor v1 kind=heartbeat"), text + repr(d)))
        rc, d, text = logged("2026-12-18T00:00:00Z transient - - SYNTHETIC: the network\n")
        out.append(("tag-refused: a transient line does not alert",
                    rc == 0 and len(d) == 1 and d[0].startswith("kozane-monitor v1 kind=heartbeat"), text + repr(d)))
        rc, d, text = logged(f"2026-12-18T01:00:00Z refused v0.4.2 {oid1} SYNTHETIC: signature refused\n")
        out.append(("tag-refused: another refused tag alerts again",
                    rc == 0 and len(d) == 1 and "\ncause tag-refused new -\n" in d[0], text + repr(d)))
    finally:
        w.stop()
    return out


def case_verify_tag_unit(base) -> list:
    """The verify-tag unit counts verify-tag's blocking exit, and no other,
    as success, so the repin still runs on a tag that blocks (T2-2)."""
    mh, vt = load(ROOT / "tools/monitorhost", "monitorhost"), load(ROOT / "tools/verify-tag", "verify_tag")
    got = [line for line in mh.verify_tag_unit("/opt/kozane/v0.4.1").splitlines()
           if line.startswith("SuccessExitStatus=")]
    return [("verify-tag unit: SuccessExitStatus is verify-tag's BLOCKED exit alone",
             got == [f"SuccessExitStatus={vt.BLOCKED}"], repr(got))]


def case_status_signing(base) -> list:
    out = []
    w = ingest_world(base, "status-sig", status={"time": T0, "gateways": {}, "releases": {}})
    try:
        key = w.p("/var/lib/kozane-mon/status-key")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kozane-monitor-status", "-f", str(key)],
                       check=True)
        rc, text = w.tick()
        d = w.p(f"/var/spool/kozane/link/outbox/{T0}")
        pub = (w.base / "printed.pub")
        pub.write_text(key.with_name("status-key.pub").read_text())
        fp = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True).stdout.split()[1]
        signers = w.base / "signers"
        signers.write_text("monitor " + pub.read_text())

        def verifies(body: bytes) -> bool:
            sig = d / "status.json.monitor-sig"
            r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "monitor", "-n",
                                "kozane-monitor-status", "-s", str(sig)], input=body, capture_output=True)
            return r.returncode == 0
        body = (d / "status.json").read_bytes() if d.is_dir() else b""
        out.append(("status signing allow: outbox/<time>/ signed, verifying under the printed key",
                    rc == 0 and d.is_dir() and verifies(body) and fp.startswith("SHA256:")
                    and body == (w.p("/var/lib/kozane-mon/state/status.json")).read_bytes(), text))
        out.append(("status signing deny: a status altered after signing does not verify",
                    d.is_dir() and not verifies(body.replace(str(T0).encode(), str(T0 + 1).encode())), text))
        # The tick's unit runs under UMask=0077; the link reads by group.
        w.monitor(status={"time": T0 + 60, "gateways": {}, "releases": {}})
        os.chmod(w.p("/var/spool/kozane/link/outbox"), 0o2750)
        old = os.umask(0o077)
        try:
            rc, text = w.tick()
        finally:
            os.umask(old)
        d = w.p(f"/var/spool/kozane/link/outbox/{T0 + 60}")
        modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in [d, *d.iterdir()]} if d.is_dir() else {}
        out.append(("status signing: under UMask=0077, outbox/<time>/ keeps the setgid bit, 2750, and its files are 0640",
                    rc == 0 and modes == {str(T0 + 60): 0o2750, "status.json": 0o640,
                                          "status.json.monitor-sig": 0o640}, text + repr(modes)))
        for k in range(1, 5):
            w.monitor(status={"time": T0 + k * 3600, "gateways": {}, "releases": {}})
            rc, text = w.tick()
        held = sorted(os.listdir(w.p("/var/spool/kozane/link/outbox")))
        out.append(("status signing: the outbox keeps the newest four signed statuses, the oldest removed",
                    rc == 0 and held == [str(T0 + k * 3600) for k in range(1, 5)], text + repr(held)))
    finally:
        w.stop()
    return out


# ---------------------------------------------------------------- repin (ops automation A0, H3)

REPIN_TAG, REPIN_COMMIT, REPIN_OID = "v0.4.1", "4c" * 20, "0f" * 20


def repin_install(base, name: str, *, head: str = REPIN_COMMIT, env_tag: str = REPIN_TAG, row: bool = True,
                  owner_units: bool = True) -> tuple:
    """install run from the test's tree, the link's key line and the owner's
    verify-tag and repin units beside it, and verify-tag's record of
    REPIN_TAG with its checkout: (install, the new checkout, monitorhost)."""
    i = Install(base, name)
    rc, text = i.run()
    assert rc == 0, text
    mh, vt = load(i.w.tree / "tools/monitorhost", "monitorhost"), load(ROOT / "tools/verify-tag", "verify_tag")
    top = i.p("/opt/kozane")
    new = top / REPIN_TAG
    (new / ".git").mkdir(parents=True)
    (new / ".git/HEAD").write_text(head + "\n")
    (new / "tools").mkdir(mode=0o755)
    if row:
        vt.record_tag(top, REPIN_TAG, REPIN_OID, REPIN_COMMIT, 4)
    vt.write_env(top, (env_tag, REPIN_OID, REPIN_COMMIT, 4), None)
    blob = base64.b64decode(ed25519_pub(9)[0].split()[1])
    i.p(mh.LINK_KEYS).parent.mkdir(parents=True, exist_ok=True)
    i.p(mh.LINK_KEYS).write_text(mh.link_line("gw1", blob, i.w.tree))
    if owner_units:
        i.p(f"/etc/systemd/system/{mh.VERIFY_TAG_SERVICE}").write_text(mh.verify_tag_unit(i.w.tree))
        i.p(f"/etc/systemd/system/{mh.REPIN_SERVICE}").write_text(mh.repin_unit(i.w.tree))
    return i, new, mh


def repin_run(i: Install, to) -> tuple:
    i.log.unlink(missing_ok=True)
    r = subprocess.run([sys.executable, "-B", str(i.w.tree / "tools/monitorhost"), "repin", "--to", str(to),
                        "--root", str(i.root), "--trusted-uid", str(UID)], capture_output=True, text=True, timeout=120,
                       env={**os.environ, "PATH": f"{i.bin}:{os.environ['PATH']}", "FAKE_HOST": str(i.conf)})
    return r.returncode, r.stdout + r.stderr


def repin_files(i: Install, mh) -> dict:
    return {f: i.p(f).read_bytes() for f in (mh.INBOX_KEYS, mh.LINK_KEYS, *(
        f"/etc/systemd/system/{u}" for u in mh.repin_units())) if i.p(f).exists()}


def case_repin(base) -> list:
    out = []
    i, new, mh = repin_install(base, "repin-cmd")
    rc, text = repin_run(i, new)
    want = {u: render(new) for u, render in mh.repin_units().items()}
    got = {u: i.p(f"/etc/systemd/system/{u}").read_text() for u in want}
    out.append(("monitorhost repin allow: the tick, notifier, verify-tag and repin units moved to the verified checkout",
                rc == 0 and got == want and set(want) == {"kozane-monitor.service", "kozane-monitor-failed.service",
                                                          "kozane-notify.service", "kozane-verify-tag.service",
                                                          "kozane-repin.service"}
                and i.log.exists() and "systemctl daemon-reload" in i.log.read_text(), text))
    blob = base64.b64decode(ed25519_pub(9)[0].split()[1])
    inbox = i.p(mh.INBOX_KEYS).read_text()
    out.append(("monitorhost repin allow: the inbox's and the link's key lines moved, keys and options unchanged",
                rc == 0 and i.p(mh.LINK_KEYS).read_text() == mh.link_line("gw1", blob, new)
                and inbox.startswith(f'restrict,command="/usr/bin/python3 -I {new}/tools/monitorhost receive gw1" ')
                and " ".join(i.key.split()[:2]) in inbox, text + inbox))
    before = repin_files(i, mh)
    rc, text = repin_run(i, new)
    out.append(("monitorhost repin allow: a second run changes nothing", rc == 0 and repin_files(i, mh) == before
                and "nothing moved" in text and not i.log.exists(), text))

    i, new, mh = repin_install(base, "repin-no-owner-units", owner_units=False)
    rc, text = repin_run(i, new)
    out.append(("monitorhost repin allow: verify-tag and repin units not installed stay absent",
                rc == 0 and not i.p(f"/etc/systemd/system/{mh.REPIN_SERVICE}").exists()
                and not i.p(f"/etc/systemd/system/{mh.VERIFY_TAG_SERVICE}").exists(), text))

    def refused(name: str, needle: str, edit=None, to=None, **kw) -> tuple:
        i, new, mh = repin_install(base, name, **kw)
        if edit:
            edit(i, mh)
        before = repin_files(i, mh)
        rc, text = repin_run(i, to(i) if to else new)
        return rc == 1 and needle in text and repin_files(i, mh) == before, text

    out.append(("monitorhost repin deny: --to not the tag verified.env names; nothing written",
                *refused("repin-env", "the tag verified.env names", env_tag="v0.4.2")))
    out.append(("monitorhost repin deny: --to a tag with no verified-tags row; nothing written",
                *refused("repin-row", "holds no row of", row=False)))
    out.append(("monitorhost repin deny: --to a checkout whose HEAD is not its row's commit; nothing written",
                *refused("repin-head", "is not a checkout of", head="5d" * 20)))

    def tick_edited(i, mh):
        unit = i.p("/etc/systemd/system/kozane-monitor.service")
        unit.write_text(unit.read_text().replace("Type=oneshot\n", "Type=oneshot\nUser=root\n"))
    out.append(("monitorhost repin deny: a unit changed by hand is refused and nothing is written, the key lines neither",
                *refused("repin-unit", "kozane-monitor.service exists and differs", edit=tick_edited)))

    def link_options(i, mh):
        keys = i.p(mh.LINK_KEYS)
        keys.write_text(keys.read_text().replace("restrict,command=", "restrict,pty,command=", 1))
    out.append(("monitorhost repin deny: a link key line with other options is refused and nothing is written",
                *refused("repin-link", "link/authorized_keys exists and differs", edit=link_options)))

    def writable_tools(i, mh):
        (i.p("/opt/kozane") / REPIN_TAG / "tools").chmod(0o775)
    out.append(("monitorhost repin deny: --to a checkout whose tools/ others can write; nothing written",
                *refused("repin-new-writable", "refusing to run from a tree a non-root user can write",
                         edit=writable_tools)))

    def no_tools(i, mh):
        (i.p("/opt/kozane") / REPIN_TAG / "tools").rmdir()
    out.append(("monitorhost repin deny: --to a checkout with no tools/; nothing written",
                *refused("repin-new-empty", "holds no tools/", edit=no_tools)))
    return out


def case_install_link(base) -> list:
    out = []
    keys = "/etc/kozane/link/authorized_keys"

    def run_link(i: Install, *extra, uid: int = 59004, fp: str = None, tree: pathlib.Path = None) -> tuple:
        r = subprocess.run([sys.executable, "-B", str((tree or i.w.tree) / "tools/monitorhost"), "install-link",
                            "--uid", str(uid), "--link-key", "gw1", str(i.w.base / "link.pub"), fp or i.link_fp, *extra,
                            "--root", str(i.root), "--trusted-uid", str(UID)], capture_output=True, text=True, timeout=120,
                           env={**os.environ, "PATH": f"{i.bin}:{os.environ['PATH']}", "FAKE_HOST": str(i.conf)})
        return r.returncode, r.stdout + r.stderr

    def prepared(name: str) -> Install:
        i = Install(base, name)
        rc, text = i.run()
        assert rc == 0, text
        key, i.link_fp = ed25519_pub(9)
        i.link_key = key
        (i.w.base / "link.pub").write_text(key)
        return i

    i = prepared("link-install")
    # The fake host says one mount for all; the link's is not there yet.
    (i.w.base / "host-state.json").write_text(json.dumps({"mounted": False}))
    inbox_before = i.p("/etc/kozane/inbox/authorized_keys").read_bytes()
    rc, text = run_link(i)
    line = (f'restrict,command="/usr/bin/python3 -I {i.w.tree}/tools/monitorhost link gw1" '
            f'{" ".join(i.link_key.split()[:2])} kozane-link@gw1\n')
    drop = i.p("/etc/ssh/sshd_config.d/60-kozane-link.conf")
    drop = drop.read_text() if drop.exists() else ""
    out.append(("install-link: kozane-link with its uid, one forced-command line in its own root-owned key file",
                rc == 0 and "kozane-link:x:59004:59004::/var/lib/kozane-link:/bin/sh" in i.p("/etc/passwd").read_text()
                and i.p(keys).exists() and i.p(keys).read_text() == line, text))
    restrictions = drop.split("    AuthorizedKeysFile /etc/kozane/link/authorized_keys\n")[-1]
    inbox_restrictions = i.p("/etc/ssh/sshd_config.d/60-kozane-inbox.conf").read_text().split(
        "    AuthorizedKeysFile /etc/kozane/inbox/authorized_keys\n")[-1]
    out.append(("install-link: the sshd Match block names its own key file, the inbox's restrictions",
                "Match User kozane-link\n    AuthorizedKeysFile /etc/kozane/link/authorized_keys\n" in drop
                and restrictions == inbox_restrictions and "PermitTTY no" in restrictions, drop))
    out.append(("install-link: the inbox's keys are untouched and hold no link key; the link's no inbox key",
                i.p("/etc/kozane/inbox/authorized_keys").read_bytes() == inbox_before
                and i.link_key.split()[1].encode() not in inbox_before
                and " ".join(i.key.split()[:2]) not in i.p(keys).read_text(), text))
    modes = {d: stat.S_IMODE(i.p(f"/var/spool/kozane/link/{d}").stat().st_mode) for d in ("artifacts", "rejected", "outbox")}
    out.append(("install-link: artifacts/ setgid 2770, rejected/ the monitor's alone, outbox/ 2750, on a 1 GiB image",
                modes == {"artifacts": 0o2770, "rejected": 0o700, "outbox": 0o2750}
                and "fallocate -l 1024M $ROOT/var/lib/kozane-link.img.new" in i.calls()
                and "systemctl enable --now var-spool-kozane-link.mount" in i.calls(), repr(modes)))
    pub = i.p("/var/lib/kozane-mon/status-key.pub")
    fp = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True).stdout.split()[1] \
        if pub.exists() else "none"
    out.append(("install-link: the status key made, its fingerprint printed",
                f"the monitor's status key (pin it on z1mn): ssh-ed25519 " in text and text.rstrip().count(fp) >= 1
                and fp.startswith("SHA256:"), text))
    unit = i.p("/etc/systemd/system/kozane-monitor.service").read_text()
    out.append(("install-link: the tick's unit may write the link", "ReadWritePaths=/var/lib/kozane-mon "
                "/var/spool/kozane/inbox/segments -/var/spool/kozane/link\n" in unit, unit))
    i.log.unlink(missing_ok=True)
    key_before = pub.read_bytes() if pub.exists() else b""
    rc, text = run_link(i)
    out.append(("install-link: a re-run changes nothing and keeps the status key",
                rc == 0 and changing(i.calls()) == [] and pub.exists() and pub.read_bytes() == key_before,
                text + "\n".join(i.calls())))
    t2 = checkout(i, "t2")
    rc, text = run_link(i, tree=t2)
    out.append(("install-link re-pin allow: from a new checkout the line names it, key and options unchanged",
                rc == 0 and i.p(keys).read_text() == line.replace(str(i.w.tree), str(t2)), text))
    key, i.link_fp = ed25519_pub(10)
    (i.w.base / "link.pub").write_text(key)
    before = i.p(keys).read_bytes()
    rc, text = run_link(i, tree=t2)
    out.append(("install-link re-pin deny: a changed key blob refuses, the line kept",
                rc == 1 and "exists and differs" in text and i.p(keys).read_bytes() == before, text))

    i = prepared("link-uid-taken")
    with open(i.p("/etc/passwd"), "a") as f:
        f.write("someone:x:59100:100::/home/someone:/bin/sh\n")
    rc, text = run_link(i, uid=59100)
    out.append(("install-link deny: a uid already another user's, nothing written",
                rc == 1 and "uid 59100 is user someone's" in text and not i.p(keys).exists(), text))
    i = prepared("link-gid-taken")
    rc, text = run_link(i, uid=50003)
    out.append(("install-link deny: a gid already another group's, nothing written",
                rc == 1 and "gid 50003 is group kozane-notify-clients's" in text and not i.p(keys).exists(), text))
    i = prepared("link-fp")
    rc, text = run_link(i, fp=ed25519_pub(11)[1])
    out.append(("install-link deny: a link key off the compared fingerprint, nothing written",
                rc == 1 and "not the compared" in text and not i.p(keys).exists(), text))
    return out


LINK_UID = 59987


def case_install_link_loopback(base) -> list:
    """install-link --prefix (ops automation plan C15): the link under the
    rehearsal's prefix, beside install --prefix's loopback."""
    out = []
    keys = "/etc/kozane/link/authorized_keys"

    def run_link(i, *extra, fp: str = None, prefix: bool = True) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(i.w.tree / "tools/monitorhost"), "install-link", "--uid",
                            str(LINK_UID), "--link-key", "gw1", str(i.w.base / "link.pub"), fp or i.link_fp,
                            *(["--prefix", i.prefix] if prefix else []), "--sshd-port", str(PORT), *extra,
                            "--root", str(i.root), "--trusted-uid", str(UID)], capture_output=True, text=True,
                           timeout=120, env={**os.environ, "PATH": f"{i.bin}:{os.environ['PATH']}",
                                             "FAKE_HOST": str(i.conf)})
        return r.returncode, r.stdout + r.stderr

    def prepared(name: str, install: bool = True) -> Loopback:
        i = Loopback(base, name)
        if install:
            rc, text = i.install("--tick-monitor", f"{PREFIX}/opt/fake-monitor")
            assert rc == 0, text
        i.link_key, i.link_fp = ed25519_pub(12)
        (i.w.base / "link.pub").write_text(i.link_key)
        i.log.unlink(missing_ok=True)
        return i

    i = prepared("link-loop")
    rc, text = run_link(i)
    calls = i.calls()
    out.append(("install-link loopback: the rehearsal's link account, named kozane-link in the prefix's own tables",
                rc == 0 and f"kozane-rehearsal-link:x:{LINK_UID}:{LINK_UID}::{PREFIX}/var/lib/kozane-link:/bin/sh"
                in i.p("/etc/passwd").read_text()
                and f"kozane-link:x:{LINK_UID}:{LINK_UID}::{PREFIX}/var/lib/kozane-link:/bin/sh\n" in i.text("/etc/passwd")
                and f"kozane-link:x:{LINK_UID}:\n" in i.text("/etc/group")
                and "kozane-mon:x:50000:" in i.text("/etc/passwd"), text))
    line = (f'restrict,command="/usr/bin/python3 -I {i.w.tree}/tools/monitorhost link gw1 --root {i.top} '
            f'--trusted-uid {UID}" {" ".join(i.link_key.split()[:2])} kozane-link@gw1\n')
    out.append(("install-link loopback: one key line, `link` under the prefix's seam, in the prefix's key file",
                i.text(keys) == line and not i.p(keys).exists(), i.text(keys)))
    conf = i.text("/etc/ssh/sshd_config")
    head = conf.split("Match User", 1)[0].splitlines()
    inbox = [x for x in block(conf, "kozane-rehearsal-inbox") if not x.startswith("AuthorizedKeysFile ")]
    out.append(("install-link loopback: the loopback sshd admits the link under the inbox's restrictions, its own keys",
                [x for x in head if x.startswith("AllowUsers")]
                == ["AllowUsers kozane-rehearsal-inbox kozane-rehearsal-hop", "AllowUsers kozane-rehearsal-link"]
                and re.findall(r"^Match (.*)$", conf, re.M)[-1] == "User kozane-rehearsal-link"
                and block(conf, "kozane-rehearsal-link") == sorted([*inbox, f"AuthorizedKeysFile {i.top}{keys}"])
                and "PermitTTY no" in inbox and not i.p("/etc/ssh/sshd_config.d").exists(), conf))
    unit = i.unit("kozane-rehearsal-link-fs.service")
    image, mount = f"{i.top}/var/lib/kozane-link.img", f"{i.top}/var/spool/kozane/link"
    out.append(("install-link loopback: a small image mounted by a rehearsal unit, started, its stop unmounting it",
                f"fallocate -l 128M $ROOT{PREFIX}/var/lib/kozane-link.img.new" in calls
                and "systemctl start kozane-rehearsal-link-fs.service" in calls
                and not any(c.startswith("systemctl enable") or ".mount" in c for c in calls)
                and f"\nExecStart=/usr/bin/mount -o loop,nodev,nosuid,noexec {image} {mount}\n" in unit
                and f"\nExecStop=/usr/bin/umount {mount}\n" in unit, unit + "\n".join(calls)))
    tick = i.unit("kozane-rehearsal-monitor.service")
    out.append(("install-link loopback: the tick may write the link and keeps its --monitor",
                f"\nReadWritePaths={i.top}/var/lib/kozane-mon {i.top}/var/spool/kozane/inbox/segments "
                f"{i.top}/var/spool/kozane/link\n" in tick and f"--monitor {i.top}/opt/fake-monitor" in tick, tick))
    modes = {d: i.mode(f"/var/spool/kozane/link/{d}") if i.at(f"/var/spool/kozane/link/{d}").exists() else None
             for d in ("artifacts", "rejected", "outbox")}
    out.append(("install-link loopback: artifacts/ 2770, rejected/ 0700, outbox/ 2750, and the prefix's status key",
                modes == {"artifacts": 0o2770, "rejected": 0o700, "outbox": 0o2750}
                and i.at("/var/lib/kozane-mon/status-key.pub").exists()
                and "the monitor's status key (pin it on z1mn): ssh-ed25519 " in text, repr(modes)))
    i.log.unlink(missing_ok=True)
    rc, again = run_link(i)
    out.append(("install-link loopback: a re-run changes nothing", rc == 0 and changing(i.calls()) == [],
                again + "\n".join(i.calls())))
    rc, text = i.install("--tick-monitor", f"{PREFIX}/opt/fake-monitor")
    out.append(("install-link loopback: install --prefix again keeps the link's sshd block and the tick's way to it",
                rc == 0 and i.text("/etc/ssh/sshd_config") == conf
                and f"{i.top}/var/spool/kozane/link\n" in i.unit("kozane-rehearsal-monitor.service"), text))
    key, i.link_fp = ed25519_pub(13)
    (i.w.base / "link.pub").write_text(key)
    rc, text = run_link(i)
    out.append(("install-link loopback deny: another link key, the pinned line kept",
                rc == 1 and "exists and differs" in text and i.text(keys) == line, text))

    i = prepared("link-loop-first", install=False)
    rc, text = run_link(i)
    out.append(("install-link loopback deny: no loopback under the prefix yet, nothing written",
                rc == 1 and "run install --prefix first" in text and changing(i.calls()) == [], text))
    i = prepared("link-loop-port")
    rc, text = run_link(i, prefix=False)
    out.append(("install-link loopback deny: --sshd-port without --prefix",
                rc == 1 and "it needs --prefix" in text and changing(i.calls()) == [], text))
    return out


def delimiter(token: str) -> str:
    """A string token's quote: its first three characters when tripled."""
    body = token.lstrip("rRbBfFtTuU")
    return body[:3] if body[:3] in ('"""', "'''") else body[:1]


def newer_fstrings(text: str) -> list:
    """Lines of 3.12's f-strings (PEP 701) that ast's feature_version still
    accepts and 3.10 cannot parse: a replacement field holding an enclosing
    f-string's quote, a backslash or a comment; and 3.14's t-strings.
    Before 3.12, f-strings tokenize as plain strings and ast refuses these."""
    if not hasattr(tokenize, "FSTRING_START"):
        return []
    found, open_ = [], []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        kind, s, line = tok.type, tok.string, tok.start[0]
        enclosing = open_[:-1] if kind in (tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END) else open_
        if kind == getattr(tokenize, "TSTRING_START", None):
            found.append(line)
        elif enclosing and (any(q in s for q in enclosing) or kind == tokenize.COMMENT
                            or (kind != tokenize.OP and "\\" in s)):
            found.append(line)
        if kind == tokenize.FSTRING_START:
            open_.append(delimiter(s))
        elif kind == tokenize.FSTRING_END:
            open_.pop()
    return found


def unmixed_parser(tree) -> bool:
    """An argparse positional that may be empty (nargs * or ?) under
    parse_args or parse_known_args: 3.10 binds it empty when an option
    follows the positional before it."""
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)]

    def optional(v):
        return (isinstance(v, ast.Constant) and v.value in ("*", "?")) or \
            (isinstance(v, ast.Attribute) and v.attr in ("OPTIONAL", "ZERO_OR_MORE"))

    def may_be_empty(c):
        return c.func.attr == "add_argument" and c.args and isinstance(c.args[0], ast.Constant) and \
            not str(c.args[0].value).startswith("-") and any(k.arg == "nargs" and optional(k.value) for k in c.keywords)

    return any(may_be_empty(c) for c in calls) and any(c.func.attr in ("parse_args", "parse_known_args") for c in calls)


def py310_closure() -> tuple:
    """Every tree file the monitor's tools and suites load at module level
    (imports, and tools/<name> scripts or modules named there), each parsed
    as 3.10, the module-level imports among them of a module 3.10 lacks,
    those with an argparse positional 3.10 binds empty (unmixed_parser),
    and the f-strings only 3.12 parses (newer_fstrings)."""
    def module_level(tree):
        todo = list(tree.body)
        while todo:
            n = todo.pop()
            if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                yield n
                todo.extend(ast.iter_child_nodes(n))

    def local(name):
        return next((p for d in ("tools", "tests/tools") for p in (ROOT / d / f"{name}.py", ROOT / d / name)
                     if p.is_file()), None)

    seen, todo, later, unmixed, newer = set(), [ROOT / e for e in PY310_ENTRIES], [], [], []
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        text = p.read_text()
        tree = ast.parse(text, str(p), feature_version=(3, 10))
        newer += [f"{p.relative_to(ROOT)}:{n}" for n in newer_fstrings(text)]
        if unmixed_parser(tree):
            unmixed.append(str(p.relative_to(ROOT)))
        for n in module_level(tree):
            names = ([a.name for a in n.names] if isinstance(n, ast.Import)
                     else [n.module] if isinstance(n, ast.ImportFrom) and n.module and n.level == 0 else [])
            for name in names:
                later += [f"{p.relative_to(ROOT)}: {name}"] if name.split(".")[0] in AFTER_PY310 else []
                todo += [q for q in [local(name.split(".")[0])] if q]
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and re.fullmatch(r"tools/[\w.-]+", n.value):
                q = ROOT / n.value
                if q.is_file() and (q.suffix == ".py" or q.read_bytes().startswith(b"#!/usr/bin/env python3")):
                    todo.append(q)
    return seen, later, unmixed, newer


def case_py310(base) -> list:
    parse = "P8: the monitor's tools and suites parse as python 3.10"
    try:
        seen, later, unmixed, newer = py310_closure()
    except (SyntaxError, tokenize.TokenError) as e:
        return [(parse, False, f"{getattr(e, 'filename', '')}:{getattr(e, 'lineno', '')}: {e}")]
    out = [(parse, newer == [], f"f-strings only 3.12 parses: {newer}"),
           ("P8: the monitor's tools and suites import nothing at module level that python 3.10 lacks",
            later == [] and ROOT / "tools/safecopy.py" in seen and ROOT / "tests/tools/test_policy.py" in seen
            and ROOT / "tools/rebuild_attestation.py" in seen, f"{later}; {len(seen)} files"),
           ("P8: an argparse positional that may be empty is parsed intermixed in the monitor's tools and suites",
            unmixed == [] and ROOT / "tools/capture-ship" in seen, f"{unmixed}")]
    # The two checks' clauses on sources of their own, so no tool is mutated.
    head = "import argparse\nap = argparse.ArgumentParser()\nap.add_argument('cmd')\n"
    for name, src, want in (
            ("parse_known_args binds the same way", "ap.add_argument('a', nargs='*')\nap.parse_known_args()\n", True),
            ("argparse.OPTIONAL is a nargs ?", "ap.add_argument('a', nargs=argparse.OPTIONAL)\nap.parse_args()\n", True),
            ("argparse.ZERO_OR_MORE is a nargs *",
             "ap.add_argument('a', nargs=argparse.ZERO_OR_MORE)\nap.parse_args()\n", True),
            ("allow: parse_intermixed_args is not flagged",
             "ap.add_argument('a', nargs=argparse.ZERO_OR_MORE)\nap.parse_intermixed_args()\n", False)):
        out.append((f"P8 intermixed: {name}", unmixed_parser(ast.parse(head + src)) is want, src))
    for name, src, want in (
            ("deny: a replacement field reusing the f-string's quote", 'x = f"{"a"}"\n', [1]),
            ("deny: a backslash in a replacement field", "x = f\"{chr(10) + '\\n'}\"\n", [1]),
            ("deny: a comment in a replacement field", 'x = f"""{1  # one\n}"""\n', [1]),
            ("allow: the other quote, a triple-quoted f-string, a nested one",
             "x = f\"{'a'}\" + f\"\"\"{\"b\"}\"\"\" + f\"{f'{1}'}\"\n", [])):
        if hasattr(tokenize, "FSTRING_START"):
            got = newer_fstrings(src)
            out.append((f"P8 f-strings: {name}", got == want, f"{src} {got}"))
        else:
            # Before 3.12 the parser itself is the check: it refuses each
            # deny source and takes the allow one (ul9c's 3.10, P8).
            try:
                ast.parse(src)
                refused = False
            except SyntaxError:
                refused = True
            out.append((f"P8 f-strings (this python's parser, not newer_fstrings): {name}", refused is bool(want),
                        f"{src} refused={refused}"))
    return out


def main() -> int:
    os.umask(0o022)
    results, broken = [], False
    # Under /tmp, not $TMPDIR: the loopback's notify socket sits ~80 bytes
    # below the base, and an AF_UNIX path holds 107. selftest-split's
    # per-instance TMPDIR pushed it past that (the M11 split run).
    with tempfile.TemporaryDirectory(prefix="mh-", dir="/tmp") as d:
        base = pathlib.Path(d)
        for case in (case_matrix, case_real_path, case_real_path_tls, case_causes, case_units, case_receive, case_hygiene, case_install,
                     case_wsl, case_notify_url, case_inbox_image, case_loopback, case_loopback_gate, case_loopback_flags, case_tick_state_durable,
                     case_tick_custodian, case_evidence, case_ship_key_file, case_guards, case_install_guards,
                     case_install_repin, case_link, case_link_kinds, case_ingest, case_tag_refused, case_verify_tag_unit, case_status_signing,
                     case_install_link, case_install_link_loopback, case_repin, case_py310):
            try:
                got = case(base)
            except (Exception, SystemExit) as e:  # a fixture that breaks, or exits, is that function's failing line
                got = [(f"{case.__name__}: {type(e).__name__}: {e}", False, "")]
                broken = True
            # Printed as they come: a later function that takes the process down loses no earlier line.
            for name, ok, text in got:
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"),
                      flush=True)
            results += got
    bad = sum(not ok for _, ok, _ in results)
    # A function that broke gave none of its cases: no count line, so the
    # manifest's count cannot be met by the cases that did run.
    if not broken:
        print(f"MONITORHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
