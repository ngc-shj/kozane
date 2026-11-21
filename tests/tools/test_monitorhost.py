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
5xx, hung, refused; kozane-notify hung; the token at the stub and in no
process's cmdline or environ; a foreign uid refused, kozane-mon's
accepted; kozane-notify's normalisation; the token file's mode); every
cause code from sigsum-monitor's source reaching the stub as itself
(T103, T110); the payload's bound; the rendered units (systemd-analyze
verify and its unknown-directive deny, OnFailure='s one alert, the budget
pairs, T47, T86, T101); receive (the key binds the gateway, the count cap,
CAPTURE_MAX, SSH_ORIGINAL_COMMAND, capture-ship's acknowledgement); the
tick's inbox entry hygiene; install's accounts, files, pins and WSL
checks (S41, T42); install --prefix (the rehearsal's loopback, C8 legs 4, 5
and 7): the gate, the rehearsal accounts and the prefix's own passwd and
group, everything under the prefix, the loopback sshd's configuration, the
units, and the key line's forced command and each unit's ExecStart run as
install rendered them, against the prefix it made (the accounts' ids there
replaced by the test's own, as everywhere under the seam; sshd, PAM and
systemd themselves are the rehearsal's).

Usage: python3 tests/tools/test_monitorhost.py
Prints "MONITORHOST-CASES <n>" and exits non-zero on any mismatch.
"""

import ast
import base64
import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/tools"))
import gate_fixture as GF  # noqa: E402

TREE_FILES = ("tools/monitorhost", "tools/hostspec.py", "tools/safecopy.py", "tools/sigsum-monitor",
              "tools/capture-ship", "crates/layout/src/lib.rs")
UID, GID = os.getuid(), os.getgid()
CAPTURE_MAX = 64 << 20
INBOX_MAX = 32
TOKEN = "SYNTHETIC-token-" + secrets.token_hex(16)
FID = "0123456789abcdef"

# The stand-in sigsum-monitor: logs its argv; `receive` exits 2 when told
# to fail; `run` prints `out`, then exits `exit` or kills itself.
FAKE_MON = r'''#!/usr/bin/env python3
import json, os, signal, sys
conf = json.load(open(os.environ["FAKE_MON"]))
with open(conf["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
if sys.argv[1] == "receive":
    sys.exit(2 if conf.get("fail_receive") else 0)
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
    s["mounted"] = True
elif name == "fallocate":
    pathlib.Path(argv[-1]).write_bytes(b"")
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
                  "run/kozane-notify", "etc/kozane/notify"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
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

    def monitor(self, **conf):
        self.mon_conf.write_text(json.dumps({"log": str(self.mon_log), **conf}))

    def p(self, fixed: str) -> pathlib.Path:
        return self.root / fixed.lstrip("/")

    def seam(self) -> list:
        return ["--root", str(self.root), "--trusted-uid", str(UID)]

    def mh(self, *args, stdin: bytes = b"", env: dict = None, timeout: float = 120) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/monitorhost"), *map(str, args), *self.seam()],
                           input=stdin, capture_output=True, timeout=timeout,
                           env={**os.environ, "FAKE_MON": str(self.mon_conf), **(env or {})})
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")

    def tick(self, *extra, timeout: float = 5) -> tuple:
        rc, out, err = self.mh("tick", "--monitor", self.mon, "--notify-timeout", timeout, *extra)
        return rc, out + err

    def receive(self, data: bytes, gateway: str = "gw1", **env) -> tuple:
        return self.mh("receive", gateway, stdin=data, env=env)

    def notify(self, *extra) -> subprocess.Popen:
        """The real kozane-notify, once it listens."""
        p = subprocess.Popen([sys.executable, "-B", str(self.tree / "tools/monitorhost"), "notify", *map(str, extra),
                              *self.seam()], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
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

    def put_entry(self, name: str, data: bytes = None) -> pathlib.Path:
        p = self.p("/var/spool/kozane/inbox/segments") / name
        p.write_bytes(segment() if data is None else data)
        p.chmod(0o640)
        return p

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
    request until released. Scans every process's cmdline and environ for
    the token while kozane-notify waits on it."""

    def __init__(self, status: int = 200, hang: bool = False):
        self.requests, self.leaks, self.release = [], [], threading.Event()
        stub = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                stub.requests.append((self.path, dict(self.headers), body.decode()))
                stub.leaks += token_holders()
                if hang:
                    stub.release.wait(30)
                self.send_response(status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/hb/kozane"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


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

        for i in range(INBOX_MAX):
            w.receive(segment())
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
        w.notify()
        rc, text = w.tick()
        req = stub.requests
        out.append(("real path: stub 2xx: the tick exits 0, the payload in the body",
                    rc == 0 and len(req) == 1 and req[0][0] == "/hb/kozane"
                    and req[0][2] == "kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n", text + repr(req)))
        out.append(("real path: the token reaches the stub as the bearer token",
                    len(req) == 1 and req[0][1].get("Authorization") == f"Bearer {TOKEN}", repr(req)))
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

        # kozane-notify's own rule over what reaches it (S45).
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        s.settimeout(5)
        s.connect(str(w.p("/run/kozane-notify/notify.sock")))
        s.send(f"kozane-tick v1 exit=300 dropped=0\ncause {'x' * 40} new gw1\ncause spool-quota new gw1\n".encode())
        reply = s.recv(64)
        s.close()
        body = stub.requests[-1][2]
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

    w = World(base, "real-refused")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    try:
        w.http_conf(f"http://127.0.0.1:{port}/hb")
        w.notify("--adapter-timeout", 2)
        rc, text = w.tick()
        out.append(("real path: connection refused: the tick exits non-zero",
                    rc != 0 and "ConnectionRefusedError" in text, text))
    finally:
        w.stop()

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
                    r.returncode == 0 and (r.stdout + r.stderr).strip() == "", r.stdout + r.stderr))
        bad = udir / "kozane-monitor.service"
        bad.write_text(units["kozane-monitor.service"].replace("[Service]\n", "[Service]\nBogusDirective=1\n"))
        r = subprocess.run([analyze, "verify", "--man=no", str(bad)], capture_output=True, text=True, timeout=120)
        out.append(("T47 deny: an unknown directive is reported", "Unknown key" in r.stdout + r.stderr,
                    r.stdout + r.stderr))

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
    rc, so, se = w.receive(seg)
    out.append(("receive: key A naming A is stored and acknowledged with exactly `stored <sha256>`",
                rc == 0 and so == f"stored {hashlib.sha256(seg).hexdigest()}\n"
                and w.entries() == ["00000000000000000001.gw1.seg"]
                and (w.p("/var/spool/kozane/inbox/segments") / w.entries()[0]).read_bytes() == seg, so + se))
    names = []
    for value in ("receive gw2", "tick", "; touch /tmp/monitorhost-pwned", "", "notify --deliver-file /tmp/x"):
        rc, so, se = w.receive(seg, SSH_ORIGINAL_COMMAND=value)
        names.append((rc, so == f"stored {hashlib.sha256(seg).hexdigest()}\n"))
    out.append(("receive: each SSH_ORIGINAL_COMMAND variant is ignored (stored for gw1 as without it)",
                names == [(0, True)] * 5 and w.entries() == [f"{n:020d}.gw1.seg" for n in range(1, 7)]
                and not os.path.exists("/tmp/monitorhost-pwned"), repr(names) + repr(w.entries())))

    w = World(base, "receive-cap")
    results = [w.receive(segment())[0] for _ in range(INBOX_MAX)]
    rc, so, se = w.receive(segment())
    out.append(("receive: the count cap: INBOX_MAX entries are taken", results == [0] * INBOX_MAX
                and len(w.entries()) == INBOX_MAX, repr(results)))
    out.append(("receive deny: one over the count cap is refused and counted",
                rc == 1 and "the most it takes" in se and len(w.entries()) == INBOX_MAX
                and w.p("/var/spool/kozane/inbox/state/refused").read_text() == "1\n", se))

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
    ssh = w.bin / "ssh"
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
    def __init__(self, base: pathlib.Path, name: str):
        self.w = World(base, name)
        self.root = self.base_root = self.w.base / "host"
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

    def run(self, *extra, uid_base: int = 50000, fp: str = None, url: str = "https://hc.example/ping/kozane") -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.w.tree / "tools/monitorhost"), "install",
                            "--uid-base", str(uid_base), "--notify-url", url, "--notify-token", str(self.w.base / "token"),
                            "--ship-key", "gw1", str(self.w.base / "gw1.pub"), fp or self.fp, *extra,
                            "--root", str(self.root), "--trusted-uid", str(UID)], capture_output=True, text=True,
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
    (i.w.base / "token").write_text("SYNTHETIC-other-token\n")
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
            ("wsl-mode", lambda i: i.p("/mnt/wsl").chmod(0o777), "/mnt/wsl (uid"),
            ("wsl-owner", lambda i: (i.p("/mnt/c").rmdir(), UID)[1], "/mnt/wsl (uid")):
        rc, text = shape(name, make)
        out.append((f"WSL deny: {name} refuses before anything is written",
                    rc == 1 and needle in text and "would make" not in text, text))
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

    def __init__(self, base: pathlib.Path, name: str, launcher: bytes | None = b"", prefix: str = PREFIX):
        super().__init__(base, name)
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
                    r.returncode == 0 and (r.stdout + r.stderr).strip() == "", r.stdout + r.stderr))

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
                    and [c[:2] for c in i.w.mon_calls()] == [["receive", "gw1"], ["run", "--state"]]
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


def main() -> int:
    os.umask(0o022)
    results = []
    with tempfile.TemporaryDirectory(prefix="mh-") as d:
        base = pathlib.Path(d)
        for case in (case_matrix, case_real_path, case_causes, case_units, case_receive, case_hygiene, case_install,
                     case_wsl, case_loopback, case_loopback_gate, case_loopback_flags):
            results += case(base)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"))
    print(f"MONITORHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
