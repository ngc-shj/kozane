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
checks (S41, T42).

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


def main() -> int:
    os.umask(0o022)
    results = []
    with tempfile.TemporaryDirectory(prefix="mh-") as d:
        base = pathlib.Path(d)
        for case in (case_matrix, case_real_path, case_causes, case_units, case_receive, case_hygiene, case_install,
                     case_wsl):
            results += case(base)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {str(text).strip()[:3000]}"))
    print(f"MONITORHOST-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
