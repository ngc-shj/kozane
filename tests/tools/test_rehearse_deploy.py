"""tools/rehearse-deploy (M10 deploy plan C8, D10, N3, T24, T26).

The rehearsal itself is the owner's, on gx10 and the WSL2 client host
(VE31, VE34); what runs here is everything that judges it:

- each assertion on recorded transcripts, passing and failing (T24). The
  transcripts are SYNTHETIC, shaped like the real ones: the console's
  "\\r\\r\\n" ends, the ` seq=<n>` trailer audit prints on every line, ready
  lines included (crates/pds/audit), other PDs' ready lines landing
  mid-line (tests/integration/run.py), curl's `-w` trailer, the S1 probe's
  lines, the restart's boot IDs and unit states, nv's output;
- the console verdict: the whole derived view judged, only the policy
  lines kept;
- the production inventory (N3) on a fake root: unchanged allows; a
  changed byte (mtime kept), mode, mtime, a new file and a removed one
  each deny;
- the manifest: each item appended before its object, production paths,
  foreign units, client units outside a client manifest and unsafe
  prefixes refused; client-setup's own state and units (F9);
- the log (S2): made new under root-only parents, and every later phase
  refusing a log or file that is not root's, is writable by others or is
  a link, and an edited prefix or work path;
- the verdict behind REHEARSAL-OK, the REHEARSAL-OK commit and the C9
  evidence block's parser and its ties to a fixture release (a manifest
  with tools/release's keys, its proof), the bundle's proof and the
  rehearsal log (T26), host-check's fields in its real output shape;
- the CLI under the hostspec seam in tests/tools/test_host_setup.py's
  World (a throwaway committed tree and a fake host on PATH): prepare
  refuses while kozane-vm.service or the provisioning swtpm is active and
  creates nothing; client-keys refuses over existing client state;
  teardown removes the manifest's items through host-setup, and host-check
  clean, the inventory and git status pass, or the inventory denies;
  finish reads the client's results only through safecopy; the seam is
  refused as root (simulated euid 0).

Usage: python3 -B tests/tools/test_rehearse_deploy.py
Prints "REHEARSE-CASES <n>" and exits non-zero on any mismatch.
"""

import argparse
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import test_host_setup as THS  # noqa: E402


def load_rehearse(path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


RD = load_rehearse(ROOT / "tools/rehearse-deploy")

COMMIT = "1" * 40
FIRMWARE = "c" * 64
BOOT_A, BOOT_B = "0b6b9a3e-6f0e-4c1e-9d55-2f3c1a7e8b01", "7c2d4e5f-1a2b-4c3d-8e9f-0a1b2c3d4e5f"
NAME = "000b" + "ab" * 32

# SYNTHETIC console text: QEMU's line ends, audit's trailer on every line
# it prints (ready lines too), and another PD's ready line landing inside
# the policy line.
CONSOLE_OK = ("hs: ready seq=3\r\r\npolicy: accepted versaudit: ready seq=1\r\r\nion=0 slot=A lost=0 seq=41\r\r\n"
              "policy: release_seq=2 lost=0 seq=42\r\r\npolicy: ready seq=43\r\r\n")
HALTED = "audit: src=tls Halted reason=3 lost=0 seq=44\r\r\n"
CURL_OK = "kozane backend\n\ncurl: http=200\n"
SOCK = "/opt/kozane-rehearsal/run/kozane-swtpm/tpm.sock"
PROBE_OK = (f"socket path={SOCK} exists=yes\nprobe uid=1000 path={SOCK} result=EACCES\n"
            f"socket path={SOCK}.ctrl exists=yes\nprobe uid=1000 path={SOCK}.ctrl result=EACCES\n")
RESTART_OK = (f"boot_id_before={BOOT_A}\nboot_id_after={BOOT_B}\nunit kozane-psk.service=active\n"
              "unit kozane-net.service=active\n")
REPROVISION_OK = ("nv_without_delete_keys_exit=1\nnv_without_delete_keys=provision: NV index 0x1500016 already exists; "
                  "deleting it needs both operators' delete authorizations (--delete-keys)\n"
                  f"nv_with_delete_keys_exit=0\nnv_ctr_name={NAME}\nnv_base_name={NAME}\nreset_at_provision=0\n")
SEAMS0_OK = ("nodehost_package_exit=0\ncheck_image_exit=0\nverify_package_node_exit=0\nkeyhost_release_exit=0\n"
             f"manifest_seams=0\nmanifest_commit={COMMIT}\n")
PIN_OK = f"kozane-vm: pinned firmware {FIRMWARE} from release_seq 2\n"
CLEAN_OK = "root=/\nok CL-paths\nok CL-prefix\nok CL-units\nok CL-processes\nchecks=4\n"


def fails(fn, *args) -> str | None:
    """The assertion's Failed message, or None when it passes."""
    try:
        fn(*args)
    except RD.Failed as e:
        return str(e)
    return None


def refusal(fn, *args, refused=None) -> str:
    """The Refused message, or "" when `fn` passes."""
    try:
        fn(*args)
    except refused or RD.Refused as e:
        return str(e)
    return ""


def assertion_cases() -> list:
    out = []

    def allow(name, fn, *args):
        why = fails(fn, *args)
        out.append((f"allow: {name}", why is None, why or ""))

    def deny(name, needle, fn, *args):
        why = fails(fn, *args)
        out.append((f"deny: {name}", why is not None and needle in why, why or "passed"))

    allow("curl: the backend's body through the tunnel", RD.assert_curl, CURL_OK)
    deny("curl: another body", "not the backend's", RD.assert_curl, "kozane backenD\n\ncurl: http=200\n")
    deny("curl: HTTP 502", "not the backend's", RD.assert_curl, "kozane backend\n\ncurl: http=502\n")
    deny("curl: a timeout", "not the backend's", RD.assert_curl, "curl exited 28: Connection timed out\n")

    allow("console: v0 from slot A and the release_seq, with trailers on every line and an interleaved ready line",
          RD.assert_console, CONSOLE_OK, "2")
    deny("console: no accepted line", "accepted version=0", RD.assert_console,
         CONSOLE_OK.replace("slot=A", "slot=B"), "2")
    deny("console: another release_seq", "release_seq=3", RD.assert_console, CONSOLE_OK, "3")
    deny("console: a rejected line", "rejected", RD.assert_console,
         CONSOLE_OK + "policy: rejected version=1 slot=B reason=Proof lost=0 seq=45\r\r\n", "2")
    deny("console: policy unavailable", "policy: unavailable", RD.assert_console,
         CONSOLE_OK + "policy: unavailable reason=NoSlot current=unknown lost=0 seq=45\r\r\n", "2")
    deny("console: a PD halted", "Halted", RD.assert_console, CONSOLE_OK + HALTED, "2")
    # The trailer is a trailer only at the line's end: ` seq=` inside a line
    # is text, and a line holding it is not the line looked for.
    deny("console: a seq= inside the line is not a trailer", "release_seq=2 lost=0", RD.assert_console,
         CONSOLE_OK.replace("policy: release_seq=2 lost=0 seq=42", "policy: release_seq=2 seq=42 lost=0"), "2")
    view = RD.console_view("policy: x seq=5 y seq=6\r\r\n")
    out.append(("allow: console view strips only the trailer at the line's end", view == "policy: x seq=5 y\n", view))

    allow("pin-firmware: the release's release_seq", RD.assert_pin, PIN_OK, "2")
    deny("pin-firmware: another release_seq", "pinned release_seq 2", RD.assert_pin, PIN_OK, "3")
    deny("pin-firmware: a refusal", "pin-firmware printed", RD.assert_pin, "kozane-vm: pin-firmware: refused: x\n", "2")

    allow("swtpm: both sockets refuse the invoking uid (S1)", RD.assert_swtpm_eacces, PROBE_OK)
    deny("swtpm: the control socket accepts", "gave ok", RD.assert_swtpm_eacces,
         PROBE_OK.replace(f"{SOCK}.ctrl result=EACCES", f"{SOCK}.ctrl result=ok"))
    deny("swtpm: the socket is missing (EACCES of a 0700 directory proves nothing)", "was not seen as a socket",
         RD.assert_swtpm_eacces, PROBE_OK.replace(f"{SOCK}.ctrl exists=yes", f"{SOCK}.ctrl exists=no"))
    deny("swtpm: the probe ran as root", "ran as root", RD.assert_swtpm_eacces, PROBE_OK.replace("uid=1000", "uid=0"))
    deny("swtpm: no control-socket probe", "no probe of the control socket", RD.assert_swtpm_eacces,
         "\n".join(PROBE_OK.splitlines()[:2]) + "\n")

    allow("restart: another boot ID and both units active (scenario 4)", RD.assert_restart, RESTART_OK)
    deny("restart: the same boot ID", "did not restart", RD.assert_restart, RESTART_OK.replace(BOOT_B, BOOT_A))
    deny("restart: kozane-net.service failed", "kozane-net.service", RD.assert_restart,
         RESTART_OK.replace("kozane-net.service=active", "kozane-net.service=failed"))
    deny("restart: no boot ID after", "not both boot IDs", RD.assert_restart,
         RESTART_OK.replace(f"boot_id_after={BOOT_B}", "boot_id_after="))
    deny("restart: a boot ID that is no UUID", "not both boot IDs", RD.assert_restart,
         RESTART_OK.replace(f"boot_id_after={BOOT_B}", "boot_id_after=not-a-boot-id"))

    allow("reprovision: refused without the delete keys, done with them (scenario 3)", RD.assert_reprovision,
          REPROVISION_OK)
    deny("reprovision: nv without the delete keys passed", "not refused", RD.assert_reprovision,
         REPROVISION_OK.replace("nv_without_delete_keys_exit=1", "nv_without_delete_keys_exit=0"))
    deny("reprovision: refused for another reason", "another reason", RD.assert_reprovision,
         REPROVISION_OK.replace("already exists", "is missing"))
    deny("reprovision: nv with the delete keys failed", "with the delete keys exited", RD.assert_reprovision,
         REPROVISION_OK.replace("nv_with_delete_keys_exit=0", "nv_with_delete_keys_exit=1"))
    deny("reprovision: no NV Names", "nv_base_name", RD.assert_reprovision,
         REPROVISION_OK.replace(f"nv_base_name={NAME}\n", ""))

    allow("seams0: every step, SEAMS=0, the commit", RD.assert_seams0, SEAMS0_OK, COMMIT)
    for step in ("nodehost_package", "check_image", "verify_package_node", "keyhost_release"):
        deny(f"seams0: {step} failed", step, RD.assert_seams0, SEAMS0_OK.replace(f"{step}_exit=0", f"{step}_exit=1"),
             COMMIT)
    deny("seams0: a seams release", "seams='1'", RD.assert_seams0, SEAMS0_OK.replace("seams=0", "seams=1"), COMMIT)
    deny("seams0: another commit", "names commit", RD.assert_seams0, SEAMS0_OK, "2" * 40)

    allow("host-check clean: every check ok", RD.assert_host_clean, CLEAN_OK, 0)
    failed = CLEAN_OK.replace("ok CL-prefix", "FAIL CL-prefix: the rehearsal prefix /opt/kozane-rehearsal exists")
    deny("host-check clean: a FAIL line, exit 1", "exit 1: FAIL CL-prefix", RD.assert_host_clean, failed, 1)
    deny("host-check clean: a FAIL line, exit 0", "exit 0 beside FAIL CL-prefix", RD.assert_host_clean, failed, 0)
    deny("host-check clean: exit 1 with every check ok", "exit 1", RD.assert_host_clean, CLEAN_OK, 1)
    deny("host-check clean: checks=0", "no checks=<n> line with n > 0", RD.assert_host_clean,
         "root=/\nchecks=0\n", 0)
    deny("host-check clean: no checks= line", "no checks=<n> line", RD.assert_host_clean, "root=/\n", 0)

    allow("git status: empty", RD.assert_git_clean, "")
    deny("git status: a modified file", "tools/keyhost", RD.assert_git_clean, " M tools/keyhost\n")
    return out


def client_python_cases() -> list:
    """The client host's Python may be 3.10 (Ubuntu 22.04's, what sudo
    runs): rehearse-deploy, and host-setup and client-setup it loads, must
    load and parse a client phase without tomllib (3.11)."""
    code = ("import sys, importlib.machinery, importlib.util\n"
            "sys.modules['tomllib'] = None\n"
            "loader = importlib.machinery.SourceFileLoader('rd', sys.argv[1])\n"
            "mod = importlib.util.module_from_spec(importlib.util.spec_from_loader('rd', loader))\n"
            "loader.exec_module(mod)\n"
            "print('loaded')\n")
    r = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT / "tools/rehearse-deploy")],
                       capture_output=True, text=True)
    out = [("client python: rehearse-deploy loads without tomllib", r.returncode == 0 and r.stdout == "loaded\n",
            r.stdout + r.stderr)]
    # What 3.10 lacks and the dev image's Python has, so no run here finds
    # it: shutil.rmtree's dir_fd (3.11) failed the owner's client teardown.
    # A top-level tomllib import only: a gateway-only function may take it.
    used = [f"{name}:{n}" for name in ("rehearse-deploy", "client-setup", "hostspec.py", "safecopy.py", "handoff.py")
            for n, line in enumerate((ROOT / "tools" / name).read_text().splitlines(), 1)
            if re.search(r"shutil\.rmtree\([^)]*dir_fd|^import tomllib\b|datetime\.UTC\b|hashlib\.file_digest", line)
            and not line.lstrip().startswith("#")]
    out.append(("client python: no Python 3.11 API in a client-side tool", used == [], " ".join(used)))
    return out


def dev_step_cases() -> list:
    """A dev-image step runs as root on the image's toolchain, fetching
    none, in the work directory; its seams build runs from the tree,
    where rust-toolchain.toml names the toolchain."""
    seen = []

    class Host:
        def change(self, argv, **kw):
            seen.append([str(a) for a in argv])

    class Run:
        host = Host()
        state = {"work": "/opt/kozane-rehearsal/work"}

    RD.dev(Run(), "prepare", {})
    argv = " ".join(seen[0]) if seen else ""
    out = [("dev step: root on the image's toolchain, none fetched",
            "--user 0:0 --network host --env RUSTUP_HOME=/home/dev/.rustup --env CARGO_HOME=/home/dev/.cargo "
            "--env RUSTUP_AUTO_INSTALL=0 " in argv and "-w /opt/kozane-rehearsal/work " in argv, argv)]
    src = (ROOT / "tools/rehearse-deploy").read_text()
    call = src[src.index('sh(["cargo", "build"'):]
    out.append(("dev step: the seams cargo build runs from the tree",
                call[:call.index("\n            if sh(")].rstrip().endswith("cwd=ROOT)"), call[:400]))
    return out


def console_verdict_cases() -> list:
    """T2: boot() judges the whole derived view and writes out only its
    policy lines; both halves through the one function."""
    out = []
    # Another audit line, neither ready nor a halt: judged, never copied.
    other = "audit: src=ingress WgBadMessage total=1 lost=0 seq=50\r\r\n"
    lines, problems = RD.console_verdict(CONSOLE_OK + other, "2")
    want = "policy: accepted version=0 slot=A lost=0\npolicy: release_seq=2 lost=0\n"
    out.append(("allow: console verdict: the transcript holds only policy lines", problems == [] and lines == want,
                repr((lines, problems))))
    lines, problems = RD.console_verdict(CONSOLE_OK + other + HALTED, "2")
    out.append(("deny: console verdict: a PD halted outside the policy lines",
                any("Halted reason=3" in p for p in problems) and lines == want, repr((lines, problems))))
    why = fails(RD.assert_no_problems, problems)
    out.append(("deny: console verdict's problems fail the console check", why is not None and "Halted" in why,
                why or "passed"))
    return out


def inventory_cases(base: pathlib.Path) -> list:
    out = []
    root = base / "inv"
    seam = H.Seam(str(root), os.getuid())
    (root / "etc/kozane/release-keys").mkdir(parents=True)
    (root / "etc/kozane/host.conf").write_text("cpuset=8-11\noutside_host_address=none\nuplink=enP7s7\n")
    (root / "etc/kozane/release-keys/ed25519.pub").write_text("SYNTHETIC\n")
    (root / "var/lib/kozane").mkdir(parents=True)
    os.symlink("/dev/null", root / "var/lib/kozane/link")
    before = RD.inventory(seam)
    out.append(("inventory: every production path is recorded, absent ones as absent",
                all(p in before for p in H.PRODUCTION) and before["/opt/kozane-qemu"] == {"type": "absent"}
                and before["/etc/kozane/host.conf"]["type"] == "file"
                and before["/var/lib/kozane/link"] == {**before["/var/lib/kozane/link"], "type": "link",
                                                       "target": "/dev/null"}, json.dumps(before)[:400]))
    why = fails(RD.assert_inventory, before, RD.inventory(seam))
    out.append(("allow: inventory unchanged", why is None, why or ""))

    conf = root / "etc/kozane/host.conf"

    def deny(name, needle, change, undo):
        change()
        why = fails(RD.assert_inventory, before, RD.inventory(seam))
        undo()
        out.append((f"deny: inventory {name}", why is not None and needle in why, why or "passed"))

    st = conf.stat()
    text = conf.read_text()

    def same_mtime(new_text):
        conf.write_text(new_text)
        os.utime(conf, ns=(st.st_atime_ns, st.st_mtime_ns))
    deny("a changed byte, mtime kept", "/etc/kozane/host.conf: sha256 changed",
         lambda: same_mtime(text.replace("8-11", "8-12")), lambda: same_mtime(text))
    deny("a mode", "/etc/kozane/host.conf: mode changed", lambda: conf.chmod(0o600), lambda: conf.chmod(st.st_mode & 0o777))
    deny("an mtime", "/etc/kozane/host.conf: mtime_ns changed", lambda: os.utime(conf, ns=(st.st_atime_ns, 1)),
         lambda: os.utime(conf, ns=(st.st_atime_ns, st.st_mtime_ns)))
    pin = root / "etc/kozane/firmware.pin"
    dir_st = (root / "etc/kozane").stat()

    def keep_dir():
        os.utime(root / "etc/kozane", ns=(dir_st.st_atime_ns, dir_st.st_mtime_ns))
    deny("a new file", "/etc/kozane/firmware.pin is new", lambda: (pin.write_text("x\n"), keep_dir()),
         lambda: (pin.unlink(), keep_dir()))
    key = root / "etc/kozane/release-keys/ed25519.pub"
    keys_st = key.parent.stat()
    deny("a removed file", "/etc/kozane/release-keys/ed25519.pub is gone", lambda: key.rename(base / "moved"),
         lambda: ((base / "moved").rename(key), os.utime(key.parent, ns=(keys_st.st_atime_ns, keys_st.st_mtime_ns))))
    deny("a production path created", "/opt/kozane-qemu appeared", lambda: (root / "opt/kozane-qemu").mkdir(parents=True),
         lambda: shutil.rmtree(root / "opt"))
    why = fails(RD.assert_inventory, before, RD.inventory(seam))
    out.append(("allow: inventory unchanged after every undo", why is None, why or ""))
    return out


def manifest_cases(base: pathlib.Path) -> list:
    out = []
    path = base / "manifest"
    m = RD.Manifest.create(path, "/opt/kozane-rehearsal")
    m.add("path", "/srv/build/rehearsal")
    m.add("path", "/var/lib/kozane-rehearsal-x")
    m.add("unit", "kozane-rehearsal-vm.service")
    m.add("unit", "kozane-rehearsal-vm.service")
    parsed = H.parse_manifest(path.read_text())
    out.append(("allow: manifest items parse as hostspec's format, each once, a path beside production included",
                parsed == {"prefix": "/opt/kozane-rehearsal", "paths": ["/srv/build/rehearsal", "/var/lib/kozane-rehearsal-x"],
                           "units": ["kozane-rehearsal-vm.service"]}, path.read_text()))
    for name, kind, value, needle in (
            ("a production path", "path", "/var/lib/kozane/node/slot-a.bin", "touches the production path"),
            ("a path above production", "path", "/etc", "touches the production path"),
            ("the production unit", "unit", "kozane-vm.service", "is not a rehearsal unit"),
            ("a client unit in a gateway manifest", "unit", "kozane-psk.service", "a client unit, in a gateway manifest"),
            ("a relative path", "path", "srv/x", "not a plain absolute path")):
        text = path.read_text()
        try:
            m.add(kind, value)
            got = "added"
        except (RD.Refused, ValueError) as e:
            got = str(e)
        out.append((f"deny: manifest item {name}", needle in got and path.read_text() == text, got))
    cpath = base / "client-manifest"
    cm = RD.Manifest.create(cpath, "/opt/kozane-rehearsal", client=True)
    for s in RD.CLIENT_STATE:
        cm.add("path", s)
    for u in RD.CLIENT_UNITS:
        cm.add("unit", u)
    parsed = H.parse_manifest(cpath.read_text())
    out.append(("allow: a client manifest lists the client state and units",
                parsed["paths"] == list(RD.CLIENT_STATE) and parsed["units"] == list(RD.CLIENT_UNITS), cpath.read_text()))
    try:
        cm.add("path", "/etc/kozane/vm.conf")
        got = "added"
    except RD.Refused as e:
        got = str(e)
    out.append(("deny: a client manifest item in /etc/kozane that is no client state", "touches the production path" in got,
                got))
    try:
        m.add("path", "/etc/kozane/client.conf")
        got = "added"
    except RD.Refused as e:
        got = str(e)
    out.append(("deny: the client's state in a gateway manifest", "touches the production path" in got, got))
    for name, prefix, needle in (
            ("/", "/", "two levels deep"), ("/opt", "/opt", "two levels deep"),
            ("not a rehearsal directory", "/srv/data", "must start with kozane-rehearsal"),
            ("under production", "/var/lib/kozane/kozane-rehearsal", "touches the production path"),
            ("under /etc", "/etc/x/kozane-rehearsal", "touches the system path"),
            ("a client key directory", "/var/lib/kozane-psk/kozane-rehearsal", "touches the system path"),
            ("dot-dot", "/opt/../kozane-rehearsal", "plain absolute path")):
        got = refusal(RD.check_prefix, prefix)
        out.append((f"deny: prefix {name}", needle in got, got))
    got = refusal(RD.check_prefix, "/opt/kozane-rehearsal")
    out.append(("allow: prefix /opt/kozane-rehearsal", got == "", got))
    return out


def client_setup_constants_cases(base: pathlib.Path) -> list:
    """F9: rehearse-deploy takes the client's state and units from
    client-setup itself, so a unit added there alone reaches the
    refusal over a configured client and the client manifest."""
    out = []
    t = base / "f9-tree"
    (t / "tools").mkdir(parents=True)
    for name in ("rehearse-deploy", "host-setup", "client-setup", "handoff.py"):
        shutil.copy2(ROOT / "tools" / name, t / "tools" / name)
    cs = t / "tools/client-setup"
    text = cs.read_text()
    old = 'UNITS = ("kozane-psk.service", "kozane-net.service")\n'
    cs.write_text(text.replace(old, 'UNITS = ("kozane-psk.service", "kozane-net.service", "kozane-extra.service")\n'))
    rd = load_rehearse(t / "tools/rehearse-deploy")
    (base / "f9-root").mkdir()
    seam = H.Seam(str(base / "f9-root"), os.getuid())

    def fake_run(enabled: set):
        host = type("Host", (), {"rc": staticmethod(lambda cmd: (0, "enabled") if cmd[-1] in enabled
                                                    else (1, "disabled"))})()
        return type("Run", (), {"seam": seam, "host": host})()
    got = refusal(rd.refuse_client_state, fake_run({"kozane-extra.service"}), refused=rd.Refused)
    out.append(("deny: a unit added only in client-setup reaches the refusal over a configured client",
                old in text and "kozane-extra.service enabled" in got, got))
    got = refusal(rd.refuse_client_state, fake_run(set()), refused=rd.Refused)
    out.append(("allow: no client unit enabled or active", got == "", got))
    cm = rd.Manifest.create(base / "f9-manifest", "/opt/kozane-rehearsal", client=True)
    got = refusal(cm.add, "unit", "kozane-extra.service", refused=rd.Refused)
    out.append(("allow: a unit added only in client-setup is a client manifest's item", got == "", got))
    return out


# ---------------------------------------------------------------- the log (S2)


def ns(root: pathlib.Path, log: pathlib.Path, uid: int = None) -> argparse.Namespace:
    return argparse.Namespace(root=str(root), trusted_uid=os.getuid() if uid is None else uid, log=str(log))


PREFIX = "/opt/kozane-rehearsal"
LATER = {"gateway": ("gateway", "reprovision", "seams0", "teardown", "finish"),
         "client": ("client", "resume", "client-teardown")}


def log_cases(base: pathlib.Path) -> list:
    out = []
    root = base / "log-root"
    root.mkdir()
    seam = H.Seam(str(root), os.getuid())
    logs = base / "logs"
    logs.mkdir(mode=0o755)

    def gateway_log(name: str) -> pathlib.Path:
        log = logs / name
        run = RD.Run(ns(root, log), "prepare")
        run.start(PREFIX, {"prefix": PREFIX, "commit": COMMIT, "work": str(seam.p(f"{PREFIX}/work"))}, {})
        run.write("results.txt", "ok pin-firmware\n", append=True)
        return log

    def client_log(name: str) -> pathlib.Path:
        log = logs / name
        RD.Run(ns(root, log), "client-keys").start(PREFIX, {"prefix": PREFIX})
        return log

    def load(log: pathlib.Path, phase: str = "teardown", uid: int = None) -> str:
        return refusal(RD.Run, ns(root, log, uid), phase)

    log = gateway_log("gw")
    st = {p: os.lstat(log / p) for p in ("", "inbox", "outbox", "state.json", "manifest", "inventory-before.json")}
    shape = all(s.st_uid == os.getuid() for s in st.values()) \
        and [st[p].st_mode & 0o7777 for p in st] == [0o755, 0o755, 0o755, 0o644, 0o644, 0o644]
    got = [f"{phase}: {why}" for phase in LATER["gateway"] if (why := load(log, phase))]
    out.append(("allow: an untouched gateway log passes every later gateway phase's guards", shape and got == [],
                repr(got)))
    clog = client_log("cl")
    got = [f"{phase}: {why}" for phase in LATER["client"] if (why := load(clog, phase))]
    out.append(("allow: an untouched client log passes every later client phase's guards", got == [], repr(got)))

    got = refusal(RD.Run, ns(root, log), "prepare")
    out.append(("deny: prepare over an existing log", "exists; each rehearsal makes its own new log directory" in got,
                got))
    open_dir = base / "logs-open"
    open_dir.mkdir()
    open_dir.chmod(0o775)
    got = refusal(RD.Run, ns(root, open_dir / "log"), "prepare")
    out.append(("deny: a log under a directory others can write", "lies under a directory a non-root user can write" in got
                and not (open_dir / "log").exists(), got))

    got = load(gateway_log("owner"), uid=os.getuid() + 1)
    out.append(("deny: a log not root's", f"{logs / 'owner'} is owned by uid {os.getuid()}, not root's" in got, got))
    log = gateway_log("dir-mode")
    log.chmod(0o775)
    got = load(log)
    out.append(("deny: a group-writable log", f"{log} has mode 0775" in got, got))
    log = gateway_log("state-mode")
    (log / "state.json").chmod(0o664)
    got = load(log)
    out.append(("deny: a group-writable state.json", f"{log}/state.json has mode 0664" in got, got))
    log = gateway_log("state-link")
    (log / "state.json").rename(log / "state.real")
    (log / "state.json").symlink_to(log / "state.real")
    got = load(log)
    out.append(("deny: state.json a link", f"{log}/state.json: Too many levels of symbolic links" in got, got))
    log = gateway_log("no-inventory")
    (log / "inventory-before.json").unlink()
    got = load(log)
    out.append(("deny: a gateway log without inventory-before.json", "inventory-before.json is missing" in got, got))

    def edited(name: str, **over) -> str:
        log = gateway_log(name)
        state = json.loads((log / "state.json").read_text())
        (log / "state.json").write_text(json.dumps({**state, **over}))
        return load(log)
    got = edited("prefix", prefix="/var/lib/kozane/kozane-rehearsal")
    out.append(("deny: state.json with an edited prefix", "touches the production path /var/lib/kozane (state.json)" in got,
                got))
    got = edited("work", work=str(seam.p("/opt/other/work")))
    out.append(("deny: state.json with an edited work path", "names the work directory" in got, got))
    return out


# ---------------------------------------------------------------- the verdict


def verdict_cases() -> list:
    out = []
    gw = "".join(f"ok {c}\n" for c in RD.GATEWAY_CHECKS)
    cl = "".join(f"ok {c}\n" for c in RD.CLIENT_CHECKS)
    out.append(("allow: verdict with every check ok on both hosts", RD.verdict(gw, cl) == [], str(RD.verdict(gw, cl))))
    for name, g, c, needle in (
            ("a gateway check missing", gw.replace("ok reprovision\n", ""), cl, "gateway: reprovision never ran"),
            ("a client check missing", gw, cl.replace("ok restart\n", ""), "client: restart never ran"),
            ("no client results", gw, "", "client: curl never ran"),
            ("a failure then a pass", gw + "FAIL console: x\n", cl, "gateway: console failed"),
            ("a malformed line", gw, cl + "maybe curl\n", "results line")):
        got = RD.verdict(g, c)
        out.append((f"deny: verdict with {name}", any(needle in p for p in got), str(got)))
    log = f"... \nREHEARSAL-OK {COMMIT}\n"
    out.append(("allow: REHEARSAL-OK commit", fails(RD.rehearsal_ok_commit, log) is None
                and RD.rehearsal_ok_commit(log) == COMMIT, log))
    for name, text in (("none", "rehearse-deploy: no REHEARSAL-OK\n"), ("two", log + log),
                       ("no commit", "REHEARSAL-OK dirty\n")):
        why = fails(RD.rehearsal_ok_commit, text)
        out.append((f"deny: REHEARSAL-OK {name}", why is not None and "not one naming a commit" in why, why or "passed"))
    return out


# ---------------------------------------------------------------- the C9 evidence (T26)


def release_keys() -> list:
    """tools/release's manifest keys, from its KEYS (manifest.rs)."""
    text = (ROOT / "tools/release/src/manifest.rs").read_text()
    body = re.search(r"pub const KEYS: \[&str; \d+\] = \[(.*?)\];", text, re.S)[1]
    return re.findall(r'"([a-z0-9_]+)"', body)


# SYNTHETIC: a release manifest with every key tools/release.py's `make`
# writes, in the canonical (sorted) form manifest.rs renders.
RELEASE_FIELDS = {
    "boot_desc_sha256": "b0" * 32, "cargo_lock_sha256": "c1" * 32, "commit": COMMIT,
    "dev_image": "dockerfile-sha256:" + "d2" * 32, "firmware_sha256": FIRMWARE, "kani": "0.66.0",
    "kozane_vm_sha256": "e3" * 32, "loader_img_sha256": "a4" * 32, "pcrs": ",".join(["5f" * 32] * 9),
    "release_seq": "2", "seams": "0", "verus": "absent", "version": "m10",
}
MANIFEST = "".join(f"{k}={v}\n" for k, v in sorted(RELEASE_FIELDS.items())).encode()


def proof(size: int, index: int | None) -> str:
    """A Sigsum proof in its ASCII form (SYNTHETIC values): leaf_index only
    for a tree of more than one leaf."""
    text = (f"version=2\nlog={'11' * 32}\nleaf={'22' * 32} {'33' * 64}\n\nsize={size}\nroot_hash={'44' * 32}\n"
            f"signature={'55' * 64}\ncosignature={'66' * 32} 1731500000 {'77' * 64}\n")
    return text + (f"\nleaf_index={index}\nnode_hash={'88' * 32}\n" if index is not None else "")


RELEASE_PROOF = proof(1300, 1240)
BUNDLE_PROOF = proof(1300, 1234)
REHEARSAL_LOG = f"rehearse-deploy: ok git-clean\nREHEARSAL-OK {COMMIT}\n"


def evidence(**over) -> str:
    fields = {"commit": COMMIT, "release_manifest_sha256": hashlib.sha256(MANIFEST).hexdigest(), "release_seq": "2",
              "bundle_leaf_index": "1234", "release_leaf_index": "1240", "rehearsal_ok": COMMIT, "root": "/",
              "pin_firmware": f"kozane-vm: pinned firmware {FIRMWARE} from release_seq 2",
              "host_check_install": "checks=61", "host_check_install_exit": "0",
              "host_check_start": "checks=75", "host_check_start_exit": "0",
              "console_policy": "policy: accepted version=0 slot=A lost=0",
              "console_release_seq": "policy: release_seq=2 lost=0",
              "curl_body_sha256": hashlib.sha256(RD.BACKEND_BODY).hexdigest(),
              "kzc_status": "kozane-net.service active; handshake 12s ago", "monitor_exit": "0"}
    fields.update(over)
    body = "".join(f"{k}={v}\n" for k, v in fields.items() if v is not None)
    return f"## C9 evidence\n\n{RD.EVIDENCE_BEGIN}\n{body}{RD.EVIDENCE_END}\n"


def check(text, manifest=MANIFEST, release_proof=RELEASE_PROOF, bundle_proof=BUNDLE_PROOF, log=REHEARSAL_LOG) -> list:
    try:
        return RD.check_evidence(RD.parse_evidence(text), manifest, release_proof=release_proof,
                                 bundle_proof=bundle_proof, rehearsal_log=log)
    except RD.Failed as e:
        return [str(e)]


OWN = ROOT / "tests/fixtures/own"
DEVIATION = ROOT / "docs/archive/review/kozane-m10-deploy-deviation.md"


def own_fields(own: pathlib.Path, evidence_text: str) -> set:
    """(source, key) of every field the OWN fixtures carry (N12): the node's
    image.toml (what published.img embeds), the release manifest, the C9
    evidence block, the rehearsal's state.json and inventory."""
    import tomllib

    def flat(d, prefix=""):
        for k, v in d.items():
            if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                for x in v:
                    yield from flat(x, f"{prefix}{k}.")
            elif isinstance(v, dict):
                yield from flat(v, f"{prefix}{k}.")
            else:
                yield f"{prefix}{k}"

    fields = {("image.toml", k) for k in flat(tomllib.loads((own / "node/image.toml").read_text()))}
    fields |= {("manifest", line.split("=", 1)[0])
               for line in (own / "release/release/manifest").read_text().splitlines() if "=" in line}
    fields |= {("evidence", k) for k in RD.parse_evidence(evidence_text)}
    fields |= {("state.json", k) for k in json.loads((own / "rehearsal-log/state.json").read_text())}
    for name in ("inventory-before.json", "inventory-after.json"):
        for e in json.loads((own / "rehearsal-log" / name).read_text()).values():
            fields |= {("inventory", k) for k in e}
            if e.get("sha256", "").startswith("redacted"):
                fields.add(("inventory", "sha256-of-root-only"))
    return fields


def privacy_problems(own: pathlib.Path, evidence_text: str) -> list:
    listed = {tuple(line.split()[:2]) for line in (own / "privacy.txt").read_text().splitlines()
              if line.strip() and not line.startswith("#")}
    try:
        fields = own_fields(own, evidence_text)
    except RD.Failed as e:
        return [f"the evidence: {e}"]
    problems = [f"unlisted field: {s} {k}" for s, k in sorted(fields - listed)]
    # A root-only secret's digest stays withheld in the committed inventory.
    for name in ("inventory-before.json", "inventory-after.json"):
        for path, e in json.loads((own / "rehearsal-log" / name).read_text()).items():
            if e.get("uid") == 0 and e.get("mode", 0) & 0o077 == 0 and e.get("type") == "file" \
                    and not str(e.get("sha256", "redacted")).startswith("redacted"):
                problems.append(f"{name}: {path} is root-only and its sha256 is not redacted")
    return problems


def own_cases(base: pathlib.Path) -> list:
    """C10's tie gate (T24, T26) over the committed OWN fixtures and C9's
    evidence in the deviation log, and the N12 privacy list."""
    out = []
    args = ["--release", OWN / "release/release", "--bundle-proof", OWN / "bundle/v0.proof",
            "--rehearsal-log", OWN / "rehearsal-log/rehearsal-ok"]

    def tie(doc, *extra):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), "check-evidence", str(doc),
                            *map(str, extra or args)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    rc, text = tie(DEVIATION)
    out.append(("own: C9's evidence ties to the OWN release, bundle proof and rehearsal log",
                rc == 0 and "ties to the fixture release" in text, text))
    gapless = base / "deviation-no-gap.md"
    gapless.write_text(re.sub(r"^REHEARSAL-GAP .*\n", "", DEVIATION.read_text(), flags=re.M))
    rc, text = tie(gapless)
    out.append(("own deny: the rehearsal at another commit without the owner's REHEARSAL-GAP line",
                rc != 0 and "no REHEARSAL-GAP line accepts the pair" in text, text))
    rc, text = tie(DEVIATION, *args[:-1], OWN / "rehearsal-log/absent")
    out.append(("own deny: a missing fixture fails by name", rc != 0 and "rehearsal-log/absent" in text, text))

    evidence_text = DEVIATION.read_text()
    got = privacy_problems(OWN, evidence_text)
    out.append(("own: every OWN field is on the privacy list (N12)", got == [], "\n".join(got)))
    copy = base / "own-copy"
    shutil.copytree(OWN, copy, ignore=shutil.ignore_patterns("published.img", "kozane-vm", "u-boot.bin", "v0.slot"))
    (copy / "node/image.toml").write_text((copy / "node/image.toml").read_text()
                                          + '\n[site]\nowner_email = "x@example.org"\n')
    got = privacy_problems(copy, evidence_text)
    out.append(("own deny: an unlisted field in the fixtures (N12)",
                "unlisted field: image.toml site.owner_email" in got, "\n".join(got)))
    (copy / "node/image.toml").write_text((OWN / "node/image.toml").read_text())
    inv = copy / "rehearsal-log/inventory-after.json"
    d = json.loads(inv.read_text())
    d["/etc/kozane/swtpm.key"]["sha256"] = "0" * 64
    inv.write_text(json.dumps(d))
    got = privacy_problems(copy, evidence_text)
    out.append(("own deny: a root-only secret's digest left in the inventory (N12)",
                any("/etc/kozane/swtpm.key is root-only" in p for p in got), "\n".join(got)))
    return out


def evidence_cases(base: pathlib.Path) -> list:
    out = []
    keys = release_keys()
    # Sorted as render sorts them (byte order), which KEYS' own listing is not.
    out.append(("allow: the fixture manifest carries exactly tools/release's keys, sorted",
                len(keys) == 13 and [line.split("=")[0] for line in MANIFEST.decode().splitlines()] == sorted(keys),
                repr(keys)))
    out.append(("allow: evidence parses and ties to the fixture release, the bundle proof and the rehearsal log",
                check(evidence()) == [], str(check(evidence()))))
    got = check(evidence(release_leaf_index="0"), release_proof=proof(1, None))
    out.append(("allow: evidence for a one-leaf proof, which has no leaf_index line", got == [], str(got)))
    got = check(evidence(console_policy="policy: accepted version=0 slot=A lost=0 seq=3",
                         console_release_seq="policy: release_seq=2 lost=0 seq=4"))
    out.append(("allow: evidence with the console lines as printed, their audit seq after", got == [], str(got)))
    other = "7" * 40
    try:
        got = RD.check_evidence(RD.parse_evidence(evidence(rehearsal_ok=other)), MANIFEST, release_proof=RELEASE_PROOF,
                                bundle_proof=BUNDLE_PROOF, rehearsal_log=f"REHEARSAL-OK {other}\n",
                                gaps=((other, COMMIT),))
    except RD.Failed as e:
        got = [str(e)]
    out.append(("allow: the rehearsal at another commit the owner's REHEARSAL-GAP accepts (T24)", got == [], str(got)))
    for name, kw, needle in (
            ("a key missing", {"text": evidence(monitor_exit=None)}, "lacks monitor_exit"),
            ("an unknown key", {"text": evidence().replace("root=/\n", "root=/\nnote=x\n")}, "not a known"),
            ("a key twice", {"text": evidence().replace("root=/\n", "root=/\nroot=/\n")}, "twice"),
            ("a malformed value", {"text": evidence(release_seq="two")}, "not of the form"),
            ("two blocks", {"text": evidence() + evidence()}, "2 evidence blocks"),
            ("the root seamed", {"text": evidence(root="/tmp/root")}, "not of the form"),
            ("the monitor failing", {"text": evidence(monitor_exit="1")}, "not of the form"),
            ("host-check install exited 1", {"text": evidence(host_check_install_exit="1")},
             "host_check_install_exit='1' is not of the form"),
            ("host-check start with checks=0", {"text": evidence(host_check_start="checks=0")},
             "host_check_start='checks=0' is not of the form"),
            ("host-check with an invented failed= field", {"text": evidence(host_check_install="checks=61 failed=0")},
             "is not of the form"),
            ("a fixture manifest one byte off", {"manifest": MANIFEST.replace(b"m10", b"m11")},
             "not the fixture manifest's sha256"),
            ("another release_seq", {"text": evidence(release_seq="3")}, "release_seq 3 is not the fixture's 2"),
            ("pin-firmware of another release_seq",
             {"text": evidence(pin_firmware=f"kozane-vm: pinned firmware {FIRMWARE} from release_seq 1")},
             "pin_firmware names another release_seq"),
            ("pin-firmware of another firmware",
             {"text": evidence(pin_firmware=f"kozane-vm: pinned firmware {'d' * 64} from release_seq 2")},
             f"the fixture's firmware_sha256 is {FIRMWARE}"),
            ("the console's release_seq off", {"text": evidence(console_release_seq="policy: release_seq=1 lost=0")},
             "console_release_seq"),
            ("another commit", {"text": evidence(commit="3" * 40, rehearsal_ok="3" * 40)}, "is not the fixture release's"),
            ("the rehearsal at another commit (T24)", {"text": evidence(rehearsal_ok="4" * 40)}, "the rehearsal ran at"),
            ("a seams fixture", {"manifest": MANIFEST.replace(b"seams=0", b"seams=1")}, "seams=1"),
            ("another curl body", {"text": evidence(curl_body_sha256="0" * 64)}, "curl_body_sha256"),
            ("another release leaf index", {"text": evidence(release_leaf_index="1241")},
             "release_leaf_index 1241 is not the release proof's leaf_index 1240"),
            ("another bundle leaf index", {"text": evidence(bundle_leaf_index="1235")},
             "bundle_leaf_index 1235 is not the bundle proof's leaf_index 1234"),
            ("a proof with two leaf_index lines", {"release_proof": RELEASE_PROOF + "leaf_index=1240\n"},
             "the release proof: size=1300 with 2 leaf_index= lines"),
            ("a rehearsal log at another commit", {"log": f"REHEARSAL-OK {'5' * 40}\n"},
             f"the rehearsal log's REHEARSAL-OK names {'5' * 40}"),
            ("a rehearsal log without REHEARSAL-OK", {"log": "rehearse-deploy: no REHEARSAL-OK\n"},
             "the rehearsal log: the log holds 0 REHEARSAL-OK lines"),
            ("a rehearsal log with two REHEARSAL-OK lines", {"log": REHEARSAL_LOG + REHEARSAL_LOG},
             "the rehearsal log: the log holds 2 REHEARSAL-OK lines")):
        text = kw.pop("text", evidence())
        got = check(text, **kw)
        out.append((f"deny: evidence {name}", any(needle in p for p in got), str(got)))

    # host-check's fields as host-check prints them: its last line and its
    # exit status, from a run of the real tool in test_host_check's World.
    hc = base / "evidence-host-check"
    hc.mkdir()
    w = THS.THC.World(hc)
    rc, text = w.cli("install")
    last = text.splitlines()[-1]
    got = check(evidence(host_check_install=last, host_check_install_exit=str(rc)))
    out.append(("allow: evidence with host-check install's real last line and exit", rc == 0
                and re.fullmatch(r"checks=\d+", last) is not None and got == [], text[-300:] + str(got)))
    w.file("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/swap.img file 8 0 -2\n")
    rc, text = w.cli("install")
    got = check(evidence(host_check_install=text.splitlines()[-1], host_check_install_exit=str(rc)))
    out.append(("deny: evidence with a failing host-check install's real output", rc == 1
                and any("host_check_install_exit='1'" in p for p in got), str(got)))

    rel = base / "evidence-release"
    rel.mkdir()
    (rel / "manifest").write_bytes(MANIFEST)
    (rel / "manifest.sigsum-proof").write_text(RELEASE_PROOF)
    files = {"evidence": base / "evidence.md", "bundle": base / "v0.proof", "log": base / "rehearsal.log"}
    files["evidence"].write_text(evidence())
    files["bundle"].write_text(BUNDLE_PROOF)
    files["log"].write_text(REHEARSAL_LOG)

    def cli() -> tuple:
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), "check-evidence",
                            str(files["evidence"]), "--release", str(rel), "--bundle-proof", str(files["bundle"]),
                            "--rehearsal-log", str(files["log"])], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr
    rc, text = cli()
    out.append(("allow: check-evidence's CLI exits 0", rc == 0 and "ties to the fixture release" in text, text))
    (rel / "manifest").write_bytes(MANIFEST + b"x=1\n")
    rc, text = cli()
    out.append(("deny: check-evidence's CLI with a changed manifest", rc == 1
                and "not the fixture manifest's sha256" in text, text))
    (rel / "manifest").unlink()
    rc, text = cli()
    out.append(("deny: check-evidence's CLI without the release manifest", rc == 1
                and f"the release manifest {rel / 'manifest'}: No such file" in text, text))
    (rel / "manifest").write_bytes(MANIFEST)
    (rel / "manifest.sigsum-proof").unlink()
    rc, text = cli()
    out.append(("deny: check-evidence's CLI without the release proof", rc == 1
                and f"the release proof {rel / 'manifest.sigsum-proof'}: No such file" in text, text))
    (rel / "manifest.sigsum-proof").write_text(RELEASE_PROOF)
    files["bundle"].unlink()
    rc, text = cli()
    out.append(("deny: check-evidence's CLI without the bundle proof", rc == 1
                and f"the bundle proof {files['bundle']}: No such file" in text, text))
    files["bundle"].write_text(BUNDLE_PROOF)
    files["log"].unlink()
    rc, text = cli()
    out.append(("deny: check-evidence's CLI without the rehearsal log", rc == 1
                and f"the rehearsal log {files['log']}: No such file" in text, text))
    files["log"].write_text(REHEARSAL_LOG)
    files["evidence"].chmod(0)
    rc, text = cli()
    files["evidence"].chmod(0o644)
    out.append(("deny: check-evidence's CLI with unreadable evidence", rc == 1
                and f"the evidence {files['evidence']}: Permission denied" in text, text))
    rc, text = cli()
    out.append(("allow: check-evidence's CLI exits 0 again with every input back", rc == 0, text))
    return out


# ---------------------------------------------------------------- the CLI under the seam


class World(THS.World):
    """test_host_setup's World, its tree also holding rehearse-deploy and
    the client-setup it reads its client constants from."""

    def make_tree(self):
        for rel in ("tools/rehearse-deploy", "tools/client-setup", "tools/handoff.py"):
            (self.tree / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.tree / rel)
        super().make_tree()

    def rehearse(self, *args) -> tuple:
        r = subprocess.run([sys.executable, "-B", str(self.tree / "tools/rehearse-deploy"), *map(str, args),
                            "--root", str(self.root), "--trusted-uid", str(os.getuid())],
                           capture_output=True, text=True, env=self.env())
        return r.returncode, r.stdout + r.stderr

    def unit(self, name: str, state: str):
        path = pathlib.Path(self.settings["state"])
        s = json.loads(path.read_text()) if path.exists() else {}
        s.setdefault("units", {}).setdefault(name, {})["ActiveState"] = state
        path.write_text(json.dumps(s))


def guard_cases(base: pathlib.Path) -> list:
    out = []
    (base / "guard").mkdir(mode=0o755)
    (base / "guard").chmod(0o755)
    w = World(base / "guard")
    w.gateway_toml.write_text(THS.GATEWAY_TOML)
    for unit in (RD.PROD_UNIT, RD.PROVISION_UNIT):
        w.unit(unit, "active")
        log = base / f"log-{unit}"
        rc, text = w.rehearse("prepare", "--log", log, "--expect-commit", w.commit, "--template", w.gateway_toml)
        w.unit(unit, "inactive")
        out.append((f"deny: prepare while {unit} is active", rc == 1 and f"{unit} is active" in text
                    and not log.exists() and not (w.root / "opt/kozane-rehearsal").exists()
                    and not any(c.startswith("docker ") for c in w.calls()), text))
    rc, text = w.rehearse("prepare", "--log", base / "log-prefix", "--expect-commit", w.commit, "--template",
                          w.gateway_toml, "--prefix", "/opt")
    out.append(("deny: prepare with the prefix /opt", rc == 1 and "two levels deep" in text
                and not (base / "log-prefix").exists(), text))
    # Round 2 N3: root writes by path under the prefix; a parent another
    # user can write could swap it for a link.
    (w.root / "srv").mkdir(mode=0o755, exist_ok=True)
    (w.root / "srv").chmod(0o777)
    for phase, extra in (("prepare", ["--expect-commit", w.commit, "--template", w.gateway_toml]), ("client-keys", [])):
        log = base / f"log-srv-{phase}"
        rc, text = w.rehearse(phase, "--log", log, *extra, "--prefix", "/srv/kozane-rehearsal")
        out.append((f"deny: {phase} with a prefix under a directory others can write", rc == 1
                    and "--prefix /srv/kozane-rehearsal lies under a directory a non-root user can write" in text
                    and f"{w.root / 'srv'} has mode 0777" in text and not log.exists()
                    and not (w.root / "srv/kozane-rehearsal").exists(), text))
    (w.root / "srv").chmod(0o755)
    got = refusal(RD.check_prefix_parents, "/srv/kozane-rehearsal", H.Seam(str(w.root), os.getuid()))
    out.append(("allow: a prefix under directories only root can write", got == "", got))
    rc, text = w.rehearse("prepare", "--log", base / "log-commit", "--expect-commit", "0" * 40, "--template",
                          w.gateway_toml)
    out.append(("deny: prepare at another commit", rc == 1 and "not --expect-commit" in text, text))

    # The guard function itself: inactive passes.
    path = os.environ["PATH"]
    os.environ["PATH"] = f"{w.bin}:{path}"
    try:
        got = refusal(RD.refuse_production_active, RD.Run(ns(w.root, base / "log-unused"), "prepare"))
    finally:
        os.environ["PATH"] = path
    out.append(("allow: the guard with production inactive", got == "", got))

    (w.root / "etc/kozane").mkdir(parents=True)
    (w.root / "etc/kozane/client.conf").write_text("SYNTHETIC\n")
    rc, text = w.rehearse("client-keys", "--log", base / "log-client")
    out.append(("deny: client-keys over an existing client.conf", rc == 1
                and "already holds /etc/kozane/client.conf" in text and not (base / "log-client").exists()
                and not any(c.startswith(("useradd", "groupadd", "kzc")) for c in w.calls()), text))
    return out


def swtpm_cases(base: pathlib.Path) -> list:
    """F8: the rehearsal's provisioning swtpm is host-setup's, run through
    the same code: its systemd-run argv equals host-setup provision's apart
    from the unit name and the prefix."""
    out = []
    (base / "swtpm").mkdir(mode=0o755)
    (base / "swtpm").chmod(0o755)
    w = World(base / "swtpm")
    w.p("/etc/passwd").write_text(w.p("/etc/passwd").read_text()
                                  + f"{H.SWTPM_USER}:x:{os.getuid()}:{os.getgid()}::/:/sbin/nologin\n")
    for prefix in ("", RD.PREFIX):
        state = w.p(RD.HS.prefixed(prefix, H.SWTPM_STATE))
        state.mkdir(parents=True, exist_ok=True)
        (state / H.PERMALL).write_bytes(b"SYNTHETIC state")
        key = w.p(RD.HS.prefixed(prefix, H.SWTPM_KEY))
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_text("ab" * 32 + "\n")
    log = base / "swtpm-log"
    a = type("A", (), {"root": str(w.root), "trusted_uid": os.getuid(), "log": str(log)})()
    path = os.environ["PATH"]
    os.environ["PATH"] = f"{w.bin}:{path}"
    try:
        # A log as `prepare` leaves it (S2: made by the tool, root's alone).
        run = RD.Run(a, "prepare")
        run.start(RD.PREFIX, {"prefix": RD.PREFIX}, before={})
        RD.swtpm_start(run)
        RD.swtpm_stop(run)
        RD.HS.start_swtpm(run.host, "")
        RD.HS.stop_swtpm(run.host, "")
        got = ""
    except RD.Refused as e:
        got = str(e)
    finally:
        os.environ["PATH"] = path
    units = w.state().get("units", {})
    rehearsal = units.get(RD.SWTPM_UNIT, {}).get("argv", [])
    production = units.get(RD.PROVISION_UNIT, {}).get("argv", [])
    seen = [a.replace(RD.SWTPM_UNIT, RD.PROVISION_UNIT).replace(f"{w.root}{RD.PREFIX}/", f"{w.root}/")
            for a in rehearsal]
    out.append(("allow: the rehearsal's swtpm argv is host-setup provision's but for the unit name and the prefix (F8)",
                got == "" and production != [] and seen == production
                and f"unit {RD.SWTPM_UNIT}" in (log / "manifest").read_text().splitlines()
                and units[RD.SWTPM_UNIT].get("ActiveState") == "inactive", got + "\n" + repr(seen) + "\n"
                + repr(production)))
    return out


def seam_root_cases(base: pathlib.Path) -> list:
    """S10: the seam is the tests'; as root it is refused. euid 0 is
    simulated in the interpreter, so nothing runs as root."""
    as_root = ("import os, runpy, sys; os.geteuid = lambda: 0; sys.argv = sys.argv[1:]; "
               "runpy.run_path(sys.argv[0], run_name='__main__')")
    tool = str(ROOT / "tools/rehearse-deploy")
    out = []
    r = subprocess.run([sys.executable, "-B", "-c", as_root, tool, "teardown", "--log", str(base / "no-log"),
                        "--root", str(base), "--trusted-uid", str(os.getuid())], capture_output=True, text=True)
    out.append(("deny: rehearse-deploy with the seam as root", r.returncode == 1 and "test seam; refused as root" in r.stderr,
                r.stdout + r.stderr))
    r = subprocess.run([sys.executable, "-B", "-c", as_root, tool, "teardown", "--log", str(base / "no-log")],
                       capture_output=True, text=True)
    out.append(("allow: as root without the seam, the seam guard passes (the log check refuses next)",
                r.returncode == 1 and "run the first phase first" in r.stderr and "test seam" not in r.stderr,
                r.stdout + r.stderr))
    return out


def teardown_cases(base: pathlib.Path) -> list:
    out = []
    (base / "teardown").mkdir(mode=0o755)
    (base / "teardown").chmod(0o755)
    w = World(base / "teardown")
    seam = H.Seam(str(w.root), os.getuid())
    (w.root / "etc/kozane").mkdir(parents=True)
    (w.root / "etc/kozane/host.conf").write_text("cpuset=8-11\noutside_host_address=none\nuplink=enP7s7\n")

    def staged(name: str) -> pathlib.Path:
        """A gateway log as prepare leaves it (Run.start, S2), with the items
        prepare and gateway add (T8): the build in the tree (the World tree's
        REHEARSAL_BUILD) and both transient units."""
        log = base / name
        run = RD.Run(ns(w.root, log), "prepare")
        m = run.start(PREFIX, {"prefix": PREFIX, "commit": w.commit, "work": str(seam.p(f"{PREFIX}/work"))},
                      RD.inventory(seam))
        m.add("path", str(w.tree / "build/rehearsal"))
        m.add("unit", RD.SWTPM_UNIT)
        m.add("unit", RD.VM_UNIT)
        (w.root / "opt/kozane-rehearsal/work").mkdir(parents=True)
        (w.root / "opt/kozane-rehearsal/etc/kozane").mkdir(parents=True)
        (w.tree / "build/rehearsal/policy-seams").mkdir(parents=True, exist_ok=True)
        return log

    log = staged("log-ok")
    rc, text = w.rehearse("teardown", "--log", log)
    res = (log / "results.txt").read_text() if (log / "results.txt").exists() else ""
    out.append(("allow: teardown removes every item and the prefix; host-check clean, inventory, git status ok",
                rc == 0 and res == "ok host-clean\nok inventory\nok git-clean\n"
                and not (w.root / "opt/kozane-rehearsal").exists() and not (w.tree / "build/rehearsal").exists()
                and f"systemctl stop {RD.VM_UNIT}" in w.calls() and f"systemctl stop {RD.SWTPM_UNIT}" in w.calls(),
                text + res))

    (log / "inbox/client").mkdir()
    (log / "inbox/client/results.txt").write_text("".join(f"ok {c}\n" for c in RD.CLIENT_CHECKS))
    with open(log / "results.txt", "a") as f:
        f.write("".join(f"ok {c}\n" for c in RD.GATEWAY_CHECKS))
    rc, text = w.rehearse("finish", "--log", log)
    out.append(("allow: finish prints REHEARSAL-OK and the commit", rc == 0 and text.strip() == f"REHEARSAL-OK {w.commit}"
                and (log / "rehearsal-ok").read_text() == f"REHEARSAL-OK {w.commit}\n", text))
    (log / "inbox/client/results.txt").write_text("ok curl\nFAIL restart: the boot ID is unchanged\n")
    rc, text = w.rehearse("finish", "--log", log)
    out.append(("deny: finish with a client check failed", rc == 1 and "client: restart failed" in text
                and "REHEARSAL-OK " not in text, text))
    # inbox/ is the invoking user's: a link there to all-ok results is
    # refused by safecopy, never followed.
    shutil.rmtree(log / "inbox/client")
    elsewhere = base / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "results.txt").write_text("".join(f"ok {c}\n" for c in RD.CLIENT_CHECKS))
    (log / "inbox/client").symlink_to(elsewhere)
    rc, text = w.rehearse("finish", "--log", log)
    out.append(("deny: finish with inbox/client a link", rc == 1
                and f"{log}/inbox/client: Too many levels of symbolic links" in text and "REHEARSAL-OK " not in text, text))

    log = staged("log-changed")
    conf = w.root / "etc/kozane/host.conf"
    conf.write_text(conf.read_text().replace("8-11", "8-12"))
    rc, text = w.rehearse("teardown", "--log", log)
    out.append(("deny: teardown when a production path changed during the rehearsal", rc == 1
                and "FAIL inventory: production paths changed: /etc/kozane/host.conf" in text, text))
    return out


def main() -> int:
    # The seam's tree checks judge modes: the gate's umask, on any host.
    os.umask(0o022)
    results = []
    with tempfile.TemporaryDirectory(prefix="rehearse-") as d:
        base = pathlib.Path(d)
        results += assertion_cases()
        results += client_python_cases()
        results += dev_step_cases()
        results += console_verdict_cases()
        results += inventory_cases(base)
        results += manifest_cases(base)
        results += client_setup_constants_cases(base)
        results += log_cases(base)
        results += verdict_cases()
        results += evidence_cases(base)
        results += own_cases(base)
        results += guard_cases(base)
        results += swtpm_cases(base)
        results += seam_root_cases(base)
        results += teardown_cases(base)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:2000]}"))
    print(f"REHEARSE-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
