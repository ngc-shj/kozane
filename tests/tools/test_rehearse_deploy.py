"""tools/rehearse-deploy (M10 deploy plan C8, D10, N3, T24, T26).

The rehearsal itself is the owner's, on gx10 and the WSL2 client host
(VE31, VE34); what runs here is everything that judges it:

- each assertion on recorded transcripts, passing and failing (T24). The
  transcripts are SYNTHETIC, shaped like the real ones: the console's
  "\\r\\r\\n" ends, audit's ` seq=<n>` trailers and other PDs' ready lines
  landing mid-line (tests/integration/run.py), curl's `-w` trailer, the
  S1 probe's lines, the restart's boot IDs and unit states, nv's output;
- the production inventory (N3) on a fake root: unchanged allows; a
  changed byte (mtime kept), mode, mtime, a new file and a removed one
  each deny;
- the manifest: each item appended before its object, production paths,
  foreign units and unsafe prefixes refused;
- the verdict behind REHEARSAL-OK, the REHEARSAL-OK commit and the C9
  evidence block's parser and its tie to a fixture release (T26);
- the CLI under the hostspec seam in tests/tools/test_host_setup.py's
  World (a throwaway committed tree and a fake host on PATH): prepare
  refuses while kozane-vm.service or the provisioning swtpm is active and
  creates nothing; client-keys refuses over existing client state;
  teardown removes the manifest's items through host-setup, and host-check
  clean, the inventory and git status pass, or the inventory denies.

Usage: python3 -B tests/tools/test_rehearse_deploy.py
Prints "REHEARSE-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import test_host_setup as THS  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(ROOT / "tools/rehearse-deploy"))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
RD = importlib.util.module_from_spec(_spec)
_loader.exec_module(RD)

COMMIT = "1" * 40
BOOT_A, BOOT_B = "0b6b9a3e-6f0e-4c1e-9d55-2f3c1a7e8b01", "7c2d4e5f-1a2b-4c3d-8e9f-0a1b2c3d4e5f"
NAME = "000b" + "ab" * 32

# SYNTHETIC console text: QEMU's line ends, audit's trailers, and another
# PD's ready line landing inside the policy line.
CONSOLE_OK = ("hs: ready\r\r\npolicy: accepted versaudit: ready\r\r\nion=0 slot=A lost=0 seq=41\r\r\n"
              "policy: release_seq=2 lost=0 seq=42\r\r\npolicy: ready\r\r\n")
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
PIN_OK = f"kozane-vm: pinned firmware {'c' * 64} from release_seq 2\n"
CLEAN_OK = "root=/\nok CL-paths\nok CL-prefix\nok CL-units\nok CL-processes\nchecks=4\n"


def fails(fn, *args) -> str | None:
    """The assertion's Failed message, or None when it passes."""
    try:
        fn(*args)
    except RD.Failed as e:
        return str(e)
    return None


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

    allow("console: v0 from slot A and the release_seq, with trailers and an interleaved ready line",
          RD.assert_console, CONSOLE_OK, "2")
    deny("console: no accepted line", "accepted version=0", RD.assert_console,
         CONSOLE_OK.replace("slot=A", "slot=B"), "2")
    deny("console: another release_seq", "release_seq=3", RD.assert_console, CONSOLE_OK, "3")
    deny("console: a rejected line", "rejected", RD.assert_console,
         CONSOLE_OK + "policy: rejected version=1 slot=B reason=Proof seq=43\r\r\n", "2")
    deny("console: a PD halted", "Halted", RD.assert_console,
         CONSOLE_OK + "audit: src=tls Halted reason=3 seq=44\r\r\n", "2")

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
    deny("host-check clean: a FAIL line", "FAIL CL-prefix", RD.assert_host_clean,
         CLEAN_OK.replace("ok CL-prefix", "FAIL CL-prefix: the rehearsal prefix /opt/kozane-rehearsal exists"), 1)
    deny("host-check clean: no checks= line", "no checks= line", RD.assert_host_clean, "root=/\n", 0)

    allow("git status: empty", RD.assert_git_clean, "")
    deny("git status: a modified file", "tools/keyhost", RD.assert_git_clean, " M tools/keyhost\n")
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
    m.add("unit", "kozane-rehearsal-vm.service")
    m.add("unit", "kozane-rehearsal-vm.service")
    parsed = H.parse_manifest(path.read_text())
    out.append(("allow: manifest items parse as hostspec's format, each once",
                parsed == {"prefix": "/opt/kozane-rehearsal", "paths": ["/srv/build/rehearsal"],
                           "units": ["kozane-rehearsal-vm.service"]}, path.read_text()))
    for name, kind, value, needle in (
            ("a production path", "path", "/var/lib/kozane/node/slot-a.bin", "touches the production path"),
            ("a path above production", "path", "/etc", "touches the production path"),
            ("the production unit", "unit", "kozane-vm.service", "is not a rehearsal unit"),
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
        try:
            RD.check_prefix(prefix)
            got = "accepted"
        except RD.Refused as e:
            got = str(e)
        out.append((f"deny: prefix {name}", needle in got, got))
    try:
        RD.check_prefix("/opt/kozane-rehearsal")
        got = ""
    except RD.Refused as e:
        got = str(e)
    out.append(("allow: prefix /opt/kozane-rehearsal", got == "", got))
    return out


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


def evidence(**over) -> str:
    fields = {"commit": COMMIT, "release_manifest_sha256": "", "release_seq": "2", "bundle_leaf_index": "1234",
              "release_leaf_index": "1240", "rehearsal_ok": COMMIT, "root": "/",
              "pin_firmware": f"kozane-vm: pinned firmware {'c' * 64} from release_seq 2",
              "host_check_install": "checks=61 failed=0", "host_check_start": "checks=75 failed=0",
              "console_policy": "policy: accepted version=0 slot=A lost=0",
              "console_release_seq": "policy: release_seq=2 lost=0",
              "curl_body_sha256": hashlib.sha256(RD.BACKEND_BODY).hexdigest(),
              "kzc_status": "kozane-net.service active; handshake 12s ago", "monitor_exit": "0"}
    fields["release_manifest_sha256"] = hashlib.sha256(MANIFEST).hexdigest()
    fields.update(over)
    body = "".join(f"{k}={v}\n" for k, v in fields.items() if v is not None)
    return f"## C9 evidence\n\n{RD.EVIDENCE_BEGIN}\n{body}{RD.EVIDENCE_END}\n"


MANIFEST = f"commit={COMMIT}\nrelease_seq=2\nseams=0\nversion=m10\n".encode()


def evidence_cases(base: pathlib.Path) -> list:
    out = []

    def check(text, manifest=MANIFEST):
        try:
            return RD.check_evidence(RD.parse_evidence(text), manifest)
        except RD.Failed as e:
            return [str(e)]
    out.append(("allow: evidence parses and ties to the fixture release", check(evidence()) == [],
                str(check(evidence()))))
    for name, text, manifest, needle in (
            ("a key missing", evidence(monitor_exit=None), MANIFEST, "lacks monitor_exit"),
            ("an unknown key", evidence().replace("root=/\n", "root=/\nnote=x\n"), MANIFEST, "not a known"),
            ("a key twice", evidence().replace("root=/\n", "root=/\nroot=/\n"), MANIFEST, "twice"),
            ("a malformed value", evidence(release_seq="two"), MANIFEST, "not of the form"),
            ("two blocks", evidence() + evidence(), MANIFEST, "2 evidence blocks"),
            ("the root seamed", evidence(root="/tmp/root"), MANIFEST, "not of the form"),
            ("the monitor failing", evidence(monitor_exit="1"), MANIFEST, "not of the form"),
            ("a fixture manifest one byte off", evidence(), MANIFEST.replace(b"m10", b"m11"),
             "not the fixture manifest's sha256"),
            ("another release_seq", evidence(release_seq="3"), MANIFEST, "release_seq 3 is not the fixture's 2"),
            ("pin-firmware of another release_seq",
             evidence(pin_firmware=f"kozane-vm: pinned firmware {'c' * 64} from release_seq 1"), MANIFEST,
             "pin_firmware names another release_seq"),
            ("the console's release_seq off", evidence(console_release_seq="policy: release_seq=1 lost=0"), MANIFEST,
             "console_release_seq"),
            ("another commit", evidence(commit="3" * 40, rehearsal_ok="3" * 40), MANIFEST, "is not the fixture release's"),
            ("the rehearsal at another commit (T24)", evidence(rehearsal_ok="4" * 40), MANIFEST, "the rehearsal ran at"),
            ("a seams fixture", evidence(), MANIFEST.replace(b"seams=0", b"seams=1"), "seams=1"),
            ("another curl body", evidence(curl_body_sha256="0" * 64), MANIFEST, "curl_body_sha256")):
        got = check(text, manifest)
        out.append((f"deny: evidence {name}", any(needle in p for p in got), str(got)))
    rel = base / "evidence-release"
    rel.mkdir()
    (rel / "manifest").write_bytes(MANIFEST)
    (base / "evidence.md").write_text(evidence())
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), "check-evidence",
                        str(base / "evidence.md"), "--release", str(rel)], capture_output=True, text=True)
    out.append(("allow: check-evidence's CLI exits 0", r.returncode == 0, r.stdout + r.stderr))
    (rel / "manifest").write_bytes(MANIFEST + b"x=1\n")
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), "check-evidence",
                        str(base / "evidence.md"), "--release", str(rel)], capture_output=True, text=True)
    out.append(("deny: check-evidence's CLI with a changed manifest", r.returncode == 1
                and "not the fixture manifest's sha256" in r.stderr, r.stdout + r.stderr))
    return out


# ---------------------------------------------------------------- the CLI under the seam


class World(THS.World):
    """test_host_setup's World, its tree also holding rehearse-deploy."""

    def make_tree(self):
        for rel in ("tools/rehearse-deploy",):
            (self.tree / rel).parent.mkdir(parents=True)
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
    rc, text = w.rehearse("prepare", "--log", base / "log-commit", "--expect-commit", "0" * 40, "--template",
                          w.gateway_toml)
    out.append(("deny: prepare at another commit", rc == 1 and "not --expect-commit" in text, text))

    # The guard function itself: inactive passes.
    a = type("A", (), {"root": str(w.root), "trusted_uid": os.getuid(), "log": str(base / "log-unused")})()
    path = os.environ["PATH"]
    os.environ["PATH"] = f"{w.bin}:{path}"
    try:
        RD.refuse_production_active(RD.Run(a, fresh=True))
        got = ""
    except RD.Refused as e:
        got = str(e)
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
    log.mkdir()
    RD.Manifest.create(log / "manifest", RD.PREFIX)
    (log / "state.json").write_text(json.dumps({"prefix": RD.PREFIX}))
    a = type("A", (), {"root": str(w.root), "trusted_uid": os.getuid(), "log": str(log)})()
    path = os.environ["PATH"]
    os.environ["PATH"] = f"{w.bin}:{path}"
    try:
        run = RD.Run(a)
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
    rc, text = w.as_root("rehearse-deploy", "prepare", "--log", base / "log-root", "--expect-commit", w.commit,
                         "--template", w.gateway_toml)
    out.append(("deny: rehearse-deploy's test seam as root (S10)", rc == 1 and "test seam; refused as root" in text
                and not (base / "log-root").exists(), text))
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
        log = base / name
        log.mkdir()
        (log / "inbox").mkdir()
        (log / "outbox").mkdir()
        (log / "inventory-before.json").write_text(json.dumps(RD.inventory(seam)))
        # What prepare and gateway add (T8): the build in the tree (the
        # World tree's rehearse-deploy's REHEARSAL_BUILD) and both units.
        m = RD.Manifest.create(log / "manifest", "/opt/kozane-rehearsal")
        m.add("path", str(w.tree / "build/rehearsal"))
        m.add("unit", RD.SWTPM_UNIT)
        m.add("unit", RD.VM_UNIT)
        (w.root / "opt/kozane-rehearsal/work").mkdir(parents=True)
        (w.root / "opt/kozane-rehearsal/etc/kozane").mkdir(parents=True)
        (w.tree / "build/rehearsal/policy-seams").mkdir(parents=True, exist_ok=True)
        (log / "state.json").write_text(json.dumps({"prefix": "/opt/kozane-rehearsal", "commit": w.commit,
                                                    "work": str(w.root / "opt/kozane-rehearsal/work")}))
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
        results += inventory_cases(base)
        results += manifest_cases(base)
        results += verdict_cases()
        results += evidence_cases(base)
        results += guard_cases(base)
        results += swtpm_cases(base)
        results += teardown_cases(base)
    bad = 0
    for name, ok, text in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:2000]}"))
    print(f"REHEARSE-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
