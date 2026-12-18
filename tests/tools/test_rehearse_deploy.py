"""tools/rehearse-deploy (M10 deploy plan C8, D10, N3, T24, T26; M11 plan
C8, D10, D11, F93, F99-F102, T51, T122).

The rehearsal itself runs on gx10 as root, with QEMU, after the owner
stops production; what runs here is everything that judges it:

- each assertion on recorded transcripts, passing and failing (T24). An
  allow transcript is its producer's own output (review 1 A2): REAL,
  pinned below, is what tools/sigsum-monitor, host-setup upgrade and
  write-slot, capture-ship, monitorhost's tick and rebuild_attestation
  printed here; `real_cases` runs them again on every run and compares
  shapes. What cannot run here (QEMU's console, the launcher, root's
  tools) is listed beside `regenerate`, each from its producer's format
  string or bytes;
- the later legs' own pieces: the build container's inputs (image.toml's
  named files, never the node directory's secrets), N's boot moving the
  prefix's swtpm state and console log under its own root and back, the
  tick's monitor stand-in and the notification stub, run for real (its
  Content-Length cap, its records and its unit's dynamic user, S3);
- review 1's guards: an unprivileged account's files read as one checked
  descriptor's bytes, root's copies under the prefix's pub/ and nothing
  written under the monitor account's directory (S1); the monitor of legs
  1-3 as an account of its own, in the dev image for the attestation (S2,
  F7), confined as review 2's S202 asks: the wrapper's flags, and the
  questions the process asks of itself run for real (no new privileges, no
  group, no terminal, /dev/null), each refusal by name;
  the launcher's directory as generations() and next_boot_start read it,
  and the console waits on a clock of the suite's (F6); every phase's
  prerequisites on a host that answers for the suite, in `prepare` and
  `preflight` (F7); leg 4's wait by the monitor's own order (F8); the
  custodian's clears before the heartbeat tick, never beside a running
  tick, on a model of the monitor (F9);
- review 2's: leg 4's changed-host-key transcript from capture-ship's own
  run over a stand-in ssh that says OpenSSH's words (F203); the refused
  tick and its OnFailure= alert on a model of the loopback's units, the
  alert arriving at any time after `systemctl start` returned (F204); an
  acceptance pending for good among what the custodian clears, the monitor
  itself printing the cause and taking the id (F206);
- N's pins (T122): an artifact with one byte changed, or missing, refused;
- the test log: the stand-in's proofs and the files the monitor reads are
  one log (each proof's root is that log's at its size);
- the monitor's feed: capture-ship's own code over a prefix, every console
  byte handed to `sigsum-monitor receive` once, a refusal stopping it;
- the test signer (T51): the prefix's allowed_signers and ship.conf as
  write-slot and retire-package read them, an export it signed verifying
  under hostspec's check and one signed by another key refused;
- the console verdict: the whole derived view judged, only the policy
  lines kept;
- the production inventory (N3) on a fake root: unchanged allows; a
  changed byte (mtime kept), mode, mtime, a new file and a removed one
  each deny;
- the manifest: each item appended before its object, production paths,
  foreign units (a client unit among them) and unsafe prefixes refused;
- the log (S2): made new under root-only parents, and every later phase
  refusing a log or file that is not root's, is writable by others or is
  a link, and an edited prefix or work path;
- the verdict behind REHEARSAL-OK (every gateway check and every leg's,
  no client check, F100), the REHEARSAL-OK commit and the C9 evidence
  block's parser and its ties to a fixture release (a manifest with
  tools/release's keys, its proof), the bundle's proof and the rehearsal
  log (T26), host-check's fields in its real output shape;
- the CLI under the hostspec seam in tests/tools/test_host_setup.py's
  World (a throwaway committed tree and a fake host on PATH): prepare
  refuses while kozane-vm.service or the provisioning swtpm is active and
  creates nothing; teardown removes the manifest's items through
  host-setup, prunes N's worktree, and host-check clean, the inventory and
  git status pass, or the inventory denies; finish needs every leg's
  check; the seam is refused as root (simulated euid 0).

Usage: python3 -B tests/tools/test_rehearse_deploy.py [--regenerate]
Prints "REHEARSE-CASES <n>" and exits non-zero on any mismatch; a group of
cases that raises is one FAIL line naming it, and the count line is then
withheld. --regenerate prints the REAL block to pin instead.
"""

import argparse
import ast
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import pty
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import types

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests/tools"))
import hostspec as H  # noqa: E402
import rebuild_attestation  # noqa: E402
import test_host_setup as THS  # noqa: E402


def load_rehearse(path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


RD = load_rehearse(ROOT / "tools/rehearse-deploy")
# The loopback's accounts exist on the gateway host alone: here each is this user.
RD.loop_ids = lambda name: (os.getuid(), os.getgid())

COMMIT = "1" * 40
# What the producers printed (see `regenerate` below); pinned.
REAL = {'attestation': 'kozane-rebuild-v1\n'
                'manifest_sha256=abababababababababababababababababababababababababababababababab\n'
                'commit=1111111111111111111111111111111111111111\n'
                'result=match\n'
                'image=sha256:5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e\n'
                'ct=pass\n',
 'below': [1,
           'FINDING 60ec72c5cc4dde7c below-floor: boot boot=7d1d6f4ed3046463845bd4aead9306af reset=5 restart=0 seq=13: '
           'policy refused a bundle below its floor (BelowFloor)\n'],
 'cut': {'after': ['5a3dfdbc725d2432d745ca8000aab797', 2],
         'before': ['7d1d6f4ed3046463845bd4aead9306af', 1],
         'clear': [0, 'sigsum-monitor: cleared gw1:5a3dfdbc725d2432d745ca8000aab797:6:0\n'],
         'drop': [0, "sigsum-monitor: gateway gw1's spool is read from 0:2727 (was 0:2619)\n"],
         'key': 'gw1:5a3dfdbc725d2432d745ca8000aab797:6:0',
         'run1': [2,
                  "CAUSE unverified-tail gw1:5a3dfdbc725d2432d745ca8000aab797:6:0 gateway gw1: the anchor's boot ended "
                  'with lines no signed checkpoint covers; the cut starts at the next boot; the next boot is '
                  'gw1:5a3dfdbc725d2432d745ca8000aab797:6:0\n'],
         'run2': [0,
                  "cleared gw1:5a3dfdbc725d2432d745ca8000aab797:6:0 at 1700003600: rehearsal: the restart's unverified "
                  'tail\n'],
         'run3': [2,
                  "cleared gw1:5a3dfdbc725d2432d745ca8000aab797:6:0 at 1700003600: rehearsal: the restart's unverified "
                  'tail\n'
                  'cleared gw1@0:2727 at 1700003600: rehearsal: drop-spool\n'
                  "CAUSE unverified-tail gw1:01a268ab87ac3aa9b9f10b0f6c393d70:7:0 gateway gw1: the anchor's boot "
                  'ended, and no signed checkpoint covers its end; the next boot is '
                  'gw1:01a268ab87ac3aa9b9f10b0f6c393d70:7:0\n'],
         'standing': ['gw1:5a3dfdbc725d2432d745ca8000aab797:6:0']},
 'enrol_rebuilder': [0,
                     'sigsum-monitor: enrolled rebuilder rehearsal: signing key '
                     'SHA256:uhtWqhwzNEk32fVApfdKwz8PoZCIofh2e4DAxMPxPpc, submitter key '
                     'SHA256:kBPgITUyMqCnd6shTC6PnXkWMQaDKiR9VBgZ2Dumgdg\n'],
 'known': 'exit 1\n'
          "capture-ship: the inbox did not acknowledge (exit 255): b'o get rid of this message.\\r\\nOffending ED25519 "
          'key in /opt/kozane-rehearsal/etc/kozane/ship/known_hosts:1\\r\\nHost key for ul9c-island has changed and '
          'you have requested strict checking.\\r\\nHost key verification failed.\\r\\nConnection closed by UNKNOWN '
          "port 65535\\r\\n'\n",
 'migrate': [2,
             'sigsum-monitor: the monitor state BASE/monitor/m10/state/state.json is M10-shaped; run `sigsum-monitor '
             'migrate` first\n',
             0,
             'sigsum-monitor: migrated BASE/monitor/m10/state: 1 gateway(s), 1 acked release(s)\n',
             0,
             'sigsum-monitor: the monitor state BASE/monitor/m10/state is already migrated; nothing changed\n',
             0,
             '',
             0,
             'gateway gw1: floor=2\n'
             'last_accepted: none\n'
             'release 90f68e8ff8e9048e7b595df8c41661ac9ce80e0dd40a47198d5f1950b1bd86f9: '
             'manifest_sha256=a9b3f3bfa7e61bd233fa7b2141bd1c0787088f0577b83427d6724304dfdb9043 match=no\n'],
 'migrate_changed': ['yes', 'no'],
 'payloads': {'finding': 'kozane-monitor v1 kind=alert exit=1 items=1 dropped=0\nfinding 60ec72c5cc4dde7c new -\n',
              'heartbeat': 'kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n',
              'onfailure': 'kozane-monitor v1 kind=alert exit=other items=1 dropped=0\ncause tick-failed new -\n',
              'waiting': 'kozane-monitor v1 kind=alert exit=2 items=2 dropped=0\n'
                         'cause waiting new gw1\n'
                         'cause lagging new gw1\n'},
 'pending': {'after': [0, 'cleared abababababababab at 1700003600: rehearsal: pending for good\n'],
             'clear': [[0, 'sigsum-monitor: cleared abababababababab\n']],
             'keys': ['abababababababab'],
             'run': [2,
                     "CAUSE pending abababababababab gateway gw1: boot boot=... seq=40: an acceptance after its boot's "
                     'last signed checkpoint, and that boot ended unsigned\n']},
 'reanchor': ['0:1009',
              2,
              'CAUSE gap - gateway gw1: the spool from 0:1009 does not resume at the chain anchor (gap after the '
              'anchor: reset=7 restart=0 after reset=5 restart=0: neither a TPM Reset (reset + 1, restart 0) nor a '
              'Restart (same reset, restart + 1); a boot is missing); it stays until `drop-spool` or `reanchor`\n',
              0,
              'sigsum-monitor: gateway gw1 re-anchored at 0:1009\n',
              1,
              'FINDING f5a95e98aaac9c2c discontinuity: gateway gw1 re-anchored at 0:1009 '
              '(boot=5a3dfdbc725d2432d745ca8000aab797 reset=7 restart=0): rehearsal: N booted outside the capture\n'],
 'rebuild': [0,
             'sigsum-monitor: attestation 0d24ef16bb40750040cdf5db563c298c208b927d7907b37382dd242dc3e04e2d from '
             'rebuilder a for release 236e5d5e1eada239713b09d26d13cdb6108d372f1170d5f40eb146d1faebfe55: counted\n',
             '{\n'
             ' "gateways": {\n'
             '  "gw1": {\n'
             '   "floor": 2,\n'
             '   "last_accepted": null\n'
             '  }\n'
             ' },\n'
             ' "releases": {\n'
             '  "236e5d5e1eada239713b09d26d13cdb6108d372f1170d5f40eb146d1faebfe55": {\n'
             '   "commit": "0123456789012345678901234567890123456789",\n'
             '   "manifest_sha256": "d546e1cf6beb8603aff757a48cea78113d816bd96f9a5a5296f2fdb123a8b034",\n'
             '   "match": "yes",\n'
             '   "release_seq": 3,\n'
             '   "time": 1700003600\n'
             '  }\n'
             ' },\n'
             ' "time": 1700003600\n'
             '}\n'],
 'retire': {'at_n': [1,
                     "nodehost: the status export shows gateway gw1 last accepted under release_seq 2, not this tree's "
                     '3; the package set aside is kept\n'],
            'retired': [0,
                        'nodehost: retired pkg.old, pkg-public.old: gateway gw1 accepted release_seq 3, release '
                        'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd of '
                        '2222222222222222222222222222222222222222 rebuilt with a match\n'],
            'unmatched': [1,
                          'nodehost: the status export holds no release of commit '
                          '2222222222222222222222222222222222222222 with a counted rebuild match; the package set '
                          'aside is kept\n']},
 'seed': 'gen=0\nconsole_log=present\n',
 'ship': 'exit 0\n'
         'capture-ship: generation 0 acknowledged to its end; removed\n'
         'capture-ship: generation 1 acknowledged to its end; removed\n'
         'capture-ship: 3 segment(s) sent; at generation 2 offset 88\n',
 'status': '{\n'
           ' "gateways": {\n'
           '  "gw1": {\n'
           '   "floor": 2,\n'
           '   "last_accepted": {\n'
           '    "boot": "7d1d6f4ed3046463845bd4aead9306af",\n'
           '    "group": "consistent",\n'
           '    "id": "165618a4d53a3ba9",\n'
           '    "receipt": 1,\n'
           '    "release_seq": 2,\n'
           '    "seq": 1,\n'
           '    "slot": "A",\n'
           '    "version": 0\n'
           '   }\n'
           '  }\n'
           ' },\n'
           ' "releases": {},\n'
           ' "time": 1700003600\n'
           '}\n',
 'submit': [0,
            'sigsum-submit: proof for message f18b2c37ab8b1916ee769f4c2717f944e88e044283ae55095bc790650d7fc201 in '
            'BASE/submit/1.proof\n'],
 'upgrade': [0,
             'host-setup: commit e2611b6b0c66df8f2341c9648377820b21ed85d7\n'
             'host-setup: --prefix /srv/kozane-rehearsal: the gate passed (the seams launcher already at the prefix)\n'
             'host-setup: release-pub ed25519.pub sha256 '
             '8fe7036a1367eafe210eefd14bac8273af48b4b6d3eeed2589090dd389bdfc2d\n'
             'host-setup: release-pub ml-dsa-65.pub sha256 '
             '8fd246bf3d7d91448ab3499b1ec26f235236cb3a47590a951fa1f90f425628a3\n'
             'host-setup: release-pub sigsum-submitter.pub sha256 '
             '2a1d8d38ac06eeba633b063c016933cda688a702456489adcbe003bd7f5f0b98\n'
             'kozane-vm: pinned release_seq=3\n'
             'host-setup: installed the seams launcher at /srv/kozane-rehearsal/usr/local/sbin/kozane-vm\n'
             'host-setup: the boot before this upgrade: 8c3d9e02ea3f11f5847d19e6cb37a9fc (the last checkpoint in '
             '/srv/kozane-rehearsal/var/log/kozane/console.log)\n'
             "host-setup: started kozane-rehearsal-vm.service on the prefix's launcher\n"
             'host-setup: wrote '
             '/srv/kozane-rehearsal/var/lib/kozane/upgraded-7f61db20601694fd3976022053ca14111fd400b944cbbf3cbac8c5ec5b0f47e6\n'],
 'waiting': [2,
             'CAUSE waiting - gateway gw1: no signed checkpoint verified for 18960 s (the last received at 1700003600; '
             'WAIT is 15360 s)\n'
             'CAUSE lagging - gateway gw1: 0 lines verified in the last 18960 s, below half the heartbeat rate '
             '(158)\n'],
 'write_slot': [0,
                'host-setup: commit ad35c1383d2d2821965ebc4a6ec108515fceec1e\n'
                'host-setup: --prefix /srv/kozane-rehearsal: the gate passed (the seams launcher already at the '
                'prefix)\n'
                'host-setup: gateway gw1 last accepted version 4 in slot A (body '
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa); BASE/host-setup/write-slot/new.bin '
                'is version 5, prev aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n'
                'host-setup: wrote version 5 into /srv/kozane-rehearsal/var/lib/kozane/node/slot-b.bin\n'
                "host-setup: started kozane-rehearsal-vm.service on the prefix's launcher\n"],
 'x_verify': [1, 'release: refused: release_seq: crates/release-seq says 3, the signed manifest says 2\n']}
FIRMWARE = "c" * 64
NAME = "000b" + "ab" * 32

# The console. CONSOLE_REAL is one boot's audit lines as QEMU's serial
# gave them to tests/integration/run.py (a test fixture's keys): the
# "\r\r\n" ends, audit's ` seq=<n>` trailer on every line, the ready
# checkpoint once every PD is ready and the line after it. CONSOLE_OK is
# SYNTHETIC beside it: another PD's ready line landing inside the policy
# line.
CHECKPOINT_REAL = ("audit: checkpoint srk=000b6617a41af5fdd250827a21388ad0e98903098d0fcf5c1f3b86ce04c85522f11d "
                   "boot=8c3d9e02ea3f11f5847d19e6cb37a9fc reset=1 restart=0 "
                   "chain=026a062a72d70f83aef6ed0ef7aef809fe5622a053adf34c3ae54ba24d6c1626 lost=0 "
                   "sig=f6f702ec4fd74497f345b9566496b0c4df21730ef3abc9fa73986f1a6bff0356b5b7172891c1a96ac633d1d6e4b66476"
                   "cec07a95b3093b393acd503052a06304 seq=16\r\r\n")
CONSOLE_HEAD = ("audit: ready seq=0\r\r\neth_out: ready seq=1\r\r\neth_in: ready seq=2\r\r\n"
                "policy: accepted version=0 slot=A lost=0 seq=3\r\r\npolicy: release_seq=1 lost=0 seq=4\r\r\n"
                "audit: src=policy StackHighWater bytes=68832 lost=0 seq=5\r\r\npolicy: ready seq=6\r\r\n"
                "data: ready seq=7\r\r\ntls: ready seq=8\r\r\naudit: src=tls StackHighWater bytes=133888 lost=0 seq=9\r\r\n"
                "inner: ready seq=10\r\r\ningress: ready seq=11\r\r\nhs: ready seq=12\r\r\n"
                "audit: src=hs KeyWaitHighWater us=666 lost=0 seq=13\r\r\n"
                "audit: src=pq KeyStackHighWater bytes=103120 lost=0 seq=14\r\r\npq: ready seq=15\r\r\n")
CONSOLE_REAL = CONSOLE_HEAD + CHECKPOINT_REAL + "audit: src=pq StackHighWater bytes=22592 lost=0 seq=17\r\r\n"
# N's boot: CHECKPOINT_REAL's, what exports/n.json's last acceptance names.
N_BOOT = "8c3d9e02ea3f11f5847d19e6cb37a9fc"
CONSOLE_OK = ("hs: ready seq=3\r\r\npolicy: accepted versaudit: ready seq=1\r\r\nion=0 slot=A lost=0 seq=41\r\r\n"
              "policy: release_seq=2 lost=0 seq=42\r\r\npolicy: ready seq=43\r\r\n")
HALTED = "audit: src=tls Halted reason=3 lost=0 seq=44\r\r\n"
SOCK = "/opt/kozane-rehearsal/run/kozane-swtpm/tpm.sock"
PROBE_OK = (f"socket path={SOCK} exists=yes\nprobe uid=1000 path={SOCK} result=EACCES\n"
            f"socket path={SOCK}.ctrl exists=yes\nprobe uid=1000 path={SOCK}.ctrl result=EACCES\n")
REPROVISION_OK = ("nv_without_delete_keys_exit=1\nnv_without_delete_keys=provision: NV index 0x1500016 already exists; "
                  "deleting it needs both operators' delete authorizations (--delete-keys)\n"
                  f"nv_with_delete_keys_exit=0\nnv_ctr_name={NAME}\nnv_base_name={NAME}\nreset_at_provision=0\n")
SEAMS0_OK = ("nodehost_package_exit=0\ncheck_image_exit=0\nverify_package_node_exit=0\nkeyhost_release_exit=0\n"
             f"manifest_seams=0\nmanifest_commit={COMMIT}\n")
PIN_OK = f"kozane-vm: pinned firmware {FIRMWARE} from release_seq 2\n"
CLEAN_OK = "root=/\nok CL-paths\nok CL-prefix\nok CL-units\nok CL-processes\nchecks=4\n"


def provision_nv_refusal(index: int) -> str:
    """tools/provision nv's refusal over an NV index that exists, rendered
    from its own f-string (the source, as test_deploy_doc reads the
    monitor's): "" when no such string is there."""
    for node in ast.walk(ast.parse((ROOT / "tools/provision").read_text())):
        if isinstance(node, ast.JoinedStr) and any(
                isinstance(v, ast.Constant) and "delete authorizations" in str(v.value) for v in node.values):
            return "".join(str(v.value) if isinstance(v, ast.Constant) else f"{index:#x}" for v in node.values)
    return ""


def found(pattern: str, text: str) -> str:
    """The pattern's group in a pinned transcript; "" once its producer
    words the line otherwise, so that the cases built on it fail by name
    and this module still loads (--regenerate needs it to)."""
    m = re.search(pattern, text)
    return m[1] if m else ""


def said(text: str):
    """A producer's output as the CompletedProcess the phases hand to flat()."""
    return subprocess.CompletedProcess([], 0, text, "")


# The legs' transcripts, in the forms the phases write them: the producers'
# lines from REAL where one ran, its format string where none could (the
# list is with `regenerate`).
# X's refusal is tools/release.py's own (REAL); v0.3.0's line is N's tree's.
N_VERIFY_OK = ("n_verify_exit=0\nn_verify=release.py: verified release_seq=2\nn_envelopes_exit=0\nn_envelopes=\n"
               f"x_verify_exit={REAL['x_verify'][0]}\nx_verify={RD.flat(said(REAL['x_verify'][1]))}\n")
PREFIX_ = "/opt/kozane-rehearsal"
# host-setup's own lines, under the host-setup suite's prefix.
PREFIX_HS = THS.GF.PREFIX
UPGRADE_OK, WRITE_SLOT_OK = REAL["upgrade"][1], REAL["write_slot"][1]
# generations() over the seams launcher's own directory: after its first
# start on release 2's log, and after a rotating start.
GEN_FIRST = f"counter=0\nseeded=present\nsidecars=0\nrenamed=\nside0_nonce={'0' * 32}\nside1_nonce=\nheader1=no\n"
GEN_ROTATED = (f"counter=1\nseeded=\nsidecars=0,1\nrenamed=0\nside0_nonce={'0' * 32}\n"
               "side1_nonce=77ea3f90400744586084d46ba44bdfb8\nheader1=yes\n")
# tools/nodehost retire-package's own refusals and retirement (REAL).
RETIRE_AT_2, RETIRE_UNMATCHED, RETIRED_OK = (REAL["retire"][name][1] for name in ("at_n", "unmatched", "retired"))
PIN_REFUSAL_OK = ("pin_exit=1\npin_text=kozane-vm: pin-firmware: refused: release_seq 2 is below the pinned 3\n"
                  f"pin_sha256_before={'e' * 64}\npin_sha256_after={'e' * 64}\n")


def migrate_text() -> str:
    """leg 6's transcript, as cmd_migrate writes it, from the monitor's own
    runs over an M10-shaped state."""
    before_rc, before, rc1, _, rc2, _, after_rc, after, _, status = REAL["migrate"]
    floor = re.search(rf"^gateway {RD.NODE}: floor=(\d+)$", status, re.M)
    return (f"m10_state=yes\nm10_run_exit=0\nrun_before_exit={before_rc}\nrun_before={RD.flat(said(before))}\n"
            f"migrate_exit={rc1}\nmigrated_changed={REAL['migrate_changed'][0]}\nsecond_migrate_exit={rc2}\n"
            f"second_changed={REAL['migrate_changed'][1]}\n"
            f"run_after_exit={after_rc}\nrun_after={RD.flat(said(after))}\nfloor={floor[1] if floor else ''}\n")


MIGRATE_OK = migrate_text()


def status_export(release_seq=2, version=0, slot="A", gateway="gw1") -> str:
    """sigsum-monitor's own status.json (REAL), its last acceptance's
    release, version and slot set, for `gateway`."""
    status = json.loads(REAL["status"])
    entry = status["gateways"].pop("gw1")
    entry["last_accepted"] |= {"release_seq": release_seq, "version": version, "slot": slot}
    status["gateways"][gateway] = entry | {"floor": release_seq}
    return json.dumps(status, indent=1, sort_keys=True) + "\n"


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


# ---------------------------------------------------------------- the producers' own output (A2)
#
# REAL (below, pinned) is what the producers printed when `regenerate` ran
# them in the dev image: tools/sigsum-monitor (test_sigsum_monitor's world:
# real keys, a real test log, signed console captures), tools/host-setup
# upgrade and write-slot under a prefix (test_host_setup's world),
# tools/capture-ship's run, tools/monitorhost's tick and kozane-notify's
# payload rule, tools/rebuild_attestation's render, tools/nodehost
# retire-package (test_nodehost's world), tools/release.py verify refusing
# a release of the release_seq before this tree's (test_release's
# fixture), tools/sigsum-submit over a rebuild (test_sigsum_submit's
# world). Every allow transcript
# of a later leg is put together from those lines by the helpers the phases
# use (first_line, flat, causes, tick_text), and `real_cases` runs the
# producers again on every run and compares shapes, so a producer that
# changes what it prints reddens here before the rehearsal meets it.
# `test_rehearse_deploy.py --regenerate` prints the block to pin.
#
# Not run here, each derived from the producer's format string instead:
# - the console (QEMU): CONSOLE_REAL is one boot of tests/integration/run.py
#   as build logs kept it (its ready checkpoint and the line after it);
# - kozane-vm pin-firmware's line: host/crates/kozane-vm/src/main.rs,
#   `println!("kozane-vm: pinned firmware {} from release_seq {}", ..)`, and
#   its refusal `pin-firmware: refused: release_seq {} is below the pinned`;
# - the launcher's log directory: GEN_FIRST and GEN_ROTATED are
#   generations() over the directory the seams launcher left when it was
#   run (unshare -rn, host/crates/kozane-vm/tests/launcher.rs's node and
#   stubs) on a release-2 log, and after a start with
#   KOZANE_TEST_ROTATE_AT=2048; the launcher needs a user namespace and the
#   seams build, which the pins layer does not have, so launcher_dir()
#   rebuilds the directory from the launcher's shapes (launcher_shape);
# - v0.3.0's release.py verify over N (N's tree): its `verified` line is
#   not judged, only its exit;
# - provision nv: tools/provision, `provision: {path} already exists`;
# - monitorhost install --prefix: MH.WSL_NOT_RUN and install_loopback's two
#   prints (root, useradd and systemd);
# - ssh itself (an sshd): capture-ship's refusal for a changed host key is
#   its own run and send over a stand-in for /usr/bin/ssh that says
#   CHANGED_KEY, OpenSSH's words, each held to the image's ssh binary;
# - the S1 probe, the loopback probes and seams0's fields are
#   rehearse-deploy's own lines.

def shape(text: str, base: str = "") -> str:
    """A transcript with what differs from run to run made equal: the run's
    directory, key material and digests."""
    if base:
        text = text.replace(base, "BASE")
    text = re.sub(r"SHA256:[A-Za-z0-9+/]{43}", "SHA256:<fp>", text)
    return re.sub(r"[0-9a-f]{16,}", lambda m: f"<hex{len(m[0])}>", text)


def real_monitor(base: pathlib.Path) -> dict:
    """tools/sigsum-monitor itself, in the monitor suite's world."""
    import test_sigsum_monitor as M
    out = {}
    M.W = M.World(base / "world")

    def d(name):
        (base / name).mkdir()
        return base / name
    c, g, first = M.anchored(d("status"))
    out["status"] = (c.state / "status.json").read_text()
    rc, text = c.run(now=M.NOW + M.WAIT + 3600)
    out["waiting"] = [rc, text]
    c, g = M.enrolled(d("below"))
    g.receive(M.boot(g.key, 1, M.AV.RESET_AT_PROVISION + 1, M.group(M.bundles()) + [
        "policy: unavailable reason=BelowFloor current=1 lost=0"], tail=0))
    out["below"] = list(c.run())
    c, g, at, dev = M.gapped(d("gap"))
    gap = c.run()
    re_ = c.monitor("reanchor", "gw1", "--to", at, "--reason", "rehearsal: N booted outside the capture")
    out["reanchor"] = [at, *gap, *re_, *c.run()]
    # A restart: the cut, the cause it leaves standing, its clear, then
    # drop-spool past the unsigned lines the next boot follows (FB11-2).
    c, g, dev = M.tail_case(d("cut"))
    before = RD_state(c, base)
    dev = M.boot(g.key, 2, M.AV.RESET_AT_PROVISION + 2, M.group(M.bundles()), tail=0)
    g.receive(dev)
    run1 = c.run()
    after = RD_state(c, base)
    key = RD.tail_key(run1[1], "gw1", after["boot"][0])
    clear = c.monitor("clear", key, "--reason", "rehearsal: the restart's unverified tail")
    run2 = c.run()
    dev.events(2)
    g.receive(raw=M.AV.capture(raw=dev.lines[-2:]))
    c.run()
    drop = c.monitor("drop-spool", "gw1", "--to", f"{g.gen}:{g.offset}", "--reason", "rehearsal: drop-spool")
    g.receive(M.boot(g.key, 3, M.AV.RESET_AT_PROVISION + 3, M.group(M.bundles()), tail=0))
    out["cut"] = {"before": list(before["boot"]), "after": list(after["boot"]), "standing": after["keys"],
                  "run1": list(run1), "key": key, "clear": list(clear), "run2": list(run2), "drop": list(drop),
                  "run3": list(c.run())}
    c, g, dev, line = M.m10_case(d("m10"))
    steps, changed = [c.run()], []
    for _ in range(2):
        before = RD.tree_digest(c.state, skip=RD.MONITOR_LOCK)
        steps.append(c.monitor("migrate", "--release", M.W.releases["rel"]))
        changed.append("yes" if RD.tree_digest(c.state, skip=RD.MONITOR_LOCK) != before else "no")
    steps += [c.run(), c.monitor("status", "gw1")]
    out["migrate"] = [x for step in steps for x in step]
    # cmd_migrate's changed=, from the monitor's own state directory, whose
    # lock every command rewrites with its pid (C8's migrate).
    out["migrate_changed"] = changed
    out["enrol_rebuilder"] = list(M.enrol_rebuilder(M.Case(d("rebuilder"), M.bundles()), "rehearsal", M.RB_A,
                                                    M.RB_A_SUB))
    # An acceptance pending for good (its boot ended unsigned, F206): the
    # cause each run prints, and the monitor's own clear of every key
    # standing_keys takes from that run.
    acc = {"id": "ab" * 8, "boot": M.AV.boot_id(9).hex(), "seq": 40, "where": "boot boot=... seq=40", "release_seq": 2,
           "group": None, "verified": False, "receipt": M.NOW - 100}
    c, g, dev, line = M.m10_case(d("pending"), pending=[acc])
    c.monitor("migrate", "--release", M.W.releases["rel"])
    run1 = c.run()
    keys = RD.standing_keys(state_run(c, base), run1[1])
    out["pending"] = {"run": list(run1), "keys": keys,
                      "clear": [list(c.monitor("clear", key, "--reason", "rehearsal: pending for good")) for key in keys],
                      "after": list(c.run())}
    c = M.rebuild_case(d("rebuild"))
    received = c.monitor("receive-attestation", *M.rebuild_files(c, M.attestation()))
    M.Gw(c).enrol_new()
    c.run()
    out["rebuild"] = [*received, (c.state / "status.json").read_text()]
    return out


def state_run(c, base: pathlib.Path):
    """A Run whose rehearsal monitor state is a copy of the state the
    monitor wrote for the case `c`."""
    top = base / f"reader-{len(list(base.glob('reader-*')))}"
    dst = top / (PREFIX_ + RD.MON_STATE_FILE).lstrip("/")
    dst.parent.mkdir(parents=True)
    shutil.copyfile(c.state / "state.json", dst)
    return reader_run(top)


def RD_state(c, base: pathlib.Path) -> dict:
    """rehearse-deploy's own readers over a monitor state the monitor wrote:
    its last acceptance, its spool stream, what `clear` takes."""
    run = state_run(c, base)
    return {"boot": RD.boot_seen(run), "stream": RD.stream(run), "keys": RD.standing_keys(run)}


def reader_run(root: pathlib.Path):
    """A Run for the readers of an account's files: the prefix under
    `root`, the accounts this user."""
    seam = H.Seam(str(root), os.getuid())
    host = type("Host", (), {"p": staticmethod(seam.p)})()
    return type("Run", (), {"state": {"prefix": PREFIX_, "work": str(seam.p(PREFIX_ + "/work"))}, "host": host,
                            "seam": seam, "user": staticmethod(lambda: (os.getuid(), os.getgid()))})()


def reader_with(root: pathlib.Path, state_text: str):
    """reader_run(root) over a monitor state of this text."""
    run = reader_run(root)
    path = run.host.p(PREFIX_ + RD.MON_STATE_FILE)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(state_text)
    return run


def real_host_setup(base: pathlib.Path) -> dict:
    """tools/host-setup upgrade and write-slot under a prefix, in the
    host-setup suite's world."""
    base.mkdir()
    w = THS.prefix_world(base, "upgrade")
    # N's boot, the real console's lines, as leg 1's console holds it.
    THS.GF.put(w.root, H.prefixed(THS.GF.PREFIX, f"{H.LOG_DIR}/console.log"), CONSOLE_REAL.encode(), 0o600)
    out = {"upgrade": list(THS.upgrade(w))}
    logs = w.p(H.prefixed(THS.GF.PREFIX, H.LOG_DIR))
    out["seed"] = (logs / "console.gen").read_text()
    w = THS.slot_world(base, "write-slot", THS.GF.PREFIX)
    out["write_slot"] = list(THS.write_slot(w, w.base / "new.bin", w.base / "status.json", THS.GF.PREFIX))
    return out


def real_payload(d: pathlib.Path, output: str, rc: int, unit_failed: bool = False) -> str:
    """What kozane-notify posts for a tick whose monitor printed `output`
    and exited `rc`: tools/monitorhost's own tick and payload rule, with
    the inbox, the socket and the tick's state file stood in for."""
    MH = RD.MH
    d.mkdir(parents=True, exist_ok=True)
    (d / "monitor").write_text(f"import sys\nsys.stdout.write({output!r})\nsys.exit({rc})\n")
    sent = []
    seam = H.Seam(str(d), os.getuid())
    # kozane-mon's directory, where a tick may keep what it did.
    seam.p(MH.MON_DIR).mkdir(parents=True, exist_ok=True)
    a = argparse.Namespace(unit_failed=unit_failed, monitor=str(d / "monitor"), monitor_arg=[], seam=seam,
                           notify_timeout=5, evidence_max=1 << 30)
    stand_ins = {"send": lambda a, request: (sent.append(request), (True, "delivered"))[1],
                 "inbox": lambda a, items, *rest: None, "refusals": lambda a: 0,
                 "load_tick_state": lambda a: {"notified": [], "refused": 0}, "save_tick_state": lambda a, s: None}
    real = {name: getattr(MH, name) for name in stand_ins}
    try:
        for name, fn in stand_ins.items():
            setattr(MH, name, fn)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            MH.cmd_tick(a)
    finally:
        for name, fn in real.items():
            setattr(MH, name, fn)
    return MH.normalise(sent[0], False, MH.cause_set()).decode() if len(sent) == 1 else f"{len(sent)} requests"


def launcher_shape(name: str) -> bytes:
    """The launcher's own bytes for the counter's seed, a sidecar and a
    generation's header (rotate.rs sidecar_text, header_line; host-setup's
    seed). The one place they come from: group B's committed fixture
    (tests/fixtures/generation, which rotate.rs's unit tests hold the
    writers to) where the tree has it, else the bytes the seams launcher
    wrote when GEN_FIRST and GEN_ROTATED were taken."""
    fixture = ROOT / "tests/fixtures/generation" / name
    if fixture.is_file():
        return fixture.read_bytes()
    return {"seed-present": b"gen=0\nconsole_log=present\n", "seed-absent": b"gen=0\nconsole_log=absent\n",
            "counter": b"gen=8\n", "sidecar": b"gen=7\nnonce=000102030405060708090a0b0c0d0e0f\n",
            "header": b"kozane-vm: generation gen=7 nonce=000102030405060708090a0b0c0d0e0f\n"}[name]


def launcher_like(name: str, gen: int, nonce: str = "") -> bytes:
    """launcher_shape(name) for another generation and nonce."""
    data = launcher_shape(name)
    m = re.search(rb"gen=(\d+)", data)
    data = data[:m.start(1)] + str(gen).encode() + data[m.end(1):]
    return re.sub(rb"nonce=[0-9a-f]{32}", b"nonce=" + nonce.encode(), data) if nonce else data


NONCE1 = "77ea3f90400744586084d46ba44bdfb8"


def launcher_dir(logs: pathlib.Path, rotated: bool, last: bytes = b"release 2 line seq=1\r\r\n"):
    """A log directory as the launcher leaves it: after its first start
    over release 2's log (the seed kept, sidecar 0 under nonce 0), or
    `rotated`, after one rotation (the counter in its plain form,
    generation 0 renamed, generation 1 under its header)."""
    logs.mkdir(parents=True, exist_ok=True)
    files = {"console.side.0": launcher_like("sidecar", 0, "0" * 32)}
    if rotated:
        files |= {"console.gen": launcher_like("counter", 1), "console.log.0": last,
                  "console.side.1": launcher_like("sidecar", 1, NONCE1),
                  "console.log": launcher_like("header", 1, NONCE1) + b"U-Boot\r\n"}
    else:
        files |= {"console.gen": launcher_shape("seed-present"), "console.log": last}
    for name, data in files.items():
        (logs / name).write_bytes(data)
        (logs / name).chmod(0o600)


def logs_run(root: pathlib.Path):
    run = reader_run(root)
    return run, run.host.p(PREFIX_ + H.LOG_DIR)


def ship_world(base: pathlib.Path) -> H.Seam:
    """A gateway host for capture-ship: a rotated log directory, three
    generations, and ship.conf with the loopback's values."""
    seam = H.Seam(str(base), os.getuid())
    for fixed in (H.ETC, str(pathlib.PurePosixPath(H.SHIP_STATE).parent)):
        seam.p(fixed).mkdir(parents=True)
    logs = seam.p(H.LOG_DIR)
    launcher_dir(logs, True)
    (logs / "console.log").rename(logs / "console.log.1")
    for name, data in (("console.gen", launcher_like("counter", 2)), ("console.side.2", launcher_like("sidecar", 2, "2" * 32)),
                       ("console.log", launcher_like("header", 2, "2" * 32) + b"audit: ready seq=0\r\r\n")):
        (logs / name).write_bytes(data)
        (logs / name).chmod(0o600)
    conf = seam.p(H.SHIP_CONF)
    conf.write_text("".join(f"{k}={RD.SHIP_CONF[k]}\n" for k in H.SHIP_CONF_KEYS))
    conf.chmod(0o600)
    return seam


def real_ship(base: pathlib.Path) -> str:
    """tools/capture-ship's own run over a rotated log directory, its send
    stood in for: what its unit prints to the journal."""
    cs = RD.load("capture-ship")
    seam = ship_world(base)
    cs.send = lambda conf, seam, segment: True
    text = io.StringIO()
    with contextlib.redirect_stdout(text):
        rc = cs.run(seam)
    return f"exit {rc}\n{text.getvalue()}"


# What OpenSSH's stderr holds when the pinned host key is not the one the
# far end shows, under StrictHostKeyChecking=yes (sshconnect.c: its
# changed-key warning, then check_host_key's verdict), each line ended CR LF
# as its log.c ends them: the hop's ssh (the ProxyCommand, whose stderr is
# the shipper's ssh's) says it for its alias, then the shipper's own ssh
# loses its proxy. `ssh_words` holds every line to the image's ssh binary;
# the paths are the rehearsal's.
KNOWN_HOSTS_FILE = "/opt/kozane-rehearsal" + H.SHIP_KNOWN_HOSTS
CHANGED_KEY = ("@" * 59, "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @", "@" * 59,
               "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!",
               "Someone could be eavesdropping on you right now (man-in-the-middle attack)!",
               "It is also possible that a host key has just been changed.",
               "The fingerprint for the ED25519 key sent by the remote host is", "SHA256:" + "A" * 43 + ".",
               "Please contact your system administrator.",
               f"Add correct host key in {KNOWN_HOSTS_FILE} to get rid of this message.",
               f"Offending ED25519 key in {KNOWN_HOSTS_FILE}:1",
               "Host key for ul9c-island has changed and you have requested strict checking.",
               "Host key verification failed.", "Connection closed by UNKNOWN port 65535")
# Its formats for the lines above that name a key type, a file, an alias or
# a peer.
SSH_FORMATS = ("The fingerprint for the %s key sent by the remote host is",
               "Add correct host key in %.100s to get rid of this message.", "Offending %s key in %s:%lu",
               "Host key for %.200s has changed and you have requested strict checking.", "Connection closed by %s")
CHANGED_KEY_TEXT = "\r\n".join(CHANGED_KEY[:6]) + "\r\n" + "\n".join(CHANGED_KEY[6:8]) + "\r\n" \
    + "".join(line + "\r\n" for line in CHANGED_KEY[8:])
SSH_REFUSED_TEXT = "ssh: connect to host 127.0.0.1 port 51822: Connection refused\r\n"


def ssh_words(lines, binary: bytes) -> list:
    """Those of `lines` that are no string of the ssh `binary`, whole (from
    a NUL or a line's start to its end) or by one of SSH_FORMATS it holds;
    the fingerprint itself is the key's."""
    def whole(text: str) -> bool:
        return re.search(rb"(?<=[\0\n])" + re.escape(text.encode()) + rb"(?=[\0\r\n])", binary) is not None
    held = [re.sub(r"%(\\\.\d+)?l?[su]", ".+", re.escape(f)) for f in SSH_FORMATS if whole(f)]
    return [line for line in lines if not line.startswith("SHA256:") and not whole(line)
            and not any(re.fullmatch(pattern, line) for pattern in held)]


def real_refusal(base: pathlib.Path, said: str) -> str:
    """tools/capture-ship's own run, send and exchange with a stand-in for
    /usr/bin/ssh that writes `said` to its stderr and exits 255, as ssh
    does when it reaches no inbox: what the shipper's unit prints."""
    cs = RD.load("capture-ship")
    seam = ship_world(base)
    ssh = base / "ssh"
    ssh.write_text(f"#!/usr/bin/env python3\nimport sys\nsys.stderr.write({said!r})\nsys.exit(255)\n")
    ssh.chmod(0o755)
    cs.SSH = str(ssh)
    text = io.StringIO()
    with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        rc = cs.run(seam)
    return f"exit {rc}\n{text.getvalue()}"


def real_retire(base: pathlib.Path) -> dict:
    """tools/nodehost retire-package in the nodehost suite's world: its
    refusal on an export of the release_seq before this tree's, its refusal
    without a counted rebuild match, and its retirement."""
    import test_nodehost as TN
    base.mkdir()
    w = TN.World(base)
    nd, root = TN.retire_world(w, "retire")
    status, out = base / "status.json", {}
    for name, seq, releases in (("at_n", TN.TREE_SEQ - 1, TN.matched()), ("unmatched", TN.TREE_SEQ, TN.matched(match="no")),
                                ("retired", TN.TREE_SEQ, TN.matched())):
        TN.export(status, w.owner, release_seq=seq, releases=releases)
        out[name] = list(TN.retire(w, nd, root, status))
    return out


def real_x_verify(base: pathlib.Path) -> list:
    """tools/release.py verify over a release signed with the release_seq
    before this tree's, every other field and both signatures holding
    (test_release's fixture): X's refusal of N."""
    import test_release as TR
    base.mkdir()
    TR.setup(base)
    if not TR.signed_release(base, "0" * 40, seq=str(int(TR.SEQ) - 1)):
        raise RuntimeError("test_release's fixture signed no release")
    return list(TR.verify_default(base))


def real_submit(base: pathlib.Path) -> list:
    """tools/sigsum-submit over a rebuild's attestation in its suite's
    world: the real test-seams verifier, sigsum-go's submitter stood in
    for, as there."""
    import test_sigsum_submit as TS
    base.mkdir()
    run = TS.Run(base)
    seams = str(TS.RELEASE_SEAMS)
    run.stub_release(f"import os\nos.execv({seams!r}, [{seams!r}] + sys.argv[1:])\n")
    return list(run.submit("--rebuild", run.rebuild, "--keys-pub", run.rebuilder_pub)[:2])


def regenerate(base: pathlib.Path) -> dict:
    """Every producer that runs here, run."""
    base.mkdir()
    out = real_monitor(base / "monitor")
    out |= real_host_setup(base / "host-setup")
    out["ship"] = real_ship(base / "ship")
    out["known"] = real_refusal(base / "known", CHANGED_KEY_TEXT)
    out["retire"] = real_retire(base / "retire")
    out["x_verify"] = real_x_verify(base / "x-verify")
    out["submit"] = real_submit(base / "submit")
    out["payloads"] = {"heartbeat": real_payload(base / "tick-0", "", 0),
                       "finding": real_payload(base / "tick-1", out["below"][1], out["below"][0]),
                       "waiting": real_payload(base / "tick-2", out["waiting"][1], out["waiting"][0]),
                       "onfailure": real_payload(base / "tick-3", "", 0, unit_failed=True)}
    out["attestation"] = rebuild_attestation.render({
        "manifest_sha256": "ab" * 32, "commit": COMMIT, "result": "match", "image": "sha256:" + "5e" * 32,
        "ct": "pass"}).decode()
    return json.loads(json.dumps(out).replace(str(base), "BASE"))



# ---------------------------------------------------------------- C15: the drivers (ops automation plan C15)
#
# Each verdict's judge on a transcript in the drivers phase's own form:
# SYNTHETIC allow and deny here, one deny per clause; the real rehearsal's
# recorded transcripts (tests/rehearsal/c15, the normal run and each named
# mutant run, REAL's pattern) once recorded: the normal run passes every
# judge, each mutant run's is refused by its verdict's, the teardown's
# passes. tools/check-selftest refuses a recorded transcript whose source
# digest is not this tree's.

C15_SOURCE, C15_COMMIT = "5" * 64, "6" * 40


def c15_text(run: str = "normal", drop: dict = None, kill: dict = None, rename: dict = None, second: dict = None,
             full: dict = None, corrupt: dict = None, extra: str = "", head: str = None) -> str:
    """A drivers transcript that every judge passes, each scenario's
    fields overridden by the dict given (a key of `kill` is (driver, step);
    of `drop`, a carrier; of `second`, a driver; the value None drops it)."""
    def fields(base: dict, over: dict) -> str:
        return " ".join(f"{k}={v}" for k, v in {**base, **(over or {})}.items() if v is not None)
    lines = []
    for carrier in RD.C15_CARRIERS:
        over = (drop or {}).get(carrier, {})
        if over is not None:
            lines.append(f"drop {carrier} " + fields({"dropped": 1, "exit": 0, "retried": 1, "delivered": "yes"}, over))
    for key in RD.C15_KILLS:
        over = (kill or {}).get(key, {})
        if over is not None:
            lines.append(f"kill {key[0]} {key[1]} " + fields({"killed": "yes", "exit": -9, "rerun": 0, "ids": "equal",
                                                              "leaves": 0}, over))
    if rename is not False:
        lines.append("rename " + fields({"killed": "yes", "exit": 1, "debris": 1, "rerun": 0, "debris_after": 0,
                                        "stored": "yes"}, rename))
    for driver in RD.C15_DRIVERS:
        over = (second or {}).get(driver, {})
        if over is not None:
            lines.append(f"second {driver} " + fields({"exit": 0, "rerun": 0, "spool": "same", "records": "same"}, over))
    if full is not False:
        lines.append("full " + fields({"exit": 1, "enospc": "yes", "spool": "same"}, full))
    if corrupt is not False:
        lines.append("corrupt " + fields({"put": 0, "ship": 0, "verdict": 3, "rejected": 1, "alerted": "yes"}, corrupt))
    top = f"c15 v1\nrun {run}\nsource {C15_SOURCE}\ncommit {C15_COMMIT}\n" if head is None else head
    return top + "".join(f"{x}\n" for x in lines) + extra


C15_LEFT = f"c15 v1\nrun teardown\nsource {C15_SOURCE}\ncommit {C15_COMMIT}\n"


def c15_judges(text: str) -> dict:
    """{verdict: the Failed message, or None}."""
    return {v: fails(RD.C15_JUDGES[v], text) for v in RD.C15_VERDICTS}


def c15_cases(base: pathlib.Path) -> list:
    out = []
    first_kill = next(iter(RD.C15_KILLS))
    got = c15_judges(c15_text())
    out.append(("c15 allow: a transcript of every verdict passes every judge", got == dict.fromkeys(got), repr(got)))
    for name, verdict, text, needle in (
        ("c15 deny drop: a carrier with no connection cut", "drop", c15_text(drop={"link": {"dropped": 0}}),
         "no connection was cut"),
        ("c15 deny drop: a carrier not delivered after the drop", "drop",
         c15_text(drop={"exchange": {"exit": 1, "delivered": "no"}}), "not carried through"),
        ("c15 deny drop: no retried line said for the recovery", "drop", c15_text(drop={"link": {"retried": 0}}),
         "not the one recovery"),
        ("c15 deny drop: a carrier missing", "drop", c15_text(drop={"link": None}), "not one each"),
        ("c15 deny kill: a boundary where the run was not killed", "kill",
         c15_text(kill={first_kill: {"killed": "no", "exit": 0}}), "was not killed there"),
        ("c15 deny kill: the run after the kill not finished", "kill",
         c15_text(kill={("rebuild-ops", "packed"): {"rerun": 1}}), "not finished"),
        ("c15 deny kill: the put's ID-bearing part differs from the uninterrupted run's", "kill",
         c15_text(kill={("keyhost-ops", "made"): {"ids": "differ"}}), "not finished"),
        ("c15 deny kill: two extra leaves", "kill", c15_text(kill={("keyhost-ops", "logged"): {"leaves": 2}}),
         "a killed log step may add one"),
        ("c15 deny kill: a boundary not rehearsed", "kill", c15_text(kill={("link-ship", "acked"): None}),
         "not one each"),
        ("c15 deny rename: no debris, so not killed inside the rename", "rename", c15_text(rename={"debris": 0}),
         "not killed inside the rename"),
        ("c15 deny rename: debris left after the next request", "rename", c15_text(rename={"debris_after": 1}),
         "left 1 temporary trees"),
        ("c15 deny rename: the put not stored on the rerun", "rename", c15_text(rename={"stored": "no"}),
         "stored no"),
        ("c15 deny second: the second run changed the spool", "second",
         c15_text(second={"link-ship": {"spool": "changed"}}), "changed the spool"),
        ("c15 deny second: the second run changed the records", "second",
         c15_text(second={"keyhost-ops": {"records": "changed"}}), "changed the spool"),
        ("c15 deny second: a driver's second run failed", "second", c15_text(second={"rebuild-ops": {"rerun": 1}}),
         "exited 0 and 1"),
        ("c15 deny full: the put into a full exchange accepted", "full", c15_text(full={"exit": 0}),
         "not refused by a full filesystem"),
        ("c15 deny full: refused but not for want of space", "full", c15_text(full={"enospc": "no"}),
         "not refused by a full filesystem"),
        ("c15 deny full: the refused put changed the spool", "full", c15_text(full={"spool": "changed"}),
         "changed the spool"),
        ("c15 deny corrupt: the ingest waited instead of refusing", "corrupt", c15_text(corrupt={"verdict": 2}),
         "not refused"),
        ("c15 deny corrupt: refused, nothing kept in rejected/", "corrupt", c15_text(corrupt={"rejected": 0}),
         "not refused"),
        ("c15 deny corrupt: refused without an alert", "corrupt", c15_text(corrupt={"alerted": "no"}),
         "without an artifact-refused alert"),
        ("c15 deny corrupt: the exchange never took it", "corrupt", c15_text(corrupt={"put": 1}),
         "the monitor never saw it"),
    ):
        got = c15_judges(text)
        out.append((name, needle in (got[verdict] or "") and all(got[v] is None for v in got if v != verdict),
                    repr(got)))
    for name, text, needle in (
        ("c15 deny: a transcript of another format", c15_text(head="c15 v2\nrun normal\nsource x\ncommit y\n"),
         "does not open with"),
        ("c15 deny: a run that is none of C15's", c15_text(run="other"), "is not one"),
        ("c15 deny: a field given twice", c15_text(extra="full exit=1 exit=1\n"), "field 'exit=1'"),
        ("c15 deny: a scenario line with a field missing", c15_text(full={"spool": None}), "has the fields"),
    ):
        got = fails(RD.assert_c15_full, text)
        out.append((name, needle in (got or ""), repr(got)))
    got = fails(RD.assert_c15_left, C15_LEFT + "left mounts=0 loops=0 accounts=0 dropins=0 key_lines=0\n")
    out.append(("c15 allow: a teardown that left nothing", got is None, repr(got)))
    for what, name in (("mounts", "c15 deny teardown: a mount left"), ("loops", "c15 deny teardown: a loop device left"),
                       ("accounts", "c15 deny teardown: an account left"),
                       ("dropins", "c15 deny teardown: an sshd drop-in left"),
                       ("key_lines", "c15 deny teardown: a key line left")):
        line = " ".join(f"{k}={1 if k == what else 0}" for k in ("mounts", "loops", "accounts", "dropins", "key_lines"))
        got = fails(RD.assert_c15_left, C15_LEFT + f"left {line}\n")
        out.append((name, f"{what}=1" in (got or ""), repr(got)))
    # The mutant runs' judge: a transcript its verdict passes is not a caught mutant.
    got = fails(RD.c15_refuses, RD.assert_c15_full, c15_text(run="no-unwind"), "no-unwind")
    out.append(("c15 deny: a mutant run whose transcript passes its verdict's judge is not caught",
                "was not caught" in (got or ""), repr(got)))
    got = fails(RD.c15_refuses, RD.assert_c15_full, c15_text(run="no-unwind", full={"spool": "changed"}), "no-unwind")
    out.append(("c15 allow: a mutant run its verdict's judge refuses is caught", got is None, repr(got)))
    return out


def c15_piece_cases(base: pathlib.Path) -> list:
    """The producer's own pieces that run without root: the anchors, the
    source digest, the dropped connection, the runner's source."""
    out = []
    texts = {rel: (ROOT / rel).read_text() for rel in {r for r, _ in RD.C15_KILLS.values()}
             | {RD.C15_RENAME[0]} | {m[0] for m in RD.C15_MUTANTS.values()}}
    counts = {f"{k}": texts[rel].count(a) for k, (rel, a) in RD.C15_KILLS.items()}
    counts["rename"] = texts[RD.C15_RENAME[0]].count(RD.C15_RENAME[1])
    counts |= {name: texts[rel].count(old) for name, (rel, old, _) in RD.C15_MUTANTS.items()}
    out.append(("c15 allow: every kill boundary, the rename's kill and each mutant anchors once in its file",
                set(counts.values()) == {1}, repr(counts)))
    rel, anchor = RD.C15_RENAME
    killed = RD.c15_killed_at(texts[rel], rel, anchor, before=True)
    at = killed.index(anchor)
    out.append(("c15 allow: the rename's kill is its own line just before the rename, at its indentation",
                killed[:at].endswith("\n            " + RD.C15_KILL + "\n"), killed[at - 80:at + 40]))
    got = refusal(RD.c15_edit, "a\na\n", "x", "a\n", "b\n")
    out.append(("c15 deny: an anchor that occurs twice is refused", "occurs 2 times" in got, got))
    tree = base / "c15-digest"
    for rel in RD.C15_SOURCES:
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(rel)
    before = RD.c15_source_digest(tree)
    (tree / RD.C15_SOURCES[-1]).write_text("changed")
    out.append(("c15 allow: the source digest follows a change to any source",
                RD.c15_source_digest(tree) != before and RD.c15_source_digest() == RD.c15_source_digest(ROOT),
                before))
    try:
        compile(RD.RUNNER, "RUNNER", "exec")
        why = ""
    except SyntaxError as e:
        why = str(e)
    out.append(("c15 allow: the runner the drivers run under compiles", why == "", why))
    out += c15_contract_cases(base)

    # The dropped connection: the first connection closed at once, the next forwarded.
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def echo():
        for _ in range(2):
            conn, _ = srv.accept()
            with conn:
                conn.sendall(conn.recv(64))
    import threading
    threading.Thread(target=echo, daemon=True).start()
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    def ask(word: bytes) -> bytes:
        """`word` sent through the dropper; what came back (b"" when cut)."""
        with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
            try:
                s.sendall(word)
                return s.recv(64)
            except ConnectionError:
                return b""
    with RD.Dropper(port, srv.getsockname()[1]) as d:
        first, second = ask(b"first"), ask(b"kozane")
    out.append(("c15 allow: the dropper cuts the first connection and forwards the next",
                first == b"" and second == b"kozane" and d.dropped == 1, repr((first, second, d.dropped))))
    # C15's drop scenario opens a second dropper on the same port at once.
    try:
        with RD.Dropper(port, srv.getsockname()[1]) as d:
            again = ask(b"first"), ask(b"again")
        why = None if again == (b"", b"again") else repr(again)
    except OSError as e:
        why = str(e)
    srv.close()
    out.append(("c15 allow: a second dropper binds the port the first one left", why is None, why or ""))
    # The link's arrival clocks and the spool's count and arrival order run
    # on across C15's resets: a rerun's stored entries match by what they hold.
    c = RD.C15.__new__(RD.C15)
    c.link = base / "digest"
    arts = c.link / "artifacts"
    for sub in (RD.MH.ARRIVED, RD.xfer.ARRIVALS):
        (arts / sub / "release").mkdir(parents=True)
    (arts / "release/r1").mkdir(parents=True)
    (arts / "release/r1/manifest").write_bytes(b"m")

    def bookkeep(n: int):
        for sub in (RD.MH.ARRIVED, RD.xfer.ARRIVALS):
            (arts / sub / "release/r1").write_text(f"{n}\n")
        (arts / RD.xfer.COUNTER).write_text(f"{n}\n")
    bookkeep(1)
    before = c.link_digest()
    bookkeep(2)
    out.append(("c15 allow: the link digest ignores the arrival clocks, the spool's count and arrival order",
                c.link_digest() == before, ""))
    (arts / "release/r1/manifest").write_bytes(b"n")
    out.append(("c15 deny: the link digest sees a stored entry's bytes", c.link_digest() != before, ""))
    return out


def c15_contract_cases(base: pathlib.Path) -> list:
    """Testing T3-5: what the C15 phase hands the real tools, pinned in the
    fast suite: C15_TAG as verify-tag orders and records it, the row
    C15.prepared writes, the runner's tool() through rebuild-ops' own
    run_tool (Later for a tool with no stand-in), and leg 1's host-setup
    upgrade argv as host-setup's own parser takes it."""
    out = []
    VT = RD.VT if hasattr(RD, "VT") else load_rehearse(ROOT / "tools/verify-tag")
    out.append(("c15 contract T3-5: C15_TAG is a tag verify-tag orders, below every real tag",
                VT.order(RD.C15_TAG) is not None and VT.order(RD.C15_TAG) < VT.order("v0.1.0"),
                repr(VT.order(RD.C15_TAG))))
    # C15.prepared as the phase calls it, its chown stood in for.
    c = RD.C15.__new__(RD.C15)
    c.u, c.ids = base / "c15-u", (os.getuid(), os.getgid())
    c.run = types.SimpleNamespace(state={"commit": COMMIT})
    (c.u / "src/rkd").mkdir(parents=True)
    (c.u / "src/rkd/SYNTHETIC").write_text("x\n")
    d = base / "c15-d"
    d.mkdir()
    chowns = []
    real_sh = RD.sh
    RD.sh = lambda cmd, **kw: chowns.append(cmd)
    try:
        conf = c.prepared(d, "rebuild-ops")
    finally:
        RD.sh = real_sh
    rows = VT.read_rows(c.u / "verified")
    out.append(("c15 contract T3-5: C15.prepared records C15_TAG's row at the run's commit and X_SEQ, its checkout "
                "beside it, the config in the driver's own keys",
                rows == [(RD.C15_TAG, "0" * 40, COMMIT, int(RD.X_SEQ))] and (c.u / "verified" / RD.C15_TAG).is_dir()
                and conf.is_file() and bool(chowns), repr(rows)))
    # The runner's tool(), defined by running RUNNER up to its dispatch
    # (an unknown `what` ends it), with rebuild-ops' module and a recording
    # Ops in place.
    RO = load_rehearse(ROOT / "tools/rebuild-ops")
    ns = {"__name__": "runner"}
    argv, path = sys.argv, list(sys.path)
    sys.argv = ["runner", json.dumps({"what": "none", "tree": str(ROOT), "rebuild": str(base / "rb/x/rebuild")})]
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            exec(compile(RD.RUNNER, "RUNNER", "exec"), ns)
    except SystemExit:
        pass
    finally:
        sys.argv = argv
        sys.path[:] = path
    seen = []
    ns["m"] = RO
    ns["ops"] = types.SimpleNamespace(run_tool=lambda name, *args, checkout=None: seen.append((name, args, checkout))
                                      or 3)
    got = ns["tool"]("rebuild", "verify", "--authentic", "a")
    out.append(("c15 contract T3-5: the runner's `rebuild verify` goes through rebuild-ops' own run_tool from the "
                "rebuild's checkout", got == 3 and seen == [("rebuild", ("verify", "--authentic", "a"), base / "rb")],
                repr(seen)))
    try:
        ns["tool"]("tool-with-no-stand-in")
        later = "returned"
    except RO.Later:
        later = "Later"
    except Exception as e:  # noqa: BLE001 (the case names what it was)
        later = type(e).__name__
    out.append(("c15 contract T3-5: the runner's tool() with no stand-in is rebuild-ops' Later", later == "Later",
                later))
    # Leg 1's argv, through host-setup's own parser (it exits 2 on an
    # argument it does not take).
    argv = RD.upgrade_argv(pathlib.Path("/h"), pathlib.Path("/n"), pathlib.Path("/s"), "1700000000", N_BOOT, "/srv/p",
                           COMMIT)
    parsed = {}
    HS = RD.HS
    try:
        import argparse as _ap
        real_parse = _ap.ArgumentParser.parse_args

        def capture(self, args=None, namespace=None):
            a = real_parse(self, args, namespace)
            parsed["a"] = a
            raise SystemExit(0)
        _ap.ArgumentParser.parse_args = capture
        try:
            HS.main([str(x) for x in argv])
        except SystemExit as e:
            parsed["exit"] = e.code
        finally:
            _ap.ArgumentParser.parse_args = real_parse
    except Exception as e:  # noqa: BLE001
        parsed["error"] = repr(e)
    a = parsed.get("a")
    out.append(("c15 contract T3-5: leg 1's host-setup upgrade argv is the handoff, --package, "
                "--expect-release-pub-sha256, --status-before, --status-boot, --prefix and --expect-commit, and "
                "host-setup's parser takes it",
                a is not None and a.cmd == "upgrade" and a.handoff == "/h/release" and a.package == "/n/pkg"
                and a.expect_release_pub_sha256 == "/s" and a.status_before == "1700000000"
                and a.status_boot == N_BOOT and a.prefix == "/srv/p"
                and a.expect_commit == COMMIT and not hasattr(a, "accepted_boot"), repr(parsed)))
    # T4-7: test_host_setup's console fixtures are this suite's real ones.
    out.append(("c15 contract T4-7: test_host_setup's CHECKPOINT_REAL and CONSOLE_HEAD are the real console's",
                THS.CHECKPOINT_REAL == CHECKPOINT_REAL and THS.CONSOLE_HEAD == CONSOLE_HEAD
                and THS.REAL_BOOT == N_BOOT and f"boot={N_BOOT} " in CHECKPOINT_REAL, ""))
    return out


def c15_recorded_cases() -> list:
    """The real rehearsal's recorded transcripts (REAL's pattern): the
    normal run passes every judge, each mutant run is refused by its
    verdict's judge, the teardown left nothing. Until they are recorded
    there are none to judge (tools/check-selftest refuses that state)."""
    top = ROOT / RD.C15_RECORDED
    if not top.is_dir():
        print(f"c15: {RD.C15_RECORDED} is not recorded yet; its cases are not run")
        return []
    out = []
    texts = {name: (top / f"{name}.txt").read_text() if (top / f"{name}.txt").is_file() else ""
             for name in RD.C15_FILES}
    got = c15_judges(texts["normal"])
    out.append(("c15 recorded: the normal run passes every verdict", got == dict.fromkeys(got), repr(got)))
    for name, verdict in RD.C15_RUNS.items():
        if verdict:
            got = fails(RD.C15_JUDGES[verdict], texts[name])
            ok = got is not None and not got.startswith("c15: the transcript does not open") and texts[name] != ""
            out.append((f"c15 recorded: the mutant run {name} is refused by the {verdict} verdict", ok, repr(got)))
    got = fails(RD.assert_c15_left, texts["teardown"])
    out.append(("c15 recorded: the teardown left nothing", got is None and texts["teardown"] != "", repr(got)))
    return out


def real_cases(base: pathlib.Path) -> list:
    """The drift check: the producers run again, and each pinned transcript
    still has the shape its producer prints."""
    now = regenerate(base / "regenerated")
    out = []
    for key in sorted(set(REAL) | set(now)):
        want, got = (shape(json.dumps(x.get(key), indent=1, sort_keys=True)) for x in (REAL, now))
        out.append((f"allow: the pinned {key} transcript is what its producer prints now", want == got,
                    f"pinned:\n{want}\nnow:\n{got}"))
    return out


def assertion_cases() -> list:
    out = []

    def allow(name, fn, *args):
        why = fails(fn, *args)
        out.append((f"allow: {name}", why is None, why or ""))

    def deny(name, needle, fn, *args):
        why = fails(fn, *args)
        out.append((f"deny: {name}", why is not None and needle in why, why or "passed"))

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
    allow("console: one boot's lines as QEMU's serial gave them (release_seq 1, a build log's)", RD.assert_console,
          CONSOLE_REAL, "1")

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
    deny("swtpm: no data-socket probe (T11-3)", "no probe of the data socket", RD.assert_swtpm_eacces,
         "\n".join(PROBE_OK.splitlines()[2:]) + "\n")

    allow("reprovision: refused without the delete keys, done with them (scenario 3)", RD.assert_reprovision,
          REPROVISION_OK)
    deny("reprovision: nv without the delete keys passed", "not refused", RD.assert_reprovision,
         REPROVISION_OK.replace("nv_without_delete_keys_exit=1", "nv_without_delete_keys_exit=0"))
    deny("reprovision: refused for another reason", "another reason", RD.assert_reprovision,
         REPROVISION_OK.replace("already exists", "is missing"))
    deny("reprovision: refused because slot-a.bin already exists (T11-5)", "another reason", RD.assert_reprovision,
         re.sub(r"nv_without_delete_keys=[^\n]*",
                "nv_without_delete_keys=provision: /w/h/out/slot-a.bin already exists", REPROVISION_OK))
    deny("reprovision: no nv_ctr_name (TA11-6)", "nv_ctr_name", RD.assert_reprovision,
         REPROVISION_OK.replace(f"nv_ctr_name={NAME}\n", ""))
    said_ = found(r"nv_without_delete_keys=([^\n]*)", REPROVISION_OK)
    out.append(("allow: reprovision: the pinned refusal is tools/provision's own format string, rendered (T11-5)",
                said_ == provision_nv_refusal(0x1500016), f"{said_!r} vs {provision_nv_refusal(0x1500016)!r}"))
    deny("reprovision: nv with the delete keys failed", "with the delete keys exited", RD.assert_reprovision,
         REPROVISION_OK.replace("nv_with_delete_keys_exit=0", "nv_with_delete_keys_exit=1"))
    deny("reprovision: no NV Names", "nv_base_name", RD.assert_reprovision,
         REPROVISION_OK.replace(f"nv_base_name={NAME}\n", ""))
    deny("reprovision: no reset_at_provision", "reset_at_provision", RD.assert_reprovision,
         REPROVISION_OK.replace("reset_at_provision=0\n", ""))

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


def leg_cases() -> list:
    """M11 plan C8's legs 1, 2 and 6 on their transcripts, each allow paired
    with the denies that keep REHEARSAL-OK from printing."""
    out = []

    def allow(name, fn, *args):
        why = fails(fn, *args)
        out.append((f"allow: {name}", why is None, why or ""))

    def deny(name, needle, fn, *args):
        why = fails(fn, *args)
        out.append((f"deny: {name}", why is not None and needle in why, why or "passed"))

    allow("console: version 1 from slot B under release_seq 3 (the floor, D13)", RD.assert_console,
          CONSOLE_OK.replace("ion=0 slot=A", "ion=1 slot=B").replace("release_seq=2", "release_seq=3"), "3", "1", "B")
    deny("console: the floor's version from slot A", "accepted version=1 slot=B", RD.assert_console,
         CONSOLE_OK.replace("ion=0 slot=A", "ion=1 slot=A").replace("release_seq=2", "release_seq=3"), "3", "1", "B")
    floor = CONSOLE_OK.replace("ion=0 slot=A", "ion=1 slot=B").replace("release_seq=2", "release_seq=3")
    allow("console: a boot after the advance names slot A's v0 RolledBack (C8's below-floor)", RD.assert_console,
          floor + "policy: rejected slot=A reason=RolledBack version=0 lost=0 seq=45\r\r\n", "3", "1", "B")
    for line, why in (("slot=A reason=RolledBack version=1", "a version not the one before"),
                      ("slot=B reason=RolledBack version=0", "the accepted slot"),
                      ("slot=A reason=Skipped version=0", "another reason"),
                      ("slot=A reason=RolledBack version=0 lost=1", "a lost line")):
        deny(f"console: a rejected line other than the slot left behind: {why}", "the console says",
             RD.assert_console, floor + f"policy: rejected {line}{'' if 'lost=' in line else ' lost=0'} seq=45\r\r\n",
             "3", "1", "B")
    deny("console: v0 accepted leaves no slot behind", "the console says", RD.assert_console,
         CONSOLE_OK + "policy: rejected slot=B reason=RolledBack version=-1 lost=0 seq=45\r\r\n", "2")

    allow("n-verify: v0.3.0's verify accepts N, X's refuses it on its release_seq (F99)", RD.assert_n_verify,
          N_VERIFY_OK)
    deny("n-verify: v0.3.0's verify refused N", "n verify exited '1'", RD.assert_n_verify,
         N_VERIFY_OK.replace("n_verify_exit=0", "n_verify_exit=1"))
    deny("n-verify: an envelope refused", "n envelopes exited '1'", RD.assert_n_verify,
         N_VERIFY_OK.replace("n_envelopes_exit=0", "n_envelopes_exit=1"))
    deny("n-verify: X's verify accepted N", "it must refuse N", RD.assert_n_verify,
         N_VERIFY_OK.replace("x_verify_exit=1", "x_verify_exit=0"))
    deny("n-verify: X's verify refused N for another reason", "for another reason than its release_seq",
         RD.assert_n_verify, N_VERIFY_OK.replace("release_seq: crates/release-seq says 3, the signed manifest says 2",
                                                 "signature: the manifest's signature does not verify"))

    allow("status: the export's last acceptance", RD.assert_status, status_export(3, 1, "B"), "gw1", 3, 1, "B")
    for name, export, needle in (("another release_seq", status_export(2, 1, "B"), "'release_seq': 2"),
                                 ("another version", status_export(3, 0, "B"), "'version': 0"),
                                 ("another slot", status_export(3, 1, "A"), "'slot': 'A'"),
                                 ("another gateway", status_export(3, 1, "B", gateway="gw2"), "no last acceptance for gw1"),
                                 ("not JSON", "status", "no last acceptance for gw1")):
        deny(f"status: {name}", needle, RD.assert_status, export, "gw1", 3, 1, "B")

    allow("upgrade: the gate, the seams launcher, the rehearsal unit, in order (D11, F102), the boot read before "
          "the restart N's status's", RD.assert_upgrade, UPGRADE_OK, 0, PREFIX_HS, N_BOOT)
    deny("upgrade: exit 1", "exited 1", RD.assert_upgrade, UPGRADE_OK, 1, PREFIX_HS, N_BOOT)
    deny("upgrade: no gate line", "the gate passed", RD.assert_upgrade,
         UPGRADE_OK.replace("the gate passed", "the gate"), 0, PREFIX_HS, N_BOOT)
    # T4-3: the boot read before the restart is the one N's status
    # (exports/n.json) last accepted, from the console, never none.
    deny("upgrade T4-3: the boot read is not the one N's status last accepted", "read the boot before it as",
         RD.assert_upgrade, UPGRADE_OK, 0, PREFIX_HS, "c3" * 16)
    deny("upgrade T4-3: no boot read (round 3's `none (… holds no checkpoint)`)", "read the boot before it as []",
         RD.assert_upgrade, re.sub(r"the boot before this upgrade: \S+ \(the last checkpoint in [^)]*\)",
                                   "the boot before this upgrade: none (/srv/kozane-rehearsal/var/log/kozane holds no "
                                   "checkpoint)", UPGRADE_OK), 0, PREFIX_HS, N_BOOT)
    lines = UPGRADE_OK.splitlines()
    installed = next(i for i, line in enumerate(lines) if "installed the seams launcher" in line)
    deny("upgrade: the launcher installed before the gate", "out of order", RD.assert_upgrade,
         "\n".join([lines[installed], *lines[:installed], *lines[installed + 1:]]) + "\n", 0, PREFIX_HS, N_BOOT)
    deny("upgrade: production's unit started", "started kozane-vm.service", RD.assert_upgrade,
         UPGRADE_OK + "+ systemctl restart kozane-vm.service\n", 0, PREFIX_HS, N_BOOT)

    allow("generations: the launcher's first start keeps the seed and makes generation 0 alone (D3, F6)",
          RD.assert_generations, GEN_FIRST)
    allow("generations: past a rotation, generation 0 renamed and generation 1 under its header (leg 4)",
          RD.assert_generations, GEN_ROTATED, True)
    for name, old, new, needle in (
            ("a counter past the seed after a first start", "counter=0\nseeded=present", "counter=1\nseeded=",
             "not the seed"),
            ("a counter seeded with no log", "seeded=present", "seeded=absent", "not the seed"),
            ("a first start that left generation 1", "sidecars=0\n", "sidecars=0,1\n", "a first start rotates nothing"),
            ("a first start that renamed generation 0", "renamed=\n", "renamed=0\n", "a first start rotates nothing"),
            ("gen 0 under another nonce", "side0_nonce=" + "0" * 32, "side0_nonce=" + "1" * 32,
             "not release 2's zero nonce")):
        deny(f"generations: {name}", needle, RD.assert_generations, GEN_FIRST.replace(old, new))
    deny("generations: the first start's directory where a rotation is due", "not past the seed", RD.assert_generations,
         GEN_FIRST, True)
    for name, old, new, needle in (
            ("the counter still seeded", "counter=1\nseeded=", "counter=0\nseeded=present", "not past the seed"),
            ("no generation 1", "sidecars=0,1", "sidecars=0", "not gen 0 renamed and gen 1"),
            ("generation 0 not renamed", "renamed=0", "renamed=", "not gen 0 renamed and gen 1"),
            ("generation 1 under the zero nonce", "side1_nonce=77ea3f90400744586084d46ba44bdfb8",
             "side1_nonce=" + "0" * 32, "not a nonce of its own"),
            ("generation 1 without its header", "header1=yes", "header1=no", "does not begin with its header"),
            ("gen 0 under another nonce", "side0_nonce=" + "0" * 32, "side0_nonce=" + "1" * 32,
             "not release 2's zero nonce")):
        deny(f"generations, rotated: {name}", needle, RD.assert_generations, GEN_ROTATED.replace(old, new), True)

    needle = RD.RETIRE_AT_N
    allow("retire-package: refused at release_seq 2, the package kept", RD.assert_refused, RETIRE_AT_2,
          REAL["retire"]["at_n"][0], needle, True)
    allow("retire-package: refused without a counted rebuild match, the package kept", RD.assert_refused,
          RETIRE_UNMATCHED, REAL["retire"]["unmatched"][0], RD.RETIRE_UNMATCHED, True)
    deny("retire-package: refused at release_seq 2 where no counted match was the reason to meet", "another reason",
         RD.assert_refused, RETIRE_AT_2, 1, RD.RETIRE_UNMATCHED, True)
    deny("retire-package: exit 0", "exited 0", RD.assert_refused, "nodehost: retired pkg.old\n", 0, needle, True)
    deny("retire-package: refused for another reason", "another reason", RD.assert_refused, RETIRE_UNMATCHED, 1,
         needle, True)
    deny("retire-package: a refusal that changed the package set aside", "changed what it guards", RD.assert_refused,
         RETIRE_AT_2, 1, needle, False)

    allow("pin-refuses-n: refused below the pinned release_seq, the pin unchanged", RD.assert_pin_refuses,
          PIN_REFUSAL_OK)
    deny("pin-refuses-n: N pinned", "it must refuse", RD.assert_pin_refuses,
         PIN_REFUSAL_OK.replace("pin_exit=1", "pin_exit=0"))
    deny("pin-refuses-n: refused for another reason", "another reason", RD.assert_pin_refuses,
         PIN_REFUSAL_OK.replace("release_seq 2 is below the pinned 3", "the release's u-boot.bin differs"))
    deny("pin-refuses-n: the pin changed", "the pin's sha256 went", RD.assert_pin_refuses,
         PIN_REFUSAL_OK.replace(f"pin_sha256_after={'e' * 64}", f"pin_sha256_after={'f' * 64}"))

    allow("write-slot: the next version into slot B under the prefix, the unit restarted (D13)", RD.assert_write_slot,
          WRITE_SLOT_OK, 0, PREFIX_HS, 5, "slot-b.bin")
    deny("write-slot: exit 1", "exited 1", RD.assert_write_slot, WRITE_SLOT_OK, 1, PREFIX_HS, 5, "slot-b.bin")
    deny("write-slot: into the slot last accepted", f"into {PREFIX_HS}/var/lib/kozane/node/slot-b.bin",
         RD.assert_write_slot, WRITE_SLOT_OK.replace("slot-b.bin", "slot-a.bin"), 0, PREFIX_HS, 5, "slot-b.bin")
    deny("write-slot: another version", "wrote version 4 into", RD.assert_write_slot, WRITE_SLOT_OK, 0, PREFIX_HS, 4,
         "slot-b.bin")
    for name, line in (("the gate", RD.UPGRADE_LINES[0].format(prefix=PREFIX_HS)),
                       ("the restart", RD.UPGRADE_LINES[2])):
        assert line in WRITE_SLOT_OK.splitlines(), line
        deny(f"write-slot: no line of {name} (T11-2)", f"printed no `{line}` line", RD.assert_write_slot,
             "".join(x + "\n" for x in WRITE_SLOT_OK.splitlines() if x != line), 0, PREFIX_HS, 5, "slot-b.bin")

    allow("migrate: refused before, changed once, a no-op twice, floor 2 (D9)", RD.assert_migrate, MIGRATE_OK)
    for name, old, new, needle in (
            ("no M10-shaped state", "m10_state=yes", "m10_state=no", "not M10-shaped"),
            ("run before migrate passed", "run_before_exit=2", "run_before_exit=0", "run before migrate exited '0'"),
            ("run before migrate refused for another reason", "is M10-shaped", "is unreadable",
             "run before migrate exited '2'"),
            ("migrate failed", "migrate_exit=0\nmigrated", "migrate_exit=2\nmigrated", "migrate exited '2'"),
            ("migrate changed nothing", "migrated_changed=yes", "migrated_changed=no", "changed='no'"),
            ("the second migrate changed the state", "second_changed=no", "second_changed=yes", "changed='yes'"),
            ("the second migrate failed, the state unchanged (TA11-6)", "second_migrate_exit=0",
             "second_migrate_exit=2", "a second migrate exited '2'"),
            ("run after migrate exited 2", "run_after_exit=0", "run_after_exit=2", "run after migrate exited '2'"),
            ("floor 3", "floor=2", "floor=3", "not the seeded 2")):
        assert old in MIGRATE_OK, old
        deny(f"migrate: {name}", needle, RD.assert_migrate, MIGRATE_OK.replace(old, new))

    wt = "/opt/kozane-rehearsal/work"
    listing = f"worktree /srv/kozane\nHEAD {COMMIT}\nbranch refs/heads/main\n\n"
    allow("worktree-pruned: only X's tree listed (F101)", RD.assert_worktree_pruned, listing, wt)
    deny("worktree-pruned: N's worktree still listed", f"{wt}/n", RD.assert_worktree_pruned,
         listing + f"worktree {wt}/n\nHEAD {RD.N_COMMIT}\ndetached\nprunable gitdir file points to non-existent location\n",
         wt)
    return out


# Legs 2-5 and 7, as the phases write them, from the producers' lines.
BELOW_REAL = REAL["below"]
BELOW_OK = ("n_console=policy: unavailable reason=BelowFloor current=1 lost=0\nn_accepted=\n"
            f"run_exit={BELOW_REAL[0]}\nfinding={RD.first_line(BELOW_REAL[1], 'FINDING ', '(BelowFloor)')}\n")


def reanchor_text() -> str:
    to, _, gap, rc, said_, after_rc, after = REAL["reanchor"]
    return (f"n_console=yes\ngap={RD.first_line(gap, 'CAUSE gap ')}\nto={to}\nreanchor_exit={rc}\n"
            f"reanchor={RD.flat(said(said_))}\nrun_after_exit={after_rc}\n"
            f"gap_after={RD.first_line(after, 'CAUSE gap ')}\n"
            f"discontinuity={RD.first_line(after, 'FINDING ', ' discontinuity: ')}\n")


REANCHOR_OK = reanchor_text()
TO = REAL["reanchor"][0]
# tools/rebuild prints its attestation (rebuild_attestation.render); the
# monitor's two lines and its export are REAL.
REBUILD_OK = ("rebuild_exit=0\nrebuild=kozane-rebuild-v1 ...\n"
              + "".join(line + "\n" for line in REAL["attestation"].splitlines()
                        if re.fullmatch(r"(result|ct|commit)=\S+", line))
              + f"submit_exit={REAL['submit'][0]}\nsubmit={RD.flat(said(REAL['submit'][1]))}\n"
              f"enrol_exit={REAL['enrol_rebuilder'][0]}\nenrol={RD.flat(said(REAL['enrol_rebuilder'][1]))}\n"
              f"receive_exit={REAL['rebuild'][0]}\nreceive={RD.flat(said(REAL['rebuild'][1]))}\n"
              "status_match=" + next(iter(json.loads(REAL["rebuild"][2])["releases"].values()))["match"] + "\n")
PROBES_OK = "".join(f"probe {name} result={want}\n" for name, want in RD.LOOPBACK_PROBES.items())
INSTALL_OK = (f"monitorhost: the WSL check (S41) is not run under a prefix: {PREFIX_}\n"
              f"monitorhost: the inbox under {PREFIX_} has no filesystem of its own: no quota under a prefix\n"
              f"monitorhost: install done under {PREFIX_}\n")
# capture-ship's own journal lines; the shipper's and the monitor's generation as cmd_ship reads them.
SHIPPED = re.findall(r"generation (\d+) acknowledged to its end; removed", REAL["ship"])
AT_GEN = found(r"at generation (\d+) offset", REAL["ship"])
ROTATIONS_OK = (f"removed={','.join(SHIPPED)}\nship_result=success\ntick_result=success\ninbox_left=0\n"
                f"shipper_gen={AT_GEN}\nmonitor_gen={AT_GEN}\n")
CUT = REAL["cut"]
TAIL = RD.causes(CUT["run1"][1])
KEY = CUT["key"]
CUT_OK = (f"boot_before={CUT['before'][0]}\nreceipt_before={CUT['before'][1]}\nboot_after={CUT['after'][0]}\n"
          f"receipt_after={CUT['after'][1]}\ncauses={TAIL}\n")
CLEARED_OK = (f"boot={CUT['after'][0]}\nkey={KEY}\nbefore={TAIL}\nclear_exit={CUT['clear'][0]}\n"
              f"clear={RD.flat(said(CUT['clear'][1]))}\nafter={RD.causes(CUT['run2'][1])}\n")
DROP_OK = f"drop_exit={CUT['drop'][0]}\ndrop={RD.flat(said(CUT['drop'][1]))}\nafter={RD.causes(CUT['run3'][1])}\n"
READ = found(r"read from (\d+:\d+) \(was", CUT["drop"][1])
WAS = found(r"\(was (\d+:\d+)\)", CUT["drop"][1])
# capture-ship's own line for ssh's changed-host-key words, as cmd_ship takes it from the shipper's journal (F203).
KNOWN_OK = (f"ship_result=exit-code\nship={RD.ship_refusal(REAL['known'])}\nstate_kept=yes\ninbox_new=0\n"
            "restored_result=success\n")


def delivered(payload: str, status: int = 204, **fields) -> str:
    """A tick's transcript, as tick_text writes it, for one delivery of `payload`."""
    return RD.tick_text([{"token": True, "status": status, "payload": payload}], **fields)


PAYLOADS = REAL["payloads"]
TICK_OK = {kind: delivered(PAYLOADS[kind], result="success") for kind in ("heartbeat", "finding", "waiting")}
FINDING_ID = found(r"finding ([0-9a-f]{16}) new", PAYLOADS["finding"])



def refused_tick(*payloads, alert_unit="exit-code", first=503) -> str:
    """tick-notifier's transcript, as refused_tick_text writes it, for a
    refused tick from which the stub got `payloads` in this order."""
    new = [{"token": True, "status": first if i == 0 else 503, "payload": p} for i, p in enumerate(payloads)]
    return RD.refused_tick_text({"result": "exit-code", "alert_unit": alert_unit, "new": new}, state_kept="yes",
                                after_result="success", after_deliveries=1)


NOTIFIER_OK = refused_tick(PAYLOADS["heartbeat"], PAYLOADS["onfailure"])
ONFAILURE_OK = delivered(PAYLOADS["onfailure"], result="success", tick_result="signal")


def later_leg_cases() -> list:
    """M11 plan C8's legs 2 (N below the floor), 3, 4, 5 and 7 on their
    transcripts: each check's allow, and one deny per thing it requires."""
    out = []

    def allow(name, fn, *args):
        why = fails(fn, *args)
        out.append((f"allow: {name}", why is None, why or ""))

    def denies(check, fn, ok, cases, *args):
        for name, old, new, needle in cases:
            assert old in ok, (check, old)
            why = fails(fn, ok.replace(old, new), *args)
            out.append((f"deny: {check}: {name}", why is not None and needle in why, why or "passed"))

    allow("below-floor: N says BelowFloor, accepts nothing, and the monitor raises the finding (C5)",
          RD.assert_below_floor, BELOW_OK)
    denies("below-floor", RD.assert_below_floor, BELOW_OK, (
        ("N's console without the BelowFloor line", "reason=BelowFloor", "reason=NoSlot", "shows no `policy: unavailable"),
        ("N accepted a bundle", "n_accepted=\n", "n_accepted=policy: accepted version=1 slot=B lost=0\n",
         "accepted a bundle below the floor"),
        ("the monitor's run without a finding", "run_exit=1", "run_exit=0", "exited '0'"),
        ("another finding than BelowFloor", "(BelowFloor)", "(NoSlot)", "raised no BelowFloor finding")))

    allow("reanchor: the unseen boot's gap, recovered at the next boot's start, on record (F39)", RD.assert_reanchor,
          REANCHOR_OK, "gw1")
    denies("reanchor", RD.assert_reanchor, REANCHOR_OK, (
        ("N's unseen boot never reached its policy line", "n_console=yes", "n_console=no", "outside the capture"),
        ("no gap after the unseen boot", "gap=CAUSE gap - gateway", "gap=CAUSE lagging - gateway", "raised no gap"),
        ("reanchor refused", "reanchor_exit=0", "reanchor_exit=2", "reanchor exited '2'"),
        ("re-anchored somewhere else", f"reanchor=sigsum-monitor: gateway gw1 re-anchored at {TO}",
         "reanchor=sigsum-monitor: gateway gw1 re-anchored at 2:0", "reanchor exited '0'"),
        ("the gap still there", "gap_after=\n", f"gap_after=CAUSE gap - gateway gw1: {TO}\n", "the run after reanchor"),
        ("the run after it without a finding", "run_after_exit=1", "run_after_exit=2", "the run after reanchor"),
        ("no discontinuity on record", " discontinuity: ", " downgrade: ", "no discontinuity finding")), "gw1")

    allow("rebuild-attested: a match with CT pass at X, logged, received and counted (C6, C7, D17)",
          RD.assert_rebuild, REBUILD_OK, COMMIT)
    denies("rebuild-attested", RD.assert_rebuild, REBUILD_OK, (
        ("the rebuild failed", "rebuild_exit=0", "rebuild_exit=1", "rebuild exited '1'"),
        ("a mismatch", "result=match", "result=mismatch:firmware_sha256", "'result': 'mismatch:firmware_sha256'"),
        ("CT failed", "ct=pass", "ct=fail", "'ct': 'fail'"),
        ("another commit", f"commit={COMMIT}", f"commit={'2' * 40}", "not a match with CT pass at"),
        ("nothing logged", "submit_exit=0", "submit_exit=1", "submit exited '1'"),
        ("the rebuilder not enrolled", "enrol_exit=0", "enrol_exit=2", "enrol exited '2'"),
        ("the attestation refused", "receive_exit=0", "receive_exit=2", "receive exited '2'"),
        ("received but not counted", ": counted\n", ": not counted\n", "did not count the attestation"),
        ("the export without the match", "status_match=yes", "status_match=no", "match='no'")), COMMIT)

    allow("retire-at-3: N's package removed once N+1 is accepted and rebuilt (D11, T51)", RD.assert_retired,
          RETIRED_OK, REAL["retire"]["retired"][0], True)
    for name, text, rc, gone, needle in (
            ("refused", RETIRE_UNMATCHED, 1, False, "retire-package exited 1"),
            ("exit 0 without the retirement line", "nodehost: nothing to retire\n", 0, True, "printed no retirement"),
            ("retired at another release_seq", RETIRED_OK.replace("release_seq 3", "release_seq 2"), 0, True,
             "printed no retirement at release_seq 3"),
            ("the package still there", RETIRED_OK, 0, False, "left the package set aside")):
        why = fails(RD.assert_retired, text, rc, gone)
        out.append((f"deny: retire-at-3: {name}", why is not None and needle in why, why or "passed"))

    allow("loopback-deny: the forced command, no pty or forward, writes only in the inbox, no notifier (C2)",
          RD.assert_loopback_deny, PROBES_OK)
    for name, got in (("shell", "shell"), ("pty", "other-0"), ("forward", "other-0"), ("write-home", "ok"),
                      ("write-mon", "ok"), ("write-etc", "ok"), ("write-prefix", "ok"), ("write-segments", "EACCES"),
                      ("notify-socket", "absent"), ("notify-inbox", "ok")):
        why = fails(RD.assert_loopback_deny, PROBES_OK.replace(f"probe {name} result={RD.LOOPBACK_PROBES[name]}\n",
                                                              f"probe {name} result={got}\n"))
        out.append((f"deny: loopback-deny: probe {name} giving {got}", why is not None and f"probe {name} gave" in why,
                    why or "passed"))
    why = fails(RD.assert_loopback_deny, PROBES_OK.replace("probe pty result=refused\n", ""))
    out.append(("deny: loopback-deny: a probe that never ran", why is not None and "probe pty gave None" in why,
                why or "passed"))

    allow("wsl-check: install under the prefix says once that the WSL check was not run (S41)", RD.assert_wsl,
          INSTALL_OK, 0, PREFIX_)
    for name, text, rc, needle in (
            ("install failed", INSTALL_OK, 1, "monitorhost install exited 1"),
            ("no WSL line", INSTALL_OK.replace("is not run under a prefix", "passed"), 0, "does not say once"),
            ("the line for another prefix", INSTALL_OK.replace(f"prefix: {PREFIX_}\n", "prefix: /opt/kozane-rehearsal-2\n"),
             0, "does not say once")):
        why = fails(RD.assert_wsl, text, rc, PREFIX_)
        out.append((f"deny: wsl-check: {name}", why is not None and needle in why, why or "passed"))

    allow("ship-rotations: two generations shipped to their ends and removed, the inbox emptied (C1)",
          RD.assert_rotations, ROTATIONS_OK)
    first, second, at = int(SHIPPED[0]), int(SHIPPED[1]), int(AT_GEN)
    denies("ship-rotations", RD.assert_rotations, ROTATIONS_OK, (
        ("one generation removed", f"removed={first},{second}", f"removed={first}", "not two or more in order"),
        ("a generation skipped", f"removed={first},{second}", f"removed={first},{second + 1}", "not two or more in order"),
        ("the shipper's unit failed", "ship_result=success", "ship_result=exit-code", "the shipper's unit ended"),
        ("the tick's unit failed", "tick_result=success", "tick_result=exit-code", "the tick's 'exit-code'"),
        ("an entry left in the inbox", "inbox_left=0", "inbox_left=2", "still holds '2' entries"),
        ("the monitor behind the shipper", f"monitor_gen={at}", f"monitor_gen={at - 1}",
         f"the monitor's stream at '{at - 1}'"),
        ("the shipper still at a removed generation", f"shipper_gen={at}\nmonitor_gen={at}",
         f"shipper_gen={second}\nmonitor_gen={second}", f"not past the removed {second}")))

    allow("ship-reboot-cut: the next boot verified, an unverified tail standing (D5)", RD.assert_reboot_cut, CUT_OK)
    before, after = CUT["before"], CUT["after"]
    denies("ship-reboot-cut", RD.assert_reboot_cut, CUT_OK, (
        ("the same boot", f"boot_after={after[0]}", f"boot_after={before[0]}", "not to a later boot"),
        ("the same boot, a later acceptance of it (a second bundle)", f"boot_after={after[0]}\n",
         f"boot_after={before[0]}\n", "not to a later boot"),
        ("another boot ID under the same receipt", f"receipt_after={after[1]}", f"receipt_after={before[1]}",
         "not to a later boot"),
        ("another boot ID under an earlier receipt", f"receipt_after={after[1]}", "receipt_after=0",
         "not to a later boot"),
        ("no acceptance at all", f"boot_after={after[0]}\nreceipt_after={after[1]}", "boot_after=\nreceipt_after=-1",
         "not to a later boot"),
        ("a boot numbered like release 2's captures", f"boot_after={after[0]}", "boot_after=7", "not to a later boot"),
        ("a gap", f"causes=CAUSE unverified-tail {KEY}", "causes=CAUSE gap -", "raised gap"),
        ("a failed cut", f"causes=CAUSE unverified-tail {KEY}", "causes=CAUSE failed -", "raised failed")))
    # Boot IDs are random: a later boot's may sort below the earlier one's.
    low, high = "0f" * 16, "a1" * 16
    for name, b, a in (("sorts above", low, high), ("sorts below", high, low)):
        allow(f"ship-reboot-cut: a later boot whose ID {name} the earlier one's (F8)", RD.assert_reboot_cut,
              f"boot_before={b}\nreceipt_before=5\nboot_after={a}\nreceipt_after=6\ncauses=\n")

    allow("ship-cleared: the standing cause of the boot the restart started, cleared by its key and gone from the "
          "next run (D2)", RD.assert_cleared, CLEARED_OK, "gw1")
    other = KEY.replace(after[0], before[0])
    denies("ship-cleared", RD.assert_cleared, CLEARED_OK, (
        ("no standing cause arose", f"before={TAIL}", "before=", "no standing unverified-tail cause arose"),
        ("only an earlier restart's cause stands", f"before={TAIL}", f"before={TAIL.replace(KEY, other)}",
         "no standing unverified-tail cause arose"),
        ("the key cleared is an earlier restart's", f"key={KEY}\nbefore={TAIL}",
         f"key={other}\nbefore={TAIL.replace(KEY, other)} / {TAIL}", "no standing unverified-tail cause arose"),
        ("clear refused", "clear_exit=0", "clear_exit=2", "clear exited '2'"),
        ("another key cleared", f"clear=sigsum-monitor: cleared {KEY}", f"clear=sigsum-monitor: cleared {other}",
         "clear exited '0'"),
        ("the cause still reported", "after=\n", f"after={TAIL}\n", "still reported")), "gw1")
    key = RD.tail_key(f"{TAIL.replace(KEY, other)} / {TAIL}", "gw1", after[0])
    out.append(("allow: among several standing causes the key is the one of the boot just started (F9)", key == KEY,
                key))

    allow("ship-drop-spool: the read position moved forward past unread lines to a line start, the next boot "
          "verified without a gap (D5, FB11-2)", RD.assert_drop_spool, DROP_OK, "gw1")
    out.append(("allow: ship-drop-spool: the pinned drop moved the read position forward",
                tuple(map(int, READ.split(":"))) > tuple(map(int, WAS.split(":"))) if READ and WAS else False,
                CUT["drop"][1]))
    denies("ship-drop-spool", RD.assert_drop_spool, DROP_OK, (
        ("drop-spool refused", "drop_exit=0", "drop_exit=2", "drop-spool exited '2'"),
        ("another gateway's spool", "gateway gw1's spool", "gateway gw2's spool", "drop-spool exited '0'"),
        ("the read position moved back", f"from {READ} (was {WAS})", f"from 0:0 (was {WAS})",
         "moved the read position back"),
        ("nothing dropped (the read position kept)", f"from {READ} (was {WAS})", f"from {WAS} (was {WAS})",
         "it dropped nothing"),
        ("a gap after it", "\nafter=", "\nafter=CAUSE gap - gateway gw1 / ", "raised gap")), "gw1")

    allow("ship-known-hosts: another host key refused, the offset kept, then shipping again (D4)",
          RD.assert_known_hosts, KNOWN_OK)
    denies("ship-known-hosts", RD.assert_known_hosts, KNOWN_OK, (
        ("the shipper succeeded", "ship_result=exit-code", "ship_result=success", "that is not pinned"),
        ("failed for another reason", "Host key verification failed", "Connection refused", "another reason than the host key"),
        ("the offset moved", "state_kept=yes", "state_kept=no", "moved the offset"),
        ("a segment reached the inbox", "inbox_new=0", "inbox_new=1", "reached the inbox"),
        ("not shipping with the pin restored", "restored_result=success", "restored_result=exit-code",
         "with the pin restored")))
    line = RD.ship_refusal(REAL["known"])
    out.append(("allow: ship-known-hosts: the transcript holds capture-ship's own line for the changed key, whole: "
                "ssh's verdict is in what the shipper kept of it (F203)",
                line.startswith(f"{RD.SHIP_UNACKNOWLEDGED} (exit 255): ") and "Host key verification failed." in line
                and line in REAL["known"].splitlines(), line))
    journal = "Starting the shipper...\n" + "x" * 700 + f"\n{line}\nMain process exited, code=exited, status=1/FAILURE\n"
    out.append(("allow: ship-known-hosts: of the shipper's journal the transcript takes its refusal line, wherever "
                "that stands", RD.ship_refusal(journal) == line, RD.ship_refusal(journal)[:300]))
    got = RD.ship_refusal("Starting the shipper...\n" + "x " * 700)
    out.append(("allow: ship-known-hosts: a journal without that line is shown by its head, at most 600 characters",
                got.startswith("Starting the shipper... x x") and len(got) == 600, got[:80]))

    # F206: REAL's pending acceptance, the monitor's own cause line and clear.
    pending = REAL["pending"]
    named = RD.PENDING_CAUSE.findall(pending["run"][1])
    out.append(("allow: an acceptance pending for good is among what the custodian clears, by the id the run's own "
                "cause line names, and the monitor clears it by that id (F206)",
                len(named) == 1 and named[0] in pending["keys"] and pending["run"][0] == 2
                and all(rc == 0 and f"cleared {key}" in text for key, (rc, text) in zip(pending["keys"], pending["clear"]))
                and not RD.PENDING_CAUSE.findall(pending["after"][1]) and pending["after"][0] == 0, repr(pending)))

    for kind, name in (("heartbeat", "a clean run is one heartbeat"), ("finding", "a new finding is one alert marked new"),
                       ("waiting", "the clock past WAIT is an exit-2 alert naming waiting")):
        allow(f"tick-{kind}: {name} (C2)", RD.assert_tick, TICK_OK[kind], kind)
        denies(f"tick-{kind}", RD.assert_tick, TICK_OK[kind], (
            ("the tick's unit failed", "result=success", "result=exit-code", "the tick's unit ended"),
            ("two notifications", "deliveries=1", "deliveries=2", "got '2' notifications"),
            ("no token", "token=yes", "token=no", "did not carry the token")), kind)
    denies("tick-heartbeat", RD.assert_tick, TICK_OK["heartbeat"], (
        ("an alert", "kind=heartbeat exit=0 items=0", "kind=alert exit=2 items=1", "not one `kozane-monitor v1 kind=heartbeat"),),
        "heartbeat")
    denies("tick-finding", RD.assert_tick, TICK_OK["finding"], (
        ("a heartbeat", "kind=alert exit=1", "kind=heartbeat exit=0", "not one `kozane-monitor v1 kind=alert exit=1"),
        ("the finding marked standing", f"finding {FINDING_ID} new -", f"finding {FINDING_ID} standing -",
         "holds no `finding")), "finding")
    denies("tick-waiting", RD.assert_tick, TICK_OK["waiting"], (
        ("exit 1", "kind=alert exit=2", "kind=alert exit=1", "not one `kozane-monitor v1 kind=alert exit=2"),
        ("another cause", "cause waiting new gw1", "cause lagging new gw1", "holds no `cause waiting")), "waiting")

    allow("tick-notifier: the service's 5xx fails the tick, which keeps its state; the next delivers (T50)",
          RD.assert_notifier, NOTIFIER_OK)
    denies("tick-notifier", RD.assert_notifier, NOTIFIER_OK, (
        ("the stub answered 2xx", "stub_status=503", "stub_status=204", "not 503 to one with the token"),
        ("the request never arrived", "deliveries=2", "deliveries=0", "got '0' requests from the refused tick"),
        ("one delivery: the OnFailure= unit sent nothing (F204)", "deliveries=2", "deliveries=1",
         "got '1' requests from the refused tick"),
        ("three deliveries (F204)", "deliveries=2", "deliveries=3", "got '3' requests from the refused tick"),
        ("the tick's own request without the token", "token=yes", "token=no", "not 503 to one with the token"),
        ("the second request is no tick-failed alert (F204)", "cause tick-failed new -", "cause other new -",
         "not the tick's own and then"),
        ("the tick exited 0 on a refused notification", "result=exit-code", "result=success",
         "though the service refused"),
        ("the tick recorded the refused notification", "state_kept=yes", "state_kept=no", "recorded a notification"),
        ("the next tick failed too", "after_result=success", "after_result=exit-code", "the next tick ended")))

    for name, text in (
            ("the alert came first (F204)", refused_tick(PAYLOADS["onfailure"], PAYLOADS["heartbeat"])),
            ("two alerts and no request of the tick's own (F204)",
             refused_tick(PAYLOADS["onfailure"], PAYLOADS["onfailure"]))):
        why = fails(RD.assert_notifier, text)
        out.append((f"deny: tick-notifier: {name}", why is not None and "not the tick's own and then" in why,
                    why or "passed"))
    text = refused_tick(PAYLOADS["finding"], PAYLOADS["onfailure"], alert_unit="success")
    allow("tick-notifier: the refused tick's own request may be an alert; the OnFailure= unit's is the last (F204)",
          RD.assert_notifier, text)

    allow("tick-onfailure: the killed tick's unit fails and OnFailure= sends tick-failed (T59)", RD.assert_onfailure,
          ONFAILURE_OK)
    denies("tick-onfailure", RD.assert_onfailure, ONFAILURE_OK, (
        ("the tick ended by itself", "tick_result=signal", "tick_result=success", "not by its signal"),
        ("no alert", "deliveries=1", "deliveries=0", "got '0' notifications"),
        ("the handler's unit failed", "result=success\n", "result=exit-code\n", "the tick's unit ended 'exit-code'"),
        ("another alert than tick-failed", "cause tick-failed new -", "cause other new -", "holds no `cause tick-failed")))

    users, groups = [RD.MH.REHEARSAL_INBOX], [RD.MH.REHEARSAL_INBOX, RD.MH.REHEARSAL_CLIENTS]
    passwd, group = "root:x:0:0::/root:/bin/sh\n", "root:x:0:\nkvm:x:993:\n"
    allow("accounts-removed: no manifest account or group is left", RD.assert_accounts_removed, passwd, group, users,
          groups)
    for name, pw, gr, needle in (
            ("a user left", passwd + f"{users[0]}:x:59982:59982::/:/bin/sh\n", group, f"user {users[0]} is still there"),
            ("a group left", passwd, group + f"{groups[1]}:x:59983:\n", f"group {groups[1]} is still there")):
        why = fails(RD.assert_accounts_removed, pw, gr, users, groups)
        out.append((f"deny: accounts-removed: {name}", why is not None and needle in why, why or "passed"))
    return out


def later_piece_cases(base: pathlib.Path) -> list:
    """The later legs' own code that runs without root: the build
    container's inputs, N's boot under its own root, the generation a boot
    starts, the tick's monitor stand-in and the notification stub."""
    out = []
    # The build container's inputs are nodehost rebuild-inputs' (M11 C5,
    # test_nodehost's cases), run in the dev image over the node directory;
    # the rehearsal keeps no copy of its own.
    (base / "dev-inputs").mkdir()
    ran = []
    real_tool = RD.tool
    RD.tool = lambda *args, **kw: ran.append([str(a) for a in args])
    try:
        rc = RD.dev_main("rebuild-inputs", {"work": str(base / "dev-inputs")})
    finally:
        RD.tool = real_tool
    want = [[str(RD.NODEHOST), "rebuild-inputs", str(base / "dev-inputs/node"), "--out",
             str(base / "dev-inputs/rebuild-inputs")]]
    out.append(("allow: rebuild inputs: the dev step runs nodehost rebuild-inputs over the node directory",
                rc == 0 and ran == want, repr(ran)))
    out.append(("deny: rebuild inputs: the rehearsal holds no rebuild_inputs of its own (no twin of nodehost's)",
                not hasattr(RD, "rebuild_inputs"), repr(getattr(RD, "rebuild_inputs", None))))

    # N's boot: the prefix's directories under N's root for the boot only.
    root = base / "nboot"
    prefix = "/opt/kozane-rehearsal"
    nroot = prefix + RD.N_ROOT
    for top in (prefix, nroot):
        for fixed in (H.SWTPM_STATE, H.LOG_DIR):
            (root / (top + fixed).lstrip("/")).mkdir(parents=True)
    (root / (prefix + H.SWTPM_STATE).lstrip("/") / H.PERMALL).write_text("SYNTHETIC state")
    (root / (prefix + H.LOG_DIR).lstrip("/") / "console.log").write_text("policy: accepted version=1 slot=B lost=0\n")
    calls = []

    class Host:
        def p(self, fixed):
            return root / str(fixed).lstrip("/")

        def unit_value(self, unit, prop):
            return "active"

        def change(self, argv, **kw):
            calls.append(" ".join(map(str, argv)))

    class Run:
        host, state = Host(), {"prefix": prefix}

    def started(line):
        def start(host, at):
            state = host.p(at + H.SWTPM_STATE) / H.PERMALL
            if line is None or not state.exists():
                raise RD.Refused("no state under N's root")
            with open(host.p(at + H.LOG_DIR) / "console.log", "a") as f:
                f.write(line)
        return start

    def layout() -> bool:
        own = root / (nroot + H.SWTPM_STATE).lstrip("/")
        return ((root / (prefix + H.SWTPM_STATE).lstrip("/") / H.PERMALL).exists()
                and own.is_dir() and os.listdir(own) == [] and not list(root.rglob("*.own")))

    def console(top: str = prefix) -> str:
        path = root / (top + H.LOG_DIR).lstrip("/") / "console.log"
        return path.read_text() if path.exists() else ""

    def boot(*shared, **kw) -> tuple:
        try:
            return RD.n_boot(Run(), nroot, shared, **kw)
        except OSError as e:
            return f"n_boot raised {e}", []

    real = RD.HS.start_rehearsal_vm
    try:
        RD.HS.start_rehearsal_vm = started(RD.BELOW_FLOOR + " current=1 lost=0 seq=9\r\r\n")
        got = boot(H.SWTPM_STATE, H.LOG_DIR)
        log = console()
        out.append(("allow: N's boot: on the prefix's swtpm state and console log, only its own lines judged, both "
                    "moved back, the unit stopped", got == (RD.BELOW_FLOOR + " current=1 lost=0", []) and layout()
                    and RD.BELOW_FLOOR in log and calls == [f"systemctl stop {RD.VM_UNIT}"], f"{got} {calls} {log}"))
        clock = Clock()
        try:
            with patched(RD, time=clock):
                got = boot(H.SWTPM_STATE, H.LOG_DIR, signed=True)
        except Endless as e:
            got = (str(e), [])
        out.append(("allow: N's boot the monitor reads runs on for a signed checkpoint after its policy line, at most "
                    "CHECKPOINT_WAIT_S", got[0].startswith(RD.BELOW_FLOOR) and layout()
                    and RD.CHECKPOINT_WAIT_S <= clock.now <= RD.CHECKPOINT_WAIT_S + 2, f"{got} {clock.now}"))
        log = console()
        got = boot(H.SWTPM_STATE)
        own = console(nroot)
        out.append(("allow: N's boot outside the capture writes its own console log, not the prefix's",
                    got[0].startswith(RD.BELOW_FLOOR) and RD.BELOW_FLOOR in own and layout()
                    and console() == log, f"{got} {own}"))
        RD.HS.start_rehearsal_vm = started(None)
        why = refusal(RD.n_boot, Run(), nroot, (H.SWTPM_STATE, H.LOG_DIR), refused=(RD.Refused, OSError))
        out.append(("deny: N's boot failing to start still moves the swtpm state and the console log back",
                    "no state under N's root" in why and layout()
                    and console() == log, why))
    finally:
        RD.HS.start_rehearsal_vm = real

    # The tick's monitor stand-in, run as monitorhost runs its --monitor.
    d = base / "shim"
    d.mkdir()
    (d / "monitor").write_text("import json, sys\nprint(json.dumps(sys.argv[1:]))\n")
    (d / "args").write_text(json.dumps(["--now", "5"]))
    (d / "shim").write_text(RD.SHIM.format(hold=str(d / "hold"), args=str(d / "args"), monitor=str(d / "monitor")))
    r = subprocess.run([sys.executable, "-I", str(d / "shim"), "run", "--state", "/s"], capture_output=True, text=True)
    out.append(("allow: the tick's monitor stand-in runs the monitor with the tick's arguments, then the seams'",
                r.returncode == 0 and json.loads(r.stdout or "null") == ["run", "--state", "/s", "--now", "5"],
                r.stdout + r.stderr))
    (d / "hold").touch()
    try:
        r = subprocess.run([sys.executable, "-I", str(d / "shim"), "run"], capture_output=True, text=True, timeout=2)
        held = f"exited {r.returncode}"
    except subprocess.TimeoutExpired:
        held = "held"
    out.append(("allow: the stand-in holds the tick while the hold file is there (T59's kill)", held == "held", held))

    # The notification stub, over HTTP, run as its unit runs it; the port
    # is its own choice here, read from its first line.
    import http.client
    limit = RD.MH.PAYLOAD_MAX
    flag = d / "fail"
    stub = subprocess.Popen([sys.executable, "-I", "-c", RD.STUB, "0", str(flag), str(limit)], stdout=subprocess.PIPE,
                            text=True)
    first = ""
    try:
        ready, _, _ = select.select([stub.stdout], [], [], 60)
        first = stub.stdout.readline() if ready else ""
        m = re.fullmatch(r"listening on 127\.0\.0\.1:(\d+)\n", first)
        port = int(m[1]) if m else 0

        def post(path: str, body: bytes = b"kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n") -> int:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
            try:
                c.request("POST", path, body=body)
                return c.getresponse().status
            except OSError:
                return -1
            finally:
                c.close()

        def status_line(head: bytes) -> str:
            """What the stub answers to a request's head alone: no body is sent."""
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
                    s.sendall(head)
                    return s.makefile("rb").readline().decode(errors="replace").strip()
            except OSError as e:
                return str(e)
        codes, refused = [], {}
        if port:
            codes = [post("/SYNTHETIC-token"), post("/another"), post("/SYNTHETIC-token/fail", b"x" * limit),
                     post("/SYNTHETIC-token/fail")]
            refused = {n: status_line(b"POST / HTTP/1.1\r\n" + h + b"\r\n") for n, h in (
                ("over", b"Content-Length: %d\r\n" % (limit + 1)), ("long", b"Content-Length: 9999999999\r\n"),
                ("none", b""), ("text", b"Content-Length: +5\r\n"))}
            flag.touch()
            codes.append(post("/SYNTHETIC-token"))
    finally:
        stub.kill()
        printed = first + stub.communicate()[0]
    try:
        record, why = RD.stub_records(printed, "SYNTHETIC-token"), ""
    except RD.Refused as e:
        record, why = [], str(e)
    out.append(("deny: a notification longer than PAYLOAD_MAX is refused on its Content-Length, unread and unrecorded "
                "(S3)", refused.get("over", "").split()[1:2] == ["413"] and len(record) == 5, repr(refused)))
    out.append(("deny: a notification whose Content-Length is absent, no number or longer than nine digits (S3)",
                [refused.get(n, "").split()[1:2] for n in ("long", "none", "text")] == [["411"]] * 3
                and len(record) == 5, repr(refused)))
    out.append(("allow: the stub prints one record for each notification of at most PAYLOAD_MAX bytes, whether it went "
                "to the token's ping path for its kind (a heartbeat's /fail does not), and answers 503 on demand",
                codes == [204, 204, 204, 204, 503]
                and [(r["token"], r["status"]) for r in record]
                == [(True, 204), (False, 204), (True, 204), (False, 204), (True, 503)]
                and record[0]["payload"].startswith("kozane-monitor v1") and len(record[2]["payload"]) == limit,
                f"{codes} {why} {printed[:600]}"))
    out.append(("deny: the stub holds no token and writes no file: a record carries the path's digest (S3)",
                "SYNTHETIC-token" not in printed and len(re.findall(r'"path": "[0-9a-f]{64}"', printed)) == 5
                and sorted(os.listdir(d)) == ["args", "fail", "hold", "monitor", "shim"], printed[:400]))
    line = RD.STUB_MARK + json.dumps({"path": "0" * 64, "status": 204, "payload": "x"})
    got = refusal(RD.stub_records, f"Started the stub.\nlistening on 127.0.0.1:1\n{line}\n", "t") \
        or RD.stub_records(f"Started the stub.\nlistening on 127.0.0.1:1\n{line}\n", "t")
    out.append(("allow: of the stub unit's journal only its marked lines are records",
                got == [{"token": False, "status": 204, "payload": "x"}], repr(got)))
    for name, bad in (("not JSON", RD.STUB_MARK + "{"), ("with another status", line.replace("204", "200")),
                      ("with a field more", line[:-1] + ', "x": 1}'), ("that is a list", RD.STUB_MARK + "[]"),
                      ("whose payload is no text", line.replace('"x"', "5"))):
        got = refusal(RD.stub_records, bad + "\n", "t")
        out.append((f"deny: a marked line of the stub's journal {name} is refused, never guessed at",
                    "printed a line that is no delivery record" in got, got))
    src = (ROOT / "tools/rehearse-deploy").read_text()
    call = src[src.index('host.change(["systemd-run", f"--unit={STUB_UNIT}"'):]
    call = call[:call.index("\n    for unit in ")]
    out.append(("deny: the stub's unit never runs as root: a dynamic user, the units' python, the cap handed to it "
                "(S3)", '"--property=DynamicUser=yes", "--",' in call
                and '"/usr/bin/python3", "-I", "-c", STUB, STUB_PORT' in call
                and call.rstrip().endswith("MH.PAYLOAD_MAX])"), call))
    text = RD.tick_text(record[:1], result="success")
    why = fails(RD.assert_tick, text.replace("kind=heartbeat", "kind=heartbeat exit=0 items=0 dropped=0"), "heartbeat")
    out.append(("allow: a tick's transcript is its unit's result and the stub's record", why is None
                and "token=yes\n" in text and "deliveries=1\n" in text, text + (why or "")))
    text = RD.tick_text(record[1:2], result="success")
    out.append(("deny: a notification without the token is recorded as such", "token=no\n" in text, text))
    for name, body in (("the probe of a write", RD.WRITE_PROBE), ("the stub", RD.STUB)):
        try:
            compile(body, name, "exec")
            why = ""
        except SyntaxError as e:
            why = str(e)
        out.append((f"allow: {name} compiles", why == "", why))
    r = subprocess.run([sys.executable, "-I", "-c", RD.WRITE_PROBE, str(d)], capture_output=True, text=True)
    r2 = subprocess.run([sys.executable, "-I", "-c", RD.WRITE_PROBE, str(d / "absent")], capture_output=True, text=True)
    out.append(("allow: the write probe says ok where it may write and the errno where not, leaving nothing",
                (r.stdout, r2.stdout) == ("ok\n", "ENOENT\n") and not (d / ".kozane-probe").exists(), r.stdout + r2.stdout))

    # Leg 4's pinned host key (F203): what the stand-in ssh says is ssh's.
    try:
        strange = ssh_words(CHANGED_KEY, pathlib.Path(H.SSH).read_bytes())
    except OSError as e:
        strange = [str(e)]
    out.append(("allow: ship-known-hosts: the changed-host-key words REAL's shipper met are OpenSSH's own, each a "
                f"string of {H.SSH} here (F203)", strange == [], repr(strange)))
    strange = ssh_words(("Host key verification failed", "Host key for ul9c has changed."),
                        pathlib.Path(H.SSH).read_bytes())
    out.append(("deny: ship-known-hosts: a line ssh would not say is found out", len(strange) == 2, repr(strange)))
    said_ = real_refusal(base / "ship-refused", SSH_REFUSED_TEXT)
    text = KNOWN_OK.replace(RD.ship_refusal(REAL["known"]), RD.ship_refusal(said_))
    why = fails(RD.assert_known_hosts, text)
    out.append(("deny: ship-known-hosts: the shipper's own line for an ssh that reached no sshd at all is another "
                "reason than the host key (F203)", why is not None and "another reason than the host key" in why
                and "Connection refused" in text, f"{why}\n{text}"))
    return out


def pin_cases(base: pathlib.Path) -> list:
    """T122: N's artifacts' sha256, pinned in the run state, checked before
    anything is installed."""
    work = base / "pins"
    names = ["n/build/release-seams/target/release/release", "h/n-release/release/manifest", "node/pkg/node.sec"]
    for name in names:
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_bytes(b"SYNTHETIC " + name.encode())
    pins = RD.sha256s(work, names)
    out = []
    why = fails(RD.assert_pins, pins, RD.sha256s(work, pins))
    out.append(("allow: N's pins, unchanged", why is None, why or ""))
    data = (work / names[1]).read_bytes()
    (work / names[1]).write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    why = fails(RD.assert_pins, pins, RD.sha256s(work, pins))
    out.append(("deny: an N artifact with one byte changed is refused before install (T122)",
                why is not None and f"{names[1]} has sha256" in why, why or "passed"))
    (work / names[1]).unlink()
    why = fails(RD.assert_pins, pins, RD.sha256s(work, pins))
    out.append(("deny: a pinned N artifact missing", why is not None and f"{names[1]} is missing" in why, why or "passed"))
    why = fails(RD.assert_pins, {}, {})
    out.append(("deny: nothing pinned", why is not None and "no N artifact is pinned" in why, why or "passed"))

    # FB11-1: the pins judged right before an install, N's envelopes where
    # upgrade set its package aside.
    class Judged:
        def __init__(self, state):
            self.state, self.results = state, []

        def judge(self, name, fn, *args):
            self.results.append((name, fails(fn, *args)))

    work = base / "pins-old"
    env = "node/pkg/node.sec"
    for name in (names[0], env):
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_bytes(b"SYNTHETIC " + name.encode())
    pins = RD.sha256s(work, [names[0], env])
    (work / "node/pkg").rename(work / "node/pkg.old")

    def judged(state, pkg="pkg.old"):
        run = Judged(state)
        why = refusal(RD.judge_n_pins, run, pkg)
        return why or (run.results[0][1] if run.results else "no judgement") or ""

    got = judged({"work": str(work), "n_pins": pins})
    out.append(("allow: N's pins judged before below-floor's install, its envelopes read from pkg.old", got == "", got))
    got = judged({"work": str(work), "n_pins": pins}, "pkg")
    out.append(("deny: N's envelopes judged where upgrade no longer keeps them", f"{env} is missing" in got, got))
    (work / "node/pkg.old/node.sec").write_bytes(b"SYNTHETIC other")
    got = judged({"work": str(work), "n_pins": pins})
    out.append(("deny: an envelope of N's package set aside, changed, is refused before its install (FB11-1)",
                "node/pkg.old/node.sec has sha256" in got, got))
    (work / "node/pkg.old/node.sec").unlink()
    (work / "node/pkg.old").rmdir()
    (work / "node/pkg.old").write_text("not a directory\n")
    got = judged({"work": str(work), "n_pins": pins})
    out.append(("deny: a pinned artifact that cannot be read refuses by name",
                "N's node/pkg.old/node.sec: Not a directory; its pin cannot be checked" in got, got))
    # Where the judgement stands: after pin_n and verify_n in gateway, and
    # right before each install_n.
    funcs = {n.name: n for n in ast.parse((ROOT / "tools/rehearse-deploy").read_text()).body
             if isinstance(n, ast.FunctionDef)}

    def order(fn: str) -> list:
        calls = sorted((c.lineno, c.col_offset, ast.unparse(c.func)) for c in ast.walk(funcs[fn])
                       if isinstance(c, ast.Call))
        return [name for _, _, name in calls if name in ("pin_n", "verify_n", "judge_n_pins", "install_n")]
    got = (order("cmd_gateway"), order("cmd_below_floor"))
    out.append(("allow: N's pins judged right before each install of N, after its verification (FB11-1)",
                got == (["pin_n", "verify_n", "judge_n_pins", "install_n"], ["judge_n_pins", "install_n"]), repr(got)))
    for name, state, needle in (("no pins in state.json", {"work": str(work)}, "holds no pins of N's artifacts"),
                                ("a pin that is no sha256", {"work": str(work), "n_pins": {names[0]: "x"}},
                                 f"pin of N's {names[0]} is 'x', not a sha256")):
        got = judged(state)
        out.append((f"deny: {name}", needle in got, got))
    return out


def client_python_cases() -> list:
    """The client host's Python may be 3.10 (Ubuntu 22.04's, what sudo
    runs): the tools client-setup runs there use no Python 3.11 API. M11's
    rehearse-deploy runs on the gateway host alone (F100)."""
    # What 3.10 lacks and the dev image's Python has, so no run here finds
    # it: shutil.rmtree's dir_fd (3.11) failed the owner's client teardown.
    # A top-level tomllib import only: a gateway-only function may take it.
    used = [f"{name}:{n}" for name in ("client-setup", "hostspec.py", "safecopy.py", "handoff.py")
            for n, line in enumerate((ROOT / "tools" / name).read_text().splitlines(), 1)
            if re.search(r"shutil\.rmtree\([^)]*dir_fd|^import tomllib\b|datetime\.UTC\b|hashlib\.file_digest", line)
            and not line.lstrip().startswith("#")]
    return [("client python: no Python 3.11 API in a client-side tool", used == [], " ".join(used))]


def dev_step_cases() -> list:
    """A dev-image step runs as root on the image's toolchain, fetching
    none, in the work directory, with this tree's .git at its own path
    (N's worktree points there, F101); each seams build runs from its own
    tree, where rust-toolchain.toml names the toolchain."""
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
    # A root build's PDs match a rebuild's (the image's user, CARGO_HOME's
    # parent) only from the same pd_target: ThinLTO hashes its path (C8).
    root_env = dict(v.split("=", 1) for v in H.DEV_IMAGE_ROOT_ENV[1::2])
    pd = {who: subprocess.run(["make", "-s", "-C", ROOT, "--no-print-directory", "print-pd-target", "MICROKIT_CONFIG=release"],
                              env={**os.environ, **home}, capture_output=True, text=True).stdout
          for who, home in (("root", {"HOME": "/root", **root_env}),
                            ("rebuild", {"HOME": str(pathlib.PurePath(RD.load("rebuild").CARGO_HOME).parent)}))}
    out.append(("dev step: root builds the PDs in the pd_target a rebuild uses", pd["root"] == pd["rebuild"] != "", repr(pd)))
    out.append(("dev step: this tree's .git mounted at its own path, for N's worktree (F101)",
                f"--mount type=bind,src={RD.ROOT}/.git,dst={RD.ROOT}/.git " in argv, argv))
    src = (ROOT / "tools/rehearse-deploy").read_text()
    call = src[src.index('    sh(["cargo", "build"'):]
    out.append(("dev step: the seams cargo build runs from the tree",
                call[:call.index("\n    if sh(")].rstrip().endswith("cwd=tree)"), call[:400]))
    # The scripts rehearse-deploy writes or runs as text compile.
    for name, text in (("the sigsum-submit stand-in", RD.STANDIN.format(rd="/work/tools/rehearse-deploy",
                                                                         entries="/w/testlog/entries.json")),
                       ("N's package step", RD.N_PACKAGE)):
        try:
            compile(text, name, "exec")
            why = ""
        except SyntaxError as e:
            why = str(e)
        out.append((f"dev step: {name} compiles", why == "", why))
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
    state = root / H.SHIP_STATE.lstrip("/")
    state.parent.mkdir()
    state.write_text("generation=1\n")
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
    # Production's shipper renames its state into place each tick.
    state_st = state.stat()
    fresh = state.parent / "state.new"
    fresh.write_text("generation=2\n")
    fresh.chmod(state_st.st_mode & 0o777)
    fresh.rename(state)
    why = fails(RD.assert_inventory, before, RD.inventory(seam))
    out.append(("allow: inventory with production's ship state rewritten by its shipper", why is None, why or ""))
    deny("the ship state's mode", f"{H.SHIP_STATE}: mode changed", lambda: state.chmod(0o666),
         lambda: state.chmod(state_st.st_mode & 0o777))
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
                           "units": ["kozane-rehearsal-vm.service"], "users": [], "groups": []}, path.read_text()))
    m.add("user", RD.MH.REHEARSAL_INBOX)
    m.add("group", RD.MH.REHEARSAL_CLIENTS)
    parsed = H.parse_manifest(path.read_text())
    out.append(("allow: the loopback's accounts are manifest items",
                (parsed["users"], parsed["groups"]) == ([RD.MH.REHEARSAL_INBOX], [RD.MH.REHEARSAL_CLIENTS]),
                path.read_text()))
    for name, kind, value, needle in (
            ("a production path", "path", "/var/lib/kozane/node/slot-a.bin", "touches the production path"),
            ("a path above production", "path", "/etc", "touches the production path"),
            ("the production unit", "unit", "kozane-vm.service", "is not a rehearsal unit"),
            ("a client unit", "unit", "kozane-psk.service", "is not a rehearsal unit"),
            ("a production account", "user", "kozane-qemu", "is not a rehearsal account"),
            ("a system group", "group", "kvm", "is not a rehearsal account"),
            ("a relative path", "path", "srv/x", "not a plain absolute path")):
        text = path.read_text()
        try:
            m.add(kind, value)
            got = "added"
        except (RD.Refused, ValueError) as e:
            got = str(e)
        out.append((f"deny: manifest item {name}", needle in got and path.read_text() == text, got))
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


# ---------------------------------------------------------------- the log (S2)


def ns(root: pathlib.Path, log: pathlib.Path, uid: int = None) -> argparse.Namespace:
    return argparse.Namespace(root=str(root), trusted_uid=os.getuid() if uid is None else uid, log=str(log))


PREFIX = "/opt/kozane-rehearsal"
LATER = {"gateway": ("gateway", "upgrade", "fence", "migrate", "reprovision", "seams0", "teardown", "finish")}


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

    def load(log: pathlib.Path, phase: str = "teardown", uid: int = None) -> str:
        return refusal(RD.Run, ns(root, log, uid), phase)

    log = gateway_log("gw")
    st = {p: os.lstat(log / p) for p in ("", "state.json", "manifest", "inventory-before.json")}
    shape = all(s.st_uid == os.getuid() for s in st.values()) \
        and [st[p].st_mode & 0o7777 for p in st] == [0o755, 0o644, 0o644, 0o644]
    def passed(log: pathlib.Path, phases: list):
        state = json.loads((log / "state.json").read_text())
        state.pop("started", None)
        (log / "state.json").write_text(json.dumps({**state, "passed": phases}))

    def before(phase: str) -> list:
        return [*RD.ORDER[:RD.ORDER.index("teardown")], "teardown"] if phase == "finish" \
            else list(RD.ORDER[:RD.ORDER.index(phase)])

    got = []
    for phase in LATER["gateway"]:
        passed(log, before(phase))
        if why := load(log, phase):
            got.append(f"{phase}: {why}")
    passed(log, before("fence"))
    rerun = load(log, "upgrade")
    passed(log, before("upgrade"))
    RD.Run(ns(root, log), "upgrade").begin()
    started = json.loads((log / "state.json").read_text()).get("started")
    partway = load(log, "upgrade")
    down = load(log, "teardown")
    passed(log, [])
    out.append(("deny: a phase run again after it failed partway, naming teardown (F2)",
                started == "upgrade" and partway == f"rehearse-deploy: upgrade failed partway; next: teardown (--log {log})",
                f"{started!r} {partway}"))
    out.append(("allow: teardown after a phase that failed partway", down == "", down))

    # F6-1: a phase its read-only guards refuse changed nothing; one that
    # failed after them (upgrade's first rename, of a package this log's
    # work directory lacks) did.
    def refuse(*args):
        raise RD.Refused("rehearse-deploy: a guard refuses")

    def run_phase(phase: str) -> str:
        try:
            getattr(RD, "cmd_" + phase.replace("-", "_"))(argparse.Namespace(**vars(ns(root, log)), cmd=phase))
        except (RD.Refused, OSError) as e:
            return str(e)
        return ""

    guarded = [ph for ph in RD.ORDER if ph not in ("prepare", "migrate", "teardown", "finish")]
    reran = []
    with patched(RD, refuse_production_active=refuse), patched(RD.HS, check_commit=refuse):
        for phase in guarded:
            passed(log, before(phase))
            why = run_phase(phase)
            state = json.loads((log / "state.json").read_text())
            if why != "rehearse-deploy: a guard refuses" or "started" in state or load(log, phase):
                reran.append(f"{phase}: {why!r} {state.get('started')!r} {load(log, phase)!r}")
    out.append(("allow: a phase its read-only guards refused runs again (F6-1)", reran == [], repr(reran)))
    passed(log, before("upgrade"))
    with patched(RD, refuse_production_active=lambda run: None), patched(RD.HS, check_commit=lambda c: c):
        why = run_phase("upgrade")
    partway = load(log, "upgrade")
    out.append(("deny: a phase that failed after its guards, run again, names teardown (F6-1)",
                "No such file" in why and partway.startswith("rehearse-deploy: upgrade failed partway; next: teardown"),
                f"{why} {partway}"))
    passed(log, [])
    # F6-2: a prepare that failed after it made the log.
    partial = load(gateway_log("prepare-partway"), "gateway")
    out.append(("deny: gateway after a prepare that failed partway, naming teardown (F6-2)",
                partial.startswith("rehearse-deploy: prepare failed partway; next: teardown"), partial))
    out.append(("allow: an untouched gateway log, the phases before each passed, passes every later gateway "
                "phase's guards", shape and got == [], repr(got)))
    out.append(("deny: a phase whose log records it passed (C8's second upgrade)",
                rerun == f"rehearse-deploy: upgrade has passed already; next: fence (--log {log})", rerun))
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


def order_cases(base: pathlib.Path) -> list:
    """Each phase passes once, after the one before it (C8: an upgrade run
    again met the package its first run had set aside)."""
    out = []
    p = RD.phase_problem
    out.append(("allow: ORDER names every phase once, prepare first, teardown then finish last",
                sorted(RD.ORDER) == sorted(RD.PHASES) and len(set(RD.ORDER)) == len(RD.ORDER)
                and RD.ORDER[0] == "prepare" and RD.ORDER[-2:] == ("teardown", "finish"), repr(RD.ORDER)))
    up = list(RD.ORDER[:RD.ORDER.index("fence")])
    out.append(("allow: the next phase after those passed", p("fence", up) == "", p("fence", up)))
    got = p("upgrade", up)
    out.append(("deny: a phase run again, naming the next (C8's second upgrade)",
                got == "upgrade has passed already; next: fence", got))
    got = p("rebuild", up)
    out.append(("deny: a phase before the one it follows has passed",
                got == "rebuild follows below-floor, which has not passed; next: fence", got))
    got = [ph for ph in ("gateway", "fence", "teardown") if p("teardown", list(RD.ORDER[:RD.ORDER.index(ph)]))]
    out.append(("allow: teardown after any phase", got == [], repr(got)))
    down = [*up, "teardown"]
    got = p("fence", down)
    out.append(("deny: a phase after teardown", "torn down; a new one starts with preflight and prepare" in got, got))
    got = p("teardown", down)
    out.append(("deny: teardown run again, naming finish", got == "teardown: this rehearsal is torn down; next: finish",
                got))
    out.append(("allow: finish after teardown, and again", p("finish", down) == "", p("finish", down)))
    got = p("finish", up)
    out.append(("deny: finish before teardown", got == "finish: teardown has not passed; next: teardown", got))
    got = [p(ph, up, "fence") for ph in ("fence", "below-floor")]
    out.append(("deny: any phase but teardown after one that started and has not passed (F2)",
                got == ["fence failed partway; next: teardown"] * 2, repr(got)))
    got = [p("teardown", up, "fence"), p("teardown", up, "teardown"), p("fence", up, "upgrade"),
           p("finish", down, "teardown")]
    out.append(("allow: teardown after a phase that failed partway, or a teardown that did; the next phase after "
                "the one started passed; finish once teardown passed", got == [""] * 4, repr(got)))
    got = p("fence", up, "nonsense")
    out.append(("deny: state.json's started phase not a phase", "is not a phase" in got, got))
    for name, bad in (("out of order", ["prepare", "upgrade"]), ("not a list", "prepare"),
                      ("teardown twice", ["prepare", "teardown", "teardown"]), ("a phase after teardown",
                                                                               ["prepare", "teardown", "gateway"])):
        got = p("gateway", bad)
        out.append((f"deny: state.json's passed phases {name}", "are not in the phases' order" in got, got))

    class Phase(RD.Run):
        def __init__(self, log: pathlib.Path, phase: str):
            self.log, self.phase, self.state = log, phase, {}
    log = base / "order-log"
    log.mkdir()
    run = Phase(log, "prepare")
    run.passed()
    run.phase = "gateway"
    run.passed()
    got = json.loads((log / "state.json").read_text())
    out.append(("allow: a phase that passed is recorded in state.json, in order",
                got.get("passed") == ["prepare", "gateway"], repr(got)))
    src = (ROOT / "tools/rehearse-deploy").read_text()
    nexts = re.findall(r"\n    run\.passed\(\)\n    print\(f\"rehearse-deploy: [^\n]*Next: sudo tools/rehearse-deploy "
                       r"([a-z0-9-]+) ", src)
    out.append(("allow: every phase but finish records itself passed just before naming the next one",
                nexts == list(RD.ORDER[1:]) and src.count("run.passed()") == len(RD.ORDER) - 1, repr(nexts)))
    return out


# ---------------------------------------------------------------- the verdict


def verdict_cases() -> list:
    out = []
    gw = "".join(f"ok {c}\n" for c in RD.REQUIRED_CHECKS)
    out.append(("allow: verdict with every gateway and leg check ok", RD.verdict(gw) == [], str(RD.verdict(gw))))
    out.append(("allow: the verdict needs M10's gateway checks, every leg's and the worktree prune, no client check "
                "(F100)", set(RD.GATEWAY_CHECKS) <= set(RD.REQUIRED_CHECKS) and set(RD.TEARDOWN_CHECKS) <= set(RD.REQUIRED_CHECKS)
                and sorted(RD.LEG_CHECKS) == list(range(1, 8))
                and set(RD.PHASES) | {"check-evidence", "preflight"} == set(RD.COMMANDS)
                and all(set(c) <= set(RD.REQUIRED_CHECKS) for c in RD.LEG_CHECKS.values())
                and not {"curl", "restart", "curl-after-restart", "client-clean"} & set(RD.REQUIRED_CHECKS),
                repr(RD.REQUIRED_CHECKS)))
    for name, g, needle in (
            ("a gateway check missing", gw.replace("ok reprovision\n", ""), "gateway: reprovision never ran"),
            ("a leg's check missing", gw.replace("ok retire-unmatched\n", ""), "gateway: retire-unmatched never ran"),
            ("leg 3 never run", gw.replace("ok rebuild-attested\n", "").replace("ok retire-at-3\n", ""),
             "gateway: rebuild-attested never ran"),
            ("the worktree never pruned", gw.replace("ok worktree-pruned\n", ""), "gateway: worktree-pruned never ran"),
            ("the accounts never checked", gw.replace("ok accounts-removed\n", ""), "gateway: accounts-removed never ran"),
            ("leg 7 never run", gw.replace("ok tick-onfailure\n", ""), "gateway: tick-onfailure never ran"),
            ("no results", "", "gateway: pin-firmware never ran"),
            ("a failure then a pass", gw + "FAIL console: x\n", "gateway: console failed"),
            ("a judged check outside the required ones failed (T11-11)", gw + "FAIL console-after-n: x\n",
             "gateway: console-after-n failed"),
            ("a malformed line", gw + "maybe curl\n", "results line")):
        got = RD.verdict(g)
        out.append((f"deny: verdict with {name}", any(needle in p for p in got), str(got)))
    got = RD.verdict(gw + "ok console-after-n\n")
    out.append(("allow: verdict with a check outside the required ones ok", got == [], str(got)))
    why = fails(RD.kv_lines, "a=1\nb=2\na=3\n")
    out.append(("deny: a transcript key given twice (T11-4)", why == "a appears twice", why or "passed"))
    got = RD.kv_lines("a=1\nb=x=y\nno separator\n")
    out.append(("allow: transcript keys, each once", got == {"a": "1", "b": "x=y"}, repr(got)))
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


# ---------------------------------------------------------------- the test log, the feed, the test signer


def testlog_cases(base: pathlib.Path) -> list:
    """The stand-in's proofs and the files the monitor reads are one log:
    each proof is its message's at the log's size when it was logged, under
    that size's root, and the dev step's get-tree-head is the whole log's.
    Each leaf is signed by the submitter key sigsum-submit's -k names: the
    third is the rebuilder's, which the monitor enrols only apart from the
    fleet's and the release's (C8's rebuild)."""
    t = RD.load("sigsum-testlog")
    work = base / "testlog-work"
    (work / "testlog").mkdir(parents=True)
    entries = work / "testlog/entries.json"
    entries.write_text("[]")
    keys = {0: work / "submitter", 1: work / RD.REBUILDER_SUBMITTER}
    for n, key in keys.items():
        (key.parent / f"{key.name}.pub").write_text(t.submitter_key(n).ssh())
    messages = [hashlib.sha256(bytes([i])).hexdigest() for i in range(3)]
    signers = [0, 0, 1]
    proofs = []
    for i, m in enumerate(messages):
        RD.standin(entries, work / f"proof-{i}", keys[signers[i]], m + "\n")
        proofs.append((work / f"proof-{i}").read_text())
    logged = [[m, n] for m, n in zip(messages, signers)]
    out = [("allow: the stand-in logs each message once, in order, with its signer", json.loads(entries.read_text())
            == logged, entries.read_text())]
    leaves = [t.leaf_hash(bytes.fromhex(m), key=t.submitter_key(n)) for m, n in logged]
    rebuilder = t.submitter_key(1)
    out.append(("allow: the rebuilder's leaf is signed under the rebuilder's submitter key",
                f"leaf={rebuilder.keyhash.hex()} {t.leaf_sig(bytes.fromhex(messages[2]), rebuilder).hex()}\n"
                in proofs[2], proofs[2]))
    problems = []
    for i, text in enumerate(proofs):
        size = int(re.search(r"^size=(\d+)$", text, re.M)[1])
        root = bytes.fromhex(re.search(r"^root_hash=([0-9a-f]{64})$", text, re.M)[1])
        path = [bytes.fromhex(h) for h in re.findall(r"^node_hash=([0-9a-f]{64})$", text, re.M)]
        index = RD.proof_leaf_index(text)
        if size != i + 1 or index != i or root != t.mth(leaves[:size]) \
                or t.root_from_path(leaves[i], index, size, path) != root:
            problems.append(f"proof {i}: size={size} index={index}")
    out.append(("allow: each proof is its message's, at the log's size then, under that size's root",
                problems == [], "; ".join(problems)))
    rc = RD.dev_main("log-api", {"work": str(work), "now": t.TIME})
    head = (work / "testlog/api/get-tree-head").read_text() if rc == 0 else ""
    out.append(("allow: the files the monitor reads hold the same log, every leaf",
                f"size=3\nroot_hash={t.mth(leaves).hex()}\n" in head
                and len((work / "testlog/api/get-leaves/0/3").read_text().splitlines()) == 3, head))
    got = refusal(RD.standin, entries, work / "proof-short", keys[0], "ab" * 31)
    out.append(("deny: a stand-in message that is no SHA-256", "is 31 bytes, not 32" in got
                and json.loads(entries.read_text()) == logged, got))
    (work / "other.pub").write_text(t.submitter_key(2).ssh())
    got = refusal(RD.standin, entries, work / "proof-other", work / "other", messages[0])
    out.append(("deny: a stand-in key that is no rehearsal submitter key", "is no test submitter key" in got
                and json.loads(entries.read_text()) == logged, got))
    return out


def feed_cases(base: pathlib.Path) -> list:
    """feed(): tools/capture-ship's own code over the prefix's console,
    each segment handed to `sigsum-monitor receive` (stubbed here) once:
    the bytes received, headers stripped, are the generations' bytes, gen 0
    to its end and gen 1 to its last newline; a receive that fails stops
    the feed."""
    root = base / "feed-root"
    seam = H.Seam(str(root), os.getuid())
    top = root / PREFIX.lstrip("/")
    logs = top / H.LOG_DIR.lstrip("/")
    logs.mkdir(parents=True)
    (top / "etc/kozane").mkdir(parents=True)
    (top / "var/lib/kozane/ship").mkdir(parents=True, mode=0o700)
    conf = top / H.SHIP_CONF.lstrip("/")
    conf.write_text("".join(f"{k}={RD.SHIP_CONF[k]}\n" for k in H.SHIP_CONF_KEYS))
    gens = {0: b"policy: accepted version=0 slot=A lost=0 seq=1\r\r\naudit: x seq=2\r\r\n",
            1: b"kozane-vm: generation gen=1 nonce=" + b"1" * 32 + b"\npolicy: release_seq=3 lost=0 seq=0\r\r\npartial"}
    files = {"console.log.0": gens[0], "console.side.0": f"gen=0\nnonce={'0' * 32}\n".encode(),
             "console.log": gens[1], "console.side.1": f"gen=1\nnonce={'1' * 32}\n".encode(), "console.gen": b"gen=1\n"}
    for name, data in files.items():
        (logs / name).write_bytes(data)
    for p in [conf, *logs.iterdir()]:
        p.chmod(0o600)
    work = base / "feed-work"
    handed = top / RD.FEED_DIR.lstrip("/")
    handed.mkdir()
    host = type("Host", (), {"p": staticmethod(seam.p)})()
    run = type("Run", (), {"state": {"work": str(work), "prefix": PREFIX}, "host": host, "seam": seam,
                           "user": staticmethod(lambda: (os.getuid(), os.getgid()))})()
    received, codes, modes = [], [0], set()

    def stub(run_, *args, **kw):
        received.append(pathlib.Path(args[2]).read_bytes() if args[0] == "receive" else b"")
        st = os.stat(args[2])
        modes.add((str(pathlib.Path(args[2]).parent), oct(stat.S_IMODE(st.st_mode)), st.st_gid))
        return subprocess.CompletedProcess(args, codes[0], "stored\n", "")
    real = RD.monitor
    RD.monitor = stub
    try:
        got = refusal(RD.feed, run)
        segments = list(received)
        codes[0] = 1
        (logs / "console.log").write_bytes(gens[1] + b" more\n")
        refused = refusal(RD.feed, run)
    finally:
        RD.monitor = real
    streams = {}
    for seg in segments:
        head, _, data = seg.partition(b"\n")
        m = re.fullmatch(rb"kozane-segment v1 gateway=gw1 gen=(\d+) nonce=([0-9a-f]{32}) offset=(\d+) length=(\d+)", head)
        if m and int(m[3]) == len(streams.get(int(m[1]), b"")) and int(m[4]) == len(data):
            streams[int(m[1])] = streams.get(int(m[1]), b"") + data
        else:
            streams.setdefault("bad", []).append(head)
    want = {0: gens[0], 1: gens[1][:gens[1].rfind(b"\n") + 1]}
    return [("allow: feed hands every console byte to the monitor once, by generation and offset",
             got == "" and streams == want and not (logs / "console.log.0").exists(), f"{got} {streams!r}"),
            ("deny: feed stops when the monitor stores no segment", "the monitor stored no segment" in refused, refused),
            ("deny: a segment of the console is never for other accounts: under the prefix's feed/, 0640 for the "
             "group of the monitor's account, gone once received (S2)", modes == {(str(handed), "0o640", os.getgid())}
             and os.listdir(handed) == [], repr(modes))]


def trust_cases(base: pathlib.Path) -> list:
    """T51: the test signer as the prefix's allowed_signers and ship.conf
    as write-slot and retire-package read them past their gate (hostspec's
    read_root_only, host-setup's ship_gateway); an export it signed
    verifies under hostspec's check, one signed by another key or under
    another namespace does not."""
    root = base / "trust-root"
    seam = H.Seam(str(root), os.getuid())
    top = root / PREFIX.lstrip("/")
    (top / "etc/kozane").mkdir(parents=True)
    (top / "var/lib/kozane").mkdir(parents=True)
    work = top / "work"
    work.mkdir(mode=0o700)
    (base / "trust-logs").mkdir(mode=0o755)
    run = RD.Run(ns(root, base / "trust-logs/log"), "prepare")
    run.start(PREFIX, {"prefix": PREFIX, "commit": COMMIT, "work": str(work)}, {})
    out = []
    try:
        RD.install_trust(run)
        signers = H.read_root_only(top / H.ALLOWED_SIGNERS.lstrip("/"), seam, "test")
        gateway = RD.HS.ship_gateway(run.host, PREFIX)
        got = ""
    except (RD.Refused, H.GateError) as e:
        signers, gateway, got = b"", "", str(e)
    out.append(("allow: the prefix's allowed_signers and ship.conf, root's, read as the gate reads them",
                got == "" and gateway == "gw1"
                and signers.startswith(f'{H.EVIDENCE_PRINCIPAL} namespaces="git,kozane-bundle,kozane-evidence,kozane-tags" '
                                       'ssh-ed25519 '.encode()),
                got + signers.decode(errors="replace")))
    status = top / RD.MONITOR_DIR.lstrip("/") / "state/status.json"
    status.parent.mkdir(parents=True)
    status.write_text(status_export(3, 0, "A"))

    def verified(path) -> str:
        try:
            return str(H.verified_status(path, signers, "gw1", None, "test")["last_accepted"]["release_seq"])
        except H.GateError as e:
            return str(e)
    export = RD.export(run, "x") if got == "" else work / "absent"
    out.append(("allow: an export the test signer signed verifies under kozane-evidence", verified(export) == "3",
                verified(export)))
    real = status.with_name("real.json")
    status.rename(real)
    status.symlink_to(real)
    why = refusal(RD.export, run, "linked")
    status.unlink()
    real.rename(status)
    out.append(("deny: the monitor's status export, its account's file, is never read through a link: nothing "
                "is signed (S1)", "status.json" in why and "never through a link" in why
                and not (work / "exports/linked.json").exists(), why))
    other = base / "trust-other"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
    for name, key, namespace in (("another key", other, H.EVIDENCE_NAMESPACE),
                                 ("another namespace", work / "signer/id", "git")):
        (export.with_name("x.json.sig")).unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace, str(export)], check=True,
                       capture_output=True)
        why = verified(export)
        out.append((f"deny: an export signed under {name}", f"is not signed by {H.EVIDENCE_PRINCIPAL}" in why, why))
    return out


# ---------------------------------------------------------------- the CLI under the seam


class World(THS.World):
    """test_host_setup's World, its tree also holding rehearse-deploy."""

    def make_tree(self):
        for rel in ("tools/rehearse-deploy", "tools/handoff.py", "tools/monitorhost"):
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
    for phase, extra in (("prepare", ["--expect-commit", w.commit, "--template", w.gateway_toml]),):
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
    # S12-4: only a unit plainly down passes.
    for unit in (RD.PROD_UNIT, RD.PROVISION_UNIT):
        for state, verdict in (("refreshing", "deny"), ("", "deny"), ("inactive", "allow"), ("failed", "allow")):
            w.unit(unit, state)
            os.environ["PATH"] = f"{w.bin}:{path}"
            try:
                got = refusal(RD.refuse_production_active, RD.Run(ns(w.root, base / "log-unused"), "prepare"))
            finally:
                os.environ["PATH"] = path
                w.unit(unit, "inactive")
            said = f"{unit} is {state or 'in no state systemctl reports'}; the rehearsal never runs beside production"
            out.append((f"{verdict}: the guard with {unit} {state or 'in no state'} (S12-4)",
                        said in got if verdict == "deny" else got == "", got))

    # upgrade and write-slot use `host-setup build`'s seams builds: prepare
    # refuses before anything when they are another commit's.
    built = w.tree / "build/host-setup/commit"
    built.write_text("0" * 40 + "\n")
    rc, text = w.rehearse("prepare", "--log", base / "log-build", "--expect-commit", w.commit, "--template",
                          w.gateway_toml)
    built.write_text(w.commit + "\n")
    out.append(("deny: prepare without `host-setup build` at X", rc == 1
                and f"the binaries were built at {'0' * 40}, not {w.commit}" in text
                and not (base / "log-build").exists() and not (w.root / "opt/kozane-rehearsal").exists(), text))
    out += later_guard_cases(base, w)
    return out


def phase_guards(src: str) -> dict:
    """Of each phase prepare does not open, the calls before its first
    change (run.begin()): {phase: those call names}."""
    funcs = {n.name: n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef)}
    out = {}
    for phase in RD.ORDER[1:]:
        names = []
        for stmt in funcs[RD.COMMANDS[phase].__name__].body:
            calls = [ast.unparse(c.func) for c in ast.walk(stmt) if isinstance(c, ast.Call)]
            if "run.begin" in calls:
                break
            names += calls
        out[phase] = names
    return out


def later_guard_cases(base: pathlib.Path, w) -> list:
    """FB11-4: every phase from gateway through seams0 refuses beside
    production and off X before its first change; one that fails after it
    stops the rehearsal's unit."""
    out = []
    guards = phase_guards((ROOT / "tools/rehearse-deploy").read_text())
    lacking = [ph for ph in RD.VM_PHASES if not {"refuse_production_active", "HS.check_commit"} <= set(guards[ph])]
    out.append(("allow: every phase from gateway through seams0 refuses beside production and off X before its first "
                "change (FB11-4)", lacking == [] and list(RD.VM_PHASES) == list(RD.ORDER[1:RD.ORDER.index("teardown")]),
                repr(lacking)))
    spared = [ph for ph in ("teardown", "finish") if "refuse_production_active" in guards[ph]]
    out.append(("allow: teardown and finish run whatever production does", spared == [], repr(spared)))
    seam = H.Seam(str(w.root), os.getuid())
    logs = base / "later-logs"
    logs.mkdir(mode=0o755)

    def at_migrate(name: str, commit: str) -> pathlib.Path:
        log = logs / name
        run = RD.Run(ns(w.root, log), "prepare")
        run.start(PREFIX, {"prefix": PREFIX, "commit": commit, "work": str(seam.p(f"{PREFIX}/work"))}, {})
        run.state = {**run.state, "passed": list(RD.ORDER[:RD.ORDER.index("migrate")])}
        run.state.pop("started")
        run.save()
        return log

    for name, unit, commit, needle in (("production active", RD.PROD_UNIT, w.commit, f"{RD.PROD_UNIT} is active"),
                                       ("off X", None, "0" * 40, "not --expect-commit")):
        log = at_migrate(name.replace(" ", "-"), commit)
        before = (log / "state.json").read_bytes()
        if unit:
            w.unit(unit, "active")
        w.log.unlink(missing_ok=True)
        rc, text = w.rehearse("migrate", "--log", log)
        if unit:
            w.unit(unit, "inactive")
        out.append((f"deny: migrate {name}: refused before its first change, nothing stopped (FB11-4)",
                    rc == 1 and needle in text and (log / "state.json").read_bytes() == before
                    and not any(c.startswith("systemctl stop") for c in w.calls()), text))
    log = at_migrate("fails", w.commit)
    w.log.unlink(missing_ok=True)
    rc, text = w.rehearse("migrate", "--log", log)
    started = json.loads((log / "state.json").read_text()).get("started")
    out.append(("allow: migrate failing after its first change stops the rehearsal's unit (FB11-4)",
                rc != 0 and started == "migrate" and f"systemctl stop {RD.VM_UNIT}" in w.calls(),
                text[-600:] + "\n".join(w.calls())))

    # F12-4: a stop that fails after the phase failed is said beside the
    # phase's own error, which is the one raised.
    class PhaseError(Exception):
        pass

    def phase(a):
        raise PhaseError("the phase's own")

    def failed_phase(stop) -> tuple:
        err = io.StringIO()
        try:
            with patched(RD, COMMANDS={**RD.COMMANDS, "migrate": phase}, stop_after_failure=stop), \
                    contextlib.redirect_stderr(err):
                RD.main(["migrate", "--log", str(log), "--root", str(w.root), "--trusted-uid", str(os.getuid())])
        except Exception as e:
            return repr(e), err.getvalue()
        return "", err.getvalue()

    def stop_fails(a):
        raise RuntimeError("systemctl stop failed")
    got = failed_phase(stop_fails)
    out.append(("deny: a stop that fails after a failed phase is reported and the phase's own error is raised (F12-4)",
                got[0] == repr(PhaseError("the phase's own"))
                and f"stopping {RD.VM_UNIT} after the failure failed too: RuntimeError('systemctl stop failed')"
                in got[1], repr(got)))
    got = failed_phase(lambda a: None)
    out.append(("allow: a failed phase whose stop succeeds raises the phase's own error, nothing more said (F12-4)",
                got == (repr(PhaseError("the phase's own")), ""), repr(got)))

    # RD-2: the legs' monitor state, a tree its account writes, bounded.
    state = base / "handover/state"
    (state / "spool/gw1").mkdir(parents=True)
    (state / "state.json").write_text("{}\n")
    (state / "spool/gw1/a.seg").write_bytes(b"x" * 64)
    dst = base / "handover-root/dst"
    got = refusal(RD.hand_over, state, dst, os.getgid())
    out.append(("allow: the legs' monitor state handed over within its bounds",
                got == "" and (dst / "spool/gw1/a.seg").read_bytes() == b"x" * 64, got))
    deep = state / "/".join("d" * (RD.load("sigsum-monitor").REPLAY_DEPTH - 1))
    deep.mkdir(parents=True)
    got = refusal(RD.hand_over, state, dst, os.getgid())
    src = (ROOT / "tools/rehearse-deploy").read_text()
    out.append(("allow: loopback hands the legs' monitor state over through hand_over's bounds (RD-2)",
                src.count("hand_over(under(run, MONITOR_DIR)") == 1 and "root_copy(under(run, MONITOR_DIR)" not in src,
                ""))
    out.append(("deny: a monitor state deeper than a record's holds is refused (RD-2)",
                "is a directory deeper than the tree may go" in got, got))
    shutil.rmtree(state / "d")

    class Small:
        REPLAY_MAX, REPLAY_DEPTH = 32, 6
    with patched(RD, load=lambda name: Small):
        got = refusal(RD.hand_over, state, dst, os.getgid())
    out.append(("deny: a monitor state past its byte bound is refused (RD-2)", "passes the 32 bytes" in got, got))
    chain = base / "handover-deep"
    fd = os.open(base, os.O_RDONLY)
    os.mkdir("handover-deep", dir_fd=fd)
    for _ in range(150):
        nxt = os.open("handover-deep" if _ == 0 else "c", os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = nxt
        os.mkdir("c", dir_fd=fd)
    os.close(fd)
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(100)
    try:
        got = refusal(RD.copy_in, chain, base / "handover-deep-copy")
    except RecursionError as e:
        got = f"RecursionError: {e}"
    finally:
        sys.setrecursionlimit(limit)
    out.append(("deny: a tree deeper than the walk's stack is a refusal, not a crash (RD-2)",
                "is deeper than a copy walks" in got, got))

    # RD-3: the dev image's steps only from dev()'s container.
    env = {k: v for k, v in os.environ.items() if k != RD.DEV_MARK}
    for step, args in (("_dev", ["nosuch", json.dumps({"work": str(base / "dev-work")})]),
                       ("_standin", [str(base / "entries.json"), str(base / "out"), str(base / "key")])):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), step, *args], env=env,
                           capture_output=True, text=True, input="")
        out.append((f"deny: {step} without dev()'s marker, as through sudo (RD-3)",
                    r.returncode == 1 and f"{step} is a dev-image step" in r.stderr
                    and not (base / "dev-work").exists() and not (base / "out").exists(), r.stdout + r.stderr))
    env.pop("SUDO_UID", None)
    # S12-5: sudo always sets SUDO_UID; dev()'s container never carries it.
    for step, args in (("_dev", ["nosuch", json.dumps({"work": str(base / "dev-work")})]),
                       ("_standin", [str(base / "entries.json"), str(base / "out"), str(base / "key")])):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), step, *args],
                           env={**env, RD.DEV_MARK: "1", "SUDO_UID": "1000"}, capture_output=True, text=True,
                           input="")
        out.append((f"deny: {step} with dev()'s marker but SUDO_UID set, as through a sudo grant that keeps the "
                    "marker (S12-5)", r.returncode == 1 and f"{step} is a dev-image step" in r.stderr
                    and not (base / "dev-work").exists() and not (base / "out").exists(), r.stdout + r.stderr))
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rehearse-deploy"), "_standin",
                        str(base / "entries.json"), str(base / "out"), str(base / "key")],
                       env={**env, RD.DEV_MARK: "1"}, capture_output=True, text=True, input="")
    out.append(("allow: _standin with dev()'s marker and no SUDO_UID, as in dev()'s container, reaches its own "
                "checks", r.returncode != 0
                and "dev-image step" not in r.stderr and "_standin: the message is 0 bytes, not 32" in r.stderr,
                r.stdout + r.stderr))
    image = []

    class Host:
        def change(self, argv, **kw):
            image.extend(map(str, argv))

    class DevRun:
        host = Host()
        state = {"work": "/opt/kozane-rehearsal/work"}
    RD.dev(DevRun(), "prepare", {})
    at = image.index(RD.IMAGE) if RD.IMAGE in image else 0
    out.append(("allow: dev() sets the marker on its container (RD-3)",
                image[at - 2:at] == ["--env", f"{RD.DEV_MARK}=1"], " ".join(image)))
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


def in_tree(w, *args) -> str:
    """git in the World's tree, whatever GIT_* the caller has set."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(["git", "-C", str(w.tree), *args], check=True, env=env, capture_output=True,
                          text=True).stdout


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
        REHEARSAL_BUILD), both transient units and N's worktree in the work
        directory (F101)."""
        log = base / name
        run = RD.Run(ns(w.root, log), "prepare")
        m = run.start(PREFIX, {"prefix": PREFIX, "commit": w.commit, "work": str(seam.p(f"{PREFIX}/work"))},
                      RD.inventory(seam))
        m.add("path", str(w.tree / "build/rehearsal"))
        m.add("unit", RD.SWTPM_UNIT)
        m.add("unit", RD.VM_UNIT)
        m.add("unit", RD.MH.REHEARSAL_TICK_UNIT)
        m.add("user", RD.MH.REHEARSAL_INBOX)
        m.add("group", RD.MH.REHEARSAL_INBOX)
        for table, line in (("passwd", f"{RD.MH.REHEARSAL_INBOX}:x:59982:59982::/:/bin/sh\n"),
                            ("group", f"{RD.MH.REHEARSAL_INBOX}:x:59982:\n")):
            with open(w.root / "etc" / table, "a") as f:
                f.write(line)
        (w.root / "run/systemd/system").mkdir(parents=True, exist_ok=True)
        (w.root / "run/systemd/system" / RD.MH.REHEARSAL_TICK_UNIT).write_text("[Service]\n")
        (w.root / "opt/kozane-rehearsal/work").mkdir(parents=True)
        (w.root / "opt/kozane-rehearsal/etc/kozane").mkdir(parents=True)
        (w.tree / "build/rehearsal/policy-seams").mkdir(parents=True, exist_ok=True)
        # --force: an earlier staged log registered the same path (its prefix gone).
        in_tree(w, "worktree", "add", "--force", "--detach", str(w.root / "opt/kozane-rehearsal/work/n"), w.commit)
        return log

    log = staged("log-ok")
    rc, text = w.rehearse("teardown", "--log", log)
    res = (log / "results.txt").read_text() if (log / "results.txt").exists() else ""
    out.append(("allow: teardown removes every item and the prefix; host-check clean, inventory, git status ok",
                rc == 0 and res == "ok worktree-pruned\nok accounts-removed\nok c15-teardown\nok host-clean\nok inventory\n"
                                   "ok git-clean\n"
                and RD.MH.REHEARSAL_INBOX not in (w.root / "etc/passwd").read_text()
                and not (w.root / "run/systemd/system" / RD.MH.REHEARSAL_TICK_UNIT).exists()
                and f"systemctl stop {RD.MH.REHEARSAL_TICK_UNIT}" in w.calls()
                and not (w.root / "opt/kozane-rehearsal").exists() and not (w.tree / "build/rehearsal").exists()
                and "opt/kozane-rehearsal" not in in_tree(w, "worktree", "list", "--porcelain")
                and f"systemctl stop {RD.VM_UNIT}" in w.calls() and f"systemctl stop {RD.SWTPM_UNIT}" in w.calls(),
                text + res))

    with open(log / "results.txt", "a") as f:
        f.write("".join(f"ok {c}\n" for c in RD.REQUIRED_CHECKS if c not in ("worktree-pruned", "accounts-removed",
                                                                         "c15-teardown", "host-clean", "inventory",
                                                                         "git-clean")))
    rc, text = w.rehearse("finish", "--log", log)
    out.append(("allow: finish prints REHEARSAL-OK and the commit, no client results read (F100)",
                rc == 0 and text.strip() == f"REHEARSAL-OK {w.commit}"
                and (log / "rehearsal-ok").read_text() == f"REHEARSAL-OK {w.commit}\n", text))
    with open(log / "results.txt", "a") as f:
        f.write("FAIL status-n1: the status export shows gw1 last accepted under release_seq 2\n")
    rc, text = w.rehearse("finish", "--log", log)
    out.append(("deny: finish with a leg's check failed", rc == 1 and "gateway: status-n1 failed" in text
                and "REHEARSAL-OK " not in text, text))

    log = staged("log-changed")
    conf = w.root / "etc/kozane/host.conf"
    conf.write_text(conf.read_text().replace("8-11", "8-12"))
    rc, text = w.rehearse("teardown", "--log", log)
    out.append(("deny: teardown when a production path changed during the rehearsal", rc == 1
                and "FAIL inventory: production paths changed: /etc/kozane/host.conf" in text, text))

    # C15: a key line naming the prefix left in a production key file.
    log = staged("log-key-line")
    keys = w.root / "etc/kozane/exchange/authorized_keys"
    keys.parent.mkdir(parents=True, exist_ok=True)
    keys.write_text('restrict,command="/usr/bin/python3 -I /opt/kozane-rehearsal/c15/x serve z1mn" ssh-ed25519 AAAA k\n')
    rc, text = w.rehearse("teardown", "--log", log)
    left = (log / "c15-teardown.txt").read_text() if (log / "c15-teardown.txt").exists() else ""
    out.append(("deny: teardown that leaves a key line naming the prefix (C15)", rc == 1
                and "FAIL c15-teardown: c15: the teardown left key_lines=1" in text
                and left.startswith("c15 v1\nrun teardown\nsource "), text + left))
    return out


# ---------------------------------------------------------------- the launcher's directory and the console waits (F6)


# What the seams launcher left in console.log when it started over a
# release-2 log that ended mid-line (see GEN_FIRST): its cut marker closes
# the line, and the boot's own lines begin after it.
LAUNCHER_CUT = b"release 2 line seq=1\r\r\npartial kozane-vm: cut\n"
# audit's checkpoint line when auditkey cannot sign, as a boot of
# tests/integration/run.py printed it.
UNSIGNED = f"audit: checkpoint boot=unavailable chain={'93' * 32} lost=0 sig=unavailable reason=2 seq=16\r\r\n"


class Endless(Exception):
    pass


class Clock:
    """rehearse-deploy's `time` while a wait is under test: sleeping moves
    the clock, and nothing waits. A wait that is still sleeping after a
    day of it has no bound: it ends here, as a failure."""

    def __init__(self, tick=lambda now: None):
        self.now, self.tick = 0.0, tick

    def monotonic(self) -> float:
        return self.now

    def time(self) -> float:
        return 1_700_000_000 + self.now

    def sleep(self, seconds: float):
        self.now += seconds
        if self.now > 86400:
            raise Endless(f"still waiting after {self.now:.0f} s")
        self.tick(self.now)


@contextlib.contextmanager
def patched(obj, **names):
    real = {name: getattr(obj, name) for name in names}
    try:
        for name, value in names.items():
            setattr(obj, name, value)
        yield
    finally:
        for name, value in real.items():
            setattr(obj, name, value)


def generation_cases(base: pathlib.Path) -> list:
    """F6 on the launcher's own directory (launcher_dir): what generations()
    reads of it and where the next boot's lines begin; and the console
    waits, on a console that grows as a clock of the suite's moves."""
    out = []

    def start(run) -> str:
        try:
            return RD.next_boot_start(run)
        except RD.Refused as e:
            return str(e)

    run, logs = logs_run(base / "gen-first")
    launcher_dir(logs, False)
    got = RD.generations(run)
    out.append(("allow: generations() over the launcher's first-start directory: the seeded counter and generation 0 "
                "alone (F6)", got == GEN_FIRST, got))
    size = (logs / "console.log").stat().st_size
    out.append(("allow: the next boot begins at the current generation's end when that ends a line (F6)",
                start(run) == f"0:{size}", start(run)))
    out.append(("allow: leg 4's drop-spool goes to the current generation's end when that ends a line (FB11-2)",
                RD.last_line_start(run) == (0, size), repr(RD.last_line_start(run))))
    (logs / "console.log").write_bytes(LAUNCHER_CUT[:-len(RD.cut_marker())])
    out.append(("allow: the next boot begins past the cut marker the launcher adds to a generation that ends mid-line "
                "(F6)", start(run) == f"0:{len(LAUNCHER_CUT)}", start(run)))
    partial = LAUNCHER_CUT.index(b"\n") + 1
    out.append(("allow: leg 4's drop-spool goes to the start of the line a mid-line end leaves, which the next start "
                "completes with the cut marker (FB11-2)", RD.last_line_start(run) == (0, partial),
                repr(RD.last_line_start(run))))
    for name, text in (("gen=0 without its seed line", "gen=0\n"),
                       ("a seed line past generation 0", "gen=1\nconsole_log=present\n"),
                       ("a leading zero", "gen=01\n"), ("no final newline", "gen=1"), ("empty", "")):
        (logs / "console.gen").write_text(text)
        got = start(run)
        out.append((f"deny: a counter the launcher refuses ({name}) names no generation",
                    RD.parse_counter(text) is None and "names no current generation" in got
                    and RD.generations(run).startswith("counter=\nseeded=\n"), got))
    for name, want in (("seed-present", (0, "present")), ("seed-absent", (0, "absent")), ("counter", (8, None))):
        got = RD.parse_counter(launcher_shape(name).decode())
        out.append((f"allow: the launcher's own counter bytes ({name}) parse", got == want, repr(got)))
    (logs / "console.gen").write_bytes(launcher_shape("seed-present"))
    (logs / "console.log").rename(logs / "elsewhere")
    (logs / "console.log").symlink_to(logs / "elsewhere")
    got = start(run)
    out.append(("deny: the next boot's start is never read through a link", got.startswith("rehearse-deploy:")
                and "console.log" in got, got))

    run, logs = logs_run(base / "gen-rotated")
    launcher_dir(logs, True)
    got = RD.generations(run)
    size = (logs / "console.log").stat().st_size
    out.append(("allow: generations() past a rotation: the plain counter, generation 0 renamed, generation 1 under its "
                "header, the next boot at its end (leg 4)", got == GEN_ROTATED and start(run) == f"1:{size}",
                got + start(run)))
    (logs / "console.side.1").write_bytes(launcher_like("sidecar", 2, NONCE1))
    got = RD.generations(run)
    out.append(("deny: a sidecar that names another generation gives no nonce and no header",
                "side1_nonce=\nheader1=no\n" in got, got))

    # The waits: only the boot's own lines, then the signed checkpoint
    # that lets the monitor verify them.
    n1 = CONSOLE_HEAD.replace("release_seq=1", "release_seq=3")
    after = "audit: src=pq StackHighWater bytes=22592 lost=0 seq=17\r\r\n"
    out.append(("allow: a signed checkpoint after the boot's policy lines",
                RD.signed_after(RD.console_view(n1 + CHECKPOINT_REAL + after), "policy: release_seq="), ""))
    for name, text in (("no checkpoint", n1 + after), ("a checkpoint before them only", CHECKPOINT_REAL + n1),
                       ("an unsigned checkpoint", n1 + UNSIGNED)):
        out.append((f"deny: {name} is no signed checkpoint after the policy lines",
                    not RD.signed_after(RD.console_view(text), "policy: release_seq="), text[-200:]))
    seam = H.Seam(str(base / "gen-wait"), os.getuid())
    log = seam.p(PREFIX_ + H.LOG_DIR + "/console.log")
    log.parent.mkdir(parents=True)

    def waited(first: str, later: str = "", at: float = 0, since: int = 0, active: bool = True) -> tuple:
        """wait_console: (its judgment, the seconds it waited)."""
        judged = []

        class Host:
            p = staticmethod(seam.p)

            def unit_value(self, unit, prop):
                return "active" if active else "inactive"

        class Run:
            host, state = Host(), {"prefix": PREFIX_}

            def transcript(self, name, text):
                return text

            def judge(self, name, fn, *args):
                judged.append(fails(fn, *args))

        log.write_bytes(first.encode())
        clock = Clock(lambda now: log.write_bytes((first + (later if now >= at else "")).encode()))
        try:
            with patched(RD, time=clock):
                RD.wait_console(Run(), "console", "3", "0", "A", since)
        except Endless as e:
            return str(e), clock.now
        return judged[-1], clock.now

    why, t = waited(CONSOLE_REAL + n1, CHECKPOINT_REAL, at=20, since=len(CONSOLE_REAL))
    out.append(("allow: the console wait goes on to the boot's signed checkpoint", why is None and t == 20,
                f"{why} {t}"))
    why, t = waited(n1)
    out.append(("allow: a boot that signs no checkpoint is still judged, CHECKPOINT_WAIT_S after its policy lines",
                why is None and RD.CHECKPOINT_WAIT_S < t <= RD.CHECKPOINT_WAIT_S + 2, f"{why} {t}"))
    why, t = waited(n1 + CHECKPOINT_REAL, since=len(n1 + CHECKPOINT_REAL), active=False)
    out.append(("deny: an earlier boot's lines are not the boot's that was just started (the wait's `since`)",
                why is not None and "no `policy: accepted version=0 slot=A lost=0` line" in why, f"{why} {t}"))
    why, t = waited("")
    out.append(("deny: a console that never shows the acceptance fails after CONSOLE_WAIT_S",
                why is not None and RD.CONSOLE_WAIT_S < t <= RD.CONSOLE_WAIT_S + 2, f"{why} {t}"))
    return out


# ---------------------------------------------------------------- an account's files, read as data (S1)


def mon_state_text(causes=(), findings=(), last=("a1" * 16, 6), streams=1, pending=()) -> str:
    """HAND-WRITTEN: the fields of sigsum-monitor's state.json that
    rehearse-deploy reads (the monitor's own state goes through the same
    readers in real_monitor: RD_state)."""
    stream = {"gens": [{"gen": 2}, {"gen": 3}], "read": [3, 120]}
    return json.dumps({"findings": [{"id": i} for i in findings], "gateways": {RD.NODE: {
        "causes": [{"key": k} for k in causes], "pending": [{"id": i} for i in pending],
        "spool": {"streams": [stream] * streams},
        "last_accepted": None if last is None else {"boot": last[0], "receipt": last[1]}}}})


def account_file_cases(base: pathlib.Path) -> list:
    """S1: what root reads of an unprivileged account's directory is one
    checked descriptor's bytes, and what it hands such an account is its
    own copy under a directory only root writes."""
    out = []
    root = base / "owned"
    run = reader_run(root)
    top = root / PREFIX_.lstrip("/")
    uid = os.getuid()
    fixed = RD.MH.TICK_STATE
    path = top / fixed.lstrip("/")
    path.parent.mkdir(parents=True)
    path.write_bytes(b"x" * 8)
    victim = base / "owned-victim"
    victim.write_text("ROOT SECRET CONFIG\n")
    victim.chmod(0o600)

    def read(fn=RD.read_owned, *args) -> str:
        try:
            return repr(fn(run, *args))
        except RD.Refused as e:
            return str(e)
        except ValueError as e:
            return f"{type(e).__name__}: {e}"

    def untouched() -> bool:
        return victim.read_text() == "ROOT SECRET CONFIG\n" and stat.S_IMODE(victim.stat().st_mode) == 0o600

    shown = PREFIX_ + fixed
    got = read(RD.read_owned, fixed, uid, 8)
    out.append(("allow: an account's file of exactly the bound is read (the bound is inclusive)", got == repr(b"x" * 8),
                got))
    got = read(RD.read_owned, fixed, uid, 7)
    out.append(("deny: an account's file one byte over the bound", got == f"rehearse-deploy: {shown} is larger than 7 "
                "bytes", got))
    got = read(RD.read_owned, fixed, uid + 1, 8)
    out.append(("deny: an account's file owned by another uid", f"{shown} is owned by uid {uid}, not {uid + 1}" in got,
                got))
    path.unlink()
    path.symlink_to(victim)
    got = read(RD.read_owned, fixed, uid, 64)
    out.append(("deny: an account's file that is a link is refused by name, its target unread (S1)",
                got.startswith(f"rehearse-deploy: {shown}: ") and "never through a link" in got and untouched(), got))
    path.unlink()
    os.mkfifo(path)
    got = read(RD.read_owned, fixed, uid, 64)
    out.append(("deny: an account's file that is not a plain file", got == f"rehearse-deploy: {shown} is not a plain "
                "file", got))
    path.unlink()
    path.write_bytes(b"x")
    moved = path.parent.with_name("elsewhere")
    path.parent.rename(moved)
    path.parent.symlink_to(moved)
    got = read(RD.read_owned, fixed, uid, 64)
    out.append(("deny: an account's file under a directory swapped for a link", "never through a link" in got, got))
    path.parent.unlink()
    moved.rename(path.parent)

    # The monitor's state, kozane-rehearsal-mon's.
    state = top / RD.MON_STATE_FILE.lstrip("/")
    state.parent.mkdir(parents=True)
    earlier, boot = "0f" * 16, "a1" * 16
    keys = ["ab" * 8, f"gw1:{earlier}:5:0", f"gw1:policy-unavailable:{earlier}:13", f"gw1:{boot}:5:1"]
    state.write_text(mon_state_text(keys[1:], keys[:1]))
    got = (RD.boot_seen(run), RD.stream(run), RD.standing_keys(run))
    out.append(("allow: the monitor's state read as data: its last acceptance, its stream, every key `clear` takes",
                got == ((boot, 6), {"gen": 3, "read": (3, 120)}, keys), repr(got)))
    state.write_text(mon_state_text(last=None))
    out.append(("allow: a state with no acceptance yet", RD.boot_seen(run) == ("", -1), repr(RD.boot_seen(run))))
    real = state.with_name("real.json")
    real.write_text(mon_state_text(keys[1:], keys[:1]))
    state.unlink()
    state.symlink_to(real)
    got = read(RD.boot_seen)
    out.append(("deny: a state.json that is a link is a refusal naming it, never a state (S1)",
                f"{PREFIX_}{RD.MON_STATE_FILE}" in got and "never through a link" in got, got))
    state.unlink()
    for name, text, fn, needle in (
            ("that is not JSON", "{", RD.boot_seen, f"{PREFIX_}{RD.MON_STATE_FILE}: "),
            ("without the gateway", json.dumps({"findings": [], "gateways": {}}), RD.boot_seen,
             "is not the monitor's state"),
            ("whose last acceptance names a boot by number (M10's shape)", mon_state_text(last=(7, 6)), RD.boot_seen,
             "last acceptance for gw1 is not of its shape"),
            ("whose receipt is no count", mon_state_text(last=(boot, "6")), RD.boot_seen,
             "last acceptance for gw1 is not of its shape"),
            ("with two spool streams", mon_state_text(streams=2), RD.stream, "holds 2 spool streams for gw1, not one"),
            ("whose causes are no list", mon_state_text().replace('"causes": []', '"causes": {"key": "x"}'),
             RD.mon_gateway, "is not the monitor's state: TypeError"),
            ("whose spool streams are no list", mon_state_text().replace('"streams": [', '"streams": {"0": ')
             .replace('"read": [3, 120]}]', '"read": [3, 120]}}'), RD.mon_gateway,
             "is not the monitor's state: TypeError"),
            ("whose findings are no list", mon_state_text().replace('"findings": []', '"findings": "ab"'),
             RD.mon_gateway, "is not the monitor's state: TypeError"),
            ("whose cause key would be an option of `clear`", mon_state_text(["--state=/x"]), RD.standing_keys,
             "which is no finding id or cause key"),
            ("whose cause key holds a space", mon_state_text(["gw1 x"]), RD.standing_keys,
             "which is no finding id or cause key")):
        state.write_text(text)
        got = read(fn)
        out.append((f"deny: a state.json {name}", got.startswith("rehearse-deploy: ") and needle in got, got))

    # Root's copies: what it hands an account, and what it takes from one.
    src = base / "owned-src"
    (src / "sub").mkdir(parents=True)
    (src / "sub/leaf").write_text("leaf\n")
    (src / "head").write_text("head\n")
    (src / "head").chmod(0o600)
    dst = top / "pub/log-api"

    def modes(p: pathlib.Path) -> list:
        return sorted((str(q.relative_to(p.parent)), oct(stat.S_IMODE(q.lstat().st_mode))) for q in [p, *p.rglob("*")])

    RD.root_copy(src, dst)
    got = modes(dst)
    out.append(("allow: root's copy for the accounts: directories 0755, files 0644, whatever the source's modes",
                got == [("log-api", "0o755"), ("log-api/head", "0o644"), ("log-api/sub", "0o755"),
                        ("log-api/sub/leaf", "0o644")] and stat.S_IMODE(dst.parent.stat().st_mode) == 0o755, repr(got)))
    (src / "head").unlink()
    (src / "new").write_text("new\n")
    RD.root_copy(src, dst)
    out.append(("allow: root's copy replaces the one before it", sorted(os.listdir(dst)) == ["new", "sub"],
                repr(os.listdir(dst))))
    RD.root_copy(src, top / "handover/state", os.getgid())
    got = modes(top / "handover/state")
    out.append(("allow: root's copy for one account's group alone: 0750 and 0640",
                {m for _, m in got} == {"0o750", "0o640"} and stat.S_IMODE((top / "handover").stat().st_mode) == 0o750,
                repr(got)))
    (src / "planted").symlink_to(victim)
    got = refusal(RD.root_copy, src, dst)
    out.append(("deny: root never copies through a link an account planted; the copy before it stays (S1)",
                "planted" in got and sorted(os.listdir(dst)) == ["new", "sub"] and untouched(), got))
    (src / "planted").unlink()

    # The test log's files go under PUB; nothing is written under the
    # monitor account's directory, whatever that account put there.
    work = pathlib.Path(run.state["work"])
    (work / "testlog/api").mkdir(parents=True)
    (work / "testlog/api/get-tree-head").write_text("size=1\n")
    mon = top / RD.MH.MON_DIR.lstrip("/")
    trap = base / "owned-trap"
    trap.mkdir()
    (trap / "get-tree-head").symlink_to(victim)
    (mon / "log-api").symlink_to(trap)
    before = sorted(os.listdir(mon))
    with patched(RD, dev=lambda run, step, params: None):
        RD.log_api(run)
    out.append(("deny: root writes nothing under the monitor account's directory: a link planted at its log-api "
                "stays, its target byte- and mode-identical (S1)", sorted(os.listdir(mon)) == before
                and (mon / "log-api").is_symlink() and os.listdir(trap) == ["get-tree-head"] and untouched(),
                f"{os.listdir(mon)} {os.listdir(trap)} {victim.read_text()!r}"))
    head = top / "pub/log-api/get-tree-head"
    args = RD.mon_args(run)
    out.append(("allow: the test log's files are root's copy under the prefix's pub/, which the tick's monitor is "
                "pointed at", head.is_file() and head.read_text() == "size=1\n"
                and args[args.index("--log-url") + 1].endswith(f"=file://{top}/pub/log-api"), repr(args)))
    return out


# ---------------------------------------------------------------- the monitor of legs 1-3, never root (S2)


def on_terminal(fn) -> str:
    """What `fn` returns in a process whose controlling terminal is a pty
    of its own (its standard streams too), as a command run from root's
    terminal has one; whatever it printed there comes first."""
    sys.stdout.flush()
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.write(1, f"RETURNED {fn()}\n".encode())
        finally:
            os._exit(0)
    data = b""
    try:
        while select.select([fd], [], [], 120)[0]:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
        else:
            os.kill(pid, 9)
            data += b"RETURNED nothing within 120 s\n"
    except OSError:
        pass
    os.waitpid(pid, 0)
    os.close(fd)
    return data.decode(errors="replace").replace("\r", "").rpartition("RETURNED ")[2].strip()


def confined_cases(base: pathlib.Path) -> list:
    """S202: what a process that reads the guest's console must not hold,
    asked by RD.CONFINED of the process itself. setpriv cannot change ids
    or groups here (no root), so the wrapper's own flags are judged as an
    argv (monitor_user_cases, above) and the questions run for real: this
    user's ids as the account's, setpriv's --no-new-privs, which needs no
    privilege, a pty for the terminal, and the process's supplementary
    groups answered in the kernel's place."""
    out = []
    uid, gid = os.getuid(), os.getgid()
    nnp = ["setpriv", "--no-new-privs", "--"]
    # In the image a mark of root's environment, which no confined process may see.
    probe = [sys.executable, "-I", "-c", "import os\nprint('probe ran, sees', sorted(os.environ), 'leader', "
             "os.getsid(0) == os.getpid())"]

    def groups(*held) -> str:
        return f"import os\nos.getgroups = lambda: {list(held)!r}\n" + RD.CONFINED

    def asked(ids=(uid, gid), wrapper=nnp, held=(), stdin=subprocess.DEVNULL, session=True) -> str:
        """The guard itself, as confined() would start it but for `wrapper`."""
        with patched(RD, CONFINED=groups(*held)):
            r = subprocess.run([*wrapper, *map(str, RD.guarded(ids, probe))], capture_output=True, text=True,
                               stdin=stdin, start_new_session=session, timeout=120)
        return f"exit {r.returncode}: {(r.stdout + r.stderr).strip()}"

    got = asked()
    out.append(("allow: a process that is its account alone, with no new privileges, no terminal and /dev/null to read, "
                "becomes the command (S202)", got.startswith("exit 0: probe ran, sees"), got))
    for name, kw, needle in (
            ("that may gain privileges (no --no-new-privs)", {"wrapper": []}, "may gain privileges (NoNewPrivs is not 1)"),
            ("that holds a supplementary group, as the invoking user holds docker's", {"held": (gid, 4998)},
             "holds the supplementary groups [4998]"),
            ("that is another uid than its account's", {"ids": (uid + 1, gid)}, f"not as {uid + 1}:{gid} alone"),
            ("that is another gid than its account's", {"ids": (uid, gid + 1)}, f"not as {uid}:{gid + 1} alone"),
            ("that reads a pipe, not /dev/null", {"stdin": subprocess.PIPE}, "reads a standard input other than /dev/null")):
        got = asked(**kw)
        out.append((f"deny: a process {name} is not run: exit {RD.CONFINE_EXIT}, naming it (S202)",
                    got.startswith(f"exit {RD.CONFINE_EXIT}: rehearse-deploy: the process that reads the guest's console ")
                    and needle in got and got.endswith(": not run") and "probe ran" not in got, got))
    got = on_terminal(lambda: asked(session=False))
    out.append((f"deny: a process with a controlling terminal is not run: exit {RD.CONFINE_EXIT}, naming it (S202)",
                got.startswith(f"exit {RD.CONFINE_EXIT}: ") and "has a controlling terminal: not run" in got
                and "standard input" not in got and "probe ran" not in got, got))

    # confined() itself, from a terminal and with root's environment: the
    # wrapper's two flags that need root left out, everything else its own.
    def run_confined(argv=nnp, ids=(uid, gid)) -> str:
        os.environ["KOZANE_TEST_ROOT_ENV"] = "1"
        try:
            with patched(RD, CONFINED=groups(), confine_argv=lambda ids: argv), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                r = RD.confined(ids, base / "confined-home", probe)
            return f"exit {r.returncode}: {(r.stdout + r.stderr).strip()}"
        except RD.Refused as e:
            return f"refused: {e}"
        finally:
            del os.environ["KOZANE_TEST_ROOT_ENV"]
    got = on_terminal(run_confined)
    out.append(("deny: started from a terminal, a confined process has none: a session of its own (S202)",
                "has a controlling terminal" not in got and "leader False" not in got, got))
    out.append(("deny: started from a terminal, a confined process reads /dev/null, never the terminal (S202)",
                "standard input" not in got, got))
    out.append(("deny: a confined process sees PATH and HOME, nothing of root's environment (S202)",
                "KOZANE_TEST_ROOT_ENV" not in got and "'HOME'" in got and "'PATH'" in got and "'SUDO_" not in got, got))
    out.append(("allow: confined() runs the command so and hands back its exit and output",
                got.startswith("exit 0: probe ran, sees") and got.endswith("leader True"), got))
    got = run_confined(argv=[])
    out.append(("deny: a wrapper that does not confine is a refusal by name, never a monitor's exit (S202)",
                got == "refused: rehearse-deploy: the process that reads the guest's console may gain privileges "
                "(NoNewPrivs is not 1): not run", got))
    want = ["setpriv", "--reuid=59985", "--regid=59985", "--clear-groups", "--no-new-privs", "--"]
    out.append(("allow: the wrapper is setpriv to the account's ids", RD.confine_argv((59985, 59985)) == want,
                repr(RD.confine_argv((59985, 59985)))))
    seen = []

    def recorded(cmd, **kw):
        seen.append((cmd, kw))
        return subprocess.CompletedProcess(cmd, 0, "", "")
    with patched(RD.subprocess, run=recorded):
        RD.Probe(None, None, (uid, gid)).run(["true"], (65534, 65534), confine=True)
        RD.Probe(None, None, (uid, gid)).run(["true"], (1000, 1000))
    (cmd, kw), (plain, plain_kw) = seen
    out.append(("deny: preflight asks what the monitors need of the host as they will run: nobody, confined, detached, "
                "PATH and HOME alone (S202)",
                cmd[:6] == [a.replace("59985", "65534") for a in want]
                and cmd[6:10] == [sys.executable, "-I", "-c", RD.CONFINED] and cmd[10:] == ["65534", "65534", "--", "true"] and kw.get("stdin") == subprocess.DEVNULL
                and kw.get("start_new_session") is True and set(kw.get("env", {})) == {"PATH", "HOME"},
                f"{[c for c in cmd if c != RD.CONFINED]} {kw}"))
    out.append(("allow: preflight asks docker of the invoking user with that user's groups",
                plain == ["setpriv", "--reuid=1000", "--regid=1000", "--init-groups", "--", "true"]
                and "env" not in plain_kw, repr(plain)))

    # The account itself: `prepare`'s, a manifest item before it exists.
    log = base / "legs-account"
    log.mkdir()
    manifest = RD.Manifest.create(log / "manifest", PREFIX_)
    made = []

    class Host:
        def change(self, argv, **kw):
            made.append((" ".join(map(str, argv)), manifest.parsed()))
    RD.make_legs_account(type("Run", (), {"host": Host(), "state": {"prefix": PREFIX_}})(), manifest)
    name, n = RD.LEGS_MON, RD.LEGS_MON_ID
    out.append(("allow: prepare makes the monitor's account: a system user and group of its own id, no shell, its home "
                "the prefix's monitor/, in no other group (S202)",
                [c for c, _ in made] == [f"groupadd --system --gid {n} {name}",
                                         f"useradd --system --uid {n} --gid {n} --no-create-home --home-dir "
                                         f"{PREFIX_}/monitor --shell /usr/sbin/nologin {name}"], repr(made)))
    out.append(("deny: the monitor's account is never made before the manifest names it: teardown removes what the "
                "manifest holds (S202)", bool(made) and all(name in m["users"] and name in m["groups"] for _, m in made),
                repr(made)))
    plan = RD.MH.accounts(RD.LOOP_UID_BASE, PREFIX_)
    taken = {u[0] for u in plan["users"].values()} | {plan["clients"]}
    out.append(("deny: the monitor's account is none of the loopback's, by name or id, and a rehearsal account by its "
                "name (S202)", n not in taken and name not in RD.MH.REHEARSAL_GROUPS
                and bool(H.REHEARSAL_ACCOUNT.fullmatch(name)), f"{name} {n} {sorted(taken)}"))
    return out


def monitor_user_cases(base: pathlib.Path) -> list:
    out = []
    root = base / "mon-user"
    run = reader_run(root)
    top = root / PREFIX_.lstrip("/")
    work = pathlib.Path(run.state["work"])
    (work / "h").mkdir(parents=True)
    (work / "h/ack.sig").write_text("SYNTHETIC signature\n")
    (work / "h/ack.sig").chmod(0o600)
    uid, gid = os.getuid(), os.getgid()
    seen, kws = [], []

    def sh(cmd, **kw):
        seen.append([str(c) for c in cmd])
        kws.append(kw)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    # The account of the monitor of legs 1-3 is another than the invoking
    # user: here, ids of its own.
    mon = (uid + 4242, gid + 4242)
    with patched(RD, sh=sh, loop_ids=lambda name: mon if name == RD.LEGS_MON else (uid, gid)):
        RD.monitor(run, "ack", work / "h/ack.sig")
        RD.monitor(run, "receive-attestation", work / "h/ack.sig", image=True)
    host, image = (" ".join(a for a in argv if a != RD.CONFINED) for argv in seen)
    pub = top / "pub/h/ack.sig"
    guard = [sys.executable, "-I", "-c", RD.CONFINED, str(mon[0]), str(mon[1]), "--"]
    sep = seen[0].index("--") if "--" in seen[0] else 0
    out.append(("deny: the monitor of legs 1-3 never runs as root nor as the invoking user: setpriv to the account "
                "`prepare` made for it (S2, S202)", seen[0][:3] == ["setpriv", f"--reuid={mon[0]}", f"--regid={mon[1]}"],
                host))
    out.append(("deny: the monitor of legs 1-3 asks of itself that it is confined before it runs: python3 -I, its "
                "state under the prefix's monitor/ (S202)", seen[0][sep + 1:sep + 8] == guard
                and seen[0][sep + 8:sep + 12] == [sys.executable, "-I", "-B", str(RD.MONITOR)]
                and f" --state {top}/monitor/state " in host, host))
    out.append(("deny: that monitor holds no group but its account's: --clear-groups, the invoking user's docker group "
                "never initialised (S202)", "--clear-groups" in seen[0][:sep] and "--init-groups" not in seen[0]
                and "--keep-groups" not in seen[0], host))
    out.append(("deny: that monitor can gain no privilege: --no-new-privs (S202)", "--no-new-privs" in seen[0][:sep],
                host))
    out.append(("deny: that monitor is started away from root's terminal: detached (S202)",
                kws[0].get("detached") is True, repr(kws[0])))
    out.append(("deny: that monitor is handed PATH and HOME, nothing of root's environment (S202)",
                kws[0].get("env") == {"PATH": RD.CONFINED_PATH, "HOME": f"{top}/monitor"}, repr(kws[0])))
    out.append(("deny: the monitor is handed root's public copy, never a path of the work directory (S2)",
                f" ack {pub} " in host and str(work) not in host and str(work) not in image
                and pub.read_text() == "SYNTHETIC signature\n" and stat.S_IMODE(pub.stat().st_mode) == 0o644, host))
    at = seen[1].index(RD.IMAGE) + 1 if RD.IMAGE in seen[1] else 0
    m = seen[1].index(str(RD.MONITOR)) if str(RD.MONITOR) in seen[1] else 3
    out.append(("allow: receive-attestation runs in the dev image, where sigsum-go's verifier is: the monitor's "
                "account, no network, the tree and pub/ read-only, monitor/ alone writable (F7)",
                seen[1][:7] == ["docker", "run", "--rm", "--network", "none", "--user", f"{mon[0]}:{mon[1]}"]
                and f"--mount type=bind,src={RD.ROOT},dst={RD.ROOT},readonly " in image
                and f"--mount type=bind,src={top}/pub,dst={top}/pub,readonly " in image
                and f"--mount type=bind,src={top}/monitor,dst={top}/monitor {RD.IMAGE} " in image
                and seen[1][m - 3:m] == ["python3", "-I", "-B"]
                and seen[1][m + 1:m + 3] == ["receive-attestation", str(pub)] and "--sigsum-verify" not in image, image))
    out.append(("deny: in the dev image that monitor holds no capability: --cap-drop ALL (S202)",
                " --cap-drop ALL " in image[:image.find(RD.IMAGE)], image))
    out.append(("deny: in the dev image that monitor can gain no privilege: --security-opt no-new-privileges (S202)",
                " --security-opt no-new-privileges " in image[:image.find(RD.IMAGE)], image))
    out.append(("deny: in the dev image that monitor asks of itself that it is confined before it runs (S202)",
                seen[1][at:at + 7] == ["python3", *guard[1:]], image))
    said_ = "rehearse-deploy: the process that reads the guest's console may gain privileges (NoNewPrivs is not 1): not run"
    for name, kw in (("on the host", {}), ("in the dev image", {"image": True})):
        with patched(RD, sh=lambda cmd, **kw: subprocess.CompletedProcess(cmd, RD.CONFINE_EXIT, "", said_ + "\n"),
                     loop_ids=lambda name: mon):
            why = refusal(lambda: RD.monitor(run, "run", **kw))
        out.append((f"deny: a monitor that was not confined {name} is a refusal by name, never its exit (S202)",
                    why == said_, why))
    out += confined_cases(base)

    src = (ROOT / "tools/rehearse-deploy").read_text()
    call = src[src.index('got = monitor(run, "receive-attestation"'):]
    call = call[:call.index("\n        out += ")]
    out.append(("deny: leg 3 receives the attestation where sigsum-go's verifier is, with no --sigsum-verify seam: "
                "the verifier is never stubbed (F7)", call.rstrip().endswith("image=True)")
                and '"--sigsum-verify"' not in src, call))

    def user(ids: tuple, seamed: bool = False) -> str:
        fake = type("Run", (), {"seam": type("Seam", (), {"seamed": seamed})(), "owner": lambda self: ids})()
        try:
            return repr(RD.Run.user(fake))
        except RD.Refused as e:
            return str(e)
    out.append(("allow: the invoking user is an account of its own", user((1000, 1000)) == "(1000, 1000)",
                user((1000, 1000))))
    for name, ids in (("root", (0, 0)), ("nobody", (65534, 65534))):
        out.append((f"deny: no monitor and no rebuild as {name}: the phase is refused (S2)",
                    "run it through sudo from your own account" in user(ids), user(ids)))
    unseamed = type("Seam", (), {"seamed": False})()
    env = dict(os.environ)
    got = []
    try:
        for sudo in ({"SUDO_UID": "1000", "SUDO_GID": "1001"}, {"SUDO_UID": "0", "SUDO_GID": "0"}, {}):
            for key in ("SUDO_UID", "SUDO_GID"):
                os.environ.pop(key, None)
            os.environ.update(sudo)
            got.append(RD.invoking_user(unseamed))
    finally:
        os.environ.clear()
        os.environ.update(env)
    out.append(("allow: the invoking user is sudo's; root through sudo, or none, is nobody",
                got == [(1000, 1001), (65534, 65534), (65534, 65534)], repr(got)))
    return out


# ---------------------------------------------------------------- every phase's prerequisites (F7)


class FakeProbe:
    """The host's answers to the prerequisites: everything there, but for
    what `bad` names."""

    def __init__(self, **bad):
        self.bad, self.user, self.ran = bad, bad.get("user", (1000, 1000)), []

    def which(self, name):
        return name != self.bad.get("which")

    def exists(self, fixed, directory=False):
        return fixed != self.bad.get("exists")

    def run(self, cmd, ids=None, confine=False):
        cmd = [str(c) for c in cmd]
        key = ("read" if RD.CAN_READ in cmd else "crypto" if any("import cryptography" in c for c in cmd)
               else "image" if cmd[:3] == ["docker", "image", "inspect"] else "verify" if cmd[:2] == ["docker", "run"]
               else "other")
        self.ran.append((key, ids, "confined") if confine else (key, ids))
        if key == self.bad.get("unconfined"):
            return RD.CONFINE_EXIT, ""
        if key == self.bad.get("run"):
            return 1, "/srv/kozane/tools/rebuild\n" if key == "read" else ""
        return 0, self.bad.get("source", "v1.0.0\n") if key == "verify" else ""

    def port_free(self, port):
        return port != self.bad.get("port")

    def tree(self):
        return self.bad.get("tree_text", "")

    def apparmor(self):
        got = self.bad.get("apparmor", H.SWTPM_APPARMOR_TEXT)
        if isinstance(got, OSError):
            raise got
        return got

    def reachable(self, name, port):
        return name != self.bad.get("net")

    def accounts(self, prefix):
        return self.bad.get("accounts", "")

    def unit_active(self, unit):
        return unit == self.bad.get("unit")


def prerequisite_cases(base: pathlib.Path) -> list:
    """F7: what any later phase needs of the host is asked before anything
    is made, and each thing missing is named."""
    out = []
    tree = pathlib.Path("/srv/kozane")

    def problems(**bad) -> list:
        with patched(RD, ROOT=bad.pop("tree", tree)):
            return RD.prerequisite_problems(FakeProbe(**bad), PREFIX_)

    probe = FakeProbe()
    with patched(RD, ROOT=tree):
        got = RD.prerequisite_problems(probe, PREFIX_)
    out.append(("allow: a host with every prerequisite: nothing to say, the tree and python asked as nobody, confined "
                "as the monitors run, docker as the invoking user", got == [] and probe.ran == [
                    ("read", (65534, 65534), "confined"), ("crypto", (65534, 65534), "confined"),
                    ("image", (1000, 1000)), ("verify", None)], f"{got} {probe.ran}"))
    for name, bad, needle in (
            ("docker not on PATH", {"which": "docker"}, "docker is not on PATH"),
            ("setpriv not on PATH", {"which": "setpriv"}, "setpriv is not on PATH"),
            ("no sshd", {"exists": "/usr/sbin/sshd"}, "/usr/sbin/sshd is missing"),
            ("the units' python missing", {"exists": "/usr/bin/python3"}, "/usr/bin/python3 is missing"),
            ("no /run/sshd", {"exists": "/run/sshd"}, "/run/sshd is missing (sshd's privilege separation directory"),
            ("run as root itself", {"user": (0, 0)}, "not run through sudo from an account of its own"),
            ("run by nobody", {"user": (65534, 65534)}, "not run through sudo from an account of its own"),
            ("the tree under /home", {"tree": pathlib.Path("/home/owner/kozane")},
             "this tree lies under /home, which the tick's unit (ProtectHome=yes) cannot see"),
            ("a tree other accounts cannot read", {"run": "read"},
             "an unprivileged account cannot read /srv/kozane/tools/rebuild"),
            ("no cryptography for python3 -I", {"run": "crypto"}, "python3 -I cannot import cryptography"),
            ("a host whose setpriv cannot confine an account (S202)", {"unconfined": "read"},
             "setpriv cannot confine an unprivileged account (--clear-groups --no-new-privs, no terminal)"),
            ("docker closed to the invoking user, or no dev image", {"run": "image"},
             f"the invoking user cannot ask docker for {RD.IMAGE}"),
            ("a dev image without sigsum-verify", {"run": "verify"},
             f"{RD.IMAGE} holds no /opt/sigsum/bin/sigsum-verify of sigsum-go v1.0.0 (exit 1"),
            ("a dev image with another sigsum-go", {"source": "v0.9.1\n"},
             "holds no /opt/sigsum/bin/sigsum-verify of sigsum-go v1.0.0 (exit 0: 'v0.9.1')"),
            ("the loopback sshd's port taken", {"port": RD.LOOP_PORT}, f"127.0.0.1:{RD.LOOP_PORT} is taken; the "
             "loopback's sshd"),
            ("the stub's port taken", {"port": RD.STUB_PORT}, f"127.0.0.1:{RD.STUB_PORT} is taken; the loopback's "
             "notification stub"),
            ("the loopback's ids taken", {"accounts": "/etc/passwd gives id 59982 to games"},
             "/etc/passwd gives id 59982 to games"),
            ("a unit left by an earlier rehearsal", {"unit": RD.STUB_UNIT}, f"{RD.STUB_UNIT} is active, left by an "
             "earlier rehearsal"),
            ("the rehearsal's own VM still running", {"unit": RD.VM_UNIT}, f"{RD.VM_UNIT} is active"),
            ("the registry unreachable", {"net": "static.crates.io"}, "static.crates.io:443 cannot be reached"),
            ("no swtpm AppArmor include installed (F4)", {"apparmor": None},
             f"{H.SWTPM_APPARMOR_LOCAL} is missing; host-setup install-system writes"),
            ("an installed swtpm AppArmor include from another commit (F4)",
             {"apparmor": H.SWTPM_APPARMOR_TEXT + "/srv/extra r,\n"},
             f"{H.SWTPM_APPARMOR_LOCAL} is not this tree's swtpm rules"),
            ("an installed swtpm AppArmor include root cannot read (F6-4)",
             {"apparmor": PermissionError(13, "Permission denied")},
             f"{H.SWTPM_APPARMOR_LOCAL} cannot be read: Permission denied"),
            ("a tree a non-root user can write (C8's loopback)",
             {"tree_text": "monitorhost: refusing to run from a tree a non-root user can write:\n  /srv/kozane/build/x has "
                           "mode 0664"},
             "/srv/kozane/build/x has mode 0664: the loopback's monitorhost install refuses it")):
        got = problems(**bad)
        out.append((f"deny: prerequisites: {name}", len(got) == 1 and needle in got[0], repr(got)))
    # C8's second rehearsal: N's root under the prefix as `n-root`, which
    # swtpm's AppArmor rules (`/**/kozane-rehearsal*/var/lib/...`) miss.
    with patched(RD, N_ROOT="/n-root"):
        got = problems()
    out.append(("deny: prerequisites: N's root where swtpm's AppArmor rules do not reach (C8's below-floor)",
                len(got) == 5 and all(g.startswith(f"swtpm's AppArmor rules ({H.SWTPM_APPARMOR_LOCAL}) do not reach "
                                                   f"{PREFIX_}/n-root/") for g in got)
                and any(g.endswith("/var/lib/kozane/swtpm/.lock; its swtpm would be denied it") for g in got), repr(got)))
    out.append(("allow: swtpm's AppArmor rules reach the prefix, N's root and production",
                [RD.swtpm_unreached(r) for r in (PREFIX_, PREFIX_ + RD.N_ROOT, "")] == [[], [], []],
                repr([RD.swtpm_unreached(r) for r in (PREFIX_, PREFIX_ + RD.N_ROOT, "")])))
    stale = "".join(line + "\n" for line in H.SWTPM_APPARMOR_TEXT.splitlines() if "kozane-rehearsal" not in line)
    got = problems(apparmor=stale)
    out.append(("deny: prerequisites: an installed include that does not reach the prefix, though the tree's does (F4)",
                len(got) == 11 and f"{H.SWTPM_APPARMOR_LOCAL} is not this tree's swtpm rules" in got[0]
                and all(g.startswith(f"swtpm's AppArmor rules ({H.SWTPM_APPARMOR_LOCAL}) do not reach {PREFIX_}/")
                        for g in got[1:]), repr(got)))
    got = problems(apparmor=H.SWTPM_APPARMOR_TEXT + "/srv/{x r,\n")
    out.append(("deny: prerequisites: an installed include with a { and no } (F6-4)",
                len(got) == 2 and "is not this tree's swtpm rules" in got[0]
                and got[1] == f"{H.SWTPM_APPARMOR_LOCAL} holds a rule this check cannot read: /srv/{{x: a {{ without its }}",
                repr(got)))
    # F6-3: monitorhost checks build/'s trees the monitor runs, not all of
    # build/; each binary its units and the rehearsal's tick run is in one.
    monitor_src = (ROOT / "tools/sigsum-monitor").read_text()
    bins = [*(ROOT / m for m in re.findall(r'^(?:RELEASE|POLICY)_BIN = ROOT / "([^"]+)"$', monitor_src, re.M)),
            RD.HS.SEAMS_RELEASE_BIN, RD.POLICY_SEAMS]
    tops = [RD.ROOT / b for b in RD.MH.BUILD_TOPS]
    got = [str(b) for b in bins if not any(t in b.parents for t in tops)]
    out.append(("allow: monitorhost's checked build trees hold every binary the monitor runs (F6-3)",
                len(bins) == 4 and got == [], repr(got)))
    for glob, path, want in (("/a/**/b", "/a/x/y/b", True), ("/a/*/b", "/a/x/y/b", False), ("/a/*/b", "/a//b", True),
                             ("/s{,.ctrl}", "/s.ctrl", True), ("/s{,.ctrl}", "/s.ctl", False), ("/a.b", "/axb", False)):
        got = bool(RD.apparmor_pattern(glob).fullmatch(path))
        out.append((f"{'allow' if want else 'deny'}: AppArmor glob {glob} against {path}", got == want, repr(got)))

    # The probe's own answers that need no root: the accounts' ids, a port.
    root = base / "prereq-host"
    (root / "etc").mkdir(parents=True)
    (root / "etc/passwd").write_text("root:x:0:0::/root:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\n")
    real = RD.Probe(H.Seam(str(root), os.getuid()), None, (os.getuid(), os.getgid()))
    missing = real.apparmor()
    include = root / H.SWTPM_APPARMOR_LOCAL.lstrip("/")
    include.parent.mkdir(parents=True)
    include.write_text("# Ubuntu's empty include\n")
    out.append(("allow: the probe reads swtpm's installed include under the root, None when it is missing (F4)",
                missing is None and real.apparmor() == "# Ubuntu's empty include\n", f"{missing!r} {real.apparmor()!r}"))
    out.append(("allow: the loopback's account ids are free", real.accounts(PREFIX_) == "", real.accounts(PREFIX_)))
    for table, line, needle in (
            ("passwd", f"games:x:{RD.LOOP_UID_BASE + 2}:60::/:/bin/sh\n", f"/etc/passwd gives id "
             f"{RD.LOOP_UID_BASE + 2} to games; the rehearsal's accounts take {RD.LOOP_UID_BASE}-"),
            ("group", f"video:x:{RD.LOOP_UID_BASE + 3}:\n", f"/etc/group gives id {RD.LOOP_UID_BASE + 3} to video"),
            ("group", f"{RD.MH.REHEARSAL_MON}:x:1234:\n", f"group {RD.MH.REHEARSAL_MON} exists with gid 1234")):
        kept = (root / "etc" / table).read_text()
        (root / "etc" / table).write_text(kept + line)
        got = real.accounts(PREFIX_)
        (root / "etc" / table).write_text(kept)
        out.append((f"deny: prerequisites: /etc/{table} holds {line.split(':')[0]} at one of the loopback's ids",
                    needle in got, got))
    for table, line, needle in (
            ("passwd", f"games:x:{RD.LEGS_MON_ID}:60::/:/bin/sh\n", f"/etc/passwd gives id {RD.LEGS_MON_ID} to games; "
             f"the rehearsal's accounts take {RD.LOOP_UID_BASE}-{RD.LINK_ID}"),
            ("group", f"video:x:{RD.LEGS_MON_ID}:\n", f"/etc/group gives id {RD.LEGS_MON_ID} to video"),
            ("passwd", f"{RD.LEGS_MON}:x:{RD.LEGS_MON_ID}:{RD.LEGS_MON_ID}::/:/usr/sbin/nologin\n",
             f"/etc/passwd holds {RD.LEGS_MON}, left by an earlier rehearsal"),
            ("group", f"{RD.LEGS_MON}:x:1234:\n", f"/etc/group holds {RD.LEGS_MON}, left by an earlier rehearsal")):
        kept = (root / "etc" / table).read_text()
        (root / "etc" / table).write_text(kept + line)
        got = real.accounts(PREFIX_)
        (root / "etc" / table).write_text(kept)
        out.append((f"deny: prerequisites: /etc/{table} holds {line.split(':')[0]}, the id or the name of the account "
                    "of the monitor of legs 1-3 (S202)", needle in got, got))
    for name, line, needle in (
            ("deny: prerequisites: an id the drivers' exchange account takes (C15)",
             f"games:x:{RD.XCHG_ID}:60::/:/bin/sh\n", f"/etc/passwd gives id {RD.XCHG_ID} to games"),
            ("deny: prerequisites: the drivers' link account left by an earlier rehearsal (C15)",
             f"{RD.MH.REHEARSAL_LINK}:x:1234:1234::/:/bin/sh\n",
             f"/etc/passwd holds {RD.MH.REHEARSAL_LINK}, left by an earlier rehearsal")):
        kept = (root / "etc/passwd").read_text()
        (root / "etc/passwd").write_text(kept + line)
        got = real.accounts(PREFIX_)
        (root / "etc/passwd").write_text(kept)
        out.append((name, needle in got, got))
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        free = RD.port_free(port)
        s.listen()
        taken = RD.port_free(port)
    out.append(("allow: a port nothing listens on is free; deny: one a listener holds", (free, taken) == (True, False),
                f"{free} {taken}"))
    out.append(("allow: the cut marker is crates/layout's", RD.cut_marker() == LAUNCHER_CUT[-len(RD.cut_marker()):]
                and LAUNCHER_CUT.endswith(b"partial" + RD.cut_marker()), repr(RD.cut_marker())))
    line = '    pub const CUT_MARKER: &[u8] = b" kozane-vm: cut\\n";\n'
    for name, text in (("none", "pub mod console {\n}\n"), ("two", f"pub mod console {{\n{line}{line}}}\n")):
        (base / f"layout-{name}.rs").write_text(text)
        with patched(RD.H, LAYOUT_SRC=base / f"layout-{name}.rs"):
            got = refusal(RD.cut_marker, refused=(RD.Refused, IndexError)) or repr(RD.cut_marker())
        out.append((f"deny: prerequisites: a crates/layout source that holds {name} CUT_MARKER line is refused, no "
                    "marker guessed", got == f"rehearse-deploy: {base}/layout-{name}.rs holds no single CUT_MARKER line",
                    got))

    # `prepare` asks before it makes anything; `preflight` asks and makes nothing.
    class Reached(Exception):
        pass

    def reached(seam):
        raise Reached()

    def prepare(name: str, **bad) -> tuple:
        root = base / f"prereq-{name}"
        root.mkdir()
        (base / f"prereq-{name}-logs").mkdir(mode=0o755)
        log = base / f"prereq-{name}-logs/log"
        a = argparse.Namespace(root=str(root), trusted_uid=os.getuid(), log=str(log), cmd="prepare", prefix=PREFIX_,
                               expect_commit=COMMIT, template="/nonexistent")
        with patched(RD, Probe=lambda seam, host, user: FakeProbe(**bad), ROOT=tree, inventory=reached,
                     refuse_production_active=lambda run: None, check_prefix_parents=lambda prefix, seam: None,
                     template_values=lambda path: {}), \
                patched(RD.HS, check_tree=lambda seam: None, check_commit=lambda c: c, check_build=lambda c: None):
            try:
                RD.cmd_prepare(a)
                why = "returned"
            except Reached:
                why = "reached the inventory"
            except RD.Refused as e:
                why = str(e)
        return why, log.exists() or (root / PREFIX_.lstrip("/")).exists()

    why, made = prepare("allow")
    out.append(("allow: prepare goes on once every prerequisite is there", why == "reached the inventory", why))
    why, made = prepare("deny", exists="/run/sshd")
    out.append(("deny: prepare refuses on a later phase's missing prerequisite before it makes anything (F7)",
                why.startswith("rehearse-deploy: a later phase would stop here; nothing was made:\n  /run/sshd is "
                               "missing") and not made, f"{why} made={made}"))

    def preflight(**bad) -> tuple:
        text = io.StringIO()
        with patched(RD, Probe=lambda seam, host, user: FakeProbe(**bad), ROOT=tree), \
                contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            rc = RD.main(["preflight", "--root", str(root), "--trusted-uid", str(os.getuid())])
        return rc, text.getvalue()
    asked = []

    def probed(seam, host, user):
        asked.append(user)
        return FakeProbe()
    text = io.StringIO()
    with patched(RD, Probe=probed, ROOT=tree), contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
        rc = RD.main(["preflight"])
    out.append(("deny: preflight without root and without the seam asks the host nothing: run it as root",
                rc == 1 and text.getvalue() == "rehearse-deploy: run it as root (sudo)\n" and asked == []
                and os.geteuid() != 0, f"{rc} {text.getvalue()} {asked}"))
    rc, text = preflight()
    out.append(("allow: preflight passes on a host with every prerequisite and names the next step",
                rc == 0 and "every prerequisite of every phase is there. Stop production, then:" in text
                and sorted(os.listdir(root)) == ["etc"], text))
    rc, text = preflight(port=RD.STUB_PORT, which="useradd")
    out.append(("deny: preflight names every missing prerequisite and exits 1",
                rc == 1 and "a later phase would stop here; nothing was made:\n  useradd is not on PATH\n" in text
                and f"\n  127.0.0.1:{RD.STUB_PORT} is taken" in text and sorted(os.listdir(root)) == ["etc"], text))
    return out


# ---------------------------------------------------------------- the custodian's steps on the loopback (F9)


def custodian_cases(base: pathlib.Path) -> list:
    """F9: every finding and standing cause cleared by its exact key before
    the heartbeat tick, and no custodian command beside a running tick."""
    out = []
    root = base / "custodian"
    seam = H.Seam(str(root), os.getuid())
    state = seam.p(PREFIX_ + RD.MON_STATE_FILE)
    state.parent.mkdir(parents=True)
    earlier, boot = "0f" * 16, "a1" * 16
    keys = ["ab" * 8, f"gw1:{earlier}:5:0", f"gw1:policy-unavailable:{earlier}:13", f"gw1:{boot}:5:1"]
    state.write_text(mon_state_text(keys[1:], keys[:1]))
    answers = ["active", "activating", "inactive"]
    # F206: the monitor's own cause line for an acceptance pending for good
    # (REAL's), for another id; a second acceptance still waits for its
    # boot's next signed checkpoint and is reported as nothing.
    held, waiting, gone = "c1" * 8, "d2" * 8, "e3" * 8
    line = next(x for x in REAL["pending"]["run"][1].splitlines() if RD.PENDING_CAUSE.match(x))
    said = "".join(line.replace(RD.PENDING_CAUSE.match(line)[1], ident) + "\n" for ident in (held, gone))

    class Host:
        p = staticmethod(seam.p)

        def unit_value(self, unit, prop):
            return answers.pop(0) if len(answers) > 1 else answers[0]

    run = type("Run", (), {"state": {"prefix": PREFIX_, "work": str(seam.p(PREFIX_ + "/work"))}, "host": Host(),
                           "seam": seam})()
    calls, codes = [], {}

    def mon_monitor(run_, *args):
        calls.append(args)
        return subprocess.CompletedProcess(args, codes.get(args[1], 0), f"sigsum-monitor: cleared {args[1]}\n", "")

    with patched(RD, mon_monitor=mon_monitor):
        text = RD.clear_standing(run, "rehearsal: read before the ticks")
        cleared = list(calls)
        codes[keys[1]] = 2
        calls.clear()
        why = refusal(RD.clear_standing, run, "rehearsal: read before the ticks")
    out.append(("allow: before the heartbeat tick the custodian clears every finding and every standing cause, each by "
                "its exact key with the reason, each on record (F9)",
                cleared == [("clear", k, "--reason", "rehearsal: read before the ticks") for k in keys]
                and text.splitlines() == [f"clear {k}: exit 0: sigsum-monitor: cleared {k}" for k in keys],
                f"{cleared} {text}"))
    out.append(("deny: a clear the monitor refuses stops the phase, naming the key",
                f"sigsum-monitor clear {keys[1]} exited 2" in why and len(calls) == 2, f"{why} {calls}"))
    state.write_text(mon_state_text(keys[1:], keys[:1], pending=(waiting, held)))
    reader = reader_run(root)
    got = RD.standing_keys(reader, said)
    out.append(("deny: an acceptance that still waits for its boot's next signed checkpoint is never cleared, nor an "
                "id only the journal names (F206)", waiting not in got and gone not in got
                and RD.standing_keys(reader) == keys, repr(got)))
    out.append(("allow: an acceptance the tick's run reported pending for good is cleared by its id, with the findings "
                "and the standing causes (F206)", got == [*keys, held], repr(got)))
    codes.clear()
    calls.clear()
    with patched(RD, mon_monitor=mon_monitor):
        text = RD.clear_standing(run, "rehearsal: read before the ticks", said)
    out.append(("allow: the custodian's clear of a pending acceptance is on record like the rest (F206)",
                calls[-1:] == [("clear", held, "--reason", "rehearsal: read before the ticks")]
                and text.splitlines()[-1:] == [f"clear {held}: exit 0: sigsum-monitor: cleared {held}"], text))
    got = refusal(RD.mon_gateway, reader_with(root, mon_state_text().replace('"pending": []', '"pending": 5')))
    out.append(("deny: a state.json whose pending acceptances are no list", "is not the monitor's state" in got, got))
    state.write_text(mon_state_text(keys[1:], keys[:1]))

    ran = []
    clock = Clock()

    def confined(ids, home, cmd):
        ran.append((clock.now, " ".join(map(str, cmd)), ids, str(home)))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def unconfined(ids, cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with patched(RD, time=clock, confined=confined, as_user=unconfined):
        RD.mon_monitor(run, "clear", keys[3], "--reason", "r")
        answers[:] = ["active"]
        why = refusal(RD.mon_monitor, run, "clear", keys[3], "--reason", "r", refused=(RD.Refused, Endless))
    out.append(("deny: a custodian command on the state the tick wrote from the guest's console runs confined as the "
                "rehearsal's kozane-mon, its home that account's directory (S202)",
                [r[2:] for r in ran[:1]] == [((os.getuid(), os.getgid()), str(seam.p(PREFIX_ + RD.MH.MON_DIR)))],
                repr(ran)))
    out.append(("deny: a custodian command is never issued while the tick's unit runs (its `run` holds the state)",
                "the tick's unit is still running after 300 s" in why and [r[0] for r in ran] == [2], f"{why} {ran}"))
    out.append(("allow: once the tick's unit has ended the custodian command runs on the account's state",
                len(ran) == 1 and f" -I {RD.MONITOR} clear {keys[3]} --reason r --state "
                f"{seam.p(PREFIX_ + RD.MH.MON_STATE)} " in ran[0][1], repr(ran)))

    # Leg 4's wait for the boot it restarted into, by the predicate it is
    # judged with (F8): boot IDs are random, the receipt orders.
    first, later = (boot, 5), (earlier, 7)

    def awaited(seen: list) -> tuple:
        seen, rounds, clock = list(seen), [], Clock()

        def ship_round(run_):
            rounds.append(clock.now)
            return "success", {"journal": f"round {len(rounds)}"}

        try:
            with patched(RD, time=clock, ship_round=ship_round,
                         boot_seen=lambda run_: seen.pop(0) if len(seen) > 1 else seen[0]):
                after, tick = RD.await_later_boot(run, first)
        except Endless as e:
            return None, str(e), clock.now
        return after, tick["journal"], clock.now
    got = awaited([first, (first[0], 6), later])
    out.append(("allow: leg 4 waits past a later acceptance of the same boot and ends at the next boot, though its ID "
                "sorts below (F8)", got == (later, "round 3", 60), repr(got)))
    got = awaited([first])
    out.append(("deny: leg 4's wait ends after LOOP_WAIT_S with the boot it began with",
                got[0] == first and RD.LOOP_WAIT_S < got[2] <= RD.LOOP_WAIT_S + 30, repr(got)))

    # F12-5: leg 4's drop target, on a model of the console and the monitor:
    # each round reads what the console holds; the stop's round may read
    # to its end (`caught[n]`: the n-th stop's round does).
    def target(caught: list) -> tuple:
        console, read, calls, clock = [(4, 100)], [(4, 40)], [], Clock()

        def ship_round(run_):
            calls.append("round")
            if calls.count("stop") and calls[-2] == "stop" and caught[calls.count("stop") - 1]:
                read.append(console[-1])
            return "success", {"journal": ""}

        def stop_vm(run_):
            calls.append("stop")

        def restart_rotating(run_):
            calls.append("restart")
            console.append((console[-1][0], console[-1][1] + 60))
        try:
            with patched(RD, time=clock, ship_round=ship_round, stop_vm=stop_vm, restart_rotating=restart_rotating,
                         last_line_start=lambda run_: console[-1], stream=lambda run_: {"read": read[-1]}):
                return RD.drop_target(run), calls
        except RD.Refused as e:
            return str(e), calls
    got = target([False])
    out.append(("allow: leg 4 drops to the console's last line start when the stop's round leaves it unread",
                got == ((4, 100), ["round", "stop", "round"]), repr(got)))
    got = target([True, False])
    out.append(("allow: leg 4 runs the launcher again when the stop's round read to the console's last line start, "
                "and drops past the next line (F12-5)",
                got == ((4, 160), ["round", "stop", "round", "restart", "round", "stop", "round"]), repr(got)))
    got = target([True] * RD.DROP_TRIES)
    out.append(("deny: leg 4 refuses, naming the cause, when every stop's round reads to the console's last line "
                "start (F12-5)", isinstance(got[0], str) and f"{RD.DROP_TRIES} times the monitor read up to the "
                "console's last line start" in got[0] and "not a drop-spool defect" in got[0]
                and got[1].count("stop") == RD.DROP_TRIES, repr(got)))

    # Leg 7's clean run on a model of the monitor: a tick alerts while
    # anything stands, and round n's tick raises raised[n].
    told = []

    def settled(raised: dict) -> tuple:
        standing, cleared, rounds, notes = ["f" * 16, f"gw1:{earlier}:5:0"], [], [], {}
        told.clear()

        def ship_round(run_):
            rounds.append(None)
            standing.extend(raised.get(len(rounds), ()))
            payload = PAYLOADS["waiting" if standing else "heartbeat"]
            return "success", {"result": "success", "journal": f"the tick of round {len(rounds)}",
                               "new": [{"token": True, "status": 204, "payload": payload}]}

        def clear_standing(run_, reason, said=""):
            told.append(said)
            text = "".join(f"clear {key}: exit 0: sigsum-monitor: cleared {key}\n" for key in standing)
            cleared.extend(standing)
            standing.clear()
            return text

        model = type("Run", (), {"transcript": lambda self, name, text: notes.setdefault(name, text)})()
        with patched(RD, ship_round=ship_round, clear_standing=clear_standing):
            tick = RD.settled_tick(model)
        return (fails(RD.assert_tick, RD.tick_text(tick["new"], result=tick["result"]), "heartbeat"), cleared,
                notes.get("tick-cleared.txt", ""))
    why, cleared, text = settled({2: [f"gw1:{boot}:5:1"]})
    out.append(("allow: leg 7's judged tick is a heartbeat: the custodian cleared what stood before it and what the "
                "tick in between raised, each on record (F9)", why is None and len(cleared) == 3
                and len(text.splitlines()) == 3, f"{why} {cleared} {text}"))
    why, cleared, text = settled({3: [f"gw1:{boot}:5:2"]})
    out.append(("deny: a cause raised after the custodian's clears still turns leg 7's heartbeat into an alert",
                why is not None and "not one `kozane-monitor v1 kind=heartbeat" in why, str(why)))
    out.append(("deny: each of the custodian's clears before the heartbeat is told what the tick of its round printed: "
                "the acceptances it reported pending for good (F206)",
                told == ["the tick of round 1", "the tick of round 2"], repr(told)))
    return out


SANDBOX_OK = ("swtpm_key_present=yes\nprod_swtpm_key_present=yes\nswtpm_key_read=1\nprod_swtpm_key_read=1\n"
              "af_unix=EAFNOSUPPORT\nship_conf_read=0\nship_state_write=0\n")


def ship_sandbox_cases(base: pathlib.Path) -> list:
    """S13-1 and T13-1 (the rehearsal shipper's unit as installed): every
    start of it gated outside its sandbox on what it binds in, read back
    from the installed file; leg 4's probe of that sandbox, its judge and
    the systemd-run it builds from that file (systemd-run itself cannot
    run here)."""
    out = []
    ship = RD.HS.REHEARSAL_SHIP_SERVICE

    def deny(name, needle, why):
        out.append((f"deny: {name}", why is not None and needle in why, why or "passed"))

    why = fails(RD.assert_ship_sandbox, SANDBOX_OK)
    out.append(("allow: ship-sandbox: the prefix's and production's swtpm.key unreadable, no AF_UNIX, ship.conf "
                "readable, the state directory writable (T13-1, S14-1)", why is None, why or ""))
    for name, old, new, needle in (
            ("no swtpm.key outside to probe", "swtpm_key_present=yes", "swtpm_key_present=no",
             "the prefix's swtpm.key is not a file outside the sandbox ('no')"),
            ("swtpm.key readable", "swtpm_key_read=1", "swtpm_key_read=0",
             "test -r of the prefix's swtpm.key gave '0', not 1"),
            ("swtpm.key probe that never ran", "swtpm_key_read=1\n", "",
             "test -r of the prefix's swtpm.key gave None, not 1"),
            ("AF_UNIX opened", "af_unix=EAFNOSUPPORT", "af_unix=open", "socket(AF_UNIX) gave 'open', not EAFNOSUPPORT"),
            ("AF_UNIX refused for another reason", "af_unix=EAFNOSUPPORT", "af_unix=EPERM",
             "socket(AF_UNIX) gave 'EPERM', not EAFNOSUPPORT"),
            ("ship.conf unreadable", "ship_conf_read=0", "ship_conf_read=1", "test -r of ship.conf gave '1', not 0"),
            ("the state directory not writable", "ship_state_write=0", "ship_state_write=1",
             "test -w of its state directory gave '1', not 0"),
            # S14-1: production's key on the shared host.
            ("no production swtpm.key on the host to probe (S14-1)", "prod_swtpm_key_present=yes",
             "prod_swtpm_key_present=no", "production's /etc/kozane/swtpm.key is not a file on this host ('no')"),
            ("production's swtpm.key readable (S14-1)", "prod_swtpm_key_read=1", "prod_swtpm_key_read=0",
             "test -r of production's /etc/kozane/swtpm.key gave '0', not 1"),
            ("production's swtpm.key probe that never ran (S14-1)", "prod_swtpm_key_read=1\n", "",
             "test -r of production's /etc/kozane/swtpm.key gave None, not 1")):
        # The first occurrence: the prefix's lines come before production's.
        deny(f"ship-sandbox: {name}", needle, fails(RD.assert_ship_sandbox, SANDBOX_OK.replace(old, new, 1)))

    # A gateway host: the prefix as install-node and install-ship leave it,
    # the unit installed where host-setup writes it.
    shown_ok = f"FragmentPath={H.RUNTIME_UNIT_DIR}/{ship}\nDropInPaths=\nNeedDaemonReload=no\n"

    def world(name: str, unit: bytes = None):
        seam = H.Seam(str(base / name), os.getuid())
        top = seam.p(PREFIX_)
        # Production's key beside the prefix, on the shared host (S14-1).
        seam.p(H.ETC).mkdir(0o755, parents=True)
        seam.p(H.SWTPM_KEY).write_text("x\n")
        seam.p(H.SWTPM_KEY).chmod(0o600)
        for fixed, mode in ((H.ETC, 0o755), (str(pathlib.PurePosixPath(H.SHIP_KEY).parent), 0o700),
                            (str(pathlib.PurePosixPath(H.SHIP_STATE).parent), 0o700), (H.LOG_DIR, 0o700)):
            (top / fixed.lstrip("/")).mkdir(mode, parents=True)
        for fixed in (H.SHIP_CONF, H.SWTPM_KEY):
            (top / fixed.lstrip("/")).write_text("x\n")
            (top / fixed.lstrip("/")).chmod(0o600)
        path = seam.p(f"{H.RUNTIME_UNIT_DIR}/{ship}")
        path.parent.mkdir(parents=True)
        path.write_bytes(RD.HS.rehearsal_ship_unit(PREFIX_) if unit is None else unit)
        path.chmod(0o644)
        started = []
        host = type("Host", (), {"p": staticmethod(seam.p),
                                 "change": lambda self, argv, **kw: started.append(list(argv)),
                                 "unit_value": lambda self, unit, prop: "success",
                                 "shown": shown_ok, "shows": [],
                                 "ro": lambda self, argv, **kw: (self.shows.append(list(argv)), self.shown)[1]})()
        run = type("Run", (), {"state": {"prefix": PREFIX_}, "host": host, "seam": seam})()
        return run, top, path, started

    run, top, path, started = world("gate-ok")
    got = refusal(RD.start_ship, run)
    out.append(("allow: the shipper's unit starts on the prefix's own tree (S13-1)",
                got == "" and started == [["systemctl", "start", ship]], f"{got} {started}"))
    out.append(("allow: before the start the gate asks systemd where the shipper's unit is loaded from (S14-2)",
                run.host.shows == [["systemctl", "show", "-p", "FragmentPath", "-p", "DropInPaths", "-p",
                                    "NeedDaemonReload", ship]], repr(run.host.shows)))
    # S14-2: what systemd would start is the installed file alone.
    for name, shown, needle in (
            ("a fragment under /etc", shown_ok.replace(H.RUNTIME_UNIT_DIR, "/etc/systemd/system"),
             f"systemd loads {ship} from '/etc/systemd/system/{ship}', not {H.RUNTIME_UNIT_DIR}/{ship}"),
            ("a drop-in", shown_ok.replace("DropInPaths=\n", f"DropInPaths=/etc/systemd/system/{ship}.d/x.conf\n"),
             f"{ship} has drop-ins over it: '/etc/systemd/system/{ship}.d/x.conf'"),
            ("no DropInPaths shown", shown_ok.replace("DropInPaths=\n", ""), f"{ship} has drop-ins over it: None"),
            ("a unit file written since its daemon-reload", shown_ok.replace("NeedDaemonReload=no", "NeedDaemonReload=yes"),
             f"{H.RUNTIME_UNIT_DIR}/{ship} is not what systemd loaded (NeedDaemonReload='yes')")):
        run, top, path, started = world("source-" + re.sub(r"\W+", "-", name))
        run.host.shown = shown
        got = refusal(RD.start_ship, run)
        deny(f"S14-2: {name} refuses the shipper's start before `systemctl start`", needle,
             got if got and not started else None)
    # T14-4: the prefix's own parents, above what the binds name.
    run, top, path, started = world("gate-parent")
    top.parent.chmod(0o775)
    got = refusal(RD.start_ship, run)
    deny("S13-1: a group-writable parent of the prefix refuses the shipper's start before `systemctl start` (T14-4)",
         f"/gate-parent{PREFIX_.rsplit('/', 1)[0]} has mode 0775", got if got and not started else None)
    for name, plant, needle in (
            ("a link at the prefix's ship.conf", lambda top: ((top / "etc/kozane/ship.conf").unlink(),
                                                             (top / "etc/kozane/ship.conf").symlink_to("swtpm.key")),
             f"{PREFIX_}/etc/kozane/ship.conf is a symbolic link"),
            ("a link at the prefix's ship/", lambda top: ((top / "etc/kozane/ship").rename(top / "etc/kozane/ship.d"),
                                                         (top / "etc/kozane/ship").symlink_to("ship.d")),
             f"{PREFIX_}/etc/kozane/ship is a symbolic link"),
            ("a group-writable prefix's etc/kozane", lambda top: (top / "etc/kozane").chmod(0o775),
             f"{PREFIX_}/etc/kozane has mode 0775"),
            ("a link at the prefix's state directory", lambda top: (
                (top / "var/lib/kozane/ship").rename(top / "var/lib/kozane/ship.d"),
                (top / "var/lib/kozane/ship").symlink_to("ship.d")),
             f"{PREFIX_}/var/lib/kozane/ship is a symbolic link"),
            ("an absent ship.conf", lambda top: (top / "etc/kozane/ship.conf").unlink(),
             f"{PREFIX_}/etc/kozane/ship.conf is absent")):
        run, top, path, started = world("gate-" + re.sub(r"\W+", "-", name))
        plant(top)
        got = refusal(RD.start_ship, run)
        deny(f"S13-1: {name} refuses the shipper's start before `systemctl start`", needle,
             got if got and not started else None)
    for name, edit, needle in (
            ("a bind source outside the prefix", lambda t: t.replace(f"BindPaths={PREFIX_}/var/lib/kozane/ship",
                                                                     "BindPaths=/var/lib/kozane/ship"),
             "/var/lib/kozane/ship is not under the prefix /opt/kozane-rehearsal"),
            ("a bind source that climbs out of the prefix",
             lambda t: t.replace(f"BindPaths={PREFIX_}/var/lib/kozane/ship", f"BindPaths={PREFIX_}/../etc/kozane"),
             f"{PREFIX_}/../etc/kozane is not under the prefix"),
            ("a unit that binds nothing in", lambda t: re.sub(r"(?m)^(BindReadOnlyPaths|BindPaths|ReadWritePaths)=.*\n",
                                                              "", t), f"{ship} binds nothing in")):
        text = RD.HS.rehearsal_ship_unit(PREFIX_).decode()
        assert edit(text) != text, name
        run, top, path, started = world("unit-" + re.sub(r"\W+", "-", name), edit(text).encode())
        got = refusal(RD.start_ship, run)
        deny(f"S13-1: {name} refuses the shipper's start", needle, got if got and not started else None)
    run, top, path, started = world("unit-writable")
    path.chmod(0o664)
    got = refusal(RD.start_ship, run)
    deny("S13-1: an installed unit file others can write refuses the shipper's start by name",
         f"the installed {ship} cannot be read", got if got and not started else None)
    run, top, path, started = world("round")
    (top / "etc/kozane/ship.conf").unlink()
    (top / "etc/kozane/ship.conf").symlink_to("swtpm.key")
    with patched(RD, log_api=lambda run_: None, tick=lambda run_: {}):
        got = refusal(RD.ship_round, run)
    deny("S13-1: leg 4's round goes through the gate: a linked ship.conf, no `systemctl start`",
         "etc/kozane/ship.conf is a symbolic link", got if got and not started else None)

    # T13-1's probe through its runner: systemd-run's argv built from the
    # installed file, never a copy; its answer stood in for.
    run, top, path, started = world("probe")
    unit, asked = path.read_text(), []

    def probed(answer):
        def rc(self, argv):
            asked.append([str(x) for x in argv])
            if isinstance(answer, Exception):
                raise answer
            return answer
        run.host.rc = rc.__get__(run.host)
        return refusal(RD.probe_ship_sandbox, run) or RD.probe_ship_sandbox(run)
    lines = SANDBOX_OK.split("\n", 2)[2]
    got = probed((0, lines))
    out.append(("allow: ship-sandbox: the transcript is whether the prefix's and production's swtpm.key are files "
                "outside, then the probe's own lines", got == SANDBOX_OK, got))
    argv = asked[-1]
    service = unit.split("[Service]\n", 1)[1].splitlines()
    want = [f"--property={line}" for line in service if line and not line.startswith(("Type=", "ExecStart="))]
    props = [x for x in argv if x.startswith("--property=")]
    out.append(("allow: ship-sandbox: the probe is a waited transient unit with every [Service] setting of the "
                "installed unit but Type and ExecStart, in its order (T13-1)",
                argv[:5] == ["systemd-run", "--wait", "--pipe", "--collect", "--quiet"] and props == want
                and len(want) > 20 and argv[-4:-1] == ["--", "/bin/sh", "-c"], repr(argv[:-1])))
    script = argv[-1]
    out.append(("allow: ship-sandbox: the probe asks of the prefix's swtpm.key, production's, ship.conf and state "
                "directory",
                f"/usr/bin/test -r {PREFIX_}/etc/kozane/swtpm.key; echo swtpm_key_read=$?\n" in script
                and "/usr/bin/test -r /etc/kozane/swtpm.key; echo prod_swtpm_key_read=$?\n" in script
                and f"/usr/bin/test -r {PREFIX_}/etc/kozane/ship.conf; echo ship_conf_read=$?\n" in script
                and f"/usr/bin/test -w {PREFIX_}/var/lib/kozane/ship; echo ship_state_write=$?\n" in script, script))
    # T14-6: run here, the script asks of a prefix under this run's base and
    # of an absent stand-in for production's key, never of this host's own.
    here = RD.ship_probe_argv(RD.installed_ship_unit(run), str(base / "probe-here"))[-1]
    prod = f"/usr/bin/test -r {H.SWTPM_KEY};"
    r = subprocess.run(["/bin/sh", "-c", here.replace(prod, f"/usr/bin/test -r {base}/probe-here-absent/swtpm.key;")],
                       capture_output=True, text=True, timeout=60)
    got = RD.kv_lines(r.stdout)
    out.append(("allow: ship-sandbox: the probe's script runs under sh and prints each clause once, here (no "
                "sandbox) with AF_UNIX open and every file it asks of absent under this run's base",
                here.count(prod) == 1 and r.returncode == 0
                and got == {"swtpm_key_read": "1", "prod_swtpm_key_read": "1", "af_unix": "open",
                            "ship_conf_read": "1", "ship_state_write": "1"}, f"{r.returncode} {r.stdout} {r.stderr}"))
    path.write_text(unit.replace("RestrictAddressFamilies=AF_INET AF_INET6\n", "RestrictAddressFamilies=AF_INET\n"))
    path.chmod(0o644)
    probed((0, lines))
    props = [x for x in asked[-1] if x.startswith("--property=RestrictAddressFamilies=")]
    deny("ship-sandbox: the probe's settings are read back from the installed file: a setting changed there is "
         "changed in the probe", "--property=RestrictAddressFamilies=AF_INET",
         None if props != ["--property=RestrictAddressFamilies=AF_INET"] else "--property=RestrictAddressFamilies=AF_INET")
    path.write_text(unit)
    path.chmod(0o644)
    deny("ship-sandbox: a probe systemd-run could not run is refused by name",
         "the shipper's sandbox probe (systemd-run) exited 1", probed((1, "")))
    deny("ship-sandbox: a probe without systemd-run is refused by name", "the shipper's sandbox probe did not run",
         probed(RD.Refused("host-setup: systemd-run: [Errno 2] No such file or directory")))
    run.host.shown = shown_ok.replace("DropInPaths=\n", f"DropInPaths=/etc/systemd/system/{ship}.d/x.conf\n")
    before = len(asked)
    got = refusal(RD.probe_ship_sandbox, run)
    deny("ship-sandbox: a drop-in over the shipper's unit refuses the probe before systemd-run (S14-2)",
         f"the shipper's sandbox probe is not run; it would not ask of the unit systemd starts:\n  {ship} has "
         "drop-ins over it", got if got and len(asked) == before else None)
    run.host.shown = shown_ok
    (top / "etc/kozane/swtpm.key").unlink()
    deny("ship-sandbox: with no swtpm.key under the prefix the transcript says so and the judge fails",
         "is not a file outside the sandbox ('no')", fails(RD.assert_ship_sandbox, probed((0, lines))))
    (top / "etc/kozane/swtpm.key").write_text("x\n")
    run.host.p(H.SWTPM_KEY).unlink()
    deny("ship-sandbox: with no production swtpm.key on the host the transcript says so and the judge fails (S14-1)",
         "production's /etc/kozane/swtpm.key is not a file on this host ('no')",
         fails(RD.assert_ship_sandbox, probed((0, lines))))
    return out


class Loopback:
    """HAND-WRITTEN model of what leg 7's refused tick meets (F204; the
    real ones need systemd): the tick's unit, the stub and the OnFailure=
    unit. The stub answers 503 while `fail` exists. A tick that is refused
    fails its unit, and systemd starts the OnFailure= unit only `delay`
    questions later (any `systemctl` or journal read this harness makes,
    or a second it sleeps): until then that unit is inactive, a job
    waiting. It then posts `alerts` tick-failed alerts and is still
    active for two questions more, its Result the last run's until it
    ends."""

    def __init__(self, fail: pathlib.Path, delay: int, alerts: int = 1, first: int = None):
        self.fail, self.delay, self.alerts, self.first = fail, delay, alerts, first
        self.records, self.state, self.due, self.asked, self.busy, self.ending = [], b"{}", None, 0, 0, ""
        self.result = {RD.MH.REHEARSAL_TICK_UNIT: "success", RD.MH.REHEARSAL_FAILED_UNIT: "success"}

    def post(self, payload: str, status: int = None) -> int:
        status = status or (503 if self.fail.exists() else 204)
        self.records.append({"token": True, "status": status, "payload": payload})
        return status

    def step(self, now=None):
        self.asked += 1
        if self.busy:
            self.busy -= 1
            if not self.busy:
                self.result[RD.MH.REHEARSAL_FAILED_UNIT] = self.ending
        if self.due is not None and self.asked >= self.due:
            self.due, self.busy = None, 2
            codes = [self.post(PAYLOADS["onfailure"]) for _ in range(self.alerts)]
            self.ending = "success" if codes[-1:] == [204] else "exit-code"

    def p(self, fixed):
        return pathlib.Path(fixed)

    def change(self, argv, **kw):
        assert list(argv) == ["systemctl", "start", RD.MH.REHEARSAL_TICK_UNIT], argv
        status = self.post(PAYLOADS["heartbeat"], self.first if self.first and not self.records else None)
        self.first = None
        self.result[argv[2]] = "success" if status == 204 else "exit-code"
        if status == 204:
            self.state += b"."
        else:
            self.due = self.asked + self.delay
        self.step()

    def unit_value(self, unit, prop):
        self.step()
        active = unit == RD.MH.REHEARSAL_FAILED_UNIT and self.busy
        return {"Result": self.result[unit], "ActiveState": "activating" if active else "inactive"}[prop]

    def deliveries(self, run):
        self.step()
        return list(self.records)


def notifier_cases(base: pathlib.Path) -> list:
    """F204: the OnFailure= alert of the refused tick is that tick's,
    whenever it arrives after `systemctl start` returned; the wait for it
    ends on the stub holding that alert and the unit having ended, or at
    300 s."""
    out = []
    fail = base / "notifier-fail"

    def refused(delay: int, **kw) -> tuple:
        model, clock = Loopback(fail, delay, **kw), Clock()
        clock.tick = model.step
        run = type("Run", (), {"host": model, "state": {"prefix": PREFIX_}})()
        with patched(RD, time=clock, deliveries=model.deliveries, journal=lambda run, unit, since: "",
                     tick_state=lambda run: model.state):
            try:
                text = RD.refused_tick(run, fail)
            except Endless as e:
                return str(e), "", clock.now
        return fails(RD.assert_notifier, text), text, clock.now

    # Where review 2 found the alert landing: before the tick's records are
    # read, between that and the next tick's count, after it; and far later.
    for delay in (0, 1, 2, 3, 5, 8, 40, 200):
        why, text, took = refused(delay)
        out.append((f"allow: tick-notifier: the OnFailure= unit starting {delay} questions after the refused tick "
                    "ended: its alert is that tick's second request, the next tick has one (F204)",
                    why is None and "deliveries=2\n" in text and "after_deliveries=1\n" in text and took <= 300,
                    f"{why} after {took} s\n{text}"))
    why, text, took = refused(3)
    out.append(("allow: tick-notifier: the wait ends as soon as the OnFailure= unit has run and the stub holds both "
                "records, on no fixed sleep (F204)", why is None and took <= 3, f"{why} after {took} s"))
    out.append(("allow: tick-notifier: the service still refuses while the alert is waited for; the transcript says "
                "what the OnFailure= unit ended with", "alert_unit=exit-code\n" in text
                and "alert_status=503\n" in text and not fail.exists(), text))
    why, text, took = refused(3, alerts=0)
    out.append(("deny: tick-notifier: an OnFailure= unit that ran and sent nothing: one request, a FAIL after the 300 s "
                "bound, never an endless wait (F204)", why is not None and "got '1' requests from the refused tick "
                "(OnFailure= unit 'no alert within 300 s')" in why and 300 <= took <= 302, f"{why} after {took} s\n{text}"))
    why, text, took = refused(3, alerts=2)
    out.append(("deny: tick-notifier: an OnFailure= unit that sent two alerts: three requests (F204)",
                why is not None and "got '3' requests from the refused tick" in why, f"{why}\n{text}"))
    why, text, took = refused(10 ** 9)
    out.append(("deny: tick-notifier: an OnFailure= unit that never starts: the same FAIL after the 300 s bound (F204)",
                why is not None and "got '1' requests from the refused tick (OnFailure= unit 'no alert within 300 s')"
                in why and 300 <= took <= 302, f"{why} after {took} s\n{text}"))
    why, text, took = refused(3, first=204)
    out.append(("deny: tick-notifier: a tick whose own request the stub answered 204 (F204)",
                why is not None and "got '1' requests from the refused tick" in why and "stub_status=204\n" in text,
                f"{why}\n{text}"))

    # Any tick that fails its unit takes its OnFailure= alert with it: the
    # next tick's count starts after it.
    model, clock = Loopback(fail, 6), Clock()
    clock.tick = model.step
    run = type("Run", (), {"host": model, "state": {"prefix": PREFIX_}})()
    fail.touch()
    try:
        with patched(RD, time=clock, deliveries=model.deliveries, journal=lambda run, unit, since: ""):
            first = RD.tick(run)
            fail.unlink()
            second = RD.tick(run)
    finally:
        fail.unlink(missing_ok=True)
    out.append(("deny: no tick's count holds an earlier tick's OnFailure= alert: a tick that failed its unit is not "
                "left before that unit has run (F204)", [len(first["new"]), first["alert_unit"]] == [2, "exit-code"]
                and [len(second["new"]), second["alert_unit"], second["result"]] == [1, "", "success"],
                f"{first} {second}"))

    # C8 at 555a4ff: a tick that started in the second the tick before it
    # logged in read that tick's causes as its own.
    model, clock, asked = Loopback(fail, 6), Clock(), []
    clock.tick, clock.now = model.step, 0.25
    run = type("Run", (), {"host": model, "state": {"prefix": PREFIX_}})()
    with patched(RD, time=clock, deliveries=model.deliveries,
                 journal=lambda run, unit, since: asked.append(since) or ""):
        RD.tick(run)
    out.append(("deny: a tick reads its unit's journal from its own start, not from the whole second the tick before "
                "it logged in (C8 ship-cleared)", asked == [1_700_000_000.25], f"{asked}"))
    argv = []
    host = type("Host", (), {"change": lambda self, a: None, "ro": lambda self, a: argv.extend(a) or ""})()
    RD.journal(type("Run", (), {"host": host})(), "u", 1_796_902_934.454263)
    out.append(("deny: journal asks journalctl from the microsecond it is given (C8 ship-cleared)",
                "--since=@1796902934.454263" in argv, f"{argv}"))
    return out


def main() -> int:
    # The seam's tree checks judge modes: the gate's umask, on any host.
    os.umask(0o022)
    if sys.argv[1:] == ["--regenerate"]:
        with tempfile.TemporaryDirectory(prefix="rehearse-") as d:
            print("REAL = " + json.dumps(regenerate(pathlib.Path(d) / "real"), indent=1, sort_keys=True))
        return 0
    groups = [assertion_cases, leg_cases, later_leg_cases, later_piece_cases, pin_cases, client_python_cases,
              dev_step_cases, console_verdict_cases, inventory_cases, manifest_cases, log_cases, order_cases, testlog_cases,
              feed_cases, trust_cases, verdict_cases, evidence_cases, own_cases, guard_cases, swtpm_cases,
              seam_root_cases, teardown_cases, generation_cases, account_file_cases, monitor_user_cases,
              prerequisite_cases, custodian_cases, notifier_cases, ship_sandbox_cases, real_cases,
              c15_cases, c15_piece_cases, c15_recorded_cases]
    bad, count, broken = 0, 0, False
    with tempfile.TemporaryDirectory(prefix="rehearse-") as d:
        base = pathlib.Path(d)
        for fn in groups:
            # A group that raises (or a helper of it that exits) is its own
            # FAIL line: the groups before and after it still report, and
            # the count line is withheld, so the manifest sees the cases
            # that never ran.
            try:
                results = fn(base) if fn.__code__.co_argcount else fn()
            except (Exception, SystemExit) as e:  # noqa: BLE001
                print(f"FAIL {fn.__name__}: {type(e).__name__}: {str(e).strip()[:2000]}")
                broken = True
                continue
            for name, ok, text in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f"\n  {text.strip()[:2000]}"))
            count += len(results)
    if not broken:
        print(f"REHEARSE-CASES {count}")
    return 1 if bad or broken else 0


if __name__ == "__main__":
    sys.exit(main())
