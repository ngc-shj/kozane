"""tools/rehearse-deploy (M10 deploy plan C8, D10, N3, T24, T26; M11 plan
C8, D10, D11, F93, F99-F102, T51, T122).

The rehearsal itself runs on gx10 as root, with QEMU, after the owner
stops production; what runs here is everything that judges it:

- each assertion on recorded transcripts, passing and failing (T24). The
  transcripts are SYNTHETIC, shaped like the real ones: the console's
  "\\r\\r\\n" ends, the ` seq=<n>` trailer audit prints on every line, ready
  lines included (crates/pds/audit), other PDs' ready lines landing
  mid-line (tests/integration/run.py), the S1 probe's lines, nv's output,
  and the M11 legs' transcripts in the forms the phases write them:
  release.py verify's (N's and X's), host-setup upgrade's and write-slot's
  lines, the console log's counter and sidecars, retire-package's
  refusals, pin-firmware's refusal, migrate's runs, the monitor's status
  export, `git worktree list --porcelain`; and legs 2-5 and 7's: N's
  console below the floor and the monitor's finding, the gap and its
  reanchor, tools/rebuild's attestation fields and the monitor's receipt,
  retire-package's removal, the loopback's probe lines, monitorhost
  install's WSL line, the shipper's journal, the monitor's CAUSE lines,
  and the payloads kozane-notify posts (monitorhost's `normalise`);
- the later legs' own pieces: the build container's inputs (image.toml's
  named files, never the node directory's secrets), N's boot moving the
  prefix's swtpm state and console log under its own root and back, the
  tick's monitor stand-in and the notification stub, run for real;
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
NAME = "000b" + "ab" * 32

# SYNTHETIC console text: QEMU's line ends, audit's trailer on every line
# it prints (ready lines too), and another PD's ready line landing inside
# the policy line.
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

# SYNTHETIC M11 leg transcripts, in the forms the phases write them.
N_VERIFY_OK = ("n_verify_exit=0\nn_verify=release.py: verified release_seq=2\nn_envelopes_exit=0\nn_envelopes=\n"
               "x_verify_exit=1\nx_verify=release.py: release_seq: crates/release-seq says 3, the signed manifest says 2\n")
PREFIX_ = "/opt/kozane-rehearsal"
UPGRADE_OK = (f"host-setup: commit {COMMIT}\n"
              f"host-setup: --prefix {PREFIX_}: the gate passed (the seams launcher already at the prefix)\n"
              "host-setup: release-pub ed25519.pub sha256 " + "d" * 64 + "\n"
              f"kozane-vm: pinned firmware {FIRMWARE} from release_seq 3\n"
              f"host-setup: installed the seams launcher at {PREFIX_}{H.LAUNCHER}\n"
              "host-setup: started kozane-rehearsal-vm.service on the prefix's launcher\n")
GENERATIONS_OK = f"counter=1\nsidecars=0,1\nside0_nonce={'0' * 32}\n"
RETIRE_AT_2 = ("nodehost: the status export shows gateway gw1 last accepted under release_seq 2, not this tree's 3; "
               "the package set aside is kept\n")
RETIRE_UNMATCHED = (f"nodehost: the status export holds no release of commit {COMMIT} with a counted rebuild match; "
                    "the package set aside is kept\n")
PIN_REFUSAL_OK = ("pin_exit=1\npin_text=kozane-vm: pin-firmware: refused: release_seq 2 is below the pinned 3\n"
                  f"pin_sha256_before={'e' * 64}\npin_sha256_after={'e' * 64}\n")
WRITE_SLOT_OK = (f"host-setup: --prefix {PREFIX_}: the gate passed (the seams launcher already at the prefix)\n"
                 "host-setup: gateway gw1 last accepted version 0 in slot A (body " + "a" * 64 + "); v1.slot is version "
                 "1, prev " + "a" * 64 + "\n"
                 f"host-setup: wrote version 1 into {PREFIX_}/var/lib/kozane/node/slot-b.bin\n"
                 "host-setup: started kozane-rehearsal-vm.service on the prefix's launcher\n")
MIGRATE_OK = ("m10_state=yes\nm10_run_exit=0\nrun_before_exit=2\nrun_before=sigsum-monitor: the monitor state "
              "/w/m10-copy/state.json is M10-shaped; run `sigsum-monitor migrate` first\nmigrate_exit=0\n"
              "migrated_changed=yes\nsecond_migrate_exit=0\nsecond_changed=no\nrun_after_exit=1\nrun_after=\nfloor=2\n")


def status_export(release_seq=2, version=0, slot="A", gateway="gw1") -> str:
    """SYNTHETIC: sigsum-monitor's status.json (status_of's shape)."""
    last = {"boot": 1, "seq": 40, "version": version, "slot": slot, "release_seq": release_seq, "receipt": 1,
            "group": "g"}
    return json.dumps({"time": 1_700_000_000, "gateways": {gateway: {"floor": release_seq, "last_accepted": last}},
                       "releases": {}})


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

    allow("upgrade: the gate, the seams launcher, the rehearsal unit, in order (D11, F102)", RD.assert_upgrade,
          UPGRADE_OK, 0, PREFIX_)
    deny("upgrade: exit 1", "exited 1", RD.assert_upgrade, UPGRADE_OK, 1, PREFIX_)
    deny("upgrade: no gate line", "the gate passed", RD.assert_upgrade,
         UPGRADE_OK.replace("the gate passed", "the gate"), 0, PREFIX_)
    deny("upgrade: the launcher installed before the gate", "out of order", RD.assert_upgrade,
         "\n".join([UPGRADE_OK.splitlines()[4], *UPGRADE_OK.splitlines()[:4], *UPGRADE_OK.splitlines()[5:]]) + "\n", 0,
         PREFIX_)
    deny("upgrade: production's unit started", "started kozane-vm.service", RD.assert_upgrade,
         UPGRADE_OK + "+ systemctl restart kozane-vm.service\n", 0, PREFIX_)

    allow("generations: gen 0 (nonce 0) and gen 1 after the seeded start (D3)", RD.assert_generations, GENERATIONS_OK)
    deny("generations: the counter still the seed", "not past the seed", RD.assert_generations,
         GENERATIONS_OK.replace("counter=1", "counter=0"))
    deny("generations: no gen 1", "not gen 0 and gen 1", RD.assert_generations,
         GENERATIONS_OK.replace("sidecars=0,1", "sidecars=0"))
    deny("generations: gen 0 under another nonce", "not release 2's zero nonce", RD.assert_generations,
         GENERATIONS_OK.replace("0" * 32, "1" * 32))

    needle = "last accepted under release_seq 2, not this tree's 3"
    allow("retire-package: refused at release_seq 2, the package kept", RD.assert_refused, RETIRE_AT_2, 1, needle,
          True)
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

    allow("write-slot: version 1 into slot B under the prefix, the unit restarted (D13)", RD.assert_write_slot,
          WRITE_SLOT_OK, 0, PREFIX_, 1, "slot-b.bin")
    deny("write-slot: exit 1", "exited 1", RD.assert_write_slot, WRITE_SLOT_OK, 1, PREFIX_, 1, "slot-b.bin")
    deny("write-slot: into the slot last accepted", "into /opt/kozane-rehearsal/var/lib/kozane/node/slot-b.bin",
         RD.assert_write_slot, WRITE_SLOT_OK.replace("slot-b.bin", "slot-a.bin"), 0, PREFIX_, 1, "slot-b.bin")

    allow("migrate: refused before, changed once, a no-op twice, floor 2 (D9)", RD.assert_migrate, MIGRATE_OK)
    for name, old, new, needle in (
            ("no M10-shaped state", "m10_state=yes", "m10_state=no", "not M10-shaped"),
            ("run before migrate passed", "run_before_exit=2", "run_before_exit=0", "run before migrate exited '0'"),
            ("migrate failed", "migrate_exit=0\nmigrated", "migrate_exit=2\nmigrated", "migrate exited '2'"),
            ("the second migrate changed the state", "second_changed=no", "second_changed=yes", "changed='yes'"),
            ("run after migrate exited 2", "run_after_exit=1", "run_after_exit=2", "run after migrate exited '2'"),
            ("floor 3", "floor=2", "floor=3", "not the seeded 2")):
        deny(f"migrate: {name}", needle, RD.assert_migrate, MIGRATE_OK.replace(old, new))

    wt = "/opt/kozane-rehearsal/work"
    listing = f"worktree /srv/kozane\nHEAD {COMMIT}\nbranch refs/heads/main\n\n"
    allow("worktree-pruned: only X's tree listed (F101)", RD.assert_worktree_pruned, listing, wt)
    deny("worktree-pruned: N's worktree still listed", f"{wt}/n", RD.assert_worktree_pruned,
         listing + f"worktree {wt}/n\nHEAD {RD.N_COMMIT}\ndetached\nprunable gitdir file points to non-existent location\n",
         wt)
    return out


# SYNTHETIC transcripts of legs 2-5 and 7, in the forms the phases write them.
ID = "0123456789abcdef"
BELOW_OK = ("n_console=policy: unavailable reason=BelowFloor current=1 lost=0\nn_accepted=\nrun_exit=1\n"
            f"finding=FINDING {ID} below-floor: gateway gw1 boot=4 seq=9: policy unavailable below its floor "
            "(BelowFloor)\n")
REANCHOR_OK = ("n_console=yes\ngap=CAUSE gap - gateway gw1: 3:61 does not resume at the chain anchor\nto=3:61\n"
               "reanchor_exit=0\nreanchor=sigsum-monitor: gateway gw1 re-anchored at 3:61\nrun_after_exit=1\n"
               f"gap_after=\ndiscontinuity=FINDING {ID} discontinuity: gateway gw1 re-anchored at 3:61 (boot=6 reset=3 "
               "restart=0): rehearsal: N booted outside the capture\n")
REBUILD_OK = (f"rebuild_exit=0\nrebuild=kozane-rebuild-v1 ...\nresult=match\nct=pass\ncommit={COMMIT}\nsubmit_exit=0\n"
              "submit=sigsum-submit: proof for message ab in /w/rebuild/proof\nenrol_exit=0\n"
              "enrol=sigsum-monitor: enrolled rebuilder rehearsal: signing key SHA256:a, submitter key SHA256:b\n"
              "receive_exit=0\nreceive=sigsum-monitor: attestation ab from rebuilder rehearsal for release cd: counted\n"
              "status_match=yes\n")
RETIRED_OK = "nodehost: retired pkg.old, pkg-public.old: gateway gw1 accepted release_seq 3, release cd matched\n"
PROBES_OK = "".join(f"probe {name} result={want}\n" for name, want in RD.LOOPBACK_PROBES.items())
INSTALL_OK = (f"monitorhost: the WSL check (S41) is not run under a prefix: {PREFIX_}\n"
              f"monitorhost: the inbox under {PREFIX_} has no filesystem of its own: no quota under a prefix\n"
              f"monitorhost: install done under {PREFIX_}\n")
ROTATIONS_OK = "removed=4,5\nship_result=success\ntick_result=success\ninbox_left=0\nshipper_gen=6\nmonitor_gen=6\n"
TAIL = "CAUSE unverified-tail gw1:7:3:1 gateway gw1: the anchor's boot ended with lines no signed checkpoint covers"
CUT_OK = f"boot_before=6\nboot_after=7\ncauses={TAIL}\n"
CLEARED_OK = (f"key=gw1:7:3:1\nbefore={TAIL}\nclear_exit=0\nclear=sigsum-monitor: cleared gw1:7:3:1\n"
              "after=CAUSE lagging - gateway gw1: 3 lines in 600 s\n")
DROP_OK = "drop_exit=0\ndrop=sigsum-monitor: gateway gw1's spool is read from 7:4096 (was 7:4096)\nafter=\n"
KNOWN_OK = ("ship_result=exit-code\nship=capture-ship: the inbox did not acknowledge (exit 255): Host key verification "
            "failed.\nstate_kept=yes\ninbox_new=0\nrestored_result=success\n")
TICK_OK = {
    "heartbeat": "result=success\ndeliveries=1\ntoken=yes\nstub_status=204\n"
                 "payload=kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n",
    "finding": "result=success\ndeliveries=1\ntoken=yes\nstub_status=204\n"
               f"payload=kozane-monitor v1 kind=alert exit=1 items=1 dropped=0 | finding {ID} new -\n",
    "waiting": "result=success\ndeliveries=1\ntoken=yes\nstub_status=204\n"
               "payload=kozane-monitor v1 kind=alert exit=2 items=1 dropped=0 | cause waiting new gw1\n"}
NOTIFIER_OK = ("result=exit-code\nstate_kept=yes\nafter_result=success\nafter_deliveries=1\ndeliveries=1\ntoken=yes\n"
               "stub_status=503\npayload=kozane-monitor v1 kind=heartbeat exit=0 items=0 dropped=0\n")
ONFAILURE_OK = ("result=success\ntick_result=signal\ndeliveries=1\ntoken=yes\nstub_status=204\n"
                "payload=kozane-monitor v1 kind=alert exit=other items=1 dropped=0 | cause tick-failed new -\n")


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
        ("re-anchored somewhere else", "reanchor=sigsum-monitor: gateway gw1 re-anchored at 3:61",
         "reanchor=sigsum-monitor: gateway gw1 re-anchored at 2:0", "reanchor exited '0'"),
        ("the gap still there", "gap_after=\n", "gap_after=CAUSE gap - gateway gw1: 3:61\n", "the run after reanchor"),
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
          RETIRED_OK, 0, True)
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
    denies("ship-rotations", RD.assert_rotations, ROTATIONS_OK, (
        ("one generation removed", "removed=4,5", "removed=4", "not two or more in order"),
        ("a generation skipped", "removed=4,5", "removed=3,5", "not two or more in order"),
        ("the shipper's unit failed", "ship_result=success", "ship_result=exit-code", "the shipper's unit ended"),
        ("the tick's unit failed", "tick_result=success", "tick_result=exit-code", "the tick's 'exit-code'"),
        ("an entry left in the inbox", "inbox_left=0", "inbox_left=2", "still holds '2' entries"),
        ("the monitor behind the shipper", "monitor_gen=6", "monitor_gen=5", "the monitor's stream at '5'"),
        ("the shipper still at a removed generation", "shipper_gen=6\nmonitor_gen=6", "shipper_gen=5\nmonitor_gen=5",
         "not past the removed 5")))

    allow("ship-reboot-cut: the next boot verified, an unverified tail standing (D5)", RD.assert_reboot_cut, CUT_OK)
    denies("ship-reboot-cut", RD.assert_reboot_cut, CUT_OK, (
        ("the same boot", "boot_after=7", "boot_after=6", "not to a later boot"),
        ("no acceptance at all", "boot_after=7", "boot_after=-1", "not to a later boot"),
        ("a gap", "causes=CAUSE unverified-tail gw1:7:3:1", "causes=CAUSE gap -", "raised gap"),
        ("a failed cut", "causes=CAUSE unverified-tail gw1:7:3:1", "causes=CAUSE failed -", "raised failed")))

    allow("ship-cleared: the standing cause cleared by its key and gone from the next run (D2)", RD.assert_cleared,
          CLEARED_OK)
    denies("ship-cleared", RD.assert_cleared, CLEARED_OK, (
        ("no standing cause arose", f"before={TAIL}", "before=", "no standing unverified-tail cause arose"),
        ("clear refused", "clear_exit=0", "clear_exit=2", "clear exited '2'"),
        ("another key cleared", "clear=sigsum-monitor: cleared gw1:7:3:1", "clear=sigsum-monitor: cleared gw1:6:3:0",
         "clear exited '0'"),
        ("the cause still reported", "after=CAUSE lagging - gateway gw1: 3 lines in 600 s", f"after={TAIL}",
         "still reported")))

    allow("ship-drop-spool: the read position set at a line start, the next run without a gap (D5)",
          RD.assert_drop_spool, DROP_OK, "gw1")
    denies("ship-drop-spool", RD.assert_drop_spool, DROP_OK, (
        ("drop-spool refused", "drop_exit=0", "drop_exit=2", "drop-spool exited '2'"),
        ("another gateway's spool", "gateway gw1's spool", "gateway gw2's spool", "drop-spool exited '0'"),
        ("the read position moved back", "from 7:4096 (was 7:4096)", "from 6:0 (was 7:4096)", "moved the read position back"),
        ("a gap after it", "after=\n", "after=CAUSE gap - gateway gw1\n", "raised gap")), "gw1")

    allow("ship-known-hosts: another host key refused, the offset kept, then shipping again (D4)",
          RD.assert_known_hosts, KNOWN_OK)
    denies("ship-known-hosts", RD.assert_known_hosts, KNOWN_OK, (
        ("the shipper succeeded", "ship_result=exit-code", "ship_result=success", "that is not pinned"),
        ("failed for another reason", "Host key verification failed", "Connection refused", "another reason than the host key"),
        ("the offset moved", "state_kept=yes", "state_kept=no", "moved the offset"),
        ("a segment reached the inbox", "inbox_new=0", "inbox_new=1", "reached the inbox"),
        ("not shipping with the pin restored", "restored_result=success", "restored_result=exit-code",
         "with the pin restored")))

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
        ("the finding marked standing", f"finding {ID} new -", f"finding {ID} standing -", "holds no `finding")), "finding")
    denies("tick-waiting", RD.assert_tick, TICK_OK["waiting"], (
        ("exit 1", "kind=alert exit=2", "kind=alert exit=1", "not one `kozane-monitor v1 kind=alert exit=2"),
        ("another cause", "cause waiting new gw1", "cause lagging new gw1", "holds no `cause waiting")), "waiting")

    allow("tick-notifier: the service's 5xx fails the tick, which keeps its state; the next delivers (T50)",
          RD.assert_notifier, NOTIFIER_OK)
    denies("tick-notifier", RD.assert_notifier, NOTIFIER_OK, (
        ("the stub answered 2xx", "stub_status=503", "stub_status=204", "not 503 to one with the token"),
        ("the request never arrived", "deliveries=1", "deliveries=0", "not 503 to one with the token"),
        ("the tick exited 0 on a refused notification", "result=exit-code", "result=success",
         "though the service refused"),
        ("the tick recorded the refused notification", "state_kept=yes", "state_kept=no", "recorded a notification"),
        ("the next tick failed too", "after_result=success", "after_result=exit-code", "the next tick ended")))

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
    node = base / "inputs-node"
    node.mkdir()
    (node / "image.toml").write_text(f'[gateway]\nrp_pub_path = "gateway.rp.pk"\nlisten_port = 51820\n[policy]\n'
                                     f'mldsa65_pub = "{node}/policy-mldsa65.pub"\n[transparency]\n'
                                     f'policy = "/work/crates/sigsum-wire/policy/test.policy"\n'
                                     f'submitter = "{node}/sigsum-submitter.pub"\n')
    for name in ("gateway.rp.pk", "policy-mldsa65.pub", "sigsum-submitter.pub", "secrets.blob", "gw1.toml"):
        (node / name).write_text(f"SYNTHETIC {name}\n")
    RD.rebuild_inputs(node, base / "inputs")
    text = (base / "inputs/image.toml").read_text()
    out.append(("allow: rebuild inputs: image.toml names the node's files beside it, the tree's policy by its path",
                'mldsa65_pub = "policy-mldsa65.pub"' in text and 'submitter = "sigsum-submitter.pub"' in text
                and 'policy = "/work/crates/sigsum-wire/policy/test.policy"' in text and str(node) not in text, text))
    got = sorted(p.name for p in (base / "inputs").iterdir())
    out.append(("deny: rebuild inputs: nothing of the node directory but the files image.toml names",
                got == ["gateway.rp.pk", "image.toml", "policy-mldsa65.pub", "sigsum-submitter.pub"], str(got)))

    # N's boot: the prefix's directories under N's root for the boot only.
    root = base / "nboot"
    prefix, nroot = "/opt/kozane-rehearsal", "/opt/kozane-rehearsal/n-root"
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

    def boot(*shared) -> tuple:
        try:
            return RD.n_boot(Run(), nroot, shared)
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

    logs = root / (prefix + H.LOG_DIR).lstrip("/")
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "console.gen").write_text("gen=12\n")
    (logs / "console.side.12").write_text(f"gen=12\nnonce={'ab' * 16}\n")
    got = RD.boot_start(Run())
    out.append(("allow: a boot starts past its generation's header line",
                got == "12:{}".format(len(f"kozane-vm: generation gen=12 nonce={'ab' * 16}\n")), got))
    (logs / "console.side.12").unlink()
    why = refusal(RD.boot_start, Run())
    out.append(("deny: a boot's start without the generation's sidecar", "no current generation with a sidecar" in why, why))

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

    # The notification stub, over HTTP.
    import http.client
    import socket
    import time
    s = d / "stub"
    s.mkdir()
    (s / "token").write_text("SYNTHETIC-token\n")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    stub = subprocess.Popen([sys.executable, "-I", "-c", RD.STUB, str(port), str(s)])
    try:
        def post(token: str) -> int:
            for _ in range(100):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c.request("POST", "/", body=b"kozane-monitor v1 kind=heartbeat\n",
                              headers={"Authorization": f"Bearer {token}"})
                    return c.getresponse().status
                except ConnectionRefusedError:
                    time.sleep(0.05)
            return -1
        codes = [post("SYNTHETIC-token"), post("another")]
        (s / "fail").touch()
        codes.append(post("SYNTHETIC-token"))
    finally:
        stub.kill()
        stub.wait()
    record = [json.loads(line) for line in (s / "record").read_text().splitlines()]
    out.append(("allow: the stub records each notification, whether it bore the token, and answers 503 on demand",
                codes == [204, 204, 503] and [(r["token"], r["status"]) for r in record]
                == [(True, 204), (False, 204), (True, 503)] and record[0]["payload"].startswith("kozane-monitor v1"),
                f"{codes} {record}"))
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
    got = [f"{phase}: {why}" for phase in LATER["gateway"] if (why := load(log, phase))]
    out.append(("allow: an untouched gateway log passes every later gateway phase's guards", shape and got == [],
                repr(got)))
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
    gw = "".join(f"ok {c}\n" for c in RD.REQUIRED_CHECKS)
    out.append(("allow: verdict with every gateway and leg check ok", RD.verdict(gw) == [], str(RD.verdict(gw))))
    out.append(("allow: the verdict needs M10's gateway checks, every leg's and the worktree prune, no client check "
                "(F100)", set(RD.GATEWAY_CHECKS) <= set(RD.REQUIRED_CHECKS) and set(RD.TEARDOWN_CHECKS) <= set(RD.REQUIRED_CHECKS)
                and sorted(RD.LEG_CHECKS) == list(range(1, 8)) and set(RD.PHASES) | {"check-evidence"} == set(RD.COMMANDS)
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
            ("a malformed line", gw + "maybe curl\n", "results line")):
        got = RD.verdict(g)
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


# ---------------------------------------------------------------- the test log, the feed, the test signer


def testlog_cases(base: pathlib.Path) -> list:
    """The stand-in's proofs and the files the monitor reads are one log:
    each proof is its message's at the log's size when it was logged, under
    that size's root, and the dev step's get-tree-head is the whole log's."""
    t = RD.load("sigsum-testlog")
    work = base / "testlog-work"
    (work / "testlog").mkdir(parents=True)
    entries = work / "testlog/entries.json"
    entries.write_text("[]")
    messages = [hashlib.sha256(bytes([i])).hexdigest() for i in range(3)]
    proofs = []
    for i, m in enumerate(messages):
        RD.standin(entries, work / f"proof-{i}", m + "\n")
        proofs.append((work / f"proof-{i}").read_text())
    out = [("allow: the stand-in logs each message once, in order", json.loads(entries.read_text()) == messages,
            entries.read_text())]
    leaves = [t.leaf_hash(bytes.fromhex(m)) for m in messages]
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
    got = refusal(RD.standin, entries, work / "proof-short", "ab" * 31)
    out.append(("deny: a stand-in message that is no SHA-256", "is 31 bytes, not 32" in got
                and json.loads(entries.read_text()) == messages, got))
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
    (work / "monitor").mkdir(parents=True)
    host = type("Host", (), {"p": staticmethod(seam.p)})()
    run = type("Run", (), {"state": {"work": str(work), "prefix": PREFIX}, "host": host, "seam": seam})()
    received, codes = [], [0]

    def stub(run_, *args, **kw):
        received.append(pathlib.Path(args[2]).read_bytes() if args[0] == "receive" else b"")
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
            ("deny: feed stops when the monitor stores no segment", "the monitor stored no segment" in refused, refused)]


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
                and signers.startswith(f'{H.EVIDENCE_PRINCIPAL} namespaces="{H.EVIDENCE_NAMESPACE}" ssh-ed25519 '.encode()),
                got + signers.decode(errors="replace")))
    (work / "monitor/state").mkdir(parents=True)
    (work / "monitor/state/status.json").write_text(status_export(3, 0, "A"))

    def verified(path) -> str:
        try:
            return str(H.verified_status(path, signers, "gw1", None, "test")["last_accepted"]["release_seq"])
        except H.GateError as e:
            return str(e)
    export = RD.export(run, "x") if got == "" else work / "absent"
    out.append(("allow: an export the test signer signed verifies under kozane-evidence", verified(export) == "3",
                verified(export)))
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
                rc == 0 and res == "ok worktree-pruned\nok accounts-removed\nok host-clean\nok inventory\nok git-clean\n"
                and RD.MH.REHEARSAL_INBOX not in (w.root / "etc/passwd").read_text()
                and not (w.root / "run/systemd/system" / RD.MH.REHEARSAL_TICK_UNIT).exists()
                and f"systemctl stop {RD.MH.REHEARSAL_TICK_UNIT}" in w.calls()
                and not (w.root / "opt/kozane-rehearsal").exists() and not (w.tree / "build/rehearsal").exists()
                and "opt/kozane-rehearsal" not in in_tree(w, "worktree", "list", "--porcelain")
                and f"systemctl stop {RD.VM_UNIT}" in w.calls() and f"systemctl stop {RD.SWTPM_UNIT}" in w.calls(),
                text + res))

    with open(log / "results.txt", "a") as f:
        f.write("".join(f"ok {c}\n" for c in RD.REQUIRED_CHECKS if c not in ("worktree-pruned", "accounts-removed",
                                                                         "host-clean", "inventory", "git-clean")))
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
    return out


def main() -> int:
    # The seam's tree checks judge modes: the gate's umask, on any host.
    os.umask(0o022)
    results = []
    with tempfile.TemporaryDirectory(prefix="rehearse-") as d:
        base = pathlib.Path(d)
        results += assertion_cases()
        results += leg_cases()
        results += later_leg_cases()
        results += later_piece_cases(base)
        results += pin_cases(base)
        results += client_python_cases()
        results += dev_step_cases()
        results += console_verdict_cases()
        results += inventory_cases(base)
        results += manifest_cases(base)
        results += log_cases(base)
        results += testlog_cases(base)
        results += feed_cases(base)
        results += trust_cases(base)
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
