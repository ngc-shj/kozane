# Coding Deviation Log: kozane-m10-deploy

## Carried-forward plan findings (Phase 2 dispositions)

Each entry below is settled in the slice named. None is dropped.

| Finding | Slice | Disposition |
|---|---|---|
| T15 | C | seam declared (root path and trusted uid); smoke run asserts absolute paths; `root=/` line |
| T16 | C | synthetic fixtures labelled; real outputs added after C9 step 0 |
| T17, N13 (security) | C/F | host.md requirement IDs; drift guard both ways and on values |
| T18, A1 | B | HANDOFF-CASES per form, alignment, case, 15/16-byte boundary, unreadable secret |
| T19 | A | per-consumer pin cases plus one real pinned build |
| T20 | B | keyhost-docker under a docker argv stub |
| T21 | B/D | throwaway `git init` repositories, `make` shimmed |
| T22 | A | persistent sibling targets instead of the test's temp dir: build/policy/target-pinned (and -shipped), build/policy/target-make, build/keyhost/policy-pinned; the shared build/policy/target's sha256 is compared before and after the suite (tests/tools/test_policy.py `main`) |
| T23 | A | malformed-pin `cargo check` in `transparency`, persistent target, cost recorded (Slice A below) |
| T24, T26 | E/C10 | tie gate and parseable evidence; assertion functions red-proved on transcripts |
| T25 | C | host-setup guard cases |
| T27 | all | gate names as corrected |
| T28 | E | `wsl --shutdown` as a named owner act |
| F17 rest | B | `genesis` over an existing `--work` refuses without `--restart` |
| N14f (functionality) | C | swtpm transient unit with InvocationID |
| N12 (security) | C10 | privacy list derived by a gate; MAC rationale re-asked |
| T14 | C | shared fixture tree or recorded reason |

## D-P4 — the distribution's QEMU is too old

**Probe P4, gx10, 2026-11-13:** the apt candidates are
`qemu-system-arm 1:8.2.2+ds-0ubuntu1.18` and
`swtpm 0.7.3-0ubuntu5.24.04.1`. host.md requires QEMU 9.0 or later with
`virt-9.0`.

**Change:** C2 `install-system` no longer takes QEMU from the distribution.

- It builds QEMU 9.0.0 on the host from the pinned source the dev image
  already uses: the same URL, sha256 and configure flags, read from
  `docker/Dockerfile`. The install goes to root-owned `/opt/kozane-qemu`,
  and vm.conf points at it.
- swtpm stays from apt.
- The integration tests (M9) ran this same QEMU build in the container,
  so production runs the QEMU that was tested.

## D-P5 — gx10 keeps its wired address (D1's fallback)

**Probe P5, gx10, 2026-11-13:** the wired address 192.168.20.10 carries
established ssh in both directions with z1mn (.11), .12 and ul9c's host
(.13). The `/etc/hosts` files of gx10, z1mn and mrx33 name it
`gx10-island`.

**Change:** D1 takes its stated fallback.

- `install-system` moves `enP7s7`'s address onto `br-kozane-out` and
  records it.
- `host-check install` allows exactly the recorded address on the outside
  bridge, and none on the inside bridge.
- The owner's original two-address form is the result.

**Residual RM10-P7:** the host's management address shares the L2 of the
gateway's outside. host.md's "nothing of the host's management network"
is not met on this host. It is accepted for the same reason as RM10-P5: a
home LAN whose outside reaches no internet.
## Slice A (C6 pin)

**T23 cost, measured 2026-11-14** in the dev container (20 cores),
`KOZANE_POLICY_GENESIS_PIN=<63 zeros> cargo check --locked --manifest-path
tools/policy/Cargo.toml --target-dir build/policy-badpin/target`: cold
(the target removed first) 5.5 s, warm (rerun) 0.5 s; exit 101 with the
const check's message both times; the target is 105 MB.

## Slice B (C4 handoff, C5 keyhost)

| ID | Deviation | Why |
|---|---|---|
| B-1 | handoff takes `--public FILES`: a 16-byte window of a secret span that also occurs in a public file (raw, or hex/base64-decoded) is dropped before the scan | An ML-DSA private key begins with the public key's rho, and an OpenSSH private key embeds its public key: without it keyhost's own keys-pub/ and ack.allowed-signers are refused. keyhost passes public/ and every `.pub` |
| B-2 | A secret span shorter than 16 bytes (or a remainder between public windows) is not scanned | It holds no 16-byte window; every real key and seed is ≥ 32 bytes. Pinned by HANDOFF-CASES (15 passes, 16 refused) |
| B-3 | A whole-file secret is also scanned decoded when it is hex text, base64 text or PEM armour | A key file leaked as binary or re-armoured is still found |
| B-4 | `record-keys` has no `--fleet-id`; it reads public/fleet-id (C5 text) | One source for the fleet ID |
| B-5 | `genesis`/`sign` second call (`--diff-sha256`) refuses `--fleet`/`--peers`/`--draft`/`--restart` | The second call approves the persisted draft only |
| B-6 | Approver head files live in `--work/heads/`, not KEYDIR | They are not secret, and their `body_sha256=` lines equal the ledger approvals that log-bundle hands on |
| B-7 | Operator keys: KEYDIR/operators/{record,delete}-{1,2}.pem; their public halves in public/ | public/ is excluded from the secret set; a `.pub.pem` elsewhere would count as secret |
| B-8 | The package's `commit` file is `<40 hex>` + LF; a `-dirty` value is refused | Slice D's nodehost package must write exactly this |
| B-9 | keyhost's own pin check applies to the shipped build only; `--genesis-pin` and sigsum-submit's `genesis_pin` key come from slice A | Until A merges, a KEYDIR after add-operators is refused by sigsum-submit (unknown key), and the shipped-build pin case (RT5) and the in-container pin comparison of keyhost-docker are not exercised locally |

## Slice D (C4 nodehost, C7 client-setup)

| ID | Deviation | Why |
|---|---|---|
| D-1 | `nodehost config` also takes `--roster F` (required) and `--node NAME` (default gw1) | The D6 pin check needs the handed-on roster.sha256; `policy fleet` names a node by its file's stem |
| D-2 | `config` reads NODEDIR/gateway-template.toml; it takes no `--template` | One fixed name, the one the handed-on table lists and `host-setup install-system --gateway-toml` reads; NODEHOST-CASES runs host-setup's parser on a real template |
| D-3 | NODEDIR layout: node/ (mksecrets' output, `<node>.toml`, image.toml), fleet/ (handed on: fleet.toml), pkg/ (the full package, envelopes included; stays), pkg-public/ (handed on: the package's public part and `commit`) | The signature names no output directory for config and package |
| D-4 | `client-conf` writes `gw_rp_pub_path = /etc/kozane/gw-rp.pub`; `client-setup configure` installs gateway.rp.pk there and refuses a client.conf naming another path | One path, held by both tools; a NODEHOST-CASES case parses the written client.conf with client-setup's own parser |
| D-5 | `client-setup export DIR` composes entry.txt from wg.pub and rp.pub (`# rp_digest`, `[[peers]]`, `wg_pub`, `rp_pub_path`), not from keygen's saved stdout | No owner act to save the output; the lines are the ones `kzc keygen` prints and `keyhost peers` reads, the digest blake2s over rp.pub as keygen computes it |
| D-6 | `client-setup install` also writes /etc/modules-load.d/kozane-wireguard.conf | client.md: the unit's ProtectKernelModules may stop an on-demand load; scenario 4's restart needs it loaded at boot |
| D-7 | An installed binary, unit or config that differs is refused, not replaced | Never-overwrite applied to every file client-setup writes; an upgrade removes the old file first |
| D-8 | nodehost's handoff secret set is the four blobs' spans only | mksecrets writes no whole-file secret into the node directory; every private key and seed is inside a blob |
| D-9 | nodehost-docker refuses a path argument outside NODEDIR and the cwd, and a cwd or NODEDIR under /etc/kozane or /var/lib/kozane | Only the checkout, NODEDIR and the cwd are mounted (T6); the owner copies the handed-on inputs and provision's outputs into the cwd |
| D-10 | client-setup did not refuse a tree a non-root user can write | Resolved at merge (37d9df5): it now calls hostspec.check_tree on every subcommand, as host-setup does; CLIENT-SETUP-CASES pin the allow case and three denials, self-test `client-setup-writable-tree` |

Tests: NODEHOST-CASES (gate `transparency`, which now builds `mksecrets-tool`) runs real mksecrets, tools/policy (fleet, node-digest, verify --fleet --package-node), handoff and git in a throwaway `git init` tree (T21); `make` (ct-harness, ct, image, package), ct_record's check, the policy build's `--genesis-pin` and `docker` are shimmed. CLIENT-SETUP-CASES (gate `pins`, T27) runs under `--root/--trusted-uid` with a fake host on PATH (groupadd, useradd, systemctl, modprobe, setcap); kzc and kzc-psk are stand-ins. Each check-selftest case of the slice was red-proved against its suite on a scratch copy.

## Slice E (C8 rehearse-deploy)

| ID | Deviation | Why |
|---|---|---|
| E-1 | Phases are subcommands on two hosts (gx10: prepare, gateway, reprovision, seams0, teardown, finish; ul9c: client-keys, client, resume, client-teardown); teardown is its own phase, not a `finally` | The run crosses hosts and owner acts (`wsl --shutdown`, T28); a gx10 phase that fails stops its own units (swtpm in `finally`, the VM on a failed boot), and `teardown` removes whatever the manifest lists at any stage |
| E-2 | Every gx10 phase refuses while kozane-vm.service or host-setup's provisioning swtpm is active; it never stops them | Production is not touched; the owner stops it (D10's "stops the production unit" made an owner act) |
| E-3 | In place of the first step's refusal on existing production paths: `prepare` records an inventory (type, mode, owner, mtime, sha256; links by target; absent paths as absent) of everything under hostspec.PRODUCTION, and `teardown` requires it unchanged; the last step's "prefix gone" is `host-check clean` | N3: the C9 defect loop can re-run the rehearsal over an installed production |
| E-4 | Provisioning is rehearsal-only: host-setup provision's steps (transient swtpm unit with RuntimeMaxSec, sockets in a 0700 kozane-swtpm directory, the same setpriv/key-fd script, state back to tpm2-00.permall) under `kozane-rehearsal-swtpm.service` and PREFIX/run/kozane-swtpm, running tools/provision with the pinned seams policy build | host-setup provision takes only the shipped policy build (R4 forbids `--policy-bin` there), whose ledger check refuses the test log's proofs |
| E-5 | The seams package is tools/nodehost's own `package()`, imported, with TRUST_POLICY set to the test policy and POLICY_BIN to the seams build pinned to the throwaway roster | R4 forbids the test log in tools/nodehost; the module swap leaves the file unchanged and runs the production code path |
| E-6 | The seams release is `release.py make --release-bin <release-seams>`, then the real `keyhost log-release` with keyhost's test seams | `keyhost release` runs `make release`, whose shipped `check-image` refuses the test log's trust blob |
| E-7 | The install under the prefix is rehearsal-only: the release and each envelope verified with the seams verifier, release-keys, media, envelopes, slot-a and a zeroed slot-b written under PREFIX, the seams launcher copied to PREFIX/usr/local/sbin/kozane-vm, `pin-firmware` through `--root-prefix` (no `--user-map`: the real service users and /dev/kvm through install-node's PREFIX/dev/kvm link) | install-release has no `--prefix` and installs only a SEAMS=0 launcher (slice C) |
| E-8 | The rehearsal VM is a transient unit, `systemd-run --unit=kozane-rehearsal-vm.service --collect`, with the production unit's KillMode, TimeoutStopSec, LimitMEMLOCK, LimitCORE and CPUAffinity (host.conf); Restart is left off | No unit file is written outside the prefix; `--collect` leaves no unit once stopped, which `host-check clean` checks. install-node's unit file under PREFIX is unused |
| E-9 | S1 is measured on the provisioning swtpm: root sees each socket as a socket, then a connect as the invoking sudo user's uid (65534 when there is none) must give EACCES | The launcher hands its swtpm a socketpair: no filesystem socket exists while the gateway runs. Without the root-side existence check, a missing socket in a 0700 directory also gives EACCES |
| E-10 | Scenario 3: after the VM stops, clear, record, record-sign, then `nv` without the delete keys (must refuse naming the existing index), then `nv` with the throwaway KEYDIR's delete keys as files | D8's stdin and noswap tmpfs are host-setup's, which cannot run the seams build; the keys are throwaway |
| E-11 | Scenario 4's restart is proved by /proc/sys/kernel/random/boot_id changing between `client` and `resume`, both units active, and the curl again | A resume without a restart would otherwise pass |
| E-12 | The dev-image steps run as root over the root-owned tree (`docker run --user 0:0`, as `host-setup build`), the work directory mounted at its own path, never the prefix's etc/ | They leave build/policy pinned to the throwaway roster (nodehost config and the SEAMS=0 leg need the shipped build pinned): C9 step 2's `host-setup build` rebuilds it, and every D6 pin check refuses it until then. build/rehearsal (the pinned seams build) is a manifest item |
| E-13 | `client-keys` refuses while any client state (client.conf, gw-rp.pub, either key directory, an enabled or active client unit) exists | client-setup teardown-rehearsal removes exactly that state |
| E-14 | Only `policy:` lines of the console (the derived view: trailers and ready lines removed) are copied into the log | The console log is root-only (host.md); the log directory is the owner's |
| E-15 | The C9 evidence block (T26) is defined here: `--- kozane-deploy-evidence v1 ---` … `--- end kozane-deploy-evidence ---`, one `key=value` per line, every key of rehearse-deploy's EVIDENCE once (commit, release_manifest_sha256, release_seq, both leaf indices, rehearsal_ok, root, pin_firmware, host_check_install/start, console lines, curl_body_sha256, kzc_status, monitor_exit). `check_evidence` ties commit, manifest sha256, release_seq (three places), seams=0 and the curl body to the fixture release's manifest, and rehearsal_ok to commit (T24); `rehearsal_ok_commit` reads the log's one REHEARSAL-OK line. CLI: `rehearse-deploy check-evidence FILE --release DIR` | C10's tie gate imports these once the real evidence exists (C9); until then they are proved on SYNTHETIC blocks |

Tests: REHEARSE-CASES 101 (gate `pins`): each assertion on recorded passing and failing transcripts (SYNTHETIC, in the real formats); the inventory on a fake root (a byte changed with the mtime kept, a mode, an mtime, a new file, a removed file, a production path appearing); the manifest and prefix guards (a client manifest may list the client state, a gateway manifest may not); the verdict and REHEARSAL-OK; the evidence parser and every tie; and the CLI under test_host_setup's World (production-unit and provisioning-unit refusals creating nothing, a client-state refusal, teardown through host-setup with host-check clean, inventory and git status ok, and an inventory deny). 18 check-selftest cases, one per assertion and guard, each red-proved against the suite on a scratch copy; `check-selftest --dry` applies all 18.

Not run here: the rehearsal itself (VE31, VE34), so every dev-image and host-side step is unexecuted; the first owner run is its test, and its log and commit go into this log (T9, T10).

## Code review round 1 (batch 1)

Findings reported at f65ba85; each fixed with paired allow/deny cases and one check-selftest case per new guard, red-proved on a scratch copy of the tree (the mutation applied, the named suite run there, the case's needle in a failing run).

| ID | Fix | Boundary |
|---|---|---|
| S1 | `host-setup teardown-rehearsal` reads the manifest only as a regular file owned by root (the trusted uid under the seam), not group/other-writable, opened O_NOFOLLOW, at most 1 MiB; every `path` must be the `--confirm` prefix, under it, or this tree's `build/rehearsal` (rehearse-deploy's REHEARSAL_BUILD), every `unit` must match `kozane-rehearsal-*.service`, all checked before any unit is stopped; each item is removed by a walk from the seam's root (the tree's root for build/rehearsal) that opens every directory O_NOFOLLOW through its parent's descriptor and removes the last component with `unlinkat`/`shutil.rmtree(dir_fd=)`; a link on the way is refused. T8: the fixtures of HOST-SETUP-CASES, HOST-CHECK-CASES and REHEARSE-CASES are now built with rehearse-deploy's own Manifest and unit names (kozane-rehearsal-swtpm/-vm.service, transient, no unit file) | A link as an item's last component is unlinked, never followed. The manifest-owner deny uses a root-owned system file (the trusted uid under the seam is the test's), so it proves the owner clause before the parse. `host-check clean` still reads the build path under the seam's root (identical in production) |
| S4 | install-release reads the current pin's `release_seq` (either pin shape) before writing anything and refuses a release whose manifest's is lower; `pin-firmware` runs from the verified work copy whose sha256 was checked; the launcher is staged and renamed into place only after pin-firmware succeeds. An equal seq re-pins (pin.rs refuses only `<`), as intended for a re-install | release-keys are written before pin-firmware (it reads them); a pin-firmware failure on a first install leaves them, anchored by S5's list |
| S5 | `install-release --expect-release-pub-sha256 FILE` (sha256sum's output: `<sha256>  <name>` for ed25519.pub, ml-dsa-65.pub, sigsum-submitter.pub; hostspec.parse_sha256sums) is required on every install: on the first, release-pub must match it before release-keys are written; after, release-keys stay byte-equal as before. Each release-pub sha256 is printed. The closing `host-check start` compares the installed /etc/kozane/release-keys against the same list through host-check's new `--expect-release-keys-sha256 FILE`; host-check's usage says either anchor must come from the key host apart from the hand-off | Required on re-installs too (stricter than the finding): the list is also host-check start's anchor. keyhost printing the list in this format is the docs/keyhost batch's |
| S6 | host-setup's check_tree adds crates/, third_party/, host/, client/, Makefile, Cargo.toml, Cargo.lock, rust-toolchain.toml (CHECKED_SOURCES) | An absent top is skipped: ROOT itself is checked, so none can appear |
| S7 | `host-setup build` refuses a `--pin-file` basename outside `[A-Za-z0-9._-]+` and passes `GENESIS_PIN_FILE=/pin/<name>` with `docker run --env`, running `make` without `sh -c`; the `policy-tool` recipe reads `"$$GENESIS_PIN_FILE"` from its environment and branches in the shell (no `$(if)` over the value, which make would expand). keyhost-docker and nodehost-docker export it in the environment (`GENESIS_PIN_FILE="$pin" make ...`); `make policy-tool GENESIS_PIN_FILE=F` still works (make exports a command-line variable to recipes) | rehearse-deploy's dev-image make calls still pass it as a make argument (outside this batch's region; the value is its own roster path) |
| S8 | With `--delete-keys-stdin`, `provision nv` runs the tmpfs part as `unshare -m --propagation private -- host-setup _nv-delete-keys` (as `_manufacture`): the mount dies with the namespace however the process ends; inside, the wipe is in its own `finally`, nested in the one that unmounts, so a wipe that raises still unmounts | The `_nv-delete-keys` step takes its arguments as one JSON argument; stdin passes through |
| S9 | Before each publish, tools/handoff.py checks a directory holding only that output with swtpm.key as the secret; with `--delete-keys-stdin`, nv-names and slot-a.bin are also checked against both delete keys inside the namespace, before the wipe | handoff's forms and its 16-byte window (handoff.py's control class) |
| S10 | host-setup, client-setup and rehearse-deploy refuse `--root`/`--trusted-uid` when geteuid() is 0 | host-check is read-only and keeps its seam |
| S11 | nodehost-docker also refuses a cwd or NODEDIR that is an ancestor of /etc/kozane or /var/lib/kozane (`/`, `/etc`, `/var/lib`) | |
| F2 | `provision record` needs `--bundle DIR` (log-bundle's out: ledger/, keys-pub/); `provision nv` needs `--bundle`, `--record-sigs DIR` (record-sign's out: <node>.record.sig1/.sig2) and `--record-keys F` with delete-1.pub.pem and delete-2.pub.pem read from F's own directory (record-keys' out); nothing is read from NODEDIR's top level. A missing flag refuses naming it, a missing file naming the file (safecopy) | NODEDIR stays the positional (`--record-keys` inside it is still refused) |
| F8 | host-setup's swtpm_argv/start_swtpm/stop_swtpm (and swtpm_active) take the unit name, the socket directory and whether to keep the invocation record, production defaults unchanged; rehearse-deploy's swtpm_start/stop call them. A REHEARSE-CASES case runs both and requires the rehearsal's systemd-run argv to equal host-setup provision's but for the unit name and the prefix | The rehearsal swtpm now also refuses a unit that is not active after systemd-run |
| Plan | C2 install-release: "a lower one refuses; an equal one re-pins the same release (pin-firmware's floor is `<`)" | |

New CLI: `host-setup provision record|nv ... --bundle DIR`, `provision nv ... --record-sigs DIR --record-keys F --record-keys-sha256 H` (all required for nv), `host-setup install-release HANDOFF --package PKG --expect-release-pub-sha256 FILE` (required), `host-check start --release DIR (--expect-release-keys DIR | --expect-release-keys-sha256 FILE)`.

Tests: HOST-SETUP-CASES 53 → 79, HOST-CHECK-CASES 138 → 141, REHEARSE-CASES 101 → 103, CLIENT-SETUP-CASES 35 → 36, NODEHOST-CASES 36 → 38. 23 new check-selftest cases (22 in gate `pins`, 1 in `transparency`); the anchors of three existing ones followed the code (keyhost-docker-pin-passed, nodehost-docker-pin-passed, host-check-clean's needle).
## Code review round 1 (batch 2)

| Finding | Fix | Tests (allow / deny) and self-test cases |
|---|---|---|
| S2 | rehearse-deploy's log is root's. `prepare` and `client-keys` refuse an existing LOG and a LOG under a directory others can write (hostspec.writable_by_others on every parent, the seam alone admitting its sticky /tmp), then make LOG and outbox/ root's 0755 and inbox/ alone the invoking user's. Every later phase opens LOG once (O_DIRECTORY, O_NOFOLLOW) and refuses unless LOG and state.json, manifest, inventory-before.json (gateway) and results.txt (once present) are the trusted uid's, of their type, read through O_NOFOLLOW, and neither group- nor other-writable; the prefix in state.json passes check_prefix again (hostspec.touches_production), and the gateway's work path must equal PREFIX/work. Files of the log are written O_NOFOLLOW and fchmod 0644. inbox/ is read only through tools/safecopy.py (`Run.inbox`), finish's client results included. Boundary: root's own writes to its log, and the parents as checked at the moment of the check | allow: an untouched gateway and client log through every later phase's guards; deny: LOG existing, a parent group-writable, LOG not root's, LOG group-writable, state.json group-writable, state.json a link, inventory-before.json missing, an edited prefix, an edited work path, inbox/client a link. Self-test `rehearse-log-exists`, `-log-parents`, `-log-owner`, `-log-mode`, `-log-nofollow`, `-log-files`, `-log-prefix`, `-log-work`, `rehearse-inbox-safecopy` |
| S3 | client-setup export composes entry.txt and rp.pub in root's private work directory and runs handoff there; only then opens DIR once (O_DIRECTORY, O_NOFOLLOW): a directory it made (the trusted uid's) or an existing one of SUDO_UID's, empty, and whose real path (/proc/self/fd) is in no key directory. Each file is created through that descriptor, O_CREAT, O_EXCL, O_NOFOLLOW, then fchmod 0644; nothing by path. A handoff refusal leaves no DIR | allow: a fresh DIR gets entry.txt and rp.pub (handoff passes); an empty DIR of the invoking user's; DIR swapped for a link after its open (only the opened directory written). deny: DIR a link, DIR holding another file, an empty DIR another uid owns, a link planted in DIR after its open. Self-test `client-setup-export-nofollow`, `-export-empty`, `-export-owner`, `-export-excl`, `-export-by-fd`; `client-setup-handoff` re-anchored |
| S10 | client-setup and rehearse-deploy refuse `--root`/`--trusted-uid` when geteuid() is 0 | euid 0 simulated in the interpreter (`os.geteuid` replaced; nothing runs as root): deny with the seam, allow without it (the next check refuses). Self-test `client-setup-seam-as-root`, `rehearse-seam-as-root` |
| F9 | rehearse-deploy loads tools/client-setup as it loads host-setup; CLIENT_STATE and CLIENT_UNITS are its CLIENT_STATE and UNITS | a unit added to client-setup alone (scratch tree) reaches refuse_client_state and is a client manifest's item. Self-test `rehearse-client-constants` |
| T1 | The console fixture carries audit's ` seq=<n>` on every line, ready lines included; the Halted line has `lost=`. console_view's order (trailers, then ready lines) is the one that works on it | allow: v0 from slot A with trailered, interleaved ready lines; a ` seq=` inside a line is text (deny, and console_view keeps it). Self-test `rehearse-console-view` (order swapped), `rehearse-console-trailer-anchor` |
| T2 | `console_verdict(raw, release_seq) -> (policy_lines, problems)`: boot() judges the whole derived view and writes only the policy lines to console.txt | deny: raw with `audit: src=tls Halted reason=3 lost=0 seq=44`; allow: the same without it, the transcript only policy lines. Self-test `rehearse-console-verdict-view`, `rehearse-console-verdict-policy` |
| T3 | `check-evidence FILE --release DIR --bundle-proof F --rehearsal-log F`: the log's one REHEARSAL-OK commit must equal the evidence's commit (which must equal rehearsal_ok). Each input missing or unreadable is refused by name | deny: another commit, no line, two lines; CLI: no release manifest, no release proof, no bundle proof, no log, unreadable evidence. Self-test `rehearse-evidence-log-tie`, `rehearse-evidence-log-line`, `rehearse-evidence-unreadable` (`rehearse-evidence-tie` and `rehearse-ok-commit` kept) |
| T4 | The fixture manifest has tools/release's 13 keys in render's order (pinned against manifest.rs's KEYS). pin_firmware's digest is tied to firmware_sha256; each leaf index to its proof's `leaf_index` (0 for a one-leaf proof, which has none; DIR/manifest.sigsum-proof and --bundle-proof). The evidence's host-check fields are what host-check prints: `host_check_{install,start}=checks=<n>` (its last line) and `host_check_{install,start}_exit=0`; `failed=` is gone | allow: a one-leaf proof; host-check install's real last line and exit from test_host_check's World. deny: another firmware, either leaf index off, two leaf_index lines, exit 1, checks=0, an invented `failed=`, a failing host-check's real output. Self-test `rehearse-evidence-firmware`, `-evidence-leaf`, `-evidence-proof-parse`, `-evidence-host-check-exit` |
| T5 | assert_host_clean judges exit, FAIL lines and `checks=<n>` (n > 0) as three clauses | deny: exit 1 with every check ok, a FAIL line at exit 0, `checks=0`, a non-UUID boot ID, `policy: unavailable reason=NoSlot current=unknown lost=0`. Self-test `rehearse-host-clean` (re-anchored), `-host-clean-rc`, `-host-clean-zero`, `rehearse-restart-uuid`, `rehearse-console-unavailable` |
| T6 | Manifest.add takes client units only in a client manifest | deny: kozane-psk.service in a gateway manifest; allow: in a client manifest, and /var/lib/kozane-rehearsal-x beside production. Self-test `rehearse-manifest-client-unit` |
| T7 | UNIT-TESTS 1665 → 1667: `make unit` in the container reports 1667 (the two UNIT-MKSECRETS tests of a33ecdc); every per-crate UNIT- count it prints equals the manifest's | gate `unit` |
| T9, T10 | T23's cost in Slice A above; the T22 row corrected | — |
| T11 | test_keyhost's `init` inside the repository and keyhost-docker's in-repository cwd (now build/keyhost/docker-cwd, beside the persistent policy-pinned target), and test_nodehost's build/nodehost, are removed in a `finally`; each still asserts nothing was written | — |
| T12 | test_pin's `refused` returns the message; every deny asserts its own needle (the file or binary named, the reason) | PIN-CASES unchanged (20) |

Counts: REHEARSE-CASES 101 → 149, CLIENT-SETUP-CASES 35 → 43, UNIT-TESTS 1665 → 1667. 33 new check-selftest cases (two re-anchored), each red-proved on a scratch copy against its suite (needle printed, suite exit 1); `check-selftest --dry` applies every case.

Merged onto batch 1 (9080022): both batches had S10 in client-setup and rehearse-deploy; batch 2's check and cases were kept and batch 1's (`rehearse-seam-root`, `client-setup-seam-root`) dropped. Merged counts: REHEARSE-CASES 150, CLIENT-SETUP-CASES 43; `check-selftest --dry` 608 of 608.

## Code review round 1 (batch 3)

| Finding | Fix | Tests and self-test cases |
|---|---|---|
| F1 | deploy.md step 0 runs install-system, install-node and manufacture-tpm, then `host-check install` (its own docstring's order) | test_deploy_doc parses each |
| F3 | nodehost-docker's `--provisioned` is a copy of /var/lib/kozane/provisioned in the working directory (its files are 0644 under a 0755 directory) | deny: the old line, `--provisioned /var/lib/kozane/provisioned`, refused by the wrapper's own guard. Self-test `deploy-doc-command` |
| F4 | `log-release --release <release>/release` (keyhost release writes --out/release) | — |
| F5 | Re-provisioning: stop kozane-vm; steps 5–7 again (clear, record, record-sign, nv with `--delete-keys-stdin` when the NV indices exist), or `manufacture-tpm` first when the state is lost; move pkg and pkg-public aside (package writes over nothing); steps 8–9 again (an equal release_seq re-pins). The sequence rehearse-deploy's `reprovision` runs | — |
| F6 | The runbook (Genesis 3, 4, 8: the pin, keys-pub and record-keys outside the checkout; provisioning through host-setup; the key host's add-operators and record-keys; the submitter config's genesis_pin; monitor init `--record-keys`, `--roster-sha256`), host.md (the host-setup steps; install-release; the swtpm key, manufacture-tpm and provision replacing the manual steps; every `[HC-]` tag and value unchanged, test_host_check still ties them), client.md (client-setup install, export, configure; after a rehearsal), audit-map.md and the runbook's residuals (RM10-P1..P7). tools/provision-record-keys' header no longer tells a fleet to edit it | HOST-CHECK-CASES unchanged; check-pins' audit-map check |
| F7 | tests/tools/test_deploy_doc.py (gate `pins`): every line in deploy.md's fenced blocks is parsed by its tool's own argparse (main's parser, stopped after parse_args), host-setup's lines also pass the new `check_args`, and a docker wrapper's line runs through the wrapper under a `docker` stub; a fenced line naming no known tool is refused. host-setup's argument-only checks (--node, each step's inputs, --record-keys-sha256's form, --delete-keys-stdin's step, install-release's --expect-release-pub-sha256) moved from the subcommands into `check_args`, run before the tree check, so they also fail fast. keyhost-docker refuses a path flag outside KEYDIR and the cwd, as nodehost-docker does: the container sees nothing else. deploy.md's "Before you start" names the checkouts: a root-owned copy at X for host-setup, the session's clean checkout at X for nodehost-docker (package records its HEAD), the client's root-owned checkout with `make client` | DEPLOY-DOC-CASES 40: one allow per documented command (29), and denials: the F3 path, an unknown flag, a missing required flag, provision record without --bundle and without --node, --record-keys without its sha256, --delete-keys-stdin on record, install-release without the sums, a keyhost-docker --out outside, a wrong subcommand, an unknown command. test_keyhost: keyhost-docker --out absolute and `..` denied, --work inside KEYDIR allowed. Self-test `deploy-doc-command`, `host-setup-node-arg`, `host-setup-record-keys-sha-arg`, `host-setup-delete-keys-step`, `keyhost-docker-outside`; `host-setup-step-inputs` and `host-setup-release-pub-required` re-anchored (install-release's second, now unreachable, refusal of a missing list removed so the case bites) |
| S5 (keyhost side) | `keyhost log-release` prints release-pub's `sha256sum` lines after its hand-off line; deploy.md carries them to the gateway host apart from the hand-off as `--expect-release-pub-sha256` | allow: the printed lines parse with hostspec.parse_sha256sums to the hand-off's own sha256s. Self-test `keyhost-release-pub-sums` (gate `transparency`) |
| F10, F11 | `<work: peers>` is `<hand-off: peers>`; peers' --out goes to the gateway host for `client-conf --peers` | — |
| F12 | deploy.md: "Before you start" (the checkouts, the dev image) and "The rehearsal" (rehearse-deploy prepare at X, the root-only `--log`, REHEARSAL-OK at X, `host-check clean` and `client-setup clean` after teardown) before step 1 | — |

Counts: DEPLOY-DOC-CASES new (40), KEYHOST-CASES 47 → 51. Six new check-selftest cases and two re-anchored, each red-proved on a scratch copy against its suite.

## Code review round 2

Findings at 039266f (code-review.md "Round 2"); each fixed with paired allow/deny cases and a check-selftest case per new guard, red-proved on a scratch copy against its suite.

| ID | Fix | Boundary |
|---|---|---|
| R2-S1 | install-release compares release-pub's names, the `--expect-release-pub-sha256` list and, on a re-install, the installed release-keys' bytes right after the copies, before `release.py verify` and before the release's kozane-vm runs (`--build-info`, pin-firmware). The S5 and rotation denies assert that neither verify nor kozane-vm ran | — |
| R2-S2 | hostspec now holds the manifest reader (root's, not group/other-writable, O_NOFOLLOW, 1 MiB), the descriptor removal walk (TeardownError), the rehearsal prefix rule and REHEARSAL_UNIT; host-setup, client-setup and rehearse-deploy use them. client-setup `clean` and `teardown-rehearsal` take only such a manifest, client units or `kozane-rehearsal-*.service`, and remove by the walk; the path-based `Host.remove` is gone. client.md sends operators to `rehearse-deploy client-teardown` | Six host-setup self-test anchors followed the code into hostspec |
| R2-F1 | nodehost package refuses a `--provisioned` holding anything but regular files (a nested copy's shape) and an srk.pub whose Name (`000b` and the sha256 of its TPMT_PUBLIC) is not `<node>.record`'s srk_name, or no record; deploy.md replaces the copy (`rm -rf`, then `cp -r`); rehearse-deploy copies the record for its package | An SRK check alone would pass a nested copy: the old files agree with each other |
| R2-F2, F4, S7 | deploy.md: record-keys' `--out` goes to the gateway host; `--record-keys-sha256` is the printed value; the D8 pipe (`ssh <key host> cat … | host-setup provision nv … --delete-keys-stdin`) is the named exception to "keys never leave their hosts" and an owner act; re-provisioning takes the ledger head's bundle, fresh `--out` directories, and keeps the installed slots. keyhost record-keys prints the sha256 and no longer writes record-keys.sha256 into the hand-off; rehearse-deploy hashes the file | — |
| R2-F3 | provision (every step) refuses while kozane-vm.service is active or activating | — |
| R2-F5, T17 | `keyhost release-pub-sums KEYDIR` prints release-pub's `sha256sum` lines alone and refuses a release-pub holding other files; log-release no longer prints them | — |
| R2-S6 (F6, T14) | keyhost-docker and nodehost-docker refuse any `--*=*` argument; keyhost and nodehost parsers and subparsers take `allow_abbrev=False` | — |
| R2-S3 | `prepare` and `client-keys` apply the log-parents rule to `--prefix`'s parents | — |
| R2-S4 | check_tree adds `.cargo` and the three cargo target trees whole (about 7000 lstat calls) | — |
| R2-S5 | tools/provision refuses `--policy-bin` as root | euid 0 simulated in-process |
| R2-T13 | keyhost-docker-outside mutates the admitting pattern | — |
| R2-T15 | test_deploy_doc: `--node ../gw1` and `GW1` denied beside `gw-1_a`; a 63-digit and an uppercase sha256 denied beside a valid one | — |
| R2-T16 | The rehearsal's commands and the clean checks are fenced in deploy.md; test_deploy_doc checks a pipeline segment by segment, drops a redirect's target, treats `ssh` as external | — |

Counts: HOST-SETUP-CASES 79 → 88, CLIENT-SETUP-CASES 43 → 53, REHEARSE-CASES 150 → 153, DEPLOY-DOC-CASES 40 → 55, KEYHOST-CASES 51 → 54, NODEHOST-CASES 38 → 43, PROVISION-FIXTURES 46 → 48. 19 new check-selftest cases, 10 re-anchored; 31 red-proved on scratch copies.

## Code review round 3

| ID | Fix | Tests |
|---|---|---|
| R3-1 | host-setup teardown-rehearsal refuses a manifest prefix that `hostspec.rehearsal_prefix_problem` refuses (two levels deep, `kozane-rehearsal*`, no system or production path), after the production-path check so that check's messages stand | deny: prefix `/home/alice` with a matching `--confirm`. HOST-SETUP-CASES 88 → 89. Self-test `host-setup-teardown-prefix-rule`, red-proved on a scratch copy |

## After the review: an outside finding and the first owner run

| Finding | Fix | Tests |
|---|---|---|
| Outside review: P45's one-adjudicator check passes `use release::verify_release as second_adjudicator` (an allowed name imported under another name: a second call site the count cannot see) | check-pins refuses any `use` statement naming the release crate in the launcher sources; the launcher names it `release::…` at each use, as it already did | test_check_pins: the allowed name imported, imported under another name, an allowed name re-exported. CHECK-PINS-FIXTURES 447 → 450. Self-test `check-pins-p45-import` |
| Owner run of step 0 on gx10 at eea05ce: `netplan try` refuses the bridge parameters (`reverting custom parameters for bridges and bonds is not supported`, exit 78), and `stp: false` cannot be dropped (netplan's default is STP on) | install-system runs `netplan generate`, then `netplan apply`, then reads back br-kozane-out's addresses and ports; on a mismatch or a failure it removes 60-kozane.yaml and applies the rest. No timed confirmation: management is off the wired segment (D1, D-P5), and a revert could not restore a file the operator moved aside anyway | allow: generate and apply ran, the address recorded; deny: apply leaves the uplink in place, netplan fails: no 60-kozane.yaml, no host.conf, apply run again. HOST-SETUP-CASES 89 → 91. Self-test `host-setup-netplan-readback` |
| The same run: a NetworkManager file named enP7s7 (moved aside, as host-setup asked), and a zero-filled `90-NM-<uuid>.yaml` with no connection behind it made every netplan parse fail (netplan's own error path then crashed on the garbage) | deploy.md: move such files aside; `netplan generate` must succeed first | test_deploy_doc unchanged |
| Second owner run at 5bbd88d (22:53): `netplan apply` returned before networkd had made br-kozane-out, the read-back found no bridge, and the rollback's apply left enP7s7 bare (its NetworkManager file was moved aside): gx10-island (192.168.20.10) dropped. Two later runs (22:57, 23:08) read the bare uplink as "no address" and would have recorded `none` | The address is the operator's: `install-system --outside-host-address CIDR[,CIDR]\|none` (required); the uplink must hold exactly it or nothing, and host.conf's record must equal it on a re-run. The read-back waits up to 30 s for the bridge. A rollback also puts the address back on the uplink (`ip addr replace`, this boot only) | allow: a bare uplink takes the flag's address; deny: the uplink holds another address, the uplink holds one and the flag says none; the failure cases also require the address put back. HOST-SETUP-CASES 91 → 94. Self-test `host-setup-address-flag`, `host-setup-address-restore`; `host-setup-netplan-readback` re-anchored to the settle loop |
| Third owner run at 8081446: install-system and install-node passed; manufacture-tpm failed inside swtpm_setup (`swtpm exit with status 256`). The kernel log: `apparmor="DENIED" operation="mknod" profile="swtpm" name="/var/lib/kozane/swtpm/.lock"`. Ubuntu's /etc/apparmor.d/usr.bin.swtpm confines /usr/bin/swtpm to libvirt's paths | swtpm stays confined: install-system writes kozane's rules into the profile's site include /etc/apparmor.d/local/usr.bin.swtpm (Ubuntu leaves it empty; other rules there refuse) and reloads the profile; the rules are the state, the key, the provisioning sockets, a rehearsal prefix's copies of each, and stream socketpairs with an unconfined peer (the launcher and QEMU). New check HC-swtpm-apparmor. The owner installed the same text by hand first: manufacture-tpm then passed with no denial. The provisioning sockets and the launcher's socketpair are first exercised by provision and the VM's start |
| The same run's host-check: HC-bridge-in found 169.254.21.206/16 and fe80:: on br-kozane-in, HC-bridge-out an fe80:: beside 192.168.20.10/24. gx10's default netplan renderer is NetworkManager, which renders `link-local: []` with no address as ipv4.method=link-local and leaves IPv6 to the kernel; install-system's read-back skipped link-local addresses, so it passed | Each kozane link is `renderer: networkd` (install-system enables systemd-networkd), and the read-back takes every address: br-kozane-out exactly the operator's, br-kozane-in none. On gx10 the old file is removed and install-system runs again (the network step runs once) |
| Owner run at 3e445f8: install-system passed, host-check failed HC-uplink: enP7s7 kept `fe80::a378:…/64 noprefixroute`, NetworkManager's from before. networkd set the uplink's addr_gen_mode to none (no new one) but keeps an address it found; the read-back did not look at the uplink | After `netplan apply`, install-system flushes the uplink's link-scope addresses, and the read-back also wants the uplink bare, as HC-uplink does. gx10's was flushed by hand (`ip addr flush dev enP7s7 scope link`) |
| Owner run of `rehearse-deploy prepare` at 7861e1f: the seams policy build failed (`rustup could not choose a version of cargo to run`). The dev steps run the image as `--user 0:0`, where HOME is /root and rustup has no toolchain; this one ran in the work directory, outside the tree's rust-toolchain.toml. Inside /work, as in `host-setup build`, rustup had been fetching the pinned toolchain on each run instead | Both root `docker run`s (host-setup build, rehearse-deploy's dev steps) set RUSTUP_HOME and CARGO_HOME to the image's own (dev's) and RUSTUP_AUTO_INSTALL=0, so a missing toolchain refuses rather than downloads; the seams build runs from the tree. Checked in the image: root gets nightly-2026-08-21 in /work and in /tmp, and an unknown toolchain refuses |
| Pre-run on ul9c before handing on client-keys (a scratch clone at 2c045c5): deploy.md asked for "a root-owned checkout with `make client` built in it" and said nowhere how. A plain `docker run` of `make client` failed its kernel WireGuard test (`unshare: Operation not permitted`): the test needs the dev container's seccomp profile and /dev/net/tun. With them, `make client` passed on ul9c's WSL2 kernel (the netns test included) | New `client-setup build`: `make client` in the dev image as root, with that profile, /dev/net/tun and the image's own toolchain (as host-setup build), then SEAMS=0 for both binaries. client-setup's tree check now also covers what build compiles as root (client, crates, third_party, docker, Makefile) and build/client, as host-setup's CHECKED_SOURCES. deploy.md and client.md name it |
| Owner run of `rehearse-deploy client-keys` on ul9c at 2c1db05: `ModuleNotFoundError: No module named 'tomllib'`. sudo runs /usr/bin/python3, Ubuntu 22.04's 3.10; rehearse-deploy and host-setup (which it loads) imported tomllib (3.11) at the top. A compile of every client-side tool with ul9c's python3.10 passed, and a grep for other 3.11-only APIs found none | tomllib is imported in the two gateway-only functions that read the template. A test loads rehearse-deploy with tomllib absent; client.md states Python 3.10 as the client's floor. Checked on ul9c: under python3.10 client-keys and client-setup load and stop at the root check |
| Owner run of `rehearse-deploy gateway` at 7b7a5fe: `provision: --policy-bin is the fixtures' test seam; refused as root`. Code review R2-S5 refused the seam as root outright; the rehearsal runs provision as root (the swtpm's sockets are root's and kozane-swtpm's alone) with the seams policy build, which the test log's proofs need | R2-S5's aim kept, the conflict removed: as root, `--policy-bin` takes `--rehearsal-prefix P`, P must pass hostspec's rehearsal prefix rule, and the swtpm socket and every output (`--out`, `--slot-a`, `--node-dir`) must resolve under P. rehearse-deploy passes its prefix. The seam still never reaches the production swtpm or /var/lib/kozane |
| Owner run of `rehearse-deploy gateway` at 6cddcd9 (the first past provision): nodehost package failed reading `build/u-boot-shipped/u-boot.bin`. The Makefile defined `firmware` 400 lines below `package: image ct-harness $(firmware) policy-tool`; make expands a rule's prerequisites as it reads the line, so package (and run, and package-fault-inject-%) had no firmware prerequisite. Every tree that ever built U-Boot hid it; the owner's fresh checkout did not | The U-Boot paths and `firmware`/`firmware_measure` are defined before the first rule that names them (`make -pn package` now lists the U-Boot binary). A sweep of every rule line for a variable defined further down found only these three. New check-pins rule P46 holds it, with a fixture that moves the definition back down |
| Owner run of `rehearse-deploy gateway` at 261cc19: the package was built, then nodehost refused to hand on pkg-public: `pcrs holds a secret's bytes (hex)`. PCRs 0-7 are zero, and the McEliece private key (13608 bytes) holds 422 windows of 16 zero bytes (counted on the pre-run's throwaway blob), so handoff's hex form matched zeros, not a secret | handoff drops a window of one byte repeated from the secret set (raw, hex and base64 alike): it carries nothing of the secret, and a random key holds one with probability about 2^-120. Checked with the throwaway McEliece blob: the zero PCRs pass, a slice of the key in hex is still refused |
| The next run at a330253: `published.img holds a secret's bytes (raw)`. The windows that matched were the edges of the McEliece key's zero runs (`86` and fifteen zeros, fifteen zeros and `16`): every PD ELF in the local build holds such a window. Dropping only single-byte windows was too narrow | handoff drops a window in which one byte value fills half or more (a random window is one with probability about 2^-42). Checked against the throwaway McEliece blob: none of the local build's 18 ELFs nor loader.img is flagged, the zero PCRs pass, and a 20-byte slice of the key's random part is refused raw and as hex |
| Owner run at 0ef3916: package, release, Sigsum logging and the plain `release.py verify` passed; `verify --envelope` failed on gx10's host with `No such file or directory: 'cargo'`. release.py ran `cargo run -p mksecrets check-envelope`, which works only in the dev image. A sweep of `cargo run` in tools/ found release.py the only one on a host path (tools/package runs in the image; nodehost and provision already take the built binary; handoff's default is used only without blobs) | release.py runs `make mksecrets-tool`'s build (hostspec.MKSECRETS_BIN_REL, which host-setup build and the rehearsal's prepare make) and refuses naming that target when it is missing. A test runs verify --envelope from a tree copy: refused without the binary, and with a stand-in it receives check-envelope and the signed PCRs |
| Owner run at 8a48929: pin-firmware passed and every envelope verified against the signed PCRs; the VM then never started: `kozane-rehearsal-vm.service: Failed to set up CPU affinity: Invalid argument` (215/CPUAFFINITY). install-system confines system.slice to the cores outside --cpuset, and the VM unit (the production one too, which named no slice) sat in system.slice, so CPUAffinity= to the VM's cores was refused | install-system writes kozane.slice (AllowedCPUs exactly --cpuset) and kozane-vm.service with `Slice=kozane.slice`; the rehearsal's transient unit runs in that slice. The unit moved from install-node (which never runs twice) to install-system, so a re-run converges gx10's older unit. HC-cpuset checks kozane.slice, HC-affinity the unit's slice |
| Owner run at d896764: the gateway booted, the client's Rosenpass and WireGuard handshakes completed (the console's HandshakeOk, SessionInstalled), but every curl timed out. Captures on gx10 showed the VM forwarding each SYN to the backend's MAC on br-kozane-in, and nothing there to answer: kozane-backend.service had failed at the first install-system with 226/NAMESPACE (an InaccessiblePaths= path install-node had not made yet), and br-kozane-in held no `kb-host` (the networkd switch made the bridge anew; the oneshot netns unit never joined the new one). host-check checked neither | The backend unit's InaccessiblePaths= take `-` (a path made later is still hidden once it exists); the netns unit is bound to br-kozane-in's device (BindsTo=, WantedBy=) and removes a stale veth and netns before it starts, and the server is bound to the netns unit, so a bridge made anew takes the backend again. New check HC-backend: the unit active and kb-host a port of br-kozane-in. The units pass `systemd-analyze verify` on gx10 |
| Owner run of `client-teardown` on ul9c at c7ddb29: `rmtree() got an unexpected keyword argument 'dir_fd'`. hostspec.remove_at removed a tree with shutil.rmtree's dir_fd, new in Python 3.11; the earlier 3.10 check compiled the tools and grepped for imports, which no stdlib keyword shows | hostspec walks the tree itself through descriptors (O_NOFOLLOW, unlink and rmdir by dir_fd). The client-side suites were then run with ul9c's python3.10 (umask 022): client-setup 57, rehearse-deploy 157, handoff 41, safecopy 9, all ok. A source check refuses a 3.11-only API in a client-side tool, the dev image's 3.13 being unable to find one by running |
| Closing gates at 490f79f (after REHEARSAL-OK): pins stopped at test_provision, exit 1 with all 52 fixtures ok. Its own FIXTURES constant still said 48: m10(47) added four cases, and the per-fix checks during the rehearsal compared the printed count with the manifest but never the suite's exit status. (The first closing run had stopped earlier, on throwaway keys a red-proof had written through the scratch copy's build symlink.) | FIXTURES = 52. Every suite the rehearsal's fixes touched was run again checking its exit status: all 0. The fix touches tests/tools/test_provision.py alone; tools/, docs and the Makefile are byte-identical to the rehearsed 490f79f |
| C9 step 1 on z1mn at f597262 (production keys): init and add-operators passed; record-keys stopped in keyhost-docker with `realpath: illegal option -- m`. z1mn is macOS (Darwin), whose realpath has no -m; the wrappers' path guard used GNU `realpath -m` | keyhost-docker and nodehost-docker resolve the deepest existing ancestor with plain `realpath` (GNU and BSD alike) and append the missing rest, which may hold no `.` or `..`. Tests run each wrapper on a realpath stub that refuses -m and refuse a `..` below a missing directory; the fixed keyhost-docker was also run on z1mn's own sh and realpath with a stub docker (a normal --out passed, both climbs refused). The key directory made by init and add-operators is kept |
| C9 step 8 on z1mn at 78454f5: `keyhost release` refused its own --out: `release/kozane-vm holds a secret's bytes (raw)`. A diagnostic run by the owner (file names and offsets only, no secret byte shown) named sigsum-submit.toml: keyhost counted every non-.pub file outside public/ as secret, and the config's key path and domain matched strings in kozane-vm. The rehearsal's config named the test log's domain and paths, so it never met this | sigsum-submit.toml is public to keyhost's hand-off check: it holds the key's path, the domain and the genesis pin, no secret. A test plants the config's text in a release |
| The same run: `keyhost log-release --release release/release` (a path relative to the working directory) logged the release on seasalp (`3f4e7858…`), then failed at `release.py attach-proof`: release.py runs its binary with the checkout as cwd and passed the relative path through. The logged entry is a correct release's; it was never handed on, and the release is made again at the next commit | release.py makes every path argument absolute before use. handoff's `mksecrets spans` call and provision's --policy-bin had the same shape and take absolute paths too. A test runs release.py verify from another directory with relative paths |
| Red proofs of test_release wrote throwaway keys into the real build/release/keys-in-repo twice: the scratch copy links build/ to the real one, so the keys-in-repo refusal compared against the scratch root. The owner deleted them each time | The case targets tools/keys-in-repo, a real directory in both the checkout and a scratch copy: a broken refusal would show in git status |

## C9: the first production deployment (2026-11-16)

Production runs at 6d2deba on gx10 (gateway gw1), with the keys on z1mn and the client on ul9c, deploy.md steps 0 to 11.

- The fleet's version 0 is logged on seasalp at leaf 80717 and the release on ginkgo at leaf 6244.
- The gateway booted with `policy: accepted version=0 slot=A`.
- The client reached the backend through the tunnel; kzc's gateway `rp_digest` is fleet.toml's.
- The monitor runs on ul9c and its first run exited 0 after one cleared finding: the release 3f4e7858 that m10(57)'s relative-path failure logged at 78454f5 and never handed on.

**Rehearsal and production commits differ.** The rehearsal passed at 490f79f (REHEARSAL-OK). Production is at 6d2deba, after these fixes:

- m10(55) a test count;
- m10(56) the docker wrappers on a macOS key host;
- m10(57) keyhost's config treated as public, and release.py taking absolute paths.

Each was found at the closing gates or on z1mn, and each was gated before use. None touches what the rehearsal exercised on gx10 and ul9c beyond those tools. The owner accepted the rehearsal at 490f79f as the evidence for 6d2deba. The tie gate holds the pair to this line:

REHEARSAL-GAP 490f79f0874e66255acbcfd60bfce1dcbc9817b2 6d2deba827f77de7613aaf65b23b054595d6d723

**How the monitor runs.**

- It runs on ul9c inside the dev image (`docker run … kozane-dev:latest python3 -B tools/sigsum-monitor`). The image's builds of tools/policy and tools/release need glibc 2.39, which ul9c's Ubuntu 22.04 host lacks.
- The first gateway capture went from gx10's root-only console log to ul9c through the owner's own account, mode 0600 at each end. That is not yet the root-only channel host.md asks for; the periodic capture and run are still to be set up.

**The OWN fixtures** (tests/fixtures/own) carry the gateway's router MAC and private outside address inside published.img and node/image.toml. The owner accepted publishing them (N12): the MAC names a NIC already implied by the host's name, and the address is RFC 1918. privacy.txt lists every field and the gate refuses an unlisted one.

--- kozane-deploy-evidence v1 ---
commit=6d2deba827f77de7613aaf65b23b054595d6d723
release_manifest_sha256=1ab50dea84de95b63d3a434960e9afe5b74464fb2ab22ee83cd2dfdbe2af32c8
release_seq=2
bundle_leaf_index=80717
release_leaf_index=6244
rehearsal_ok=490f79f0874e66255acbcfd60bfce1dcbc9817b2
root=/
pin_firmware=kozane-vm: pinned firmware 4114920e5e19473294fcf53f882e26b1c428fcd3c27008c7b1d2c19bdb221df6 from release_seq 2
host_check_install=checks=28
host_check_install_exit=0
host_check_start=checks=32
host_check_start_exit=0
console_policy=policy: accepted version=0 slot=A lost=0 seq=3
console_release_seq=policy: release_seq=2 lost=0 seq=4
curl_body_sha256=0d15c7971a95269cafb355299fcdacadfbfba7f82791879c12863b107aac35f0
kzc_status=kozane-psk.service and kozane-net.service active; curl through kz0 gave http=200, kozane backend
monitor_exit=0
--- end kozane-deploy-evidence ---

## C10: the OWN fixtures and gates

tests/fixtures/own holds the owner's version 0 bundle (message, proof, slot, keys-pub), the release (the whole directory, its first-fetched proof and release-pub), the node's image.toml, the rehearsal log (log12, root-only digests redacted) and privacy.txt; 31.7 MB, under the 32 MiB limit.

Gated:
- UNIT-SIGSUM-WIRE and the sigsum-go oracle accept every proof under the production policy and refuse each with a leaf-signature byte flipped and with cosignatures below quorum;
- the shipped `policy verify --slot` accepts the slot and refuses the same tamperings and a flipped body byte;
- the non-seams `verify_release` accepts the release and refuses another submitter's blob, a proof byte, quorum and a signed byte;
- a missing fixture fails by its path;
- rehearse-deploy's tie gate checks C9's evidence block against the fixtures and the rehearsal log, honouring the REHEARSAL-GAP line above;
- the N12 gate refuses a fixture field privacy.txt does not list and an unredacted root-only digest.

Two existing self-test anchors followed the tie gate's new lines.

| After C9 | Change |
|---|---|
| `keyhost log-release` logged first and handed-on checks came last. The owner's 78454f5 release was logged although `keyhost release` had refused to hand it on, and a release already carrying a proof could be logged a second time | log-release refuses a release already carrying a proof and runs release's own hand-off check over the release directory before anything is logged |

## Closing

The final `make check` (green) and the split self-test ran at a7c7e75: rest in 12 instances over gx10 and z1mn, every other partition on gx10 (logs build/st-a7c7e75). The merge held 684 cases: 680 ok and 4 FAIL. Each failing case's gate did go red, but the gate stopped before the case's needle:

| Case | Why | Change |
|---|---|---|
| pin-lf-optional | since 1096cbd test_sigsum_monitor reads its pins through pin.py and runs before test_pin, so it refuses the mutant first | the needle is test_sigsum_monitor's line |
| safecopy-nofollow | since 1096cbd test_provision reads through safecopy and runs before test_safecopy | the needle is test_provision's line |
| rehearse-prefix | since 6cddcd9 test_provision checks the same prefix rule and runs before test_client_setup | the needle is test_provision's line |
| pins-walk-not-tree | the self-test copied `.claude`, and gx10's checkout held two leftover agent worktrees, which the mutated walk read before test_check_pins ran; z1mn's clean clone passed the case | check-selftest neither copies `.claude` nor keeps one in a warm copy; test_check_selftest pins it (red-proved) |

At the fix, the four cases ran alone on gx10's checkout with the worktrees still present: 4/4 ok. `check-selftest --dry` and the pins gate are green, and the new needles appear nowhere in a7c7e75's green logs. No product code and no gate changed, so the full self-test was not run again (owner, 2026-11-17).

M10 closes on OWN, with production live since 6d2deba.
