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
| T22 | A | `policy_target` in the test's temp dir; shared target unchanged |
| T23 | A | malformed-pin `cargo check` in `transparency`, persistent target, cost recorded |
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
