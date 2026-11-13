# Plan: M10 Phase 4 — the first production deployment

M10 closes on OWN: the owner's first real bundle and release proofs,
committed and gated (M10 plan, Go/No-Go OWN). Laying OWN out step by step
showed that the production chain has never run end to end (deviation D-30).
The chain is the shipped builds (SEAMS=0), seasalp, `pin-firmware` and the
host's own swtpm. The owner chose to keep M10 open and close it by
deploying one real gateway, and to do it "as it should be done"
(2026-11-12). This plan is that deployment, on M10's branch.

Review record: [kozane-m10-deploy-review.md](kozane-m10-deploy-review.md).
Finding IDs (F*, S*, T*) cite it.

## Project context

- **Type:** mixed. seL4/Microkit gateway (Rust PDs), host launcher, Linux
  client, Python operator tools, operator documentation.
- **Test infrastructure:** unit, Kani, Verus, bolero, laws, ct/ct-shape,
  MIR, repro, QEMU integration (TCG and KVM), client suites, tool suites,
  gate self-test, all behind a local `make check`. No CI.
- **Topology (owner-fixed):**
  - **Key host z1mn** (macOS, Docker). It holds the fleet's private keys
    (`tools/keyhost`). The session does not touch the key directory by
    rule; a local hook refuses tool calls naming it (a literal-path
    tripwire: another spelling passes).
  - **Gateway host gx10** (arm64 Ubuntu 24.04, kernel 6.17, KVM). It has
    no SMT (`/sys/devices/system/cpu/smt/control` reads `notsupported`).
    It is also the development host.
  - **Client ul9c-wsl2-island** (x86_64 Ubuntu 22.04 under WSL2, kernel
    5.15, WireGuard built in). `make client` passed there in the amd64
    image.
  - **Outside segment:** gx10's wired `enP7s7` sits on 192.168.20.0/24, a
    switch with no router. z1mn (.11) and ul9c's Windows host (.13) are on
    it too. Every host reaches the internet over Wi-Fi. gx10 is managed
    over Wi-Fi and tailscale.
- **Trust of the automated session (S2; owner decision 2026-11-12):** the
  session runs on gx10 as a user in `sudo` and `docker`, so it is
  root-equivalent there. It is inside H1's trusted set; nothing in this
  plan claims a boundary against it.
  - What exists is a **tripwire**: rule plus a local hook refusing the
    session's tool calls on `/etc/kozane`, `/var/lib/kozane`, the node
    directory's secret files and the key host's key directory.
  - Residual **RM10-P6**: on gx10 the session can read the node's secrets
    and can substitute any gx10-side artifact or check output (launcher,
    pin inputs, release-keys, provisioning inputs, host-check output). The
    checks that hold against it are the ones adjudicated off gx10: the
    record signing on z1mn, seasalp inclusion, and the monitor on ul9c.
  - The session also holds ssh access to z1mn and ul9c, so the same holds
    there; on z1mn the key directory is guarded only by the tripwire.
- **Verification environment constraints** (from VE30):
  - **VE31:** root on gx10 is the owner's. Every root step is a
    `tools/host-setup` subcommand the owner runs from a root-owned copy of
    the tree (C2).
  - **VE32:** private keys on z1mn are used only by the owner, through
    `tools/keyhost(-docker)`. The session receives handed-on directories.
  - **VE33:** a seasalp entry is permanent and public. Nothing is
    submitted until the rehearsal (C8) is green at the same commit.
  - **VE34:** the client is WSL2. Root on ul9c is the owner's sudo, through
    `tools/client-setup`.

## Objective

1. One gateway runs on gx10 from a release that verifies under the
   production trust policy. The release is pinned by `kozane-vm
   pin-firmware` and boots policy version 0, logged on seasalp.
2. The client on ul9c reaches a backend that has no path except through the
   gateway.
3. Every defect the run uncovers is fixed in the tree with a test that
   fails before the fix; the documents describe the path that ran.
4. The owner's bundle and release proofs are committed as OWN fixtures and
   gated as the M10 OWN row specifies. M10 then closes.

## Requirements

- **R1:** A private key is used only on its host.
  - Fleet keys stay on z1mn.
  - The swtpm state key and the swtpm sockets stay with root and
    `kozane-swtpm` on gx10.
  - Node secrets stay in the node directory on gx10.
  - Client keys stay on ul9c.
  - One exception: re-provisioning over existing NV indices brings the two
    delete keys to gx10 for that run (D8).
- **R2:** Every input a production component trusts comes from a tool run.
  The owner's acts are named as such, in the runbook:
  - the DNS record;
  - the out-of-band digest checks;
  - the reading of a diff before approving it;
  - the out-of-band comparisons, each named in deploy.md with the value,
    the host whose terminal prints it, and the host it is compared with:
    the roster pin (keyhost init on z1mn vs `policy --genesis-pin` on each
    host), the record-keys sha256, the release-pub digests, and X.
- **R3:** Repeatable by someone else from an unmodified checkout (D5). Each
  step is one command.
- **R4:** The production run uses no test-seams build, no test log, no
  hand-written pin and no rehearsal state.

## Technical approach and decisions

The sequence:

0. `host-setup install-system` on gx10, once (shared, idempotent; D10).
1. Slice 0, probes P1–P6.
2. The tool slices C1–C7.
3. The rehearsal C8, green, at commit X.
4. The production run C9 at X.
5. Fixtures C10 and documents C11.
6. The closing `make check` and split self-test.

The decisions below are what the toolchain cannot settle by itself.

- **D1 — No host address on the outside bridge.** gx10 keeps no address on
  `br-kozane-out`, as host.md requires. Management goes over Wi-Fi and
  tailscale. P5 confirms nothing reaches gx10 at 192.168.20.10.
- **D2 — The outside next hop is the client's host.**
  - On a router-less segment, `outside_router_mac` is the MAC of ul9c's
    Windows host (.13).
  - The ingress answers ARP for `outside_ip` but never resolves a next hop;
    it frames every outside packet to that MAC
    (`crates/ingress-core/src/lib.rs`, the ARP reply and the
    `router_mac` framing).
  - WSL2 traffic reaches the gateway NATed as .13.
  - Residual **RM10-P2**: one client host on this segment; a second needs
    a router.
  - Residual **RM10-P5** (owner, 2026-11-12): the key host z1mn stays on
    this segment, next to the gateway's outside. Accepted for a home-LAN
    deployment whose outside reaches no internet; revisited if the outside
    ever does.
- **D3 — The swtpm EK chain.** A software TPM has no manufacturer, so
  `host-setup manufacture-tpm` makes one:
  - It refuses while `/proc/swaps` lists any entry.
  - In a private mount namespace (`unshare -m`) it mounts a tmpfs with
    `noswap` (kernel ≥ 6.4), mode 0700, owned by `kozane-swtpm`, and
    points `swtpm_setup --config` and the localca `statedir`,
    `signingkey` and `issuercert` inside it. Without `--config`,
    swtpm_setup would use `/var/lib/swtpm-localca` on disk.
  - It runs `swtpm_setup --create-ek-cert` with that CA.
  - It installs the CA's root and intermediate certificates as
    `/etc/kozane/ek-root.pem` and `/etc/kozane/ek-intermediates.pem`
    (root, 0644).
  - It drops the tmpfs, so both CA private keys are gone. A CA key later
    found under `/var/lib/swtpm-localca` or the named directories means
    re-manufacture with a new CA and a new ek-root.
  - Control class: **fail-closed gate against substituting the TPM
    endpoint, for any principal without root** (`tools/provision` refuses
    an EK that does not chain). It is **no control against root** (H1),
    and it does not tell a clone made from the decrypted state from the
    original (S1).
  - Residual **RM10-P3** records both limits.
- **D4 — Provisioning runs as root on the host; the sockets stay
  private.** swtpm runs as `kozane-swtpm` with the state key passed as an
  fd from root (host.md).
  - Its data socket and control socket sit in a directory with mode 0700,
    owned by `kozane-swtpm`.
  - The control socket returns the decrypted state to whoever connects
    (S1, measured), so no group and no container is given either socket.
  - `tools/provision` runs as root on the host (`host-setup provision`),
    with the policy and mksecrets binaries built from the same root-owned
    tree (C3).
  - Root never reads or writes NODEDIR in place: it copies the inputs with
    `O_NOFOLLOW` (regular files only) into a root-owned 0700 work
    directory, and writes its outputs (`srk.pub`, the record, the NV
    Names, `slot-a.bin`) as new 0644 files into a root-owned output
    directory that nodehost reads (N7).
  - Control class: **enforceable boundary against non-root principals**,
    decided by the kernel's unix-socket permission check. It is **no
    control against root or the session** (S2).
- **D5 — Fleet inputs out of the tree.** Anyone deploys from an unmodified
  checkout.
  - The genesis-roster pin enters at build time from a file
    (`GENESIS_PIN_FILE`, passed as `KOZANE_POLICY_GENESIS_PIN`, which
    `tools/policy/src/main.rs` reads with `option_env!`).
  - The record keys enter as `--record-keys F --record-keys-sha256 H`.
  - The in-tree all-zero files stay the default and fail closed.
- **D6 — The pin is checked, not assumed.**
  - `policy --genesis-pin` prints the compiled pin; `--build-info` stays
    exactly `SEAMS=n` (F1, T1, S6).
  - Every tool that uses the shipped policy build for a fleet compares
    that pin with the key host's `public/roster.sha256` before use, and
    refuses on a mismatch or a missing value: keyhost, nodehost,
    host-setup provision, sigsum-submit and the monitor.
  - A rebuild without the pin (`make check`) therefore fails loudly
    instead of silently (F2).
  - Class: **detection of stale, unpinned or drifted builds**, not a
    boundary against whoever builds the binary or carries the expected
    value; on gx10 that party is the session (RM10-P6). The owner's
    out-of-band comparison of the printed pins (R2) is the check that
    holds.
  - Where the expected value enters each tool:
    - nodehost(-docker) and keyhost(-docker): `GENESIS_PIN_FILE` and the
      check both read the handed-on `roster.sha256`;
    - host-setup build and provision: `--expect-pin FILE`;
    - sigsum-submit: a `genesis_pin` key in `sigsum-submit.toml`, written
      by `add-operators`;
    - the monitor: `init --roster-sha256 FILE`, kept in its state.
    `keyhost init` is exempt: the roster does not exist before it.
  - The owner compares the digest that keyhost init printed with the one
    each host prints.
- **D7 — One person in every separated role.** The owner holds all of
  these:
  - both approvers and both record operators (RM8-7);
  - both delete operators;
  - the signing host and the submitter host in one place (M10 D4);
  - the monitor near them (M10 D9).
  - Residual **RM10-P1** lists each by ID. There is no control, only
    hygiene: the second key of each pair moves to another device between
    uses.
  - The monitor (SC60) runs on ul9c and is initialised from the key host's
    `public/` (S8).
- **D8 — Delete keys on the gateway host, by exception.** `provision nv
  --delete-keys` signs the TPM's live session nonce, so the two delete
  keys must be on gx10 when NV indices already exist.
  - A first provisioning on a freshly manufactured state needs neither key.
  - For a re-provisioning, `host-setup provision nv --delete-keys-stdin`
    mounts its own `noswap` tmpfs (root, 0700) for that step only, reads
    the two keys from one stdin stream (no intermediate file), and
    unmounts it in `finally`, on success or failure. It refuses with swap
    on. The owner pipes the keys from z1mn over ssh.
  - A lost TPM state needs a new `manufacture-tpm` (new CA, new
    `--ek-root`), not the delete keys (scenario 3).
- **D9 — The host is shared** (gx10 remains the development host).
  - Mitigations: KSM off, hibernate and hybrid-sleep masked, swap off, and
    the VM's cores reserved by a cpuset that Docker and builds do not use
    (`CPUAffinity=` in the unit).
  - Residual **RM10-P4**: A19 not met.
- **D10 — Rehearsal and production never share a node path.**
  - System state is shared and installed once: users, packages, bridges,
    swap, KSM and sleep targets, the backend, the cpuset slices
    (`host-setup install-system`, idempotent: a re-run is a no-op).
  - Node state is not: `host-setup install-node` writes `/etc/kozane` and
    the swtpm key and refuses a re-run. The rehearsal runs it under its
    own prefix (with `PREFIX/dev/kvm` linked to `/dev/kvm`) and the
    test-seams launcher under `--root-prefix`, its own unit name and node
    directory. Taps are fixed names, so the rehearsal and production never
    run at once.
  - rehearse-deploy writes a manifest of every object it creates on gx10
    and ul9c; its teardown removes each item, and `host-check clean` and
    `client-setup clean` check each item, plus no rehearsal unit and no
    live `kozane-swtpm`/`kozane-qemu` process (S3, F12, N3, N8).
  - Instead of refusing when production paths exist, the rehearsal stops
    the production unit and requires an inventory (sha256, mode, mtime) of
    the production paths to be identical before and after it. So the C9
    defect loop can re-run it (N3).
- **D11 — One commit, X, built in place.**
  - The package records its source commit and whether the tree was clean.
  - `keyhost release` refuses unless the package's commit equals its own
    HEAD and both trees are clean (F14).
  - The rehearsal's green record names X.
  - Root runs `host-setup` from a root-owned copy at X, built by `host-setup
    build` (the dev image, run by root: `make policy-tool
    GENESIS_PIN_FILE=F release-tool` and a release mksecrets). It takes
    `--expect-commit X`, refuses a mismatch, a dirty tree, a path a
    non-root user can write, or a binary whose recorded commit is not X.
    This is a tripwire against drift, not against the session (S2).
  - `--policy-bin` keeps its meaning (a SEAMS=1 test build); production
    tools use the default build paths, mksecrets included (N4f).

## Handed-on artifacts (consumer-flow walkthrough, F6)

Every directory that crosses hosts passes `tools/handoff.py check` (C4). It
admits a named file set only, and scans each file for every secret of the
producing directory (S7).

| Artifact | Producer | Consumer reads | Files admitted |
|---|---|---|---|
| roster.sha256, fleet-id | `keyhost add-operators` (z1mn, step 1) | `nodehost`'s pin check and `config --fleet-id-file`; `host-setup build --pin-file` | roster.sha256, fleet-id |
| fleet.toml | `nodehost config` (gx10) | `keyhost genesis --fleet` builds the draft from its node digests | fleet.toml |
| gateway template inputs | `nodehost template` (gx10) | `nodehost config --template` | gateway-template.toml |
| client entry | `client-setup export` after `kzc keygen` (ul9c) | `keyhost peers` composes peers.toml from wg_pub, rp.pub, the rp digest and fleet.toml's fleet_id | entry.txt, rp.pub |
| ledger with v0 and its proof | `keyhost genesis` + `log-bundle`, which copies the ledger into `--out/ledger` (z1mn) | `host-setup provision record/nv` reads head v0 and its proof (`policy slot`) | ledger/ tree, keys-pub/ |
| record keys | `keyhost record-keys` (z1mn) | `provision --record-keys` with the sha256 | record-keys, record-keys.sha256, delete-1.pub.pem, delete-2.pub.pem |
| provisioned outputs | `host-setup provision` (gx10, root output dir) | `keyhost record-sign --work` checks fleet_id, node, v0 and body_sha256 against the ledger head; `nodehost package` reads srk.pub and the NV Names | gw1.record, srk.pub, nv-names, slot-a.bin |
| record signatures | `keyhost record-sign` (z1mn) | `host-setup provision nv --record-sigs` | gw1.record.sig1, gw1.record.sig2 |
| package (public part) | `nodehost package` (gx10) | `keyhost release --pkg` reads the image, descriptor, firmware, PCRs and commit | published.img, boot.desc, u-boot.bin, pcrs, node.sha256, audit.pub, commit |
| release | `keyhost release` + `log-release` (z1mn) | `host-setup install-release`: verify, kozane-vm, release-keys, pin-firmware, media | release/, release-pub/, ack.sig, ack.allowed-signers |
| envelopes | `nodehost package` (gx10, stays on gx10) | `host-setup install-release --package`: each envelope checked with `release.py verify --envelope --kind` against the release's PCRs | the four `*.env` (secret-sealed, gx10-local, never handed off-host) |
| client config | `nodehost client-conf` (gx10) | `client-setup configure`: client.conf and the gateway's Rosenpass key | client.conf, gateway.rp.pk |
| monitor inputs | key host public/ (keys-pub, release-pub, roster.sha256, record-keys, ack.allowed-signers), the ledger, the record and its two signatures, audit.pub, the release, ack.sig | `tools/sigsum-monitor init/enrol/ack/run` on ul9c; the evidence covers the log side (no capture is carried off gx10, whose console log is root-only) | each listed file |

## Contracts

### C1 — `tools/host-check`: host.md, checked

- **Signature:**

  ```
  tools/host-check {install|start|clean} [--release DIR --expect-release-keys DIR]
  ```

  Each check prints `ok <check>` or `FAIL <check>: <found>`, then one
  final line `checks=<n>`. Exit 0 only when all are ok.
- **Check set:** derived from host.md's text. The suite parses host.md's
  requirement table and path table, and fails when a requirement has no
  check (R42 drift guard, T5, S9). The phases:
  - **install** (after C2): kvm and kernel; QEMU and swtpm versions with
    the features host.md requires; the users; the directories; the bridges
    (`br-kozane-out` holds the uplink, and neither bridge has a host
    address); swap off; KSM off; hibernate and hybrid-sleep masked; the
    unit's limits and `CPUAffinity`; the log quota; `ek-root.pem` and
    `ek-intermediates.pem` (owner and mode); no CA private key on disk
    (including under `/var/lib/swtpm-localca`).
  - **start** (before the first start): install, plus the pin, the node
    files and `kozane-vm`. The launcher is root-owned 0755, reports
    `SEAMS=0`, and its sha256 equals the manifest's. Each
    `release-keys/` file byte-equals `--expect-release-keys`.
  - **clean** (before C9): no rehearsal artifact under a production path,
    and the rehearsal prefix is gone (D10).
  - A check that cannot be evaluated is a FAIL that names why: a command
    missing, a non-zero exit, unparsable output, a file absent, or a
    missing argument.
- **Control class:** fail-closed verification gate. Adjudication: `stat`,
  `/proc/swaps`, `/sys/kernel/mm/ksm/run`, `ip -j`, `systemctl show`,
  each binary's own `--version`/`--build-info`, and `sha256`.
- **Acceptance:**
  - HOST-CHECK-CASES (gate `pins`): a test seam of `--root` plus a
    per-command PATH shim returning outputs recorded on gx10.
    - Each check has an allow case, a deny case and an "unevaluable" case.
    - The `checks=` count equals the suite's list.
    - The shipped invocation (no seam) is smoke-run in the dev container:
      it prints every check and exits 1.
    - One self-test case per check family.
  - On gx10, the owner's full output is recorded (T11).

### C2 — `tools/host-setup`: the owner's root steps on gx10

- **Signature:**

  ```
  host-setup install-system --uplink IF --cpuset CPUS --gateway-toml F [--dry-run]
  host-setup install-node [--prefix P] [--dry-run]
  host-setup build --expect-commit X --pin-file F
  host-setup manufacture-tpm [--prefix P] [--dry-run]
  host-setup provision {clear|record|nv} NODEDIR --expect-pin F ... [--delete-keys-stdin]
  host-setup install-release HANDOFF_DIR --package NODEDIR/pkg [--dry-run]
  host-setup teardown-rehearsal MANIFEST --confirm PREFIX
  ```

  - **install-system** (D10): QEMU and swtpm from the distribution,
    version-checked; users; the bridges through netplan (`netplan try`,
    which reverts unless confirmed); swap, KSM and the sleep targets off;
    `AllowedCPUs=` drop-ins giving system.slice, user.slice and init.scope
    the complement of `--cpuset` (N9f); the backend (F11).
    - The backend's address, MAC and route come from the gateway's
      `gateway.toml` (`--gateway-toml`), not typed again (N10f).
    - It is a network namespace attached only to `br-kozane-in`. Its only
      path is the inside bridge (S11).
    - Its server is a fixed response under its own unit with
      `DynamicUser=`, `ProtectSystem=strict`, `NoNewPrivileges=`, and no
      access to `/etc/kozane` or `/var/lib/kozane` (N8).
  - **install-node:** directories, vm.conf, swtpm.key, the kozane-vm unit
    with `CPUAffinity=` (not enabled). Refuses a re-run.
  - **build** (D11): the root-owned copy's binaries, pinned.
  - **manufacture-tpm:** D3. It refuses if a TPM state exists.
  - **provision:** D4.
    - It starts swtpm (sockets 0700) once for clear, record and nv. It
      stops it after nv, or on failure.
    - Afterwards nothing but `tpm2-00.permall` remains in the state
      directory, and the swtpm socket directory is removed.
    - A swtpm that exits between record and nv makes nv refuse (the reset
      counts); the run restarts at clear (F18).
  - **install-release:** host.md's install.
    - `release-verify` of the handed-on release.
    - `kozane-vm`'s sha256 checked against the verified manifest before it
      is ever executed; then installed (root, 0755) and `SEAMS=0` read.
    - `release-keys/` written only when absent; otherwise each file must be
      byte-equal. A key rotation is its own subcommand, outside M10 (N2).
    - The pin is written only by `kozane-vm pin-firmware`, which keeps the
      `release_seq` floor; install-release never deletes or writes it
      directly. A re-release with a higher seq passes; a lower one
      refuses; an equal one re-pins the same release (pin-firmware's floor
      is `<`) (N2).
    - `pin-firmware`; then the media, the package's four envelopes,
      `slot-a.bin` and a zeroed `slot-b.bin` into the node directory.
    - It ends with `host-check start` (F10).
  - **teardown-rehearsal:** removes each item of rehearse-deploy's
    manifest; the prefix must equal `--confirm` and must not be `/` or a
    production path.
- **Invariants:**
  - It never writes `swtpm.key` or the TPM state over existing ones, and
    never writes the pin except through `pin-firmware`; a second
    install-node or manufacture-tpm refuses by name.
  - `--dry-run` writes nothing and runs no changing command.
  - It refuses to run from a path a non-root user can write, and prints
    its commit (D11).
  - No `--overwrite` to swtpm_setup.
- **Control class:** an installer; its outcomes are judged by C1. The
  never-overwrite rules and the writable-path refusal are fail-closed
  gates.
- **Acceptance:**
  - HOST-SETUP-CASES (gate `pins`), with the same `--root` and PATH-shim
    seam:
    - (a) dry-run on a populated root leaves the tree byte- and
      mtime-identical, and no shim records a call;
    - (b) a run on an empty root ends with `host-check install` all ok;
    - (c) re-runs over an existing key, state and pin leave each
      byte-identical, with a needle;
    - (d) a run from a user-writable path refuses.
  - One self-test case per guard (T4).

### C3 — tools/provision without the tree's toolchain, and with the fleet's inputs

- **Signature:** `tools/provision ... --record-keys F --record-keys-sha256
  H --policy-bin P --mksecrets-bin M`.
  - On the production path, both binaries must report `SEAMS=0`, and P's
    `--genesis-pin` must equal the expected pin (D6).
  - `--record-keys` refuses a path inside the node directory or the
    checkout, and a file whose sha256 is not H (S5).
  - Without `--record-keys`, the tracked default is used.
- **Control class:** record keys — tripwire against the runner. The
  owner's out-of-band comparison of H, and the monitor's copy from the key
  host, detect a substitution (S5). Binaries — fail-closed gate.
- **Acceptance:**
  - test_provision extended:
    - the named file's keys are accepted with the right sha256;
    - the same keys plus one extra line are refused;
    - a wrong sha256 is refused;
    - a path inside the node directory is refused;
    - binaries reporting SEAMS=1 or a wrong pin are refused.
  - The default-file deny case uses a populated fixture file (F24).

### C4 — `tools/nodehost` (+ `-docker`) and `tools/handoff.py`

- **nodehost** (unprivileged, in the dev container, NODEDIR outside the
  checkout):

  ```
  nodehost template NODEDIR --outside-ip IP --router-mac MAC --inside-prefix CIDR --inside-ip IP --backend IP:PORT --backend-mac MAC
  nodehost config NODEDIR --fleet-id-file F
  nodehost package NODEDIR --keys-pub K --pin-file F --provisioned DIR
  nodehost client-conf NODEDIR --peers P --wg-endpoint IP:PORT --rp-endpoint IP:PORT --wg-listen-port N --rp-listen-port N --out DIR
  ```

  - **template:** gateway.toml from `config/gateway.toml` with the given
    values and without `[transparency]` (F16, N11f).
  - **config:** mksecrets (with none of `--clients`, `--test-negative`,
    `--tls-mismatch-blob`), `<node>.toml`, fleet.toml.
  - **package:** `[policy]` and `[transparency]` (the vendored production
    policy and keys-pub's submitter, absolute paths), the raw mldsa65 key,
    `make ct` if its pass record is absent, image and package with
    `MICROKIT_CONFIG=release`, `verify --fleet --package-node`, and the
    package's commit file (D11).
  - **client-conf:** client.conf (the client's address read from
    peers.toml) and a copy of `gateway.rp.pk`.
  - NODEDIR lives under `/var/lib/kozane-node/` (0700, outside any backed-up
    home). The plaintext blobs are kept for a reseal after
    re-provisioning (scenario 3) and listed in RM10-P6 (N14).
- **handoff.py:** `check DIR --admit NAMES --secrets FILES`, imported by
  keyhost and nodehost.
  - It refuses anything not admitted, a link, a PEM or OpenSSH
    private-key marker, and any 16-byte window of a secret span found in a
    file raw, in hex of either case, or in base64/base64url at any
    alignment with whitespace removed.
  - The secret set is spans, not files: mksecrets' blobs hold keys at
    offsets among other bytes, so handoff takes the spans mksecrets
    reports (`mksecrets spans BLOB`, offset and length per key) and the
    whole-file secrets of keyhost and kzc. Public spans are excluded.
  - A secret it cannot read is a refusal.
  - Callers: keyhost, nodehost, `host-setup provision` (its output dir)
    and `client-setup export` (the client entry).
- **Control class:** handoff is a fail-closed verification gate over
  handed-on directories, covering the forms listed. It is not a boundary
  against a deliberate re-encoding.
- **Acceptance:**
  - NODEHOST-CASES (gate `transparency`): allow and deny per subcommand.
  - HANDOFF-CASES:
    - an unlisted file, base64 of a secret inside client.conf, a tar of
      NODEDIR, a link;
    - each deny paired with the real outputs passing.
  - A stub `docker` asserts nodehost-docker's mounts: only the checkout,
    NODEDIR and the working directory; never `/etc/kozane` or the key
    file's directory (T6).
  - One self-test case per call site of handoff (T7).

### C5 — keyhost completes the custodian's sequence

- **Signature:**

  ```
  keyhost add-operators KEYDIR
  keyhost record-keys KEYDIR --fleet-id HEX --out DIR
  keyhost peers KEYDIR --entry FILE --rp-pub FILE --allowed-ip IP/LEN --rule PROTO:DST:PORTS --out DIR
  keyhost genesis KEYDIR --work DIR --fleet F --peers P [--diff-sha256 H]
  keyhost sign KEYDIR --work DIR --draft D [--diff-sha256 H]
  keyhost record-sign KEYDIR --work DIR --record R --out DIR
  keyhost release KEYDIR --pkg DIR --out DIR
  ```

  - **add-operators** adds the two record and two delete key pairs to an
    existing KEYDIR and writes no existing file (F4). It also draws the
    fleet ID (16 bytes from the OS) into `public/fleet-id`, and adds
    `genesis_pin` to `sigsum-submit.toml` (N2f, N3f).
  - **record-keys** takes the fleet ID from `public/fleet-id`.
  - **peers** takes `fleet_id` from `--fleet F`, and refuses a mismatch.
  - **log-bundle** also copies the ledger into `--out/ledger` (N6f).
  - **record-sign** takes `--work DIR` and refuses unless the record's v0
    and `body_sha256` equal the ledger head (N13f).
  - **genesis** without `--diff-sha256`: ledger init (unless present),
    render and diff into `--work`, then it prints the diff and its digest
    and stops. With it: it approves as each approver over the persisted
    draft, then signs v0 (F17).
  - **release** runs make release from the handed-on package (D11).
  - keyhost-docker passes `GENESIS_PIN_FILE` from
    `KEYDIR/public/roster.sha256` on every build (D6).
- **Control class:** the existing tools' gates. keyhost adds handoff (C4)
  and the pin check (D6).
- **Acceptance:**
  - KEYHOST-CASES grows: allow and deny per subcommand, each asserting the
    mutation, not only the exit (T8).
    - A wrong `--diff-sha256` leaves no approval and the ledger height
      unchanged.
    - A digest-less call leaves an empty ledger and prints the digest.
  - `release` cases run in a clean `git worktree` of HEAD under the test's
    temporary directory, removed in `finally`. The deny case is the same
    worktree with one modified tracked file.
  - One case runs keyhost's own pinned shipped build (no `--policy-bin`)
    and checks its `--genesis-pin` (RT5).

### C6 — The pin, built and printed

- **Signature:**
  - `make policy-tool GENESIS_PIN_FILE=F`.
  - `policy --genesis-pin` prints 64 lowercase hex digits and a newline.
- **Invariants:**
  - A const fn validates the pin at compile time: one trailing LF is
    removed, then exactly 64 `[0-9a-f]` must remain.
    - Refused: 63 or 65 digits, uppercase, CRLF, an empty value.
    - The all-zero default builds and fails closed at run time, as today.
  - `--build-info` is unchanged (F1, T1). Its consumers are
    tools/provision, sigsum-submit and sigsum-monitor (exact match), and
    the Makefile's `grep -qx`.
- **Control class:** enforceable at run time (no runtime flag changes the
  pin). Against whoever builds the binary, the boundary is D6's
  fail-closed cross-check.
- **Acceptance:**
  - A unit test over the boundary table.
  - One `cargo check` with a malformed pin in its own target directory
    exits non-zero with a needle (T2).
  - A suite case drives `make policy-tool GENESIS_PIN_FILE` end to end;
    another shows a plain `make policy-tool` afterwards prints the zero
    pin (T3).
  - A self-test case removes the const check.

### C7 — The client on WSL2

- **Signature:**
  - `make client` in the amd64 image builds the shipped kzc and kzc-psk
    (`client/target-ship`).
  - `tools/client-setup install` (owner's sudo) creates the users,
    installs the binaries and units, and loads WireGuard. It runs before
    `kzc keygen` (F5).
  - `tools/client-setup export DIR` hands on the keygen entry and rp.pub
    through handoff.
  - `tools/client-setup configure HANDOFF_DIR` installs client.conf and
    the gateway's Rosenpass key, then enables the units.
  - `tools/client-setup clean MANIFEST` and `teardown-rehearsal`: no client
    keys, client.conf or enabled units left by the rehearsal (N8f).
- **Invariants:** client.md's rules: no setcap; key directories 0700,
  owned by the unit users; keygen refuses existing keys.
- **Acceptance:**
  - CLIENT-SETUP-CASES (gate `client`), with the same seam style:
    dry-run, never-overwrite, a populated root.
  - P3 on ul9c covers the rest.

### C8 — `tools/rehearse-deploy`: the whole sequence on the test log

- Committed. It runs C2–C7's commands with throwaway keys, the test log
  and the seams launcher under its own prefix (D10) on gx10, and the
  client on ul9c.
- It asserts each of these:
  - the curl body from the backend through the tunnel;
  - the console lines `policy: accepted version=0 slot=A` and the
    release_seq line;
  - a connect to the swtpm control socket from the session fails with
    EACCES (S1);
  - after a WSL2 restart (`wsl --shutdown`), the units come back and the
    tunnel recovers (scenario 4);
  - a re-provisioning with the delete keys (scenario 3);
  - `git status --porcelain` is empty.
- It ends with `REHEARSAL-OK <commit>`.
- A SEAMS=0 leg with throwaway keys runs everything that needs no
  submission: the release image and package, `release check-image` and
  `verify --fleet --package-node` (T9).
- It tears its prefix down in `finally`. A first step refuses if a
  production path exists, and a last step proves the prefix is gone.
- **Rule:** any change to C1–C7 re-runs it before C9 continues. The
  deviation entry records the commit and the log (T9, T10).
- **P2 and the WSL2 return path** (F23) are proved here, with the real
  .13 MAC, before any production config is made.

### C9 — The production run, at X

| # | Host (who) | Command |
|---|---|---|
| 0 | gx10, ul9c (owner) | `host-check clean`, `client-setup clean` (rehearsal gone); `host-setup install-node`, `manufacture-tpm`, `host-check install` |
| 1 | z1mn (owner) | `keyhost add-operators` → roster.sha256, fleet-id; `record-keys` |
| 2 | gx10 (owner, session) | `host-setup build`; `nodehost template`, `config` → fleet.toml |
| 3 | ul9c (owner) | `client-setup install`, `kzc keygen`, `client-setup export` |
| 4 | z1mn (owner) | `keyhost peers`, `genesis` (read the diff), `genesis --diff-sha256`, `log-bundle` |
| 5 | gx10 (owner) | `host-setup provision clear`, `record` |
| 6 | z1mn (owner) | `keyhost record-sign --work` |
| 7 | gx10 (owner, session) | `host-setup provision nv`; `nodehost package` |
| 8 | z1mn (owner) | `keyhost release`, `log-release` |
| 9 | gx10 (owner) | `host-setup install-release --package`, `host-check start`, `systemctl enable --now kozane-vm` |
| 10 | gx10 (session) | `nodehost client-conf` |
| 10 | ul9c (owner) | `client-setup configure`, then curl to the backend |
| 11 | ul9c (owner) | the monitor: init (`--roster-sha256`), enrol gw1, ack, run → exit 0 (SC60; log side) |

- **Evidence**, in a deviation entry (T11):
  - X and the release manifest's sha256;
  - the seasalp leaf indices of the bundle and the release;
  - the `pin-firmware` output and the `host-check` outputs;
  - the console lines, the curl output, `kzc` status, and the monitor's
    exit status.
- A gate ties the evidence to C10: the recorded manifest sha256 and
  release_seq equal the fixture's. Changing one byte of the record
  reddens it.
- A defect found here gets a fix, a test that is red before the fix (its
  needle recorded) and a C8 re-run. Then the run resumes from the earliest
  affected step.

### C10 — OWN fixtures and gates (the M10 plan's OWN row)

- **Fixtures:** under `tests/fixtures/own/`.
  - The bundle: message, proof, slot, keys-pub.
  - The whole release directory with its proof, and release-pub.
  - The rehearsal release measured about 10.5 MB (`published.img`
    9,453,823 bytes, `kozane-vm` 1,087,160; build/own-rehearsal). The real
    one is measured at step 8. Above 32 MiB the run stops and a deviation
    is raised; there is no reduced form (F15, T12).
- **Gates:** as the OWN row says.
  - UNIT-SIGSUM-WIRE and the oracle, under the production policy.
  - `policy verify --slot` (POLICY-FIXTURES).
  - `verify_release` (UNIT-RELEASE-TOOL).
  - The release refused with a different submitter blob.
  - Each refused with a proof byte flipped, cosignatures cut below quorum,
    and a signed byte flipped.
  - A missing fixture fails by name.
  - One self-test case per negative.
- **Privacy** (S12): each committed field is listed and accepted:
  - the client's public keys and tunnel address;
  - the outside and inside addresses, and the router MAC inside the image;
  - none secret, all device identifiers on a private segment.

### C11 — Documents

- `docs/operations/deploy.md`: the C9 table as the walkthrough, with each
  owner act named.
- host.md, the runbook and client.md describe D1–D4, D8 and D10, and drop
  every instruction to edit the tree (F21):
  - keyhost's init message;
  - runbook Genesis 3;
  - host.md's in-tree `sigsum-submitter.pub`.
- The threat model gains RM10-P1 to P6.

## Probes (slice 0)

| ID | Question | How |
|---|---|---|
| P1 | Do the swtpm sockets in a 0700 `kozane-swtpm` directory refuse everyone else? | as `kozane-swtpm` via setpriv with the key fd: a connect from the session user and from the dev container gets EACCES; root's tpm2 tools complete Startup and an SRK |
| P2 | Does the gateway reach .13 with `outside_router_mac` set to its MAC, and does UDP return into WSL2? | in C8, before any production config |
| P3 | Do the client units run under WSL2? | client-setup with throwaway keys; `systemctl status`, `ip -d link` |
| P4 | Do the distribution's QEMU and swtpm meet host.md on gx10? | versions after `apt update`; `virt-9.0` in `-machine help`; `--key fd=` |
| P5 | Does anything reach gx10 at 192.168.20.10? | `ss -tnp` sampled over a day; the ssh configs and hosts files of z1mn, ul9c and mrx33 |
| P6 | Can tools/provision run as root on the host with prebuilt binaries? | a dry provisioning against P1's swtpm |

## Testing strategy

| Path | Class | Gate / basis |
|---|---|---|
| C1, C2, C7 suites | verifiable-local | `pins` / `client`; root and PATH-shim seams |
| C3, C4, C5, C6 suites | verifiable-local | `transparency`, POLICY-FIXTURES, UNIT-TESTS |
| C1 and C2 on gx10 | blocked-deferred (VE31) | owner runs them; outputs recorded |
| keyhost-docker and nodehost-docker on hosts | blocked-deferred (VE31/VE32) | a docker argv stub covers the mounts locally |
| C7 on ul9c | blocked-deferred (VE34) | no local stand-in for WSL2 systemd; covered by C8 |
| C8 | blocked-deferred (VE31/VE34) | committed script, re-run rule |
| C9 | blocked-deferred (VE31–VE34) | evidence record and the C10 tie gate |
| C10 | verifiable-local | after C9 |
| Closing `make check` and split self-test | verifiable-local | — |

- Every blocked-deferred path is blocked because it needs root on a real
  host or a public submission. The costs are the owner's time, and one
  public entry per artifact.
- New manifest keys: HOST-CHECK-CASES, HOST-SETUP-CASES,
  CLIENT-SETUP-CASES, NODEHOST-CASES, HANDOFF-CASES, plus the growth in
  KEYHOST-CASES, POLICY-FIXTURES and UNIT-TESTS.
- Self-test cases are assigned to their gates' partitions.

## Forbidden patterns

- pattern: `KOZANE_SIGSUM_SUBMIT|--policy-bin|--release-bin|sigsum-testlog|SEAMS=1` in docs/operations/deploy.md, tools/host-setup, tools/nodehost — reason: R4.
- pattern: `--overwrite` near `swtpm_setup` in tools/host-setup — reason: C2 never overwrites.
- pattern: `--clients|--test-negative|--tls-mismatch-blob` in tools/nodehost — reason: test outputs never in a production node.
- pattern: `swtpm-localca` default directory `/var/lib/swtpm-localca` in tools/host-setup — reason: D3's CA lives on a tmpfs.
- pattern: `chmod|chown|cp` applied to `swtpm.key` in tools/ — reason: host.md, root-only fd.
- pattern: the owner's local key directory names (held in the local hook) in committed files — reason: local paths stay local.

## Scope contract

- **SC60:** continuous monitoring is the owner's operation after M10. C9
  runs the monitor once.
- **SC61:** a router on the outside segment, and a second client host
  (RM10-P2).
- **SC62:** an HSM for the fleet keys (RM8-1 stands).
- **SC63:** the x86 qemu self-test partition is infrastructure, not
  deployment.

## User operation scenarios

1. **The owner deploys:** C9 from deploy.md. The only hand acts are the
   ones R2 names.
2. **Someone else deploys** from an unmodified checkout, with their own
   domain, hosts and addresses (D5): no file in the tree is edited.
3. **Re-provisioning gw1.**
   - TPM state present: `provision` with the delete keys brought to gx10
     (D8), then a new package; if the Names changed, a new image and
     release.
   - TPM state lost: `manufacture-tpm`, then provisioning without the
     delete keys, then the same.
4. **The client host restarts:** the units return, and the L8 window
   resets the PSK. C8 proves it.

## Carried-Forward Plan Findings

Round 2 left design-settled wiring findings open. The owner chose
(2026-11-13) to fold the security findings into the plan and carry the
rest into Phase 2 as acceptance items, settled by the tool suites and the
rehearsal rather than by further plan rounds. Each item:

- **Finding** — what Phase 2 must settle — **Anti-Deferral:** why it is
  carried, not dropped.

Items:

- **T15** — declare host-check's and host-setup's `--root` seam (root
  path and trusted uid only); the shipped smoke run asserts absolute
  production paths; `root=/` printed and required in C9 evidence.
  **Anti-Deferral:** fixed in C1/C2's suites; the shape is set, only the
  cases are written in Phase 2.
- **T16** — synthetic pre-install fixtures labelled; the owner's real
  outputs added after step 0 and re-run. **Anti-Deferral:** the real
  outputs cannot exist before step 0.
- **T17, S9/N13 (security)** — every host.md requirement gets a stable
  ID tag, moved into a table by C11; the drift guard fails both ways and
  on value drift. **Anti-Deferral:** a doc-plus-suite change done in the
  C1 slice.
- **T18, A1** — HANDOFF-CASES per form, alignment, case, the 15/16-byte
  boundary and an unreadable secret. **Anti-Deferral:** cases of C4's
  locked control.
- **T19** — D6 cases at each consumer (match, mismatch, missing,
  malformed) and one against a real pinned build. **Anti-Deferral:** cases
  of D6.
- **T20** — keyhost-docker under the docker argv stub (mounts, pin file,
  inside-repo refusal). **Anti-Deferral:** cases.
- **T21** — the release cases use a throwaway repository made with
  `env -u GIT_DIR git init` under the test's temp dir, not a worktree of
  the shared `.git`; `make` shimmed; a real `keyhost release` with
  throwaway keys in C8's SEAMS=0 leg. The same rule for D11's commit file
  in NODEHOST-CASES and host-setup. **Anti-Deferral:** test mechanics.
- **T22** — pinned-build cases run with `policy_target` in the test's temp
  dir; the shared target's sha256 is unchanged across the suite.
  **Anti-Deferral:** test mechanics.
- **T23** — the malformed-pin `cargo check` runs in `transparency` with a
  persistent target under `build/`; its cost is measured and recorded.
  **Anti-Deferral:** a measurement.
- **T24, T26** — the C10 tie gate also requires the committed rehearsal
  log's `REHEARSAL-OK` commit to equal the package commit; the evidence
  block is parseable and every field with a fixture counterpart is tied;
  C8's assertion functions are red-proved on recorded transcripts.
  **Anti-Deferral:** cases of C9/C10.
- **T25** — host-setup cases for teardown's confirm, provision's cleanup
  and stop-on-failure, D8's wipe, install-release's verify-before-install;
  read-only shims allowed in dry-run. **Anti-Deferral:** cases of C2.
- **T27** — gate names corrected: test_provision is PROVISION-FIXTURES in
  `pins`; the policy tool's unit tests are UNIT-POLICY-TOOL; HANDOFF-CASES
  in `transparency`; CLIENT-SETUP-CASES in `pins`, not `client`.
  **Anti-Deferral:** naming, fixed when the keys are added.
- **T28** — `wsl --shutdown` is an owner act in C8 with a resume command.
  **Anti-Deferral:** named in rehearse-deploy.
- **F17 rest** — a first `genesis` call over an existing `--work` refuses
  unless `--restart`. **Anti-Deferral:** one case.
- **N14f (functionality)** — `provision clear` starts swtpm as a
  transient unit with `RuntimeMaxSec`; `record` and `nv` require the same
  InvocationID; `clear` refuses while a stale one runs. **Anti-Deferral:**
  part of C2 provision, cases in its slice.
- **N12 (security)** — C10's privacy list is derived from the fixture's
  fields by a gate that fails on an unlisted field; the router MAC is a
  globally unique hardware identifier and is re-asked of the owner with
  that rationale before C10 commits. **Anti-Deferral:** settled at C10.
- **T14** — host-check and kozane-vm share a fixture tree where they
  overlap, or the reason is recorded. **Anti-Deferral:** settled in C1's
  slice.

## Open items carried into Phase 2 (each settled by a probe)

- **T14 (Minor):** host-check and kozane-vm both judge modes. C1's suite
  shares its fixture tree with kozane-vm's refusal tests where the two
  overlap, or records why not.
- **P4–P6:** outcomes may change C2's and C3's mechanics. If they do, the
  contracts are amended with a deviation entry.

## Go/No-Go Gate

| ID  | Subject                                              | Status  |
|-----|------------------------------------------------------|---------|
| C1  | host-check (install/start/clean)                     | locked  |
| C2  | host-setup (owner's root steps)                      | locked  |
| C3  | provision: fleet inputs and prebuilt binaries        | locked  |
| C4  | nodehost and handoff                                 | locked  |
| C5  | keyhost: operators, peers, genesis, sign, record-sign, release | locked  |
| C6  | the pin, built and printed                           | locked  |
| C7  | client-setup on WSL2                                 | locked  |
| C8  | rehearse-deploy                                      | locked  |
| C9  | the production run                                   | locked  |
| C10 | OWN fixtures and gates                               | locked  |
| C11 | documents                                            | locked  |

## Implementation Checklist

Derived from the code at b91ad95.

### Build-info consumers

The exact-match consumers of `--build-info` are unchanged by C6 (R42,
from `grep -rn build-info tools Makefile`):

- `tools/provision:251`
- `tools/sigsum-submit:95`
- `tools/sigsum-monitor:415`
- `tools/release.py:95,163`
- Makefile:460, 548, 555, 595–599, 622, 639, 648

### Slices

Each slice ships with its suite, its manifest key and its self-test cases.

| Slice | Contracts | Files |
|---|---|---|
| A | C6, D6 consumers, C3 | `tools/policy/src/main.rs` (`--genesis-pin`, the const check), Makefile `policy-tool GENESIS_PIN_FILE`, `tools/provision` (`--record-keys`/`--record-keys-sha256`, `--expect-pin`, the default mksecrets binary path, root work-dir copies), `tools/sigsum-submit` (`genesis_pin`), `tools/sigsum-monitor` (`init --roster-sha256`), tests in `test_policy.py`, `test_provision.py`, `test_sigsum_submit.py`, `test_sigsum_monitor.py` |
| B | C4 handoff, C5 | `tools/handoff.py` (new), `tools/mksecrets` (`spans`), `tools/keyhost` (`check_public` → handoff; add-operators, record-keys, peers, genesis, sign, record-sign, release, log-bundle ledger), `tools/keyhost-docker` (`GENESIS_PIN_FILE`), `test_keyhost.py`, `test_handoff.py` (new) |
| C | C1, C2 | `tools/host-check`, `tools/host-setup` (new), `test_host_check.py`, `test_host_setup.py` (new), host.md requirement IDs |
| D | C4 nodehost, C7 | `tools/nodehost(-docker)`, `tools/client-setup` (new), `test_nodehost.py`, `test_client_setup.py` (new) |
| E | C8 | `tools/rehearse-deploy` (new) |
| F | C11 | `docs/operations/deploy.md` (new), host.md, the runbook, client.md, threat model |

### Reuse

- `tools/keyhost` `run`/`Refused`/`outside_repo`/`fresh_dir`: the idiom for
  the new Python tools.
- `tools/sigsum-submit`'s stand-in seam pattern: all stand-ins or none, and
  SEAMS checks.
- `tests/tools/test_keyhost.py`'s World: the real tools plus the test log.
- `tools/check-selftest`'s `edit()` cases.

### Gates

There is no CI (no `.github/workflows`), so CI parity has nothing to
compare. Every gate is local `make check`.
