# Coding Deviation Log: kozane-m11-operate

## Carried-forward plan findings (Phase 2 Step 2-1, 2026-11-18)

Provenance: every ID below appears in the plan-review record's round 10
(F99, T116, T117 by name; F100-F104, S80, S81 and T118-T122 by range).
Each is fixed in Phase 2 by the slice named; none is deferred.

| ID | Disposition | Slice |
|---|---|---|
| F99 | Fix. Code check confirmed the defect (X's `release.py verify` refuses N by its tree's `crates/release-seq`). Deviation: the v0.3.0 worktree builds and runs the whole M10 prepare/package dev steps, not only three artifacts, because N's verify also needs that tree's mksecrets and measure. | 8 |
| T116 | Fix: the five `upgrade`-under-prefix cases, each red on its mutant. | 7 |
| T117 | Fix: `KOZANE_TEST_ROTATE_AT` read only under `cfg(feature = "test-seams")`; release-build case plus cfg mutant. | 1 |
| F100 | Fix: verdict/finish without client phases. | 8 |
| F101 | Fix: worktree under the prefix's `work/`, `.git` mounted, `git worktree prune` at teardown. | 8 |
| F102 | Fix: the transient unit's name is already in the manifest before boot; `upgrade` restarts that unit. | 7, 8 |
| F103 | Fix. Code check confirmed a live gap: host-setup teardown-rehearsal omits `also=`. One predicate in hostspec, every caller passes `CLIENT_STATE`. | 7 |
| F104 | Fix: VE43 text names REHEARSAL-OK and P8. | 10 |
| S80 | Fix: trust files under the prefix read like `hostspec.read_manifest`; launcher executed from the checked fd. | 7 |
| S81 | Fix: the seed record notes whether console.log was present; the start refuses present-but-absent. `TODO(kozane-m11-operate): S81 seed-witness` until it lands. | 1 |
| T118 | Fix: check_tree refuses a stale `build/host-seams` artifact; `build` fails on a SEAMS=0 artifact there. | 7 |
| T119 | Fix: install-release with a gate-passing prefix refused, no marker; CLIENT_STATE overlap refused. | 7 |
| T120 | Fix: crash after the O_EXCL create, before sidecar 0, then a start that makes gen 0; F75-path mutant red. | 1 |
| T121 | Fix: a complete zero-item child result sends a heartbeat. | 3 |
| T122 | Fix: N's artifacts' sha256 pinned in run state and checked before install. | 8 |

## Implementation deviations

- **P6, `tools/policy` (slice 0):** `rename_noreplace` calls the
  `renameat2` system call instead of libc's wrapper, because musl has no
  wrapper and the monitor's static build links musl. Behavior on glibc is
  unchanged (POLICY-FIXTURES 96, unit 32 green). Not in the plan's file
  list.
- **P6, the build itself (slice 0):** Dockerfile.monitor links Rust with
  the toolchain's rust-lld and self-contained musl and builds sigsum-verify
  with `-buildid=`, so the output does not depend on the build host; the
  context is `git archive` of the commit. Two `--no-cache` builds on gx10
  gave identical sha256, and the binaries ran on ul9c (glibc 2.35) as
  kozane-session: `SEAMS=0` for both tools and the production genesis
  pin. The owner's native ul9c build is the remaining half of P6.
- **P4 (slice 0):** the four blobs are in gx10's NODEDIR
  (`/var/lib/kozane-node/gw1/node`), and none is zero: the runbook's
  "zeroize the audit blob" step was not carried out in M10, and D11's
  reseal needs that blob, so C11 rewrites the step to keep it (D12). The
  reseal itself was not probed: copying the blobs out of NODEDIR was
  refused by the session's permission layer, and moving production's
  `pkg/` aside is D11's own step. It is first exercised by C8 leg 1 on the
  rehearsal NODEDIR.
- **D3, the names (slice 1):** the counter is `console.gen`, a sidecar
  `console.side.<g>` (`gen=<g>\nnonce=<32 hex>\n`), a renamed generation
  `console.log.<g>`, and a header `kozane-vm: generation gen=<g>
  nonce=<32 hex>`. The plan names none of them.
- **D3 step 1 (slice 1):** the counter is replaced by temp file, fsync and
  rename, not fsynced in place, so a torn write can only leave the old
  count (a crash row the table already has), never a corrupt one.
- **C1's crash rows (slice 1):** the hook stops the production handler
  after step k with an error (a per-thread seam in the test-seams build)
  rather than aborting the process, so the unit tests read the state it
  left in the same run.
- **T117 (slice 1):** a child gets no environment (spawn.rs), so the
  launcher reads `KOZANE_TEST_ROTATE_AT` in the test-seams build only and
  passes the threshold to the reader as `serial-reader --rotate-at N`,
  which only that build accepts. "The release build ignores the variable"
  is shown by the SEAMS=0 test build's unit test of the threshold function
  (the host gate's plain run), with the cfg mutant red; a release-build
  boot cannot run under the root-prefix seam.
- **The reader's EOF (slice 1):** found by the launcher integration test:
  the reader's exit makes the SEQPACKET end readable with 0 bytes, which
  the first version read as a malformed request and failed the boot. A
  0-byte read is now the channel closing, and the reader's pidfd decides.
- **Deferred to slice 3:** C1's "`audit-verify` passes across the
  rotation" (F54) and "the remainder fragment reads as a gap cause" (T82)
  are judged on the monitor's reassembled spool, so they land with it.
- **RT9 note (slice 1):** host-setup's seed and reseed-gen parse the
  sidecar and header formats in Python, a twin of rotate.rs. The suite
  builds its fixtures from the Python side; a cross-check against files
  kozane-vm wrote is not in yet (open for slice 3's reassembly fixtures,
  which use the real launcher's output).
- **The seams' home (slice 1):** the crash hook and the threshold
  variable live in `resolve.rs`, the one file check-pins P40 lets carry the
  test-seams cfg; `rotate.rs` calls them. The crash-table unit tests return
  early in the plain (SEAMS=0) run and run in the seams run.
- **install-ship's inputs (slice 2):** the plan names no flags. ship.conf
  is rendered from six flags (gateway, island, ports, both users), and
  each host key is a `.pub` file with the fingerprint the owner compared
  out of band (R2, S13, S32): ssh-ed25519 only, compared in Python
  (`SHA256:` of the blob), never by `ssh-keyscan` at install. An existing
  ship.conf or known_hosts that differs refuses: a pin changes only by
  the owner removing it first.
- **The shipper's install layout (slice 2):** capture-ship reads
  CAPTURE_MAX from crates/layout's source through hostspec, so
  install-ship copies the three files it needs (capture-ship, hostspec.py,
  crates/layout/src/lib.rs) into /usr/local/lib/kozane/ship at their tree
  paths; the unit runs that copy with `python3 -I`. The timer runs every
  minute (the plan names no interval); the service is a hardened oneshot
  writing only the log directory and its state.
- **The rename race (slice 2):** the test hook first ran after console.log
  was opened, which could not show the dangerous window (console.log
  already the next generation when opened). It now runs between the look
  for console.log.<g> and the open of console.log, and the shipper treats
  console.log as g only while console.log.<g> is still absent after the
  open, else it opens the renamed file. This replaces an inode comparison
  that did not cover that window.
- **An acknowledgement of other bytes (slice 2):** added as its own case
  (the inbox answers another sha256): the offset stays, exit 1.
- **GitHub's tag badges (for slice 10, C11):** GitHub shows v0.1.0 and
  v0.2.0 as Verified and v0.3.0 as Unverified. The only cause is whether
  GitHub holds a verification record (API: v0.1.0 `verified_at`
  2026-10-28, v0.2.0 2026-11-08, v0.3.0 `verified_at=null`,
  `reason=unknown_key`): GitHub never verified v0.3.0 before the old key
  (6eAn) was removed from GitHub. All three are signed by that same old
  key. GitHub's badge is not provenance; what vouches for the tags is the
  YubiKey-signed list (1244ae0). The old key is not restored: restoring it
  would also badge tags the session makes with it. C11's README edit says
  so.
- **The monitor state's names (slice 3):** the plan names none. Top level
  gains `version` (2), `releases`, `rebuilders`, `attestations`; each
  gateway gains `spool {streams, copies, refused, failed, examined}`,
  `floor` (seeded 2), `last_accepted`, `causes` (standing), `receipts`,
  `clock {base, since}`, `history` (24 h) and `align`, and loses
  `captures` and `last_received`. Each run writes `DIR/status.json`. A
  state with no `version` is M10-shaped: every command but `migrate` and
  `drop-capture` refuses it, and `migrate` refuses while M10 captures are
  held (their bytes have no generation and offset).
- **K and the quota (slice 3):** `CANDIDATES = 2` streams in all (the
  first copy and the first conflicting one). The quota is per gateway,
  `4 × CAPTURE_MAX`. A hole (an offset past the bytes held, a skipped
  generation) is refused at `receive`, neither stored nor a candidate.
- **Cause codes (slice 3, for slice 4):** `CAUSES` = accounting, log,
  pending, anchor, failed, gap, unaligned, unverified-tail, conflict,
  conflict-flood, spool-quota, spool-timeout, waiting, lagging,
  policy-unavailable, other; each printed `CAUSE <code> <key|-> <detail>`,
  the key being what `clear` takes (exact match), `-` for a cause that
  goes by itself. `unrebuilt` and `mismatch` come with slice 6. Standing
  keys: `GW:BOOT:RESET:RESTART` (unverified-tail), `GW:conflict-flood`,
  `GW:spool-quota`, `GW:policy-unavailable:BOOT:SEQ`.
- **Budgets and the clock (slice 3):** `ACCOUNT_DEADLINE` 900 s,
  `SPOOL_DEADLINE` 1800 s. `WAIT = 4 × HEARTBEAT_S × CHECKPOINT_EVERY`
  (`now − base > WAIT`); lagging over `min(24 h, now − since)` needs
  `window // (2 × HEARTBEAT_S)` verified events, the closing checkpoint
  excluded. `base` is the receipt time of the segment holding the cut's
  last byte; `since` the enrol or migrate time.
- **The child (slice 3):** `sigsum-monitor spool-child` in its own
  session, the job as JSON on stdin, the whole result on stdout; it
  writes nothing. The parent kills the process group at the deadline
  (spool-timeout) and refuses a non-zero exit, an empty, truncated or
  partial result (other); it writes all state and deletes unreferenced
  spool files after the save.
- **A conflict (slice 3):** a stream is verified when audit-verify passes
  and its cut is past the fork. One verified, the other failed: the
  verified one is kept, whichever came first; both: equivocation, the
  first kept; anything else stands as `conflict` until decided or
  cleared. The cut ends at the last signed checkpoint line (judged by
  audit-verify's own parser); an unsigned tail with a later boot raises
  `unverified-tail` and the cut starts at that boot's seq 0. A line cut
  at rotation reads as `failed` (T82), which settles slice 1's deferred
  "audit-verify passes across the rotation".
- **Retention, receipts, downgrade (slice 3):** the read generation's
  bytes are kept to compare a re-sent copy; earlier ones go once read
  past. `last_accepted.receipt` is the receipt of the cut's last segment;
  the split-view race uses the acceptance line's own receipt time. A
  downgrade is judged against the floor in chain order when read and is
  not kept pending.
- **Custodian commands (slice 3):** reprovision refuses while
  `receipts > spool.examined` and keeps floor, last acceptance, causes
  and clock; `failed-spool` replaces `failed-capture` and
  `unexamined-capture`. `drop-spool` and `reanchor` refuse during a
  conflict, `--to` must be a line start at or past the read position, and
  `reanchor` refuses a gateway with no anchor line. `enrol --from-anchor`
  also sets `align`. `match` in status is "yes" only for an attestation
  `{checksum, verdict: "match"}`, a guess at slice 6's format.
- **Seams (slice 3):** `--inbox-uid`, `--spool-quota`,
  `--account-deadline`, `--spool-deadline`, `--audit-verify`,
  `--test-hook {hang,crash,empty,truncated}`, SEAMS=1 only; a case shows
  the shipped builds refuse them.
- **Not in slice 3:** replay (T56) needs recorded log responses and a
  replay mode in `fetch`; deferred. There is no lock between concurrent
  commands (as in M10): the tick runs `receive` and `run` in turn.
- **The log side's order (slice 3, review):** `account` advanced a log's
  view before adding its findings, so ACCOUNT_DEADLINE's alarm between
  the two would lose a finding for good. The findings are written first.
- **Red-proofs repointed (slice 3):** `monitor-chain-per-capture` and
  `monitor-downgrade-order` go with the code they guarded (the floor's
  downgrade is `monitor-floor-downgrade`); `monitor-global-freeze` now
  freezes the log views in `run`, since the logs are saved before the
  spool; `monitor-anchor-new-key` had broken with slice 3a's shared
  anchor parse and is re-anchored there.
- **The rebuild message (slice 5):** `sigsum_wire::rebuild_message(attestation,
  signature)` = `SHA-256("kozane-rebuild-v1\0" ‖ attestation ‖ sig)`, the
  sig its raw 64 bytes. C7's "law" is a unit test, not a tools/laws
  system: over every split of the same bytes, the bundle, release and
  rebuild messages are pairwise distinct.
- **The attestation's signature check (slice 5):** the plan names only
  `check-rebuild-proof`. T63 needs the signature checked before
  `sigsum-submit --rebuild` logs anything, and sigsum-submit holds no
  Ed25519 code, so `release check-rebuild-sig --pub FILE --attestation
  --sig` does it: the rebuilder key is an OpenSSH `ssh-ed25519` line, the
  key and R must be sound points (as a leaf signature's are), the domain
  line must come first, the sig must be 64 bytes. An attestation is
  bounded to 4 KiB (`ATTESTATION_MAX`).
- **`check-rebuild-proof`'s shape (slice 5):** `--submitter FILE
  --attestation --sig --proof`, the proof canonicalised as `check-proof`
  does (one shared helper) and verified over the rebuild message under
  the compiled-in trust policy; it writes nothing, and refuses the
  all-zero placeholder submitter. It does not check the attestation's
  signature: the monitor does that under the enrolled key (D17).
- **`sigsum-submit --rebuild DIR --keys-pub FILE` (slice 5):** DIR holds
  `attestation` and `attestation.sig`; `--keys-pub` is the rebuilder's
  signing key line; the config names the rebuilder's own submitter key
  (F43). Both files are copied before the check, as a release's are.
- **C7's cross-check (slice 5):** made through `release
  check-rebuild-proof` (which is `sigsum_wire::verify`, the code
  `sigsum-wire-check` wraps) rather than `sigsum-wire-check` itself: the
  submit suite takes the message the Python producer logged, has the test
  log prove it, and requires the real test-seams verifier to accept the
  proof over the attestation. The Python consumer (the monitor's
  `receive-attestation`) joins this in slice 6.
- **O1's interface (slice 4):** the alert service is not chosen, so the
  production adapter is a minimal HTTP interface: kozane-notify POSTs the
  payload as `text/plain` to `url=` from `/etc/kozane/notify/notify.conf`
  with `Authorization: Bearer <token>`, the token read from
  `/etc/kozane/notify/token` on every delivery. Both files are 0400
  kozane-notify in a 0700 directory and refused on any group or other bit.
  No redirect is followed (http.client, not urllib), so the token never
  reaches another host; a 2xx within ADAPTER_TIMEOUT, under one SIGALRM
  deadline over the whole exchange, is the only success; https is required
  except http to the loopback. The suites use a local stub of this interface
  and a file notifier (seam `notify --deliver-file`). Once O1 is chosen, its
  adapter replaces `deliver_http` behind the same verdict contract.
- **The names (slice 4):** accounts kozane-mon, kozane-notify, kozane-inbox
  and group kozane-notify-clients, ids N..N+3 from `--uid-base N` (the
  explicit uids C9 step 1 needs); inbox
  `/var/spool/kozane/inbox/{segments,state}` on
  `var-spool-kozane-inbox.mount`; state
  `/var/lib/kozane-mon/{state,tick.json}`; keys
  `/etc/kozane/inbox/authorized_keys` with the sshd drop-in
  `/etc/ssh/sshd_config.d/60-kozane-inbox.conf`; socket
  `/run/kozane-notify/notify.sock`. The plan names none of these.
- **The checkout (slice 4):** install neither copies the tree nor takes a
  tree flag: it requires the checkout it runs from to be writable by root
  alone (hostspec.check_tree over tools/, crates/ and build/), and the units
  and the forced command run that checkout with `python3 -I` (D7/S15: a
  root-owned checkout of the D18 tag).
- **The protocol (slice 4):** one SOCK_SEQPACKET request and answer per
  tick; kozane-notify checks SO_PEERCRED against kozane-mon and answers
  `delivered` only after the service's verdict. `tick --unit-failed` is the
  OnFailure= handler rather than a fifth subcommand.
- **The tick's own causes (slice 4):** `receive-failed`, `inbox-refused` and
  `tick-failed`, enforced by kozane-notify beside CAUSES. Count-cap, size
  and header refusals all count into the inbox's `refused`.
- **New vs standing (slice 4):** "standing" means the identity was in the
  last delivered notification; the tick state is saved only after
  `delivered`, so an undelivered alert stays "new". An item's gateway comes
  from the `gateway <name>` text in the monitor's detail, else `-`; a
  finding's kind and every detail text stay out of the payload (S22).
- **Inbox order (slice 4):** a gateway's later entries wait behind its
  failed entry (they would be holes). Names that are not entries raise
  `receive-failed`. Dot-temp files left by a crashed receive are not reaped;
  they count against the cap and so surface as refusals.
- **Budget scope (slice 4):** the inbox receives are outside D5's sum and
  run in the 720 s margin (3540 - 2820). The period is `OnCalendar=hourly`
  (3600 s), the only calendar value accepted.
- **Pins (slice 4):** authorized_keys, notify.conf and the token are never
  rewritten (remove one first to change it), as in install-ship; one key or
  gateway named twice refuses.
- **Seams (slice 4):** `--root`/`--trusted-uid` as in host-setup, refused as
  root; under them every chown lands on the caller's own ids and the WSL
  check reads `--root`'s /proc and /mnt (T42). tick takes `--monitor`,
  `--monitor-arg` and `--notify-timeout`; notify takes `--deliver-file` and
  `--adapter-timeout`; all are refused unless seamed.
- **The WSL check (slice 4):** "mode 077" is read as drvfs `umask=077`: no
  group or other bits on /mnt/c. An absent /mnt/c or /mnt/wsl passes;
  /mnt/wsl refuses on a kozane owner, an other-write bit, or a group-write
  bit on a kozane gid.
- **Left to C8 and later (slice 4):** the real OnFailure= under a timeout
  kill (T59, C8 leg 7); real ownership, setgid, the loop mount and `Match
  User` (`sshd -T -C user=kozane-inbox`) (C8 leg 5, C9 step 1); the leg 5
  deny probes, which need real accounts; a rehearsal prefix for the WSL
  check run as root (slice 8); the suites under python 3.10 (P8; both files
  parse with `feature_version=(3,10)`); the check-pins forbidden-pattern
  rules (slice 9). No case runs the real sigsum-monitor (the tick uses a
  stand-in); one case runs the real capture-ship through a fake ssh into the
  real `receive`.
- **The rebuilder enrolment (slice 6):** `enrol-rebuilder NAME --pub F
  --pub-fingerprint SHA256:B64 --submitter F --submitter-fingerprint
  SHA256:B64`; each key is refused unless its OpenSSH SHA256 fingerprint is
  the compared one (S37's act, as install-ship's). A name is enrolled once;
  the two keys must differ and neither may be enrolled already, so a key
  names one rebuilder in one role. `state["rebuilders"][NAME] = {pub,
  submitter, time}`; the submitter key is watched from enrolment.
- **receive-attestation (slice 6):** `receive-attestation ATTESTATION SIG
  PROOF`, the files copied first (bounded at 4096 bytes, 64 bytes, 64 KiB).
  Order: `rebuild_attestation.parse` (the shared module tools/rebuild
  renders through: domain line, `ct`), an acked release's manifest_sha256,
  that manifest's commit, `release check-rebuild-sig` under each enrolled
  signing key in name order (the first that verifies is the identity), then
  `release check-rebuild-proof` and sigsum-go's `sigsum-verify --raw-hash`
  under that rebuilder's submitter key with the monitor's trust policy. Any
  refusal exits 2 with the state unchanged; the same leaf again changes
  nothing.
- **sigsum-verify in the monitor (slice 6):** the default is
  `/opt/sigsum/bin/sigsum-verify` with its version record `SOURCE` two
  levels up (v1.0.0), as release.py's; a missing tool, another version, or
  an exit other than 0 or a proof refusal is no verdict and refuses. The
  seam is `--sigsum-verify BIN`, SEAMS=1 only. D7's install on ul9c must
  place both files.
- **Findings, not causes (slice 6):** `unrebuilt`, `mismatch` and `ct-fail`
  are findings (exit 1), so `CAUSES` and kozane-notify's code set are
  unchanged (this replaces slice 3's expectation of `unrebuilt` and
  `mismatch` as cause codes). `mismatch` and `ct-fail` are raised by
  `receive-attestation` at once; an attestation that met every other
  condition is recorded and its leaf accounted (its `unaccounted` finding
  removed), counted only when `result=match` and `ct=pass`; one failing any
  condition is refused and its leaf stays `unaccounted`.
- **unrebuilt (slice 6):** `run` adds it after the log side and before the
  first save, for each acked release with no counted match once `now - ack
  time >= REBUILD_GRACE` (604800 s). A counted match removes it; one
  `clear`ed is not raised again (its id is stable). `status`'s match is
  "yes" only for a recorded attestation with `result=match` and `ct=pass`
  (T72).
- **The rebuild fixture (slice 6):** the monitor suite's rebuilt release is
  signed by hand (`test_release.signed_release`) at a fixed commit, since
  `make` names this tree's commit, possibly `-dirty`, which no attestation
  can name. T53's one-verifier cases use a sigsum-go stand-in through
  `--sigsum-verify`; the allow case uses the real
  `/opt/sigsum/bin/sigsum-verify`.
- **What a rebuild compares (slice 6):** compared: boot_desc_sha256,
  cargo_lock_sha256, commit, dev_image, firmware_sha256, kozane_vm_sha256,
  loader_img_sha256, pcrs, release_seq. Excluded by name: kani and verus
  (dev image tool versions, which dev_image fixes), version (a label), seams
  (the signing verifier). The launcher is rebuilt in the build container by
  `make host-launcher`, the recipe of release.py's KOZANE_VM_BIN (host/,
  `--release`, no `--features`, target `BUILD/host/target`), under X's
  `host/rust-toolchain.toml` channel set per command, since the container's
  RUSTUP_TOOLCHAIN is the root nightly. host/rust-toolchain.toml is not in
  the frozen identity set, so a release whose host channel differs from X's
  attests `mismatch:kozane_vm_sha256` rather than being refused. A dev_image
  other than X's Dockerfile is refused before any build, not attested as a
  mismatch.
- **The rebuild's mounts (slice 6):** the build container mounts the output
  directory at the tree's `build/` (`/work/build`, the Makefile's BUILD):
  `tools/ct-gate` and `ct_record promote --root .` write `$root/build`
  whatever BUILD says, and the source is read-only. The source is at `/work`
  and CARGO_HOME (the fresh volume) at `/home/dev/.cargo`, the dev
  container's own paths, so the build sees the paths the release was built
  at; Docker seeds the empty volume with the image's `bin/`. The commit's
  tree is exported by `git archive <commit>` from X's clone, without a
  worktree.
- **The rebuild's image (slice 6):** `rebuild` takes D18's `--no-cache` dev
  image by ID (`--image sha256:...`; a tag is refused, checked with `docker
  image inspect`) and builds none. The per-rebuild fresh state is the cargo
  volume (a random name; an existing one refuses).
- **The rebuild's checks and keys (slice 6):** the release's files are
  copied into WORK/release, and that copy is what `release verify` checks
  and the attestation names. Rebuilder keys come from `rebuild init`: the
  signing key from openssl (Ed25519, signed with `pkeyutl -rawin`), the
  submitter key from sigsum-key. `rebuild verify` exits 0 only for an
  authentic match with ct=pass. The CT value is `make ct`'s exit status as
  the build container recorded it. Reachability: an ancestor of X's HEAD, or
  of the commit of a tag object in X's pre-M11 list present in the clone.
  `rebuild` does not check the ack; the monitor's D17 does.
- **The fetch (slice 6):** `cargo fetch --locked` over the workspace,
  `tools/ct-harness` and `host/` manifests (host/ under X's host channel),
  plus `-Zbuild-std` fetches for `aarch64-sel4-microkit` and the ct-harness
  JSON target, all into the one fresh CARGO_HOME volume, network `bridge`.
  These commands and the real build script have run only against the suite's
  fake docker; C8 leg 3 is their first real run, which also first shows
  whether the rebuilt kozane-vm and image are byte-identical to the shipped
  ones.
- **package --descriptor-only (slice 6):** build()'s steps 1-2 moved into
  `descriptor()`, which both modes call. It takes only `--out --system
  --policy --image --search-path --board --config --microkit`; any secret or
  package input with it is refused. It skips the kernel, waiver,
  lock-binding and CT checks (F61, F81) and keeps the OUT-path check and the
  staging flow; OUT holds boot.desc alone.
- **The rehearsal prefix's gate (slice 7):** hostspec.prefix_gate checks the
  path (parents, the prefix, each component down to the launcher and to each
  trust file) before opening the launcher with O_NOFOLLOW and running it as
  `/proc/self/fd/N --build-info`, whose first line must be `SEAMS=1`; trust
  files under the prefix are read by `read_root_only`. `CLIENT_STATE` and
  `parent_problems` now live in hostspec; rehearse-deploy and client-setup
  alias them. Every client-state path also lies under a SYSTEM_DIRS entry
  (/etc, /var/lib), so `also=CLIENT_STATE` cannot change a verdict today and
  has no red-proof.
- **build/host-seams (slice 7):** `make host-seams` builds three seams
  artifacts in one target directory: kozane-vm, release and the policy tool,
  the last because write-slot under a prefix runs `policy verify` over
  test-log proofs. `host-setup build` refuses unless each reports SEAMS=1;
  BUILD_COMMIT and check_tree cover them. The pins and transparency targets
  now depend on `host-launcher`: the gate's SEAMS=0 side runs the real
  release launcher.
- **upgrade (slice 7):** install-release and upgrade share `install()`;
  install-release takes `--prefix` only to refuse it before anything else
  (S79). Production upgrade is install-release's steps (the counter seeded)
  and `systemctl restart kozane-vm.service`. Under the prefix: the gate, the
  envelopes verified by the seams verifier, the release's own kozane-vm
  checked (sha256, SEAMS=0), pin-firmware from a private copy of the seams
  launcher with `--root-prefix`, the launcher installed and the counter
  seeded under the prefix, the installed bytes read back, no host-check, and
  `kozane-rehearsal-vm.service` stopped and started again by systemd-run
  with rehearse-deploy's properties.
- **write-slot's inputs (slice 7):** `write-slot FILE --status EXPORT
  --fleet F --keys-pub DIR [--prefix P]`, with EXPORT.sig beside EXPORT. The
  gateway is root's ship.conf's; the last export taken is recorded in
  `/var/lib/kozane/status-seen` and an equal time is accepted. It also
  refuses when the current slot's version is not the export's last
  acceptance. `policy verify --slot` now prints `policy: prev_sha256=<hex>
  body_sha256=<hex>`, parsed in hostspec.slot_fields, so tools/host-setup
  holds no `--slot` literal; slice 9's forbidden pattern targets
  host-setup's own options.
- **retire-package's inputs (slice 7):** the set-aside copies are
  `NODEDIR/pkg.old` and `pkg-public.old`. They are removed only when the
  export verifies, the fleet node's `last_accepted.release_seq` equals this
  tree's RELEASE_SEQ (equality, not `>=`), a release in the export has
  `commit` equal to `pkg-public/commit` with `match: yes`, the set-aside
  copy is not of the current commit, and the export is not older than
  NODEDIR/status-seen; otherwise it keeps them and exits 1. It runs on the
  host, outside nodehost-docker (/etc/kozane is never mounted there), with
  the `--root`/`--trusted-uid` seam.
- **The evidence signer (slice 7):** exports verify under the
  allowed_signers principal `github.com@jpng.jp` (D18's), namespace
  `kozane-evidence`, with `/usr/bin/ssh-keygen` by absolute path, on a
  private copy.
- **Left to slices 8 and 10 (slice 7):** rehearse-deploy installs ship.conf
  and the test signer's allowed_signers under the prefix before write-slot
  or retire-package run there; the v0.3.0 worktree, legs 1-7 and
  KOZANE_TEST_ROTATE_AT; C5's QEMU rows (N+1 accepted under the floor
  bundle, N booted to BelowFloor, the gap's reanchor) and C4's rows needing
  the real launcher or N's tree. The runbook's Code patches section and the
  deploy/host text are slice 10's.
- **M10's client phases removed (slice 8):** rehearse-deploy is gateway-only
  (F100): no client-keys, client, resume or client-teardown, and the finish
  verdict reads no client results. Its phases are prepare, gateway, upgrade,
  fence, migrate, reprovision, seams0, teardown and finish. deploy.md's
  rehearsal section was rewritten so test_deploy_doc parses it; the
  check-selftest entries for the removed client code are retired.
- **The rehearsal's test log (slice 8):** sigsum-testlog's `proof` proves a
  message in a tree of filler leaves, which no monitor can follow. The
  rehearsal's stand-in (`rehearse-deploy _standin`) appends every logged
  message to work/testlog/entries.json and proves it at index n-1 of the
  tree of all n messages; a dev step writes the same entries as the
  monitor's `file://` log before each monitor run.
- **The rehearsal's monitor and feed (slice 8):** legs 1-2 run X's
  sigsum-monitor directly with its seams: state in the work directory,
  `build/host-seams`'s release bin, the roster-pinned `build/rehearsal`
  seams policy (the host-seams policy has no genesis pin, which the monitor
  checks), `--inbox-uid` root. The console reaches it through capture-ship's
  own `run` over the prefix, its ssh `send` replaced by a local
  `sigsum-monitor receive`; the shipping units and ssh hops stay leg 4's.
- **The test signer (slice 8):** the prefix allowed_signers line names
  `github.com@jpng.jp` with `namespaces="kozane-evidence"`, because
  `verified_status` verifies for that principal only; the key is a throwaway
  ed25519 key in work/signer, and the export is the monitor's status.json
  signed with `ssh-keygen -Y sign -n kozane-evidence`. prepare also installs
  the prefix ship.conf (gateway gw1).
- **N's package and pins (slice 8):** N's package is made by v0.3.0's
  nodehost in an interpreter of its own, so N's modules never mix with X's
  hostspec. The ledger's one peer is `kzc keygen` of the kzc-seams build
  under a root prefix. N and N+1 share one throwaway key directory, because
  upgrade refuses differing release-keys. N's three builds are pinned at
  prepare; its release files, release-pub and envelopes at gateway, checked
  before install (`n-pinned`, T122). The dev container also mounts this
  tree's .git at its own path, for N's worktree (F101).
- **migrate's leg (slice 8):** v0.3.0's own sigsum-monitor builds an
  M10-shaped state; on a copy X's monitor refuses `run`, the first `migrate
  --release` changes the state, the second changes nothing, and a migrated
  `run` may exit 2 (an empty spool can raise `unaligned`).
- **Phases for legs 2-5 and 7 (slice 8):** rehearse-deploy gains
  `below-floor`, `rebuild`, `loopback`, `ship` and `ticks`, run in that
  order between `fence` and `reprovision` (`migrate` after `rebuild`); every
  `LEG_CHECKS` name now has a phase, so `finish` no longer refuses for an
  unbuilt leg. None of these phases has run as root yet: their checks are
  proven on synthetic transcripts only.
- **Rehearsal accounts in the manifest (slice 8):** the manifest takes `user
  <name>` and `group <name>` lines, names matching
  `kozane-rehearsal-[a-z0-9-]{1,15}` only (hostspec's parser is the one
  check); teardown-rehearsal runs `userdel`/`groupdel` (exit 0 or 6) and
  removes each manifest unit's file from `/run/systemd/system`;
  rehearse-deploy's `accounts-removed` teardown check reads passwd and group
  afterwards. `host-check clean` gained no account check.
- **N's own root (slice 8):** the "sibling root" is `P/n-root`, inside the
  prefix so teardown removes it: `install-node --prefix`, the prefix's swtpm
  key, N's media, launcher and pin, the prefix's current slots and the
  envelopes of `pkg.old`. Sharing the swtpm is a rename of the prefix's
  swtpm state directory under n-root for the boot and back in a `finally`;
  the captured boot moves the prefix's log directory the same way, so N
  appends to the current generation and the shipper's stream stays one.
- **reanchor's position (slice 8):** `--to` is the current generation after
  N+1's restart, at its header line's length (the boot's first guest byte);
  the run after reanchor must exit 1 with the discontinuity finding and no
  gap.
- **No trust-policy seam in tools/rebuild (slice 8):** none was needed:
  `--release-bin` verifies under the test policy and image.toml names the
  tree's `test.policy` by its container path. The rehearsal passes inputs
  with image.toml's node-directory paths made relative and only the files it
  names, never the node directory's secrets.
- **Who runs the rebuild (slice 8):** tools/rebuild's containers write
  `--work` as the dev image's user, so the phase runs it with setpriv as the
  user who invoked sudo, over `P/rebuild` (theirs, filled by root first) and
  a clone of the tree given as `--x`. The image is the dev image present
  (`kozane-dev:latest`'s ID), not a `--no-cache` build.
- **The rehearsal's rebuilder (slice 8):** a throwaway openssl Ed25519
  signing key made as `rebuild init` makes its own; its Sigsum submitter key
  is the test log's one submitter key, because the stand-in signs every leaf
  with it. F43's separate key is the suites'.
- **The loopback (slice 8):** `monitorhost install --prefix` makes real
  accounts `kozane-rehearsal-{mon,notify,inbox,hop}` and group
  `kozane-rehearsal-notify-clients` (uid base 59980), an sshd of its own on
  127.0.0.1:51822 serving both hop aliases under one host key, and units in
  `/run/systemd/system`, never enabled, no timer. The unprivileged commands
  run under monitorhost's `--root P --trusted-uid 0` seam, with
  `P/etc/passwd` and `group` mapping the production names. The inbox has no
  filesystem or quota of its own. The WSL check is not run, and the
  install's line saying so is `wsl-check`.
- **install-ship and capture-ship under a prefix (slice 8):** one service in
  the runtime directory, no timer, started by the rehearsal; `capture-ship
  --prefix` gates on the prefix's launcher and ship.conf
  (`trust_files=(H.SHIP_CONF,)`), while `install-ship --prefix` uses the
  plain gate because it may be the one writing ship.conf.
- **capture-ship's test hook is the CLI seam's alone (slice 8):** the hook
  was armed by `seam.seamed`, which a seam rooted at a prefix (as root, or
  rehearse-deploy's `feed()`) also satisfies; it is now armed only by
  `main()` from `--root/--trusted-uid` (`TEST_SEAM`).
- **The tick's monitor stand-in (slice 8):** the tick unit's `--monitor` is
  a root-owned script under the prefix that execs sigsum-monitor with the
  test seams read from `P/etc/kozane/tick/args`, and sleeps while
  `P/etc/kozane/tick/hold` exists, so that T59's kill lands mid-tick.
- **The notification stub (slice 8):** a transient unit, HTTP on
  127.0.0.1:51823, behind the real kozane-notify and the production adapter;
  it records each POST and whether it bore the token, and answers 503 on
  demand.
- **Leg 7's inputs (slice 8):** the legs' standing findings are
  custodian-cleared with a reason before the heartbeat tick; the new finding
  is an unaccounted leaf logged on the test log; `waiting` comes from the
  monitor's `--now` set past WAIT with the test log re-timed.
- **drop-spool at the read position (slice 8):** leg 4 runs `drop-spool
  --to` the stream's current read position (the command, its record, the
  next run); dropping held bytes would open a gap needing a second reanchor.
- **The monitor's state moves (slice 8):** `loopback` copies
  work/monitor/state to the rehearsal kozane-mon's directory; from then on
  only the tick and that account run the monitor, so root-run monitor legs
  (1, 2, 3, 6) come first.
- **One service text for production and the prefix (slice 8):** `SHIP_UNIT`
  is now `ship_unit()`; `ship_unit(P)` is the same hardened service with
  only ExecStart and ReadWritePaths under P, so leg 4 exercises
  install-ship's real unit. A new case pins production's unit text whole.
- **A prefix must be unit-safe (slice 8):** `install-ship --prefix` refuses
  a prefix outside `[A-Za-z0-9._/-]` after the gate and before any write;
  the prefix is written into ExecStart/ReadWritePaths, where a blank, `%` or
  `$` would be read by systemd as more than a path.
- **Teardown order (slice 8):** units stopped, runtime unit files removed,
  `userdel` for every user, then `groupdel` for every group, and only then
  the paths and the prefix. A `userdel`/`groupdel` exit other than 0 or 6
  stops teardown with the prefix and manifest still there, so it can be
  re-run. A group removed by `userdel` as the user's own group answers 6 at
  `groupdel` and is accepted.
- **`rotate_at` is validated (slice 8):** `start_rehearsal_vm` refuses
  anything but a positive `int` (bool and str included) before systemd-run.
- **logrotate check stays production's (slice 8):** under `--prefix` the
  refusal still looks at the host's `/etc/logrotate*` for `/var/log/kozane`;
  a rule naming the prefix's log directory is not looked for.
- **`--sshd-port` is bounded to 1024-65535 (slice 8):** the loopback sshd
  never takes a well-known port; the plan named no range.
- **The hop's Match block is tighter than the plan's list (slice 8):** it
  also sets `AllowStreamLocalForwarding no` and `PermitUserRC no`, and its
  key line is `restrict,port-forwarding,permitopen=...`.
- **The hop's key file is a pin (slice 8):**
  `P/etc/kozane/hop/authorized_keys` is refused when it exists and differs,
  like the inbox's; the host key is made once and both halves must be
  removed to renew it.
- **The loopback's budget check uses production's timer (slice 8):** there
  is no timer under a prefix, so `budget_problem` runs on the rendered
  rehearsal tick unit against production's `kozane-monitor.timer` text.
- **The loopback renders its paths and seam through the Host seam (slice
  8):** `install --prefix` writes `--root <host.p(P)> --trusted-uid
  <seam.trusted_uid>` and `host.p`-resolved paths into the forced command,
  the sshd configuration and the units. As root this is exactly `--root P
  --trusted-uid 0`; under the test seam it is where the suite's files really
  are, so the suite runs the forced command and each unit's ExecStart
  exactly as rendered.
- **The suite substitutes the prefix's ids before the end-to-end cases
  (slice 8):** under the seam every chown lands on the caller, so after
  asserting that `P/etc/passwd` and `P/etc/group` carry ids N..N+3, the
  suite rewrites them to its own uid and gid before running receive, notify,
  tick and the OnFailure handler. The mapping to the real rehearsal
  accounts' ids is exercised only by the root rehearsal.
- **The rehearsal notify unit keeps production's `[Install]` section (slice
  8):** it shares production's template; the unit is never enabled, so the
  section is inert.
- **The documents' order (slice 10):** deploy.md runs `host-setup
  install-ship` before `monitorhost install`, the reverse of C9 steps 1–2,
  because `monitorhost install --ship-key` is required and only
  `install-ship` makes that key. The shipper's runs fail and resend until
  the inbox and the hop exist.
- **Code patches (slice 10):** the runbook follows C9's order (sign,
  package, release and ack, rebuild, upgrade, retire-package, the pin
  refusal, the fence). The rebuild may run any time after the ack but must
  be counted before `retire-package`.
- **By hand, no tool (slice 10):** placing the static `release`, `policy`,
  `sigsum-verify` and `/opt/sigsum/SOURCE` on the monitor host; the
  trust-field comparison before `migrate`; the `kozane-hop` Windows account;
  finding a boot's `GEN:OFFSET` for `reanchor`. The documents say so in each
  place.
- **reseed-gen's reach (slice 10):** the three first-start refusals (counter
  0 with a `console.log.*`, with a header-bearing console.log, and S81's
  missing log) name `reseed-gen`, which refuses them because no sidecar
  exists. host.md records that no tool recovers these states.
- **The ledger path (slice 10):** `init` records each ledger copy's absolute
  path and `migrate` keeps it, while `kozane-monitor.service` runs with
  `ProtectHome=yes`. deploy.md requires the copies outside `/home`; a
  migrated state has no command to move the path.
- **test_deploy_doc's reach (slice 10):** a bare fenced block of host.md and
  the runbook is commands. `[Unit]` blocks and blocks opened as `text`,
  `toml` or `sh` are not parsed, and their number is pinned per document.
  Inline spans are held to subcommand and flag names only. What
  sigsum-monitor refuses only at run time is a table in the test, tied to
  the tool by a drift case over its refusal texts.
- **Left as they were (slice 10):** host.md's `[HC-log-quota]` wording (read
  by host-check's drift guard), the runbook's "Moving a fleet to M10" (an
  M10 procedure that speaks of captures), and deploy.md step 11's glibc
  bullet.
- **PLAN.md (slice 10):** the M11 row is written as "in progress"; it is
  reworded at closing, once C8, C9 and C10 are done.
- **The reviewed commit (slice 9):** D18's "its commit equals X's" is read
  as: the tag object's commit equals the commit the owner reviewed, which
  the script takes as a fourth input beside the tag, the URL and the new
  directory. A signed tag on any other commit refuses. The tag object must
  be annotated; a lightweight tag refuses before verify-tag with its own
  text.
- **D18's environment (slice 9):** every git and ssh-keygen step runs
  through one `clean()` wrapper with `PATH=/usr/bin:/bin`; a host whose git
  lives elsewhere changes that value. `status` runs with
  `--untracked-files=all --ignored`, so a carried-over `build/` refuses too.
  The destination must not exist. The docker steps are `make -C
  <checkout>/docker verified oid=<oid>`, run from the checkout once it is
  verified.
- **verified and keyhost-docker (slice 9):** `make -C docker verified`
  refuses an existing `kozane-cargo-<oid>` volume before it removes the
  `kozane-dev` container, builds `--no-cache`, tags the image
  `kozane-dev:<oid>` (so a prune keeps it) and prints `KOZANE_IMAGE` and
  `KOZANE_TAG_OID`. keyhost-docker requires both: the image as `sha256:<64
  hex>` only, so every tag refuses, not only `:latest`; the volume is the
  oid's. It does not check that the volume exists. `build`, `run` and
  nodehost-docker are unchanged.
- **Where the D18 cases run (slice 9):** test_deploy_doc runs deploy.md's
  one `sh` block as written, its four inputs and the allowed-signers path
  filled in, against a throwaway repository, two throwaway signers and a
  docker stub. The dirty-checkout cases insert one line before the status
  check, because a fresh clone cannot be dirty by itself. The keyhost-docker
  and `verified` cases are in the same suite, in the pins layer.
- **The freeze by digest (slice 9):** P47 pins the seven frozen files by the
  sha256 they have at 6d2deba and refuses a file added to crates/limits,
  instead of `git diff --quiet 6d2deba HEAD`: check-pins has no git rule,
  and its fixtures and the self-test run on copies without a repository.
  Thirteen older fixtures that edit a frozen file now expect P47 beside
  their own rule.
- **The forbidden patterns (slice 9):** P48 holds all ten. host-setup's four
  flags match as whole flags, so `provision`'s `--slot-a` passes.
  `M10_RELEASE_SEQ` is allowed in its definition and as the floor seed in
  `cmd_migrate` and `fresh_gateway`. `result=match` is the literal plus the
  shape of rebuild's one `"match" if diff is None else`. The monitorhost
  shell patterns apply to the whole file. The token rule reads monitorhost
  by `ast`: no name or string holding `token` in a list, a tuple or an
  `env=` argument. `tools/check-pins` and `tools/check-selftest` are not
  read.
- **The tag-list gate (slice 9):** P49 verifies
  docs/kozane-release-tags-pre-m11.txt against its .sig under the key that
  signature carries, held as a constant in check-pins, in `kozane-tags`. It
  is a regression pin (S26); the owner compares that key's fingerprint with
  the hardware key's once. No copy of the list goes under
  tests/fixtures/own.
- **Left to C9 and later (slice 9):** C10's OWN fixtures (release 3, the
  floor bundle, the attestations, the published rebuild inputs) and their
  gates.
- **files.rs untouched (review 1):** the Implementation Checklist lists
  host/crates/kozane-vm/src/files.rs for slice 1; rotate.rs reuses its
  `check_meta` and `read_bounded` as they are, so the file is not in the
  diff (F16, T14).
- **One command at a time writes the monitor's state (review 1):** every
  sigsum-monitor command but `init`, `status` and `replay` takes an
  exclusive, non-blocking lock on DIR/lock before it reads anything, and
  `run` holds it for its whole duration; a command that finds it held exits
  2 naming the holder and changes nothing. A tick that meets a custodian's
  lock reports the cause `busy` (`receive-failed` for an inbox entry) and
  does the work at the next tick.
- **`drop-segment` (review 1):** a new custodian command takes one inbox
  entry that `receive` will never accept out of the inbox: the bytes go to
  DIR/quarantine (at most 8 entries), the cleared log takes the reason,
  sha256 and length, then the entry is removed. The tick never deletes an
  entry by itself and alerts `receive-failed` until then; `conflict-flood`
  counts an entry once.
- **`clear` of a conflict's first stream keeps the second readable (review
  1):** a kept stream that began behind the read position is read from where
  it began to differ; the next run reports `gap` and `reanchor` recovers it.
- **Every restart leaves `unverified-tail` (review 1):** decided for D2 as
  written: a boot that ended without a signed checkpoint over its end is a
  standing cause keyed `<node>:<boot>:<reset>:<restart>` of the boot that
  began, also when the old boot's last checkpoint and the new boot arrive in
  one cut and for the first boot after a rotation or enrolment.
- **Each gateway's spool is verified in a process of its own (review 1):**
  the 30 minutes are shared equally, a gateway that passes its share is
  `spool-timeout` for that gateway alone and a child that dies is that
  gateway's `other`; the inbox's 32 entries are likewise shared equally
  between the enrolled gateways, so one gateway cannot leave another
  unverified.
- **`run` sweeps what its state does not name (review 1):** unreferenced
  `.seg`/`.new` spool files are removed under the lock at the end of `run`,
  and `receive` reaps stale inbox dot-temps under the inbox lock.
- **enrol-rebuilder refuses a watched key (review 1):** a rebuilder's
  signing or submitter key that is the release signing key or a fleet's own
  is refused.
- **The tick's evidence and `replay` (review 1):** plan C3's Replay is
  built: the tick keeps /var/lib/kozane-mon/evidence/<tick>/ (state before
  and after, each `receive`, the run's output and exit, the notification
  request without URL or token, and `run --record`'s record: the state as
  loaded, keys, ledger copies, spooled bytes as hard links, each log answer
  by request, the outcome), bounded to 72 ticks and 2 GiB, a record's log
  answers to 256 MiB (past it the record is marked incomplete).
  `sigsum-monitor replay --state NEW RECORD` reruns from the record alone
  with no network and passes only when exit code, state.json, status.json
  and the printed findings and causes are the recorded ones.
- **`ledger` (review 1):** a new custodian command repoints a fleet's ledger
  copy to another path (the copy must verify under the fleet's keys), for a
  copy recorded under /home, which the tick cannot read.
- **A crashed case group is a FAIL line in the monitor suites (review 1):**
  test_sigsum_monitor, test_monitorhost and test_audit_verify print a FAIL
  line for a fixture that raises and withhold the count line.
- **No red-proof for the lock's non-blocking flag (review 1):** a mutant
  that makes the lock blocking deadlocks the suite's contended case instead
  of failing it, so only the lock itself is red-proved (`monitor-lock-run`,
  `monitor-lock-busy-cause`).
- **The cap follows the refusal (review 1):** F2. A refused rotation fixes
  the generation's cap at its size then plus half of what the reader's own
  `fstatvfs` says is free (LOG_MAX still bounds it); the reader asks again
  at every line, and at every chunk while dropping; a granted rotation lifts
  the cap and the next generation begins with the dropped-bytes line. Half,
  not a constant: a restarted reader takes half of what is left, so the
  filesystem is never filled by the log.
- **The launcher's answer never waits, and an empty datagram is no exit
  (review 1):** S4, A1. `send` uses MSG_DONTWAIT and EAGAIN ends the boot as
  a reader failure; a read of no bytes is the reader's exit only with
  POLLHUP.
- **console.log stands for the current generation only; `capture-ship
  skip-generation` (review 1):** F5. A generation below the highest sidecar
  with no `console.log.<g>` is refused by name; the owner passes it with
  `skip-generation G --reason`, recorded in /var/lib/kozane/ship/skipped and
  the journal, refused while G's bytes exist. A new command, not in the
  plan.
- **A closed generation is sent mid-line rather than left unsent (review
  1):** F12. Where a segment's worth of a closed generation holds no
  newline, the bytes go in segment-sized pieces; the segment contract ("ends
  at a newline") now has that exception, stated in capture-ship's docstring
  and host.md.
- **The shipper sweeps below its state (review 1):** F13. After the nonce
  check a run removes generations and sidecars below the state's generation;
  a renamed generation without a sidecar refuses instead of being passed
  over.
- **`reseed-gen --as-generation-0` and generation 0's sidecar (review 1):**
  F14, S9. A renamed generation 0 without its sidecar gets nonce 0, its
  bytes unread. On a host no rotating launcher ran on, the owner's
  `--as-generation-0` takes console.log as it is, even absent, for
  generation 0; any trace of a rotation refuses. The first-start, `upgrade`
  and `reseed-gen` refusals name it; a hand-placed `console.log.*` is named
  as the owner's to remove.
- **ship.conf is checked by the shipper too (review 1):** S8. hostspec holds
  the expressions install-ship and capture-ship share; `%` is refused; at
  most 257 bytes of each ssh stream are held and shown escaped;
  `/usr/bin/ssh` (under the CLI test seam, the seam root's);
  `MemoryMax=512M` on the unit.
- **Operator-named key and digest files go through safecopy (review 1):**
  S10, and by the sweep `--expect-release-pub-sha256`: one private copy,
  4096 bytes at most.
- **The generation formats have one fixture (review 1):** A3, T7(a).
  tests/fixtures/generation holds the header, sidecar, counter and seed
  bytes; kozane-vm's unit test holds its writers and parsers to them and the
  host-setup and capture-ship suites read them. The RT9 note of slice 1 is
  closed for these two readers; sigsum-monitor's and rehearse-deploy's twins
  are the other groups'.
- **A fixture that raises is a FAIL line, and no count is printed (review
  1):** T1 in test_capture_ship, test_host_setup and test_nodehost: the
  manifest then misses the suite's line.
- **The crash-table tests are ignored, not passed, without the seams (review
  1):** T12. `resolve::seams_test!` keeps the cfg in resolve.rs (P40); the
  plain run reports nine ignored.
- **A launcher start makes no generation (review 1):** amends plan C4 and C9
  step 5, "gen 0 and gen 1 appear". The first start after `upgrade` keeps
  the seeded counter (`gen=0`, `console_log=present`), writes sidecar 0
  under the zero nonce and rotates nothing; rotation happens only at
  ROTATE_AT. Leg 1's `generations` check asserts exactly that. Generation 1
  (the counter past the seed in its plain form, console.log.0 renamed,
  sidecar 1 under a nonce of its own, generation 1 beginning with its
  header) is shown by leg 4's new check `ship-generations`, after the first
  rotation under KOZANE_TEST_ROTATE_AT. The launcher is unchanged.
- **Leg 2's reanchor position (review 1):** `reanchor --to` is the current
  generation's size read while the launcher is stopped, immediately before
  the N+1 start, plus crates/layout's CUT_MARKER when the generation ends
  mid-line; not "past the generation's header".
- **`ship-generations` joins REQUIRED_CHECKS (review 1):** leg 4 has six
  checks; a rehearsal log written before this change cannot reach
  REHEARSAL-OK.
- **Leg 4's rotation threshold is 2048 (review 1):** KOZANE_TEST_ROTATE_AT
  went from 8192 to 2048, so that one boot (about 5 kB up to its first
  signed checkpoint) rotates twice, and leg 4 waits for two new sidecars.
- **The rehearsal's monitor of legs 1–3 runs as the invoking user (review
  1):** state under PREFIX/monitor (that user's), inputs as root's copies
  under PREFIX/pub, console segments under PREFIX/feed (root's, 0640 for
  that user's group). Every phase must be run through sudo from an account
  that is neither root nor nobody. Leg 6's monitors read no guest byte and
  stay root's.
- **Root writes nothing under the rehearsal monitor account's directory
  (review 1):** the test log's files live in PREFIX/pub/log-api; the state
  is handed over as root's copy that the account copies itself; state.json,
  tick.json and the status export are read through one checked descriptor
  (no link, regular, the account's own, at most 16 MiB; the export at most
  STATUS_MAX) and a bad file is a refusal naming it.
- **The notification stub is unprivileged (review 1):** a transient unit
  under a dynamic user; it holds no token and writes no file; its record is
  its journal, one marked line per POST of at most PAYLOAD_MAX bytes with
  the sha256 of the Authorization header.
- **receive-attestation runs in the dev image (review 1):** leg 3's one step
  that needs sigsum-go's verifier runs in kozane-dev:latest as the invoking
  user with no network; no `--sigsum-verify` seam is used.
- **`rehearse-deploy preflight` (review 1):** a new command that checks
  every phase's external prerequisites while production still runs and
  changes nothing; `prepare` repeats the check before it makes anything.
  deploy.md's rehearsal section starts with it.
- **A later boot is judged by receipt (review 1):** `ship-reboot-cut`
  requires another boot ID under a higher receipt; its transcript carries
  boot_before/receipt_before/boot_after/receipt_after, and the wait uses the
  same predicate.
- **Leg 7 clears every standing cause (review 1):** before the heartbeat
  tick the custodian clears every finding and standing cause by its exact
  key with a reason, twice with a tick in between, on record in
  tick-cleared.txt; leg 4 clears the key of the boot it started; no
  custodian command is issued while the tick's unit runs (300 s bound).
- **Allow transcripts are the producers' own (review 1):**
  test_rehearse_deploy pins REAL, the output of sigsum-monitor, host-setup,
  capture-ship, monitorhost's tick and rebuild_attestation, and reruns the
  producers on every run; a producer that changes what it prints reddens
  `the pinned <name> transcript…` until REAL is regenerated
  (`--regenerate`).
- **tools/rebuild reads the build's output only as data (review 1):** one
  reader, no link followed on any component, regular files only, at most 64
  MiB per artifact and 16 bytes for ct.status; a bad ct.status is named by
  its length.
- **A failed signing leaves no attestation (review 1):** `rebuild` removes
  WORK/attestation and its signature when openssl or `check-rebuild-sig`
  fails.
- **A crashed case group is a FAIL line (review 1):** test_rehearse_deploy
  and test_rebuild print `FAIL <group>: <type>: <text>`, go on with the
  other groups, withhold the count line and exit 1.
- **Three selftest needles were second lines (review 1):** rehearse-own-gap,
  rehearse-host-clean-rc and rehearse-log-mode each mutate a control an
  earlier case also covers; corrected as recorded with the review.
- **A state's names are checked where it is read (review 2):** `load_state`
  refuses gateway, fleet and spool-file names that `enrol`/`init`/`store`
  would not write, and negative piece counts. Replay copies the whole record
  (no link, CAPTURE_MAX per file) into a private directory, reads only that
  copy, and refuses a NEW_DIR inside a monitor state.
- **The inbox is bounded per gateway by entries and bytes (review 2):** 120
  entries (twice an hour of a one-minute shipper) and an equal share of 32 ×
  CAPTURE_MAX. `install` derives the relation from both rendered timers,
  reading host-setup's by `ast`. The image is 2413 MiB.
- **`drop-spool --from-entry` is the custodian's way past lost bytes (review
  2):** `receive` still refuses every hole. The new form takes only an entry
  that is a hole against the one stream, restarts the stream there under the
  same anchor, and records what was given up. The next run reports `gap` and
  `reanchor` recovers.
- **RECORD_MAX bounds the whole record (review 2):** the parent re-counts
  the bytes under `log/` after each spool child.
- **drop-segment gained a `replace` test hook (review 2):** and refuses a
  directory cleanly: the regular-file check runs on the descriptor before a
  file object is made.
- **ssh's verdict, not its banner (review 2):** capture-ship keeps the last
  256 bytes of ssh's stderr (the head of stdout as before), so a changed
  host key's refusal shows `Host key verification failed.`; the rehearsal's
  KNOWN_OK is taken from capture-ship's own output over a stub of OpenSSH
  10's text.
- **capture-ship restart (review 2):** a state that is no longer the log
  directory's (no sidecar, another nonce, replaced bytes, unreadable) has
  one recorded owner exit; it records in `skipped` and the journal before
  moving, resends from the lowest generation, removes nothing, and refuses a
  state that fits.
- **Holes after a skip (review 2):** skip-generation at offset 0 tells the
  owner the monitor refuses the next generation as a hole until
  `sigsum-monitor drop-spool --from-entry`; "the monitor shows the gap" is
  gone.
- **SHIP_PERIOD_S (review 2):** the shipper's period is hostspec's
  SHIP_PERIOD_S = 60; host-setup renders `OnUnitActiveSec=60s` from it.
- **D18 verifies the tag like the list (review 2):** `ssh-keygen -Y verify
  -I github.com@jpng.jp -n git` over the tag object split at its SSH
  signature; any other armor is refused unread, and git verify-tag
  (gpg/gpgsm) is no longer used.
- **P48 spellings (review 2):** the host-key tripwire matches either option
  name in any case, with `=` or a space, and any StrictHostKeyChecking value
  but `yes`.
- **D18 second run (review 2):** deploy.md says what a rerun needs and how
  to recover the lost image ID; the script and `make verified` remove their
  temporary files.
- **Crashed groups (review 2):** test_deploy_doc, test_host_setup,
  test_capture_ship and test_nodehost report a group that raises or exits as
  its own FAIL line, print as they go, and withhold the count.
- **Small-filesystem test (review 2):** the launcher test removes stale shm
  directories and fails instead of skipping unless KOZANE_TEST_NO_SMALL_FS
  is set; below ROTATE_AT free the launcher fills the filesystem (open).
- **The legs 1–3 monitor has an account of its own (review 2):** `prepare`
  makes `kozane-rehearsal-legs-mon` (id 59985, a manifest item); that
  monitor and the loopback's custodian commands run with no supplementary
  group, no new privileges, no terminal and PATH/HOME only, and the process
  refuses to become the monitor unless it finds itself so; in the dev image
  it runs as that account with `--cap-drop ALL --security-opt
  no-new-privileges`. tools/rebuild stays the invoking user's.
- **Preflight asks as the monitors will run (review 2):** the tree and
  python3-cryptography are probed as nobody through the same confinement; a
  setpriv that cannot confine, ids 59980–59985 and a leftover account are
  named.
- **The refused tick's OnFailure alert is that tick's (review 2):** a tick
  whose unit failed is not left until the stub holds its tick-failed alert
  and the OnFailure unit has ended (300 s bound); `tick-notifier` requires
  exactly two requests and one for the next tick. The alert is recognised by
  its content, because a finished unit's systemd properties may be reset.
- **Pending-for-good acceptances are cleared before the heartbeat (review
  2):** only those the round's tick reported as `CAUSE pending`; an
  acceptance still waiting for its boot's next signed checkpoint is left to
  the monitor.
- **Leg 4's changed-host-key transcript is the shipper's own (review 2):**
  the transcript holds capture-ship's refusal line whole; the suite produces
  it from capture-ship over a stand-in ssh that says OpenSSH's words, each
  held to the image's ssh binary.
- **Three more producers are pinned (review 2):** nodehost retire-package,
  release.py verify's release_seq refusal and sigsum-submit run in
  `regenerate()`; two hand-written lines had already drifted from what the
  tools print.
- **The floor holds from the first byte (review 2):** F2's cap was fixed
  only at a refused rotation, so a log filesystem with less free space than
  the rotation threshold filled before any request and the reader stopped
  the VM on ENOSPC. The reader now measures free space before every write
  while no cap is set and, below FREE_FLOOR, fixes the cap at once by the
  same rule (size then plus half of what is free, never past LOG_MAX),
  dropping with the M10 marker and counting heartbeats as after a refusal.
  Below the threshold no rotation can lift such a cap, so a cap the reader
  fixed itself lifts in place, with the dropped-bytes line after the marker
  in the same generation, once the floor is free again; a cap a refusal
  fixed still waits for a granted rotation.
- **Spool pieces below the read position are merged (review 3):** after each
  run, the pieces of a gateway's single stream that lie wholly below its
  read position are merged into 1 MiB digest-named files aligned to the
  generation's start. A full file is never rewritten, so ticks' records
  share it; only the partial last one is rewritten. A piece across the read
  position and a conflict's streams are left as they are. A merge that
  cannot be written leaves the pieces and is the gateway's `other`. Chosen
  over one file per merge, which would give each tick's record its own copy
  of the whole prefix.
- **The evidence keeps fewer than 72 ticks with a large ledger (review 3):**
  each record copies the fleets' ledgers (4.5 MiB a slot), so more than six
  slots keep fewer than 72 ticks in EVIDENCE_MAX. The runbook says so.
- **drop-spool --from-entry takes only the earliest entry (review 3):** it
  refuses, changing nothing, when the inbox holds an earlier entry of the
  gateway the spool does not hold as a copy, or an unreadable one, and when
  the file is not named as an inbox entry.
- **A piece without its file stops the whole state (review 3):** a spool
  piece missing `file`, `at`, `offset` or `length` is a name the state
  cannot check (S201). Every command refuses the whole state, other gateways
  included. Per-gateway isolation holds only for members name_problem does
  not read.
- **receive counts a vanished entry as gone (review 3):** an entry the tick
  or a custodian command removed between receive's listing and its count
  holds nothing; any other error of the count is a counted refusal. The
  tick's own unlink after a successful receive tolerates the same race.
- **replay's bounds (review 3):** a name at a record's top level that no run
  writes is refused before anything is copied; safecopy.copy_in gains an
  optional whole-tree byte budget (counted as read, so sparse files count)
  and depth bound, and replay passes REPLAY_MAX = RECORD_MAX + 8 spool
  quotas + 1 GiB and depth 6. A legitimate record of more than eight full
  spools is refused by name rather than filling the disk beside the new
  directory.
- **Skip past a missing middle generation (review 3):** skip-generation's
  "reads on" text is used only when the next generation there is g+1;
  otherwise it names the monitor's hole and `drop-spool --to <n>:0
  --from-entry`, as the offset-0 case does; host.md says `next=<n>`.
- **The reader's own cap lifts before admitting (review 3):** while the cap
  is the reader's own, every append measures free space (as it already did
  while uncapped) and lifts the cap at free ≥ floor before the chunk is
  admitted; the lift in feed's dropping branch went; a refusal's cap still
  waits for a granted rotation.
- **P48 reads only a literal yes (review 3):** `StrictHostKeyChecking` must
  be followed by a literal `yes` (computed values, `yes-…`, `true` and bare
  prose are red), and `UserKnownHostsFile` is red for `/dev/null` and for
  ssh's own `none`; the security and testing proposals were merged into one
  rule.
- **An earlier copy the restarted stream would not hold (review 4):**
  drop-spool --from-entry passes an earlier inbox entry only when it is a
  copy both of the old stream and of the stream begun at the entry; an
  earlier copy of an older generation is refused ("let the tick take it
  first"), since after the drop the tick would take it as a conflict
  standing until `clear`.
- **The clear case after the merge's cases (review 4):** "clear of one of
  two standing causes leaves the other" runs after the merge cases, so a
  merge that loses bytes is first caught by the F301 copy case, not by a
  case about clear.
- **Self-test worker hosts (closing self-test):** the full self-test on one
  host takes about two days, and every worker host is an owner host under
  D18. The owner chose to split it anyway, with D18's one exception
  decided as follows: the session's key on a worker host runs only
  tools/selftest-worker (authorized_keys `command=`, `restrict`), a copy
  the owner reviewed and installed; the commit under test runs only in the
  container kozane-st, which the worker refuses unless it is unprivileged
  and mounts nothing but the work tree, the git directory read-only and
  the cargo registry. The git directory lives outside the work tree: a
  container that could write its config could name a filter host git
  runs. Setup and use: docs/operations/selftest-workers.md.
- **test_monitorhost under /tmp (closing self-test):** the first split run
  failed the eight audit-verify cases, whose needle comes after
  test_monitorhost in the pins gate: under selftest-split's per-instance
  TMPDIR the loopback's notify socket path passed AF_UNIX's 107 bytes
  ("AF_UNIX path too long"); `make check`, under /tmp, never saw it. The
  suite's base is now under /tmp. Proved by running the suite before and
  after under TMPDIR=/tmp/kozane-selftest-split/rest-10-of-12 (not a
  check-selftest case: it depends on the runner's TMPDIR). check-selftest
  now also prints the suites' `FAIL <text>` lines of a failed case; it
  printed only cargo's `FAIL [`, which hid this cause.
- **selftest-worker under macOS's /bin/sh (closing self-test):** both worker
  hosts run macOS, whose /bin/sh is bash 3.2; it cannot parse a `case`
  inside `$(...)`, and the installed worker failed every request at that
  line. The mount filter is now a function. Proved with the `bash:3.2`
  image as `sh`: the suite fails with the old worker (2 FAIL, syntax error)
  and passes with the new (27). Not a gate: the dev image has no bash 3.2.
- **test_selftest_worker under check-selftest (closing self-test):** the
  first split run failed every pins case whose needle comes after
  test_selftest_worker: check-selftest's make sets GIT_DIR to the tree
  under test, and the suite's own git calls inherited it, so `git init`
  reinitialised that repository instead of making the fixture's (the
  checkout's content was unchanged; the suite failed before any commit).
  The suite's git now drops GIT_*. Proved by running the suite under a
  decoy GIT_DIR: the old suite fails, the new one passes. The worker
  itself names its git directory and work tree on every call. The run
  also showed a worker host cannot stop a run: `stop` restarts the
  container and marks the run ended (2 cases, case worker-stop-marks).
- **Closing self-test result (b515a7e):** the split run passed 1394 of
  1411 cases. All 17 failures came from the self-test itself; no
  control had regressed. The four bullets below cover them.
- **Preempted cases (closing self-test):** 13 cases failed although their
  own control still worked. A control that runs earlier in the same gate
  failed first, so make stopped before the named control could print its
  needle. M11 added most of those earlier controls:
  - host-launcher, now a pins prerequisite, refuses an argv that
    tools/vm.py renders (i1-1-drift, swtpm-key);
  - test_rehearse_deploy's pinned transcripts (ops-doc-monitor-count-source,
    policy-tool-messages-short);
  - check-pins P48 (ops-doc-slot-argument);
  - test_check_pins' keyhost-docker fixture anchor (keyhost-docker-by-id);
  - test_rebuild (rebuild-sig-unchecked, pins-shipped-after-suites);
  - test_release (rehearse-real-x-verify);
  - install-ship's S10 key-file checks (safecopy-truncates, safecopy-fifo);
  - host clippy's dead-code lint, once the mutant leaves a helper unused
    (rotate-floor-ignored, rotate-empty-datagram).

  Nothing before the full run looks at which control fails first: `--dry`
  checks anchors only. Selecting, per change, the cases it could preempt
  was measured and rejected. A file-name match picked 58 to 981 cases per
  M11 slice, and matching the changed injected files picked 11 to 771, so
  neither can gate a slice.

  check-selftest now reruns a case under `make -i` when make fails and the
  needle is missing. The rerun passes only if all three hold:
  - some recipe still failed (`Error N (ignored)`);
  - the named control printed its needle;
  - the rerun did not time out.

  The case's line names the preempting control. A control that is really
  silent still fails its case.

  The rerun has one limit. When the preempting step builds something
  (a prerequisite), what it leaves can make a later `allow:` case fail
  for its own reason and print the needle. A preempted case therefore
  passes as weaker evidence, and its line says so. Each of the 13 below
  was preempted by a check that writes nothing, or has a `deny:` or test
  needle specific to its mutant. Proved:
  - four test_check_selftest cases, each red-proven by removing the rerun,
    the ignored-error check or the timeout check;
  - the 13 cases rerun as they stand, all ok.
- **Cases in a gate that cannot print their needle (closing self-test):**
  safecopy-total and safecopy-depth, added in review(3), named pins. Their
  needles are test_sigsum_monitor's, and transparency runs that suite, so
  with either mutant pins passed and the case failed. Both now name
  transparency. check-selftest now refuses this before any case runs:
  `layer_problems` finds the one tests/tools suite that prints a
  `FAIL <text>` needle and requires that suite in the recipe of a case
  target or its prerequisites. It judges 641 of the 1411 cases; at
  b515a7e it flagged exactly these two. Proved by five fixture cases
  (red-proven: no prerequisite closure, no problems, the first of two
  owners), the real cases' check (red-proven by putting safecopy-total
  back in pins), and the two cases run in transparency, ok.
- **safecopy-truncates (closing self-test):** review(3) added the
  whole-tree cap to tools/safecopy.py. For a single file, that cap equals
  the per-file limit, so disabling the limit check alone changed nothing:
  the cap check refuses the same file. The mutant now reads one byte
  short of the over-limit probe, which truncates the copy. Both checks
  then pass and test_safecopy's case fails (proved by the real case, ok).
- **Load-timeout cases (closing self-test):** https-syn-flood and
  policy-proof-skipped failed in the qemu partition while the same host
  ran 16 rest instances. Both passed when rerun alone on the idle host.
  https-syn-flood's concurrent probe orders the client's round trip
  against a 0.4 s signing step, and the sniffer stamps frames in
  userspace. Its docstring said "neither depending on host load"; it now
  says the order does depend on load. The qemu partition is not to run
  beside rest instances on one host.
- **SC53, the independent witness (RM10-3):** the owner sent the request
  (kozane-m10-sc53-witness-request.md, edited) to seasalp's operators on
  2026-11-18. Glasklar replied:
  - (1) no witness outside their group is recommended for production
    today;
  - (2) a serious third-party witness would be of interest, under their
    policy-maintenance criteria;
  - (3) the next sigsum-generic iteration is expected "sometime soon ish",
    most likely with witnesses from witness-network.org.

  The owner answered on 2026-11-23. Kozane will move to that iteration
  rather than pin a policy of its own. It will not run a witness: the
  project has one operator (RM10-P1), and cannot keep a witness to the
  operators' bar. Glasklar pointed to the sigsum-announce list, where
  sigsum-go's NEWS will name the new policy.

  RM10-3 stays open until that policy ships and Kozane moves to it. Until
  then, the monitor remains the after-the-fact check.
- **C8, first rehearsal at 1890590 (stopped at fence):** prepare,
  gateway and upgrade passed; fence's floor step stopped with
  `policy: …/h/rp.pub: No such file or directory`. `dev_floor` wrote the
  floor peers file into `h/` while its `rp_pub_path = "rp.pub"` is
  relative to the file naming it, so the key it named was beside
  `h/peers/peers.toml`, not beside the copy. The floor file is now
  written beside peers.toml. teardown passed (host-check clean, the
  inventory and git status ok) and production was started again; the
  rehearsal runs again at the commit that carries this fix.

  No test reached it: test_rehearse_deploy stubs docker, so the
  dev-image steps had never run against each other before the rehearsal.
  test_rehearse_dev_chain (gate transparency, REHEARSE-DEV-CHAIN-CASES 6)
  now chains prepare, ledger, floor, log-junk and log-api for real in
  this tree, unprivileged, then puts the tree's policy-tool pin back.
  Red-proven: with the floor file in `h/` again, the floor step fails
  with C8's own message. Left out, each for a reason the chain cannot
  meet: client-entry (`kzc keygen` runs as root; the test composes its
  entry as `client-setup export` does), and n-build, record-sign,
  n-package, package, attest and seams0, which read what the host side
  provisions or builds. Those still run first in the rehearsal.
- **C8, a finished phase run again:** the first rehearsal's upgrade had
  passed when it was run a second time, which died in a traceback on
  the package the first run had set aside. Each phase now records itself
  in state.json's `passed` before it names the next one, and a phase
  refuses before it changes anything when it has passed already, when the
  phase before it has not, or when the rehearsal is torn down; each
  refusal names the phase to run next. teardown runs after any phase,
  once; finish follows teardown and may run again. REHEARSE-CASES
  551 → 567. Red-proven by four mutants (no rerun check, no order check,
  Run not asking, upgrade not recording itself), each failing its case.
  Five check-selftest cases keep both fixes red-provable: one in
  transparency (the floor file in `h/`) and four in pins (the four
  mutants above). Each was run and printed its needle; `--dry` applies
  1416 of 1416.
- **C8, second rehearsal at 8aa4468 (stopped at below-floor):** prepare,
  gateway, upgrade and fence passed (fence's floor fix held). below-floor
  boots N from a root of its own under the prefix, then `n-root`; N's
  swtpm died at once (`SWTPM_NVRAM_Lock_Dir: Could not open lockfile:
  Permission denied`), so N's console stayed empty and the check failed.
  swtpm's AppArmor rules, which install-system writes, name
  `/**/kozane-rehearsal*/var/lib/kozane/swtpm/**`; `*` stops at `/`, so a
  root one directory below the `kozane-rehearsal*` one is denied. N's
  root is now `<prefix>/kozane-rehearsal-n`, which the rules reach; the
  rules themselves are unchanged, so production's install-system need not
  run again. teardown passed and production was started again.

  The tests run no swtpm under AppArmor, so nothing could see this before
  a real boot. preflight now matches what swtpm opens under the prefix
  and under N's root (state directory, lock file, key, both sockets)
  against the rules hostspec holds for install-system, and names each
  path they miss, while production still runs. REHEARSE-CASES 567 → 575.
  Red-proven by three mutants (N's root back at `n-root`; preflight not
  asking; `*` crossing `/`), each a check-selftest case in pins.
- **C8, third rehearsal at aeb4c1c (stopped after below-floor's check):**
  prepare through fence passed; below-floor's N booted on its own root,
  refused the floor bundle and the monitor raised BelowFloor (`ok
  below-floor`). N+1's boot after N's then accepted version 1 from slot B
  under release_seq 3, but the console check failed on `policy: rejected
  slot=A reason=RolledBack version=0`. That line is the policy PD's
  design: it reports each slot it did not select that is not a candidate,
  and once fence's boot has advanced to version 1, slot A's version 0 is
  below current on every later boot. fence's own boot ran at current 0, so
  the console check had never met a boot after an advance. It now passes
  exactly that line (the other slot, RolledBack, the version before the
  accepted one, lost=0) and still refuses any other rejected line, and
  none when version 0 is accepted. REHEARSE-CASES 575 → 581. Red-proven by
  four mutants (no exception; the accepted version; the accepted slot; an
  exception at version 0), each a check-selftest case in pins.
- **C8, desk check of the phases not yet run:** after three stops on an
  expectation that only the stubs had met, the later phases' judgments
  were traced to the code that produces what they read. One would have
  stopped the next run: rebuild enrolled the rebuilder under
  `work/submitter.pub`, which keyhost had copied into the release's and
  the fleet's keys, so `enrol-rebuilder` refuses it as a watched key, and
  the stand-in signed every leaf, the attestation's included, under that
  one key. The rehearsal now gives the rebuilder test-log submitter 1
  (`work/rebuilder-submitter`); the stand-in signs with the key
  sigsum-submit's `-k` names, and entries.json and log-api carry each
  leaf's signer. test_rehearse_dev_chain checks the key the rebuild leg
  enrols is no published `sigsum-submitter*.pub`; test_rehearse_deploy
  checks the rebuilder's leaf and the log under mixed signers.
  REHEARSE-CASES 581 → 583, REHEARSE-DEV-CHAIN-CASES 6 → 7. Red-proven by
  five mutants on a scratch copy, each a check-selftest case. From here
  the fixes during C8 run their targeted suites and mutants on a scratch
  copy; the full gates and self-test run once, after the rehearsal.
- **C8, fifth rehearsal at ac2a1c7 (stopped at rebuild):** prepare
  through below-floor passed, reanchor included. rebuild's fetch
  container failed: the PD target is a custom target spec, which this
  nightly loads only under `-Zunstable-options`, and the Makefile passes
  that but the fetch script did not. The rehearsal was torn down and the
  rebuild then run by the session, unprivileged, from a copy of the
  rehearsal's own inputs, until it went through; it stopped twice more
  before it did. The build script named the firmware by its absolute path,
  which the Makefile's `$(BUILD)/u-boot-%` pattern does not match; and it
  ran package `--descriptor-only` without the timer scan whose output
  laws' ELF check reads, where `make package` runs the scan first. The
  completed rebuild attested `mismatch:loader_img_sha256` (firmware,
  launcher and boot.desc equal): the release was built in the rehearsal's
  root `docker run`, whose HOME was /root, and the Makefile's pd_target is
  under HOME; ThinLTO hashes that path into the PDs, and their panic
  locations carry it. DEV_IMAGE_ROOT_ENV now sets HOME=/home/dev as it
  sets dev's RUSTUP_HOME and CARGO_HOME, so every root build in the dev
  image (host-setup build, client-setup build, the rehearsal's dev steps)
  builds where the image's user and a rebuild do.

  The rebuild's fixtures stub both containers, and one pinned the wrong
  firmware target as text. test_rebuild now runs the fetch script offline
  from outside the tree, `make -n` over every target the build script
  makes (MAKE=true, so U-Boot's recursive make stays a no-op), and checks
  the scan precedes package; test_rehearse_deploy checks a root build's
  pd_target is a rebuild's. REBUILD-CASES 108 → 111, REHEARSE-CASES
  583 → 584. Red-proven by four mutants on a scratch copy (the old fetch
  line, the absolute firmware target, no scan, no HOME), each a
  check-selftest case in pins.
- **C8, sixth rehearsal at aefcade (stopped at migrate), run by the
  session:** the owner gave the session NOPASSWD sudo for the rehearsal's
  commands alone, for the rest of M11. prepare through rebuild passed;
  the rebuild matched (`ok rebuild-attested`, `ok retire-at-3`), so the
  HOME fix holds. migrate failed on `a second migrate exited '0',
  changed='yes'` although the monitor said "already migrated; nothing
  changed": cmd_migrate's digest covered the whole state directory, and
  every locking command rewrites `lock` with its pid. The digest now
  leaves the lock out (MONITOR_LOCK). The transcript's changed= values
  were constants in the test; they now come from the monitor's own state
  directory around its two real migrates (REAL's `migrate_changed`).
  REHEARSE-CASES 584 → 585; red-proven by a mutant with the lock counted
  (check-selftest rehearse-migrate-lock). teardown passed and production
  was started again.
- **C8, seventh rehearsal at 326feb8 (stopped at loopback), run by the
  session:** prepare through migrate passed. loopback's `monitorhost
  install` refused the tree: /opt/kozane-src/build/u-boot-shipped held
  38 123 group-writable entries. The Makefile unpacks U-Boot's tarball with
  plain `tar -x`, which as root keeps the archive's modes (0664, 0775) and
  owners; root builds there (host-setup build, the rehearsal's dev steps),
  and the directory had stood since 2026-11-15, so a preflight asking
  monitorhost's own check would have named it before prepare. Three
  changes: the Makefile unpacks with `--no-same-owner
  --no-same-permissions`; hostspec's writability check no longer reads a
  symbolic link's own mode (always 0777 on Linux, granting nothing; the
  owner is still checked), since U-Boot's tree holds 57 links that it
  would refuse even when unpacked right; and preflight asks monitorhost's
  tree check. The stale directory goes by the owner's hand (the session's
  sudo covers no `rm`); the next build unpacks it again. REBUILD-CASES
  111 → 112, REHEARSE-CASES 585 → 586, CLIENT-SETUP-CASES 57 → 58.
  Red-proven by three mutants (plain tar, a link's mode read, preflight
  not asking), each a check-selftest case. teardown passed and production
  was started again.
- **C8, eighth rehearsal at 0ec0309 (stopped at reprovision), run by the
  session:** prepare through ticks passed, loopback, ship and ticks for
  the first time. reprovision's record named the genesis ledger (h/v0,
  v0=0), and keyhost record-sign refused it: fence had logged the floor
  bundle, so its ledger's head was v0=1. The second provisioning round now
  records against the floor's hand-on (h/v1, whose ledger and keys-pub
  log-bundle copied), as an operator re-provisioning after a floor would.
  test_rehearse_dev_chain checks the round-2 hand-on's ledger is keyhost's
  ledger as it stands after the floor step. REHEARSE-DEV-CHAIN-CASES 7 →
  8; red-proven with round 2 on v0 (check-selftest
  rehearse-reprovision-ledger). teardown passed and production was started
  again.
- **C8 leg 8 (P8) on ul9c at fd7688b, first run:** after REHEARSAL-OK
  at fd7688b, the session ran the two monitor suites as kozane-session on
  ul9c's python 3.10.12 and systemd 249. ul9c has no cargo: the four
  binaries the suites read (release, release-seams, policy, the test-seams
  policy under the test roster's pin) were built on gx10 for
  x86_64-unknown-linux-musl, and a cargo shim on PATH answered only the
  two policy builds the suites ask for (the calls logged on gx10 first) and
  refused anything else. Three findings:
  - test_sigsum_monitor failed at import: test_policy imported tomllib
    (3.11) at module level, for one case the monitor suite never runs.
    The import moved into that case. The slice 4 check (both files parse
    with `feature_version=(3,10)`) never followed imports. test_monitorhost
    now walks what the monitor's tools and suites load at module level,
    parses each as 3.10 and refuses a module-level import of a module 3.10
    lacks (21 files; red-proven with tomllib in safecopy.py,
    monitor-py310-import).
  - T47 and the loopback's T47: unprivileged, systemd-analyze verify loads
    the unit graph and reported another unit's root-only file
    (netplan-ovs-cleanup.service under /run), exit 0. verify_said drops
    exactly that line shape for a unit not ours; the same line against one
    of ours, and any other line, still fails (three pinned cases;
    monitor-verify-noise-ours, monitor-verify-noise-other).
  - case_loopback_gate needs the KVM host's release launcher, and kozane-vm
    does not build for musl (libc's cmsg field types).
  MONITORHOST-CASES 201 → 205.
- **C8 leg 8 (P8) on ul9c at 9fd88a1, the runs after:** the shim could not
  serve the pinned policy build: the test roster, and so its pin, is made
  per run. The session installed rustup 1.29.1 (Dockerfile.monitor's pin
  and sha256) in kozane-session's home and built everything natively on
  ul9c, kozane-vm included, so case_loopback_gate runs there too.
  test_monitorhost passed. test_sigsum_monitor needs sigsum-go at
  `/opt/sigsum` (deploy.md's monitor host layout), which ul9c lacked; with
  it given through the seams environment first, one finding:
  - sigsum-monitor's `args` (nargs `*`) after `command`: python 3.10's
    parse_args binds it empty when an option follows the command, then
    refuses the rest as unrecognized, so every operator command written
    `ack --state S REL ACK.SIG` failed on the monitor host (3.12 parses it).
    sigsum-monitor and capture-ship (`generation`, nargs `?`; the
    monitorhost suite runs it on ul9c) now use parse_intermixed_args. The
    P8 walk also refuses, in the files it reaches, a positional that may be
    empty under parse_args, and caught capture-ship before the second run
    (monitor-py310-intermixed). MONITORHOST-CASES 205 → 206.
  The owner then installed sigsum-go v1.0.0 at `/opt/sigsum` on ul9c, built
  from Dockerfile.monitor's pinned stage, and the next run used that path
  without the seams environment. test_monitorhost passed; one
  test_sigsum_monitor case failed:
  - "one gateway's hung verification spends its share": gw2's verification
    is the real audit-verify, and a 4 s share (an 8 s deadline over two
    gateways) was too short on ul9c, so gw2 timed out too. The share is
    now 20 s (40 s deadline). No other case runs an honest verification
    under a short deadline: the others hang every verification or keep the
    default SPOOL_DEADLINE. monitor-gateway-share still goes red on it.
  The run after that passed on ul9c with sigsum-go at `/opt/sigsum`:
  MONITOR-CASES 326 and MONITORHOST-CASES 206, both rc 0, on a tree whose
  code diff from 9fd88a1 matches the commit's (sha256 of
  `git diff 9fd88a1 -- . ':!docs'` on both hosts). P8 holds.
  - make check over the fix then failed in test_deploy_doc: its parser
    stop replaced `ArgumentParser.parse_args` only, and
    parse_intermixed_args never calls it, so every documented
    sigsum-monitor and capture-ship command read as "the parser never
    ran". Both stops now replace each of PARSE_CALLS (parse_args,
    parse_intermixed_args); nothing else in the tree hooks argparse
    (deploy-doc-intermixed). The targeted suites had left out the one suite
    that runs these tools' parsers from the docs.

## Review round 5

- T5-3: the phase guard's torn-down block, finish-before-teardown, the
  state.json order check and the stand-in's submitter-key refusal had suite
  lines but no check-selftest case. Added rehearse-phase-torn-down,
  rehearse-phase-finish-first, rehearse-phase-state-order and
  rehearse-standin-key.
- F2: only passed phases were recorded, so a phase that failed partway
  (a judge FAIL, or an exception after its first change) could run again
  over what it had set aside. Run records `started: <phase>` in state.json
  after the guard and before the phase changes anything; any phase but
  teardown after a started phase that has not passed is refused with
  "<phase> failed partway; next: teardown". teardown stays runnable after
  any started phase, its own included. REHEARSE-CASES +5
  (rehearse-phase-started, rehearse-phase-started-recorded).
- F4: preflight matched swtpm's paths against the tree's rule text while
  naming the installed include. It now reads the installed
  /etc/apparmor.d/local/usr.bin.swtpm (under the seam's root), reports it
  missing, or not this tree's text (host-check's predicate), and matches
  the paths against what is installed. REHEARSE-CASES +4
  (rehearse-preflight-apparmor-installed).
- S2: hostspec's link exemption passed a root-owned link wherever it
  pointed, and rglob does not descend linked directories. A link now
  passes only when its resolved target lies inside the checked root (the
  root itself counts as inside: it is checked with its parents) and the
  target and its directories down to the root pass the same check.
  parent_problems' callers use `/` as the root, so a linked parent's
  target is checked too; component_problems refuses links before this.
  CLIENT-SETUP-CASES +5 (tree-link-inside, tree-link-target-mode;
  tree-link-mode's anchor moved).
- T5-5: the qemu partition could run beside rest instances on one host,
  where https-syn-flood and policy-proof-skipped fail under load. A host
  load lock: rest instances share it (waiting), qemu takes it exclusive
  without waiting and refuses naming its holder. Each host has its own.
  SELFTEST-SPLIT-FIXTURES +4 (split-qemu-load).
- T5-11: test_rehearse_dev_chain's steps had no timeout and the tree's
  policy pin was restored only in a `finally`, which a killed run skips.
  Each step now runs in a session of its own, killed after 1800 s into a
  failing line; the pin is put back and checked (`--genesis-pin` against
  the tracked file) before the chain as well as after it, so a killed
  run's pin is repaired before the next chain reads the tree.
  REHEARSE-DEV-CHAIN-CASES 8 → 9 (rehearse-dev-chain-pin).

- **S1, the worker followed links the container left in build/
  (Critical):** `git clean` keeps the ignored build/, which the container
  writes, and the worker cp'd inputs.tar, truncated the run output, made
  the log directory, cat'd status and log, read the run outputs for
  `running` and appended stop's marker there on the host. A link planted
  by the last run turned each into a write or read of any host file the
  owner can reach (authorized_keys, the key directories). The host now
  opens no path under build/: every one of those runs through
  `docker exec` in the container, where host paths do not resolve, with
  the values as positional arguments. start also restarts the container
  before the checkout, ending what an ended run left behind. One deny case
  per site, a link to a host file left untouched and unread
  (worker-inputs-in-container, worker-out-in-container,
  worker-log-in-container, worker-status-in-container,
  worker-stop-in-container, worker-running-in-container). The suite's
  docker stub runs each exec in the clone with the case's host directory
  moved away, as the container would see it.
- **F3, start's one-run check was not atomic (Minor):** two starts could
  both pass `running` and check out over each other, and a failed
  `docker exec -d` left an empty run output that blocked every start until
  `stop`. start now holds a mkdir lock outside the clone, removed on exit
  (worker-start-lock, worker-lock-released), and a failed launch appends
  `SELFTEST-WORKER-END exec-failed` (worker-exec-failed-marker).
- **S3, the container check covered privileged and mounts only (Minor):**
  it now also requires what step 4's `docker run` makes: no added
  capability, no host or shared pid/network/ipc namespace, user dev,
  /dev/net/tun only, nothing unconfined (worker-cap-add, worker-pid-host,
  worker-ns-host, worker-ns-container, worker-user-dev, worker-devices).
  The unconfined clause lives in the inspect template the stub cannot
  see; its fixture case is refused through the mount comparison
  (worker-mount-set).
- **S4, stdin had no bound, and a directory member wedged the next start
  (Minor):** stdin is refused over 256 MiB (about 16 MB at M11), and the
  extracted names are removed with `rm -rf` (worker-stdin-bound,
  worker-stdin-rm-dir).
- **T5-8, worker-noglob went red only through the suite's cwd (Minor):**
  the suite runs the worker from a directory holding one file named like
  the commit, so a globbed `*` becomes a valid commit and start succeeds.
  SELFTEST-WORKER-CASES 29 → 49.
- **The preemption fallback had no bound (F1, T5-4, Major):** any case
  make stopped early, now or later, was rerun under `make -i` and passed
  on its needle, although only the closing self-test's 13 had been
  reviewed. The `(ignored)` clause proved little: the named suite's own
  `|| exit 1` is an ignored error too. The fallback now applies only to a
  case PREEMPTIBLE lists, and only when the line that stopped make starts
  as the one it was reviewed with (six "make's error" cases: a `make: ***`
  line, no FAIL line before it). Any other preempted case fails, naming
  the line and asking for review; a PREEMPTIBLE name that is no case stops
  the run before any case. The SELFTEST-CASE marker is unchanged: only
  reviewed cases can pass preempted, and their line still says by what.
  Red-proven on fixture copies, one mutant per clause (listing, line,
  table names); the IGNORED pattern is now pinned against real
  `make -i` output (T5-10).
- **layer_problems (F5, T5-9, Minor):** `recipe()` read only the first
  rule head naming a target; it now reads every head that names it,
  multi-target heads included. Needles no single suite holds literally
  were skipped silently (375 at 47924ca, checked by hand by the round 5
  reviewer); they are now counted against LAYER_UNJUDGED_MAX, so a new one
  stops the run until its layer is reviewed. The sixteen composed needles
  this round added (test_monitorhost's P8 fixtures; the phase, link,
  load-lock and worker container cases), all in pins, which runs each
  suite that prints them, were reviewed and counted: 391. main()'s use of layer_problems now has a fixture.
  Each clause red-proven by its own mutant (recipe heads, the cap, main's
  wiring). CHECK-SELFTEST-FIXTURES 43 → 51.
- **The P8 walk (T5-1, T5-2, T5-6, T5-7, Major/Minor):**
  - it followed a `tools/<name>` constant only to a python3-shebang
    script, so tools/rebuild_attestation.py, which sigsum-monitor loads by
    path for receive-attestation, was never checked (`import tomllib`
    there passed). It now follows `.py` modules too: 22 files
    (monitor-py310-module);
  - `ast.parse(feature_version=(3, 10))` accepts 3.12's f-strings
    (PEP 701). A tokenize pass refuses a replacement field holding an
    enclosing f-string's quote, a backslash or a comment, and 3.14's
    t-strings; the "parse as python 3.10" line is now always printed
    (monitor-py310-fstring, monitor-py310-syntax; each clause on fixture
    sources: monitor-fstring-quote, -backslash, -comment);
  - the intermixed check also takes parse_known_args and
    `argparse.OPTIONAL`/`ZERO_OR_MORE` (monitor-intermixed-known,
    -optional), proven on fixture sources, not tools; its reachability
    anchor is capture-ship, the file it caught, instead of an entry point.
- **verify_said (T5-12, Minor):** another unit's Permission-denied line
  naming one of our unit files was dropped. Kept now
  (monitor-verify-noise-file). MONITORHOST-CASES 206 → 215.
- **S2's fix, at merge:** check_tree judged the tree's own parents against
  the tree, so a link above it (a distribution's /home → /var/home) read
  as "outside" and refused a sound tree. The parents are judged against /
  again; the tops and files keep the tree as their root. Pinned by
  test_client_setup's "allow: a tree reached through a link above it"
  (red with the tree as the parents' root). CLIENT-SETUP-CASES 63 → 64.
- **The worker's "unconfined" clause (S3, at merge):** a container with
  `seccomp=unconfined`, `apparmor=unconfined`, `label=disable` or
  `systempaths=unconfined` puts that option among the words the mount
  comparison reads, so it is refused, with the mounts' message. The
  worker suite's docker stub answers inspect from fixed text, so this
  clause has no red-proof of its own.
- **S1's exposure:** on the report the owner removed the session key's
  line from both workers' authorized_keys, then found no link under either
  clone's build/ (`find ~/kozane-selftest/clone/build -type l`, empty).
  The key goes back only with the fixed worker installed.
- **T5-12's fix and its siblings' cases:** dry over every case found
  monitor-verify-noise-ours's anchor gone; its fixture named our unit as
  both unit and file, so the case could not have shown the unit clause
  alone, and now names another unit's file. The real run of
  monitor-verify-noise-other then failed: its wider regex had one group,
  and the file clause's `group(2)` raised before the needle. PREEMPTIBLE
  refused that preemption as unreviewed, as it should; the mutant keeps
  two groups. The sweep is the lesson: after changing a function, run for
  real every case whose injection edits it, not only the new ones.

## Review round 6
- **A phase its guards refused (F6-1, Major):** `started` was saved in
  Run.__init__, before each phase's read-only guards
  (refuse_production_active, check_commit), so a phase that changed
  nothing could only be torn down. Run.begin() saves it after the guards,
  just before the first change; every phase calls it. Red-proofs:
  rehearse-phase-begin-early (begin back in __init__) and
  rehearse-phase-begin-dropped (upgrade without it).
- **A partial prepare (F6-2, Minor):** prepare never recorded `started`,
  so after it failed past making the log the next phase said "next:
  prepare", which refuses. Run.start records it; the refusal names
  teardown (rehearse-prepare-started).
- **The tree check over all of build/ (F6-3, Major):** the firmware
  builds, run in the container, leave absolute links to /work under
  build/firmware-shipped, -measure and probe-m7, which the link rule
  refuses, so monitorhost (and rehearse-deploy's preflight) refused the
  gx10 tree. monitorhost now checks only the cargo target trees the
  monitor runs from (build/release/target, build/policy/target,
  build/host-seams/target, build/rehearsal); the link rule is unchanged.
  Swept against the main checkout: no link problem in monitorhost's,
  host-setup's or client-setup's tops; the old all-of-build/ set shows the
  three /work links. Red-proofs: monitorhost-build-tops (all of build/
  again) and monitorhost-build-tops-cover (a binary the tick runs left
  outside the tops).
- **The link chain (N2, Minor):** writable_by_others judged only a link's
  resolved target. link_problem now walks its text name by name: no name
  may leave the tree (down through its parents excepted), every link
  passed through is root's with its directories, and a link to a
  directory must lead into a checked top (a link to the tree itself is
  now refused). Red-proofs: tree-link-hop-outside,
  tree-link-dir-outside-tops; tree-link-mode, -inside and -target-mode
  re-anchored on the new code.
- **A link above the tree, deny side (TQ6-5, Major):** a link above the
  tree to a directory others can write is now refused by a fixture of its
  own; the fixture's seam root is not /, so it holds as root too
  (tree-link-above-target).
- **A foreign AppArmor include (F6-4, Minor):** an unreadable include and
  a `{` without `}` raised. Each is now a problem line
  (rehearse-apparmor-unreadable, rehearse-apparmor-brace).
- **The dev chain's bounds (TQ6-2, Major):** steps ran in sessions of
  their own, so check-selftest's kill of make's group left them running,
  and nine 1800 s bounds could outlast the 4 h case. Steps stay in the
  suite's group; the suite is a subreaper and a timed-out step is killed
  with everything below it, orphans included; the whole chain has half of
  CASE_TIMEOUT_S (read from tools/check-selftest). Red-proofs:
  rehearse-dev-chain-reaper, -group, -deadline. REHEARSE-DEV-CHAIN-CASES
  9 → 12.
- **The pin restore before the chain (TQ6-3, Minor):**
  rehearse-dev-chain-pin-before poisons the shipped policy build's pin and
  drops the pre-chain restore; the pre-chain line must fail. Its real run
  needs the cargo deps (main session).
- **Umask-independent fixtures (TQ6-6, Minor) and the group-writable
  fixture (TQ6-12, Minor):** client_setup's new directories get explicit
  modes; the group-writable fixture is 0664. CLIENT-SETUP-CASES 64 → 69.
- **The split's load lock (TQ6-11, Minor):** each lock fixture runs in a
  thread with a bounded join, so a lock that waits where it should not is
  a FAIL line, not a hang; rest beside a running qemu waits, then takes
  it (split-rest-shared, split-rest-waits).
- **The split's disk bound (round 6 addition):** `run` refuses before any
  instance starts when the filesystem under its WORK has less than 4 GiB
  (a warm tree copy measured 2-4 GB, so its top) per instance it starts,
  naming the free space and the bound (split-disk-run, split-disk-bound).
  SELFTEST-SPLIT-FIXTURES 28 → 32.
- **Host git beside a live container (N1, Critical):** start restarted the
  container before its host checkout, and status, log and stop took no
  lock. A binary a run planted in the container's own layer (a dev-owned
  directory ahead of /bin in PATH) survives a restart and runs as PID 1
  or as an exec's `sh`, and host git's checkout follows a directory a
  racer swaps for a link, writing the commit's file outside the clone.
  Now start fetches into the git directory, then `docker stop`, refuses
  unless inspect reports `Running` false, checks out, cleans and checks
  the tree, and only then `docker start`; any exit in between starts the
  container again. Every request takes `$dir/lock`, so none can exec or
  restart during that window. Red-proofs: worker-git-stopped,
  worker-stopped-check, worker-restart-on-exit, worker-status-lock,
  worker-log-lock, worker-stop-lock. The worker's docker stub now keeps
  whether the container runs (an exec into a stopped one fails) and a git
  wrapper records each subcommand with that state.
- **Container check (N3, A6-1, Minor):** UTSMode and UsernsMode must be
  empty, CgroupnsMode `private`, no device cgroup rule or added group,
  and SecurityOpt exactly one entry: the seccomp profile. docker inspect
  prints `seccomp=` and the file as compact JSON (checked on docker
  29.2), so the worker compares that line's sha256 with a digest it holds
  for docker/seccomp-userns.json; the suite pins that digest against the
  repository's profile. This replaces the denylist of unconfined values.
  Red-proofs: worker-uts, worker-userns, worker-cgroupns,
  worker-device-rules, worker-group-add, worker-security-opts,
  worker-seccomp-profile, worker-seccomp-digest.
- **Lost die message (F6-5, Minor):** a failed exec-failed marker write
  exited under `set -e` before die. The marker write is now `|| true`.
  Red-proof: worker-exec-failed-says (the container gone with the
  launch).
- **256 MiB stdin case (TQ6-1, Major):** the suite now runs the bound on
  a copy of the worker whose one `cap=` line is 65536, with cap+1
  refused and exactly cap accepted, and pins the shipped cap at
  268435456. Red-proofs: worker-stdin-bound, worker-stdin-tie,
  worker-stdin-cap-value.
- **st-<commit> link deny (TQ6-7, Minor):** it now asserts rc 1 and
  "cannot copy inputs.tar into"; worker-out-in-container stays red.
  SELFTEST-WORKER-CASES 49 → 66.
- **The disk filled under round 5's sweep:** a 66 GB self-test split
  directory from an earlier run and nine instances' trees left 95 MB on
  gx10's root; cases then failed in cargo and vm.py with "No space left on
  device" and read as unreviewed preemptions. Production stayed active;
  the sweep was stopped and the stale directories removed. check-selftest
  now refuses to start below SPACE_MIN (16 GiB) free under WORK, and a
  case whose run hit ENOSPC fails as no verdict, naming it, even when its
  needle printed (so no PREEMPTIBLE `make: ***` entry can accept a full
  disk). Fixtures, each clause red-proven (refusal, the boundary at exactly
  SPACE_MIN, main's wiring, the ENOSPC branch).
- **LAYER_UNJUDGED_MAX was a count (F6-6, TQ6-10):** removing one
  reviewed needle and adding an unreviewed one kept it. The reviewed cases
  are now named in tests/selftest-unjudged.txt (400 with this round's
  nine, each layer reviewed); an unlisted one, or
  a listed one whose needle is judged or gone, stops the run (both
  red-proven).
- **main()'s new checks unproven (TQ6-4):** preemptible_problems and
  space_problems each have a fixture showing a problem stops the run
  before any case (each red-proven by dropping the call).
  CHECK-SELFTEST-FIXTURES 51 → 58.
- **P8 fixtures (TQ6-8, TQ6-9):** ZERO_OR_MORE has its deny fixture
  (monitor-intermixed-zero-or-more). Before 3.12 the f-string fixtures
  now check that the parser refuses each deny source and takes the allow
  one, instead of passing unchecked; run under ul9c's 3.10.12, all four
  as expected. MONITORHOST-CASES 215 → 216.
- **A `return` inside `finally` (pre-existing, test_rehearse_dev_chain):**
  python 3.14 warns of it, and it swallowed any exception the chain raised.
  The restore's result is kept and returned after the block.

## Review round 7

- **A checked top's parents unchecked (S3 = F7-1, Major):** round 6
  narrowed monitorhost's tops to build/release/target and its siblings,
  and check_tree checked a top and everything under it but nothing
  between the tree and the top, so a non-root build/ or build/release
  could swap the top after the check. check_tree now walks each top's
  directories inside the tree as it does `files`', for every caller. The
  main checkout's problems are the same set before and after the fix for
  monitorhost, client-setup and host-setup. Red-proofs: tree-top-parents
  (0777 build/ and build/release through monitorhost install),
  tree-files-within (a top reached through a link to a directory outside
  every top).
- **`..` through an unchecked directory (S4, Minor):** a link text that
  enters a directory and leaves it with `..` never had that directory
  checked; whoever could write it could swap what the `..` comes back
  through. Every directory a `..` leaves inside the tree is now checked.
  Red-proof: tree-link-dotdot-dirs.
- **The link walk's clauses unproven (TQ7-1, Major):** fixtures for a
  relative `..` out of the tree, a cycle (bounded by a thread, so the
  mutant is a FAIL line, not a hang), chains of exactly 40 and of 41 hops,
  a hop another uid owns, a hop in a 0777 directory, and a link to a
  checked top itself. Red-proofs: tree-link-dotdot, tree-link-hops-cap,
  tree-link-hops-tie, tree-link-hop-owner, tree-link-hop-dirs,
  tree-link-top-itself. CLIENT-SETUP-CASES 69 → 80; MONITORHOST-CASES
  218 → 221.
- **The pin's restore refused after a chain timeout (F7-2, Major):**
  run() refused every command once the chain's deadline was spent,
  restore_pin's `make policy-tool` included. The restore and its pin
  check are bounded by STEP_TIMEOUT_S alone. Red-proof:
  rehearse-dev-chain-restore (a stub make and policy, the deadline spent).
- **The step kill needed /proc's children files (F7-3, Minor):** without
  CONFIG_PROC_CHILDREN nothing was killed, not even the step. The step is
  killed first, and the suite refuses a kernel without the files next to
  its /proc check.
- **The reaper fixture could pass vacuously (TQ7-6, Minor):** the step now
  writes the orphan's pid before it waits, under a 5 s bound, and the
  fixture requires that pid to be gone. CHAIN_TIMEOUT_S now multiplies
  both parsed factors of CASE_TIMEOUT_S (TQ7-7). REHEARSE-DEV-CHAIN-CASES
  12 → 13.
- **split-disk-run red only where check-manifest imports (TQ7-5, Minor):**
  the fixture now catches SystemExit and stubs the commit, the image, the
  locks and WORK, so the mutant touches nothing of the host's.
- **The split's disk bound per invocation (F7-5, Minor):** kvm, qemu and
  rest run as separate invocations on one host and each counted only its
  own instances. Each instance's run now holds WORK/<instance>.lock shared,
  and a run counts the held ones into its bound; INSTANCE_BYTES is 5 GiB
  (1 GiB over the measured top). Two runs starting at the same moment
  still miss each other; check-selftest's ENOSPC verdict is the backstop.
  Red-proofs: split-disk-running, split-disk-held; split-disk-run
  re-anchored. SELFTEST-SPLIT-FIXTURES 32 → 34.
- **F6-4's cases proved the catch, not the line (TQ7-10, Minor):**
  rehearse-apparmor-unreadable-line and rehearse-apparmor-brace-line
  swallow each error without a problem line, with the fixtures' own deny
  lines as needles; the crash cases stay.
- **Correction to round 6 (TQ7-4):** round 6's P8 bullet says
  MONITORHOST-CASES 215 → 216; the merged round 6 count is 218 (215, one
  line from the main session, two F6-3 install lines).
- **Host git ran container-planted config through a gitlink (N4,
  Critical):** with a gitlink in the session's commit, the host's
  `status` spawned a child git in a submodule repository a run had
  planted in the work tree, and its filter ran as the owner; `fetch`,
  still given the work tree, recursed into that repository while the
  container ran (its uploadpack ran as the owner). Stopping the container
  did not help: the planted state is static. Third Critical at the same
  boundary, so the design changed instead of the instance: host git now
  touches the git directory only (no `--work-tree`,
  `GIT_IMPLICIT_WORK_TREE=0`, submodule recursion off, only the file
  transport) — bundle verify, fetch, a refusal of any commit whose tree
  holds a gitlink or a `.gitmodules`, then HEAD and the index. The
  checkout (`read-tree --reset -u`, `clean -f -f -d`, which also removes a
  nested repository) runs in the container with its own index and
  isolated config, after a `docker restart` that ends what the last run
  left running, and the container refuses a tree `status --porcelain`
  finds unlike the commit. clean keeps ignored files (build/ and the cargo
  targets; the run replaces what it uses). The stop/start window and the
  trap's restart are gone; the one lock stays. The suite's git wrapper
  asks real git whether each call has a work tree. Red-proofs:
  worker-gitlink, worker-gitmodules, worker-host-work-tree,
  worker-host-implicit-tree, worker-tree-check, worker-restart-before,
  worker-restart-fails, worker-clean-nested (worker-git-stopped,
  worker-stopped-check and worker-restart-on-exit removed with the
  window). SELFTEST-WORKER-CASES 66 → 72.
- **No check or remedy for a seccomp digest mismatch (F7-6):** the doc
  now gives the owner the command that computes what the worker compares,
  and what to report when it differs; the refusal prints the digest it
  got (asserted in the seccomp deny cases).
- **main()'s fixtures read the host's free space (TQ7-2, Major):** round
  6 put space_problems before every other check in main(), and the three
  main() fixtures not about disk left it real, so on a /tmp with less
  than 16 GiB free `make check` failed on the build/counts fixture (and a
  low-disk self-test instance preempted the later pins cases). Each stubs
  it now; the space fixtures keep their own statvfs. Red-proven by a
  SPACE_MIN of 2^60 in a copy: only the space fixture fails.
- **ENOSPC judged on the first run only, and on copied logs (F7-4,
  Minor):** a PREEMPTIBLE case's `make -i` rerun that hit "No space left
  on device" passed on its needle; it now gets the same no-verdict note.
  The check reads make's output and the gate logs the run wrote; a counts
  log a manifest case copied in unchanged (same mtime as the real tree's)
  is not the run's. One mutant per clause: the rerun check, the first
  check, the copied-log skip, the logs read.
- **A missing unjudged list was a traceback (F7-7, TQ7-9, Minor):**
  layer_problems now reports `tests/selftest-unjudged.txt cannot be
  read: ...` as a problem line, and the file is committed with the round.
- **CHECK-SELFTEST-FIXTURES counted a line twice (TQ7-3, Minor):** a
  `ran += 1` stayed before the unjudged loop that counts itself; round 6's
  58 was 57 printed lines. With the four fixtures above: 61.
- **The pre-3.12 f-string lines (TQ7-8, Minor):** on python 3.10 and 3.11
  they test the interpreter's parser, not newer_fstrings, and now say so
  in their label. The needles (3.12's lines) are unchanged.

## Review round 8

No Critical or Major finding; every round 7 finding resolved. The
Minors, fixed:

- **The tree check could be faked by an earlier run (S8-1, F8-1):** the
  container's PATH starts with dev's ~/.cargo/bin, which a run can write
  and the restart keeps, so a planted `git` there could report any tree
  clean; and a run's own untracked `.gitignore` hid its files from both
  clean and status. The checkout now runs with PATH /usr/bin:/bin (the
  image's git), and clean ignores every .gitignore (`-x`), keeping only
  build/ and the cargo targets by `-e`. What a run leaves outside /work
  (dev's home, /tmp) still outlives the restart; the comment and the doc
  now say the check covers the tree, not the container, and how to reset
  it. Red-proofs: worker-container-path (the suite's docker stub puts a
  planted git first on the container's PATH), worker-clean-ignored,
  worker-clean-keeps-build; worker-clean re-anchored to drop the whole
  command (its old anchor left the new flags behind: dry passed, the
  mutant was a git usage error).
- **Lock files opened through links, or as FIFOs (S8-2):** a FIFO a run
  left among the split's instance locks hung every later run; a link
  there, or at a partition lock, was followed. One open_lock (O_NOFOLLOW,
  a regular file, read-write so nothing blocks) for all three of the
  split's lock opens. Swept: check-selftest's own WORK/.lock (opened "w":
  a link's target was truncated, a FIFO hung) and tools/proof-lock
  (`exec 9>`, the same) get the same refusal. Red-proofs: split-lock-regular,
  split-lock-nofollow, split-lock-take, split-lock-running, proof-lock-link,
  proof-lock-fifo; check-selftest's two clauses by hand mutants (no case
  edits check-selftest). A first fixture name, "deny: a FIFO among ...",
  made safecopy-fifo's needle ("FAIL deny: a FIFO") ambiguous, and
  layer_problems refused the run until it was renamed.
- **The tree-check fixture fired on an empty index (TQ8-1):** its stub now
  sets the index alone (read-tree without -u), and the line asserts
  " M README", the changed file.
- **Fixtures that crashed past a dropped control (TQ8-2):** the stop and
  status fixtures, and the allow and .gitignore fixtures under the new
  mutants, check that a file exists before reading it.
- **INSTANCE_BYTES unpinned (TQ8-3):** a pin line; split-instance-bytes.
- **.GITMODULES (TQ8-4):** a deny row (a macOS host's tree is
  case-insensitive) and worker-gitmodules-case.
- **pin_problem's chain=False (TQ8-5):** rehearse-dev-chain-restore-check.
  The children-file refusal keeps no fixture: a kernel without the files
  is refused before any step.
- **The split's bound over-reserves (F8-2):** by design; the comment now
  says so.
- **client_setup under umask 002 (pre-existing):** twelve teardown cases
  failed on their own group-writable manifests; the suite sets umask 022.
  Shown by running it under 002; no case, since the gates run under 022.
- **Three link cases preempted (round 7's run):** tree-link-inside,
  tree-link-mode and tree-link-hop-outside weaken the link walk, which
  monitorhost's install deny line (round 6's F6-3, earlier in pins) also
  judges on its /work link, so make stopped there before client-setup's
  needle. That line names monitorhost's tree and cannot print the needle:
  PREEMPTIBLE lists the three with it (16 entries).
- **The lock sweep's two leftovers (simplify pass):** monitorhost's
  inbox lock and sigsum-monitor's state lock already open with
  O_NOFOLLOW, without the regular-file check: both live in directories
  only the owner writes, not under a shared /tmp, and their read-write
  open does not block on a FIFO. Left as they are. tools/proof-lock
  checks the path and then opens it, so a process that swaps the lock
  for a link or FIFO between the two still wins the race; bash 3.2 has
  no O_NOFOLLOW, and the swap needs a hostile process in the dev
  container, which already runs the proof. Accepted residual.

CHECK-SELFTEST-FIXTURES 61 → 63, SELFTEST-WORKER-CASES 72 → 75,
SELFTEST-SPLIT-FIXTURES 34 → 38, PROOF-LOCK-FIXTURES 2 → 4.

## Final sweep

- **The dev container's PID 1 reaped nothing.** `make -C docker run`
  started the container with `sleep inf` as PID 1, which never waits for
  an orphan, so every process whose parent exited first stayed a zombie
  until the container went. The final self-test of 7d02bc7 ran four
  days in a container up since 2026-11-29: about 146,000 zombie `git`
  processes, and a few thousand of swtpm, sleep, tail and flock, filled
  the container's pids limit (153,548), and from then on nothing in it
  could fork. 176 rest cases failed on it, each with an unrelated
  first line (cargo exit 101 in release-tool or host-launcher, P49's
  ssh-keygen "Resource temporarily unavailable"), and none of them is
  a verdict on its case. A pass needs make to fail and print the case's
  needle, which a fork failure does not print, so the 1,156 passes
  before and around it stand. The run was stopped; the container is
  now started with `--init` (docker-init reaps), and the worker setup
  in selftest-workers.md says the same.
- **selftest-split refuses a PID 1 that does not reap**, before any
  instance starts, the way it refuses a disk without room: /proc/1/comm
  must name docker-init, tini, init or systemd. Two cases,
  split-reaper-run and split-reaper-names; split-disk-run's anchor moved
  with the line both checks share.
- **What the sweep re-runs at the new commit:** the 176 rest cases that
  failed, the 101 it had not reached, every split-* case (the tool they
  test changed), and the kvm, kzc, qemu, solver and pds partitions
  whole; then make check once. The rest cases that passed at 7d02bc7
  are not run again: the change touches selftest-split, its suite, the
  case table and the container recipe. No other case injects into
  these; a pins case runs the split suite only unmutated, where its four
  new fixtures pass, so none of them can be stopped by it first.
- **The re-run at 01b19c2 passed but for root-env-home** (rest 278 of
  279, kvm 4, kzc 2, solver 16, pds 16, qemu 75; make check green).
  That case drops HOME from DEV_IMAGE_ROOT_ENV, which client-setup's
  build check (earlier in pins) pins word for word, so its line stopped
  make before rehearse-deploy's pd_target check ran; the case had never
  passed since aefcade added it. Reviewed and listed in PREEMPTIBLE with
  that line: under make -i the pd_target needle prints. The case and
  client-setup-build-netns pass at the commit that lists it.

SELFTEST-SPLIT-FIXTURES 38 → 42.

## O1: the alert service

- **Healthchecks.io, chosen by the owner (2026-12-06).** The plan asked
  for a service that alarms on a missed heartbeat by itself; push-only
  services (ntfy, Pushover) cannot. The adapter keeps its verdict
  contract and changes its request: the token is the check's UUID (the
  last part of its ping URL, so install and every delivery refuse
  anything else), sent in the path rather than a bearer header: a
  heartbeat to `<url>/<uuid>`, any alert to `<url>/<uuid>/fail`. The
  rehearsal's stub records the sha256 of the path instead of the
  Authorization header, and counts a delivery as bearing the token only
  on its kind's path. C8 ran the bearer form; the path form is exercised
  against the stand-in by both suites, and against the service itself in
  C9 step 3. The session never holds the UUID: the owner writes it on the
  monitor host.
- **RM11-6, new:** the service notifies on a change of state alone, so
  after one alert a later one reaches the check's log but no one. Accepted
  with the runbook's rule (act on the first, read the log until the check
  is up); the tick's evidence keeps every notification.
- Cases monitorhost-ping-fail, monitorhost-ping-uuid and
  rehearse-stub-kind; monitorhost-install-token-shape and
  rehearse-stub-token repointed. MONITORHOST-CASES 221 → 224.

## D18 split: no unreviewed code beside the keys

- **Found before the tag (2026-12-06).** The owner's review of the first
  X was to be narrowed to the code that reaches a key, and an independent
  review of that proposal showed the boundary drawn wrongly:
  `keyhost-docker` ran `make release` in one container with the key
  directory mounted read-write and the network up, so the launcher
  (`kozane-vm`, built there from code the owner would not read) was
  compiled and run (`--build-info`) beside the release keys. No tag was
  signed; X moves to the commit that carries this split.
- **The split, with the owner's conditions.** `keyhost-docker` runs each
  step in a container of its own, the checkout read-only:
  fetch (network, no key) and build (`--network none`, no key) are
  separate containers, for the tools into `kozane-tools-<oid>` (which
  `make verified` now makes beside the registry) and, for `release`, for
  the launcher into two volumes made for that run and removed after it.
  `release.py launcher-record` checks the launcher's build info there and
  records its digest, `seams=0`, the commit, the tag object and the image
  ID. `keyhost` builds nothing: `release` (`--network none`) copies the
  launcher and the record once each through safecopy (no link, regular
  file, bounded), recomputes the digest and checks the record against
  the copy, the tree and its own environment before tools/release runs
  at all, and never runs the launcher; `verify` on the gateway host still
  runs its `--build-info`. `log-bundle` and `log-release` kept the
  network and saw only `public/`, the config, the submitter key and its
  `.pub`, and the ack key for `log-release`, read-only (superseded by the
  three phases below); their inputs and `--out` lie outside KEYDIR. A new build volume is root's; root, in a
  container that sees that volume alone with no network, hands it to the
  dev user (`chown`). Giving the image a `/work/build` instead was tried
  first and refused by P47: docker/Dockerfile is frozen in M11 (F73).
- **Shown on gx10 with the dev image M11's Dockerfile builds:** `init` and a `release` with
  a stand-in package ran every stage (the launcher record agreed; the
  refusal was the package's missing `boot.desc`), `cargo kani --version`
  and `git` work in the offline read-only key stage, and `log-release`'s
  container held exactly the six read-only mounts above (the one-container
  shape, before the review below split it into three phases).
- **The rehearsal** (`seams0`, `package`) writes its own launcher record
  before `release.py make`; C8 ran the earlier `make release`, and the
  rehearsal is not run again for this change: its subject is the
  gateway's upgrade, and `make` itself is covered by test_release.
- Cases: release-make-runs-launcher, release-record-{digest, seams,
  commit, tag-oid, image, shape, copy, size},
  release-launcher-{before-keys, copy, size, depth},
  docker-verified-tools-{volume, exists},
  keyhost-docker-{owned-alone, tools-offline, key-offline, launcher-offline,
  launcher-keyless, launcher-volumes-go, online-partial, online-inside,
  online-cwd, launcher-given, volumes-made},
  keyhost-release-launcher-record; keyhost-docker-outside,
  keyhost-docker-pin-passed (now judged), docker-verified-volume-new,
  keyhost-docker-by-id and keyhost-docker-oid-volume repointed.
  DEPLOY-DOC-CASES 198 → 199.
- **Review of the split (2026-12-07), four findings, all taken:**
  - the online steps mounted the current directory whole, so a directory
    holding KEYDIR showed every key: refused now, as KEYDIR itself or a
    directory below it already was;
  - `make release` built and ran the launcher with the keys:
    `make launcher-record` (where no key is) now does that, and `release`
    builds nothing of it;
  - the online `log-release` showed the ack key, and its hand-off checks
    judged against the part of KEYDIR it saw: `log-bundle` and
    `log-release` run in three phases (`check`, `submit`, `finish`), each
    in its own container. Only `submit` reaches the log, seeing the
    submitter key alone; `check` and `finish` run offline with all of
    KEYDIR. `check` records every input file's sha256 in --out/checked;
    `submit` and `finish` refuse inputs that changed since, a phase out of
    order or an --out holding anything else, and `finish` removes the
    record before the last hand-off check. A failed `submit` may run
    again; a failed `finish` or changed inputs start again from `check`;
  - the tests compared mounts only: each step's other options are now
    compared whole, so an added `--privileged`, `--pid host`, `--device`,
    `--cap-add` or `--network host` fails them. The root `chown`
    container also drops every capability but CHOWN, with
    `no-new-privileges`.
  Cases keyhost-docker-{online-holds-keydir, submit-full, phases-merged,
  phase-given, key-privileged, tools-pid-host, submit-network-host,
  launcher-device-cap, owned-caps}, keyhost-{phases-in-order,
  phase-binding, checked-removed}, make-release-builds-no-launcher.
  RELEASE-FIXTURES 53 → 68, KEYHOST-CASES 59 → 80 in all.
- **Review round 9 (2026-12-07), the whole release candidate from
  v0.3.0, three experts; taken:**
  - `release.py make` needs `--launcher-record`; tests/integration/run.py
    was not passed it, so `make test` would fail in setup. It now records
    the launcher first (the fourth missed consumer, after
    test_sigsum_monitor, test_nodehost's tree copy and test_deploy_doc's
    T78; the gates had found those three);
  - nothing that reaches a key may lie in the checkout or hold it:
    keyhost's own D4 check sees /work inside the container, so a
    git-ignored KEYDIR or submitter key in the checkout was readable by
    the launcher's build. keyhost-docker now refuses KEYDIR, the
    submitter key, every path argument and the current directory inside
    or holding the checkout, before KEYDIR is made; and `/`, a comma or a
    newline in a mount source, a submitter key, `public/` or the config
    that is a link, and `--policy-bin`/`--release-bin`;
  - the networked `submit` mounted the current directory read-write: it
    is read-only now, with `--out` alone writable, and the check's record
    is read on the host before `submit` runs and handed to `submit` and
    `finish` (KOZANE_CHECKED), which refuse without it or on a mismatch;
  - `KOZANE_IMAGE` must be `kozane-dev:<oid>`'s ID; every dev container
    drops every capability with `no-new-privileges`; the launcher's
    volumes go on SIGINT and SIGTERM too;
  - log-release attaches the proof to the copy it hands on, so a finish
    that fails part way leaves the given release as it was, and a failed
    run of either log command starts again from `check` with a new --out
    (a second `check` over an --out holding a record says so; the earlier
    "a failed submit may run again" could not be reached through
    keyhost-docker). log-bundle's check judges the policy build's pin
    before anything is logged; `phase_out`'s link check looked at the
    resolved path and never fired;
  - tests: the finish side of the binding, the record rewritten with the
    inputs, the launcher record's writer under real KOZANE_TAG_OID and
    KOZANE_IMAGE, a failing stage at each step, mounts and paths between
    the launcher's build and the key stage compared exactly;
  - a key host is never a self-test worker (selftest-workers.md);
  - the coverage-gap findings (round 9b) are recorded with their fixes in
    the review log.
  Cases keyhost-docker-{keydir-in-repo, holds-repo, key-in-repo,
  cwd-holds-repo, path-comma, root-cwd, stand-ins, image-bound, key-link,
  submit-links, out-is-cwd, submit-cwd-ro, checked-passed, checked-left,
  key-caps, launcher-caps, stage-fails, signal-cleanup, fetch-keyless,
  launcher-owned}, keyhost-{checked-carried, checked-required,
  finish-binding, check-again, phase-out-link, bundle-pin-first,
  release-input-untouched, bundle-checked-removed}, release-record-writer;
  keyhost-phase-binding, keyhost-docker-oid-volume (now the mount, not the
  volume check) and the option anchors repointed. RELEASE-FIXTURES 68 →
  70, KEYHOST-CASES 80 → 109.
- **Review round 10 (2026-12-08), six experts on round 9's fixes and on
  what no round had covered; taken (review log, Round 10):**
  - the check's record goes as a file beside --out (submit sees the cwd
    read-only), not in the environment, which caps a string at 128 KiB;
  - the self-test workers were z1mn and mrx33, both holding keys: the
    owner retired both (2026-12-08). Removing their `command=` lines and
    `kozane-st` is the owner's step before the tag;
  - keyhost-docker makes KEYDIR only after every guard; takes the launcher
    and its record from its volume's root; refuses a config whose key line
    is not init's, and `public/`, the pin, the config, the key or its .pub
    that is a link, for every subcommand. log-bundle's check refuses a
    ledger already holding that version's proof (its finish attaches into
    the ledger given);
  - write-slot verifies under the real --fleet and --keys-pub in its
    stub; an export no newer than the last one taken is accepted only as a
    retry whose slot already holds the file (narrows D13's equal time);
    `match=mismatch` while a mismatch stands, and retire-package refuses
    then; status-seen written durably; the ship unit and the rebuild
    containers confined further; P50 ties Dockerfile.monitor's sigsum-go
    to docker/Dockerfile's and the monitor's, and P1/P2 cover it; P47 no
    longer drops crates/limits in a real tree; the inbox image is made as
    .new; denies for the custodian refusals, WSL, check_url, sigsum-verify's
    no verdict, the export as a link or FIFO, the rehearsal's clauses;
  - every new control has its mutation (keyhost-docker-{checked-copy,
    carried-gone, checked-link, launcher-root, key-line, pin-link,
    key-pub-link, path-newline, arg-apart, keydir-late, image-subject,
    signal-term}, keyhost-ledger-attached and the host, monitor, check-pins,
    rebuild and rehearse entries under "Review round 10" in
    tools/check-selftest).
- **Review round 11 (2026-12-08), six experts; taken (review log, Round
  11):** keyhost-docker reads only the config lines init and add-operators
  write and refuses while the worker's container `kozane-st` exists;
  `make launcher-record` writes the launcher it checked beside its record
  in a new directory and `make release` takes both from there through no
  link at any level, the pair otherwise always given together; teardown
  removes build/host-setup/commit, since the rehearsal leaves the shipped
  policy pinned to its throwaway roster, and write-slot needs
  `--expect-pin`; the ship unit is denied /etc/ssh and the shadow files;
  rebuild's containers are inspected for every namespace and their exact
  security options; the rehearsal judges N's pins before each install,
  drops forward in leg 4 and refuses production in every phase from
  prepare through seams0. The C8 rehearsal is run again at the new X
  (the owner, 2026-12-08), its ship leg under the confined unit.
- **Review round 12 (2026-12-08), four reviews; taken (review log, Round
  12):** the ship unit sees /etc/kozane and /var/lib/kozane as empty
  read-only tmpfs with only its own files bound back, and no Unix socket;
  `enrol --reprovision` keeps a new TPM's first boot already received;
  the monitor's log-side checks gained their deny rows and mutations;
  `keyhost release` needs the launcher and its record named, as
  `release.py make` needs both or neither; the rehearsal proceeds only
  beside a production unit inactive or failed, and its dev steps refuse
  under sudo; the reader closes every fd an answer carried.
- **Review round 13 (2026-12-08), four reviews; taken (review log, Round
  13):** keyhost-docker refuses a checkout that is not at the tag
  object's commit or has changes (the owner chose this accident guard);
  the rehearsal checks the ship unit's bind sources outside the sandbox
  before every start and probes the sandbox from inside in leg 4;
  re-provisioning gives up an unreadable spool only with
  `--discard-spool --reason`, and waits for a first boot's checkpoint;
  migrate refuses two acks of one manifest; test_deploy_doc checks the
  provision and policy commands the runbook gives.
- **Review round 14 (2026-12-08), three reviews; taken (review log,
  Round 14):** re-provisioning ends the wait for a first checkpoint on a
  signed one or one unsigned for an auditkey boot error (an old boot
  whose auditkey failed no longer blocks it; a pending one still waits),
  and any unreadable stream beside another is a conflict; keyhost-docker's
  checkout guard requires an annotated tag object, refuses ignored files
  too, and is tested against real git; the rehearsal checks that systemd
  starts the ship unit from its `/run` file alone and probes production's
  `swtpm.key` from inside the sandbox; `--island` is an IP address only
  (production had no `ship.conf`, so nothing installed changes — this
  closes T13-2); the launcher reader owns every fd it receives. Still to
  run before the tag (F14-3): keyhost-docker on real docker and git, on
  a keyless host with a scratch KEYDIR and a local tag object.
- **Review round 15 (2026-12-08), three reviews; taken (review log,
  Round 15):** keyhost-docker refuses a checkout whose `.git/config`
  holds a key a D18 clone does not write, or a non-empty
  `.git/info/attributes` (the key container's own git reads them), and
  names a missing git; the re-provisioning boundary is read from
  auditkey-core's source; a mutation case that could never pass (its
  needle in a suite after the one its mutant breaks) was removed, and
  two island cases whose injection was dead now change what host-setup
  passes on. The guard's `-c core.fsmonitor=false` stays as defence in
  depth with no mutation: the config check refuses any fsmonitor first.
- **Review round 16 (2026-12-08), three reviews; taken (review log,
  Round 16):** keyhost-docker's checkout guard judges status against an
  index read fresh from HEAD (index marks and cached stats hide no
  edit), reads objects with replace refs off and refuses any
  `refs/replace/`, pins the values of the config keys it allows
  (`core.filemode = true`, `core.bare = false`, …; a macOS clone's
  `core.ignorecase`/`precomposeunicode` refused, so the key host's D18
  clone lives on Linux), and refuses a checkout whose git directory is
  not its own `.git`; a mutation case whose mutant tripped check-pins
  before its suite ran now uses a reference P48 does not name. The
  reset of `fresh` before the guard has no mutation: no git call before
  the fresh index reads an index.
- **Review round 17 (2026-12-08), three reviews; taken (review log,
  Round 17):** keyhost-docker judges the checkout's `.git` on the file
  system first (a directory, no link, no `commondir`), then reads
  `.git/config` and `info/attributes` as files, each config name whole and
  each pinned value line by line, before any git opens the repository (a
  partial clone's git would run its promisor configuration while looking
  for an object), and runs its git with `GIT_NO_LAZY_FETCH=1`; the fresh
  index's traps are set before it is made, include a hangup, and are
  cleared once it is gone, so the later steps' traps work again; the test
  stub signals only the test's own keyhost-docker child. Round 16's S16-3
  was only partly resolved; this round completes it.
- **Review round 18 (2026-12-08), three reviews; review closed.** No
  Critical or Major; the owner closed the rounds on Minor findings alone
  and fixed keyhost-docker's checkout guard as an accident guard (plan
  RM11-8). Round 18's Minor findings stand as recorded in the review
  log; the gates run once on this tree.
- **C8 at the review's X (2026-12-10).** The first run, at 555a4ff,
  failed `ship-cleared`: the rehearsal read a tick's journal from the
  whole second the tick started in, which also held the cause the tick
  before it reported; the monitor had dropped it. Every journal read now
  starts at the microsecond taken (2de7988), and C8 at 2de7988 printed
  `REHEARSAL-OK` (`/root/kozane-rehearsal-11`). The first run also left
  a crash report: its pty probe hung up before `monitorhost receive`
  wrote its refusal, and the `BrokenPipeError` escaped `main`, so the
  host's apport filed a report the shipping key could repeat. The
  refusal is now written as far as the shipper reads it. Swept: no other
  tool is a forced command a remote peer starts (the self-test worker's
  is a shell script whose output its own caller reads).
- **F14-3 at 0b1e8a0 (2026-12-12).** keyhost-docker ran on gx10, a
  host without the owner's keys, on real docker and git: a local
  annotated tag object at 0b1e8a0, the D18 clone steps as written but
  for the two signature checks (no owner key there), `make verified`,
  then `init`, `add-operators` and `record-keys` with a scratch KEYDIR,
  removed after. A checkout with an untracked file, with a tracked file
  changed, and another tag object's id were each refused by name, and
  `record-keys` passed again once they were undone. It found one error
  in deploy.md: `make -C` prints its `Leaving directory` line after the
  `KOZANE_IMAGE=... KOZANE_TAG_OID=...` line the D18 section called the
  last; corrected. `make verified` over gx10's default docker bridge
  failed once on GitHub's TLS and passed when run again.
- **Codex review of the key-reaching diff at 1894980 (2026-12-12).**
  Two findings. Taken: `release.py make`, beside the keys, ran
  `cargo kani --version` (a crates.io binary in the image) to fill the
  manifest's `kani`, and recorded its last word, CBMC's version; it now
  reads the version `docker/Dockerfile` pins, which `dev_image` already
  fixes, and runs no cargo. Swept: the other programs make runs are the
  release tool built from the tag and git, and `finish` runs sigsum-go's
  verifier, each the step's own function. Recorded as RM11-9: the image
  and the tools' volume are bound to the tag by name, not by how they
  were built. Gates green; C8 passed at the new X, 4f93c93
  (`/root/kozane-rehearsal-13`); F14-3 stands (keyhost-docker unchanged).
- **The owner's review of 4f93c93 (2026-12-13).** No Critical or Major in
  the code: the key and keyless stages' split, `make release` without the
  launcher build, the log steps' stages and the Kani fix. One Major in the
  release record: RM11-9 named the image and the tools' volume, but the
  cargo registry volume, mounted where the policy and release tools are
  fetched and built, is bound to the tag by name too; and the audit map,
  PLAN, deploy.md and this log stopped at RM11-7. RM11-9 now names all
  three, and RM11-8 and RM11-9 are in the audit map, PLAN, deploy.md and
  the plan. Docs only: C8 and F14-3 at 4f93c93 stand.
- **The owner's review of that docs diff (2026-12-13).** No Critical or
  Major; one Minor: the plan, the audit map and this log read as if the
  launcher's fetch and build used `kozane-cargo-<oid>`, where they use
  volumes made for each run (`kozane-launcher-cargo-<oid>-<run>`);
  corrected. The owner accepted RM11-7, and RM11-9 for the dev image, the
  policy and release tools' cargo registry volume and the tools' build
  volume used beside the keys, each bound by a name or ID carrying the
  oid without its making being checked; recorded in the plan and the
  audit map.
- **v0.4.0-rc.1's D18 (2026-12-13/14).** The owner reviewed the final X,
  3ea8998, and signed v0.4.0-rc.1 on it with the FIDO key; main and the
  tag are on GitHub. A first signature, made where the repository's git
  configuration named another key, failed D18's check ("no principal
  matched") and was replaced before the push. D18 passed on z1mn. On the
  monitor host (WSL) and the rebuilder (a Mac, docker under colima)
  `make verified` failed in every run, on the usual network and on a
  phone's: fetches timed out, or TLS closed mid-handshake. The owner
  measured the cause: on the site's IPv4 path (a DS-Lite tunnel) a few
  percent of new TCP connections, 3 to 8 in 100 to static.rust-lang.org
  from every host on it, are answered by nothing once made; IPv6 lost
  none. The image takes some forty fetches, GitHub's over IPv4 only, so
  nearly every whole build meets one, and z1mn's pass was luck. The
  recipe's fetches have no retry and the Dockerfile is frozen (F73), so
  `make verified` now prunes the build cache first (`docker builder
  prune -af`, every project's unused cache on the builder), builds, and
  runs a failed build again, ten tries in all, each going on from the
  layers the earlier tries made. That an image is not taken from an
  existing one after the prune was checked on the monitor host (a `RUN`
  built anew, not CACHED). A connection that stalls has ended in Linux's
  retransmission timeout, some fifteen minutes, before the try failed;
  that is what was seen, not a bound. `--network host`
  passed once on the monitor host, by reaching IPv6, and was not taken:
  GitHub and the rebuilder's VM have IPv4 only.
- **The owner's review of 2f5443d (2026-12-14).** No Critical; one
  Major: `docker builder prune -af` removes the builder's unused cache
  only, so a build running at the prune, one started after it, or a
  second `make verified` could leave or add layers a retry would take;
  "emptied" and "this run's layers only" said more than holds. The prune
  is now followed by `docker buildx du`, and a record left refuses
  (fixture and self-test case docker-verified-cache-left); a build
  started after the check is residual RM11-10, and deploy.md has D18 run
  with no other build on that docker. The fifteen minutes a stalled try
  took is recorded as seen, not as a bound, with how to start again
  after stopping D18 by hand. C8 stands; `make verified` is to be run
  again on real docker, with no key, at the new X (F14-3's part that
  changed).
- **The owner's review of the fix above (2026-12-14).** Under
  `DOCKER_BUILDKIT=0`, `docker builder prune` and `docker build` go to
  the legacy builder while `docker buildx du` reads the buildx one, so
  the check could pass on a cache the build never used. `make verified`
  now names the selected buildx builder once (`docker buildx inspect`)
  and sends the prune, the listing and the build to it with
  `--builder`, all through buildx, the image `--load`ed into the local
  store whatever the driver; no builder named refuses. Fixture cases
  under `DOCKER_BUILDKIT=0` and with no builder; self-test cases
  docker-verified-buildx-build, -load, -builder-build, -builder-prune
  and -builder-named. The gates run on the earlier fix were not taken.
  Before D18 on a host, `docker buildx du --help` is to list `--format`
  there (z1mn, ul9c; mrx33 before its next D18).
- **F14-3's `make verified` at b22c119 (gx10, 2026-12-15).** Refused
  before it built: after `docker buildx prune -af` the docker driver's
  builder still listed seven records, none a running build's. Each was
  held by an image on the host: debian:trixie's pull, an earlier tools
  image's go and sigsum layers, and an earlier build's context. That
  driver shares the daemon's records, and a prune leaves every one an
  image holds, so the check would refuse on any host with such an image
  (z1mn and ul9c keep rc.1's). The fix11 gates had passed on the stub.
  `make verified` now builds on a builder of the run's own,
  `kozane-d18-<oid>` (docker-container driver; moby/buildkit v0.27.1,
  pinned by its multi-arch index digest). It is made new, and its start
  is tried up to ten times, since the image pull crosses the same IPv4.
  It refuses if a builder of that name exists or the new cache holds a
  record, and it is removed at the end. RM11-10 narrows to a build sent
  to that builder by name. Before writing this, a throwaway builder of
  the same kind was tried on gx10: its cache listed nothing after
  `--bootstrap`, and it built the dev image from X's tree under
  `DOCKER_BUILDKIT=0` with `--load`, in four tries.
  The new `make verified` was then run on gx10, on b22c119's tree with
  this Makefile, a local unsigned tag object and a throwaway
  `container=`. It passed in five tries and about 13.5 minutes, each try
  failing on a fetch over IPv4. The iidfile's ID was the loaded image's,
  and both volumes were made. The builder was gone afterwards. buildx's
  `removed` line now follows the KOZANE line; deploy.md says so.
- **The owner's review of 64422b88321b3dbaa13f0af29590c94f8684e885
  (2026-12-15).** No Critical or Major. The owner checked X against
  HEAD and its parents down to rc.1's 3ea8998, the key-reaching diff
  (docker/Makefile only, +38/-5), fix12's gates and the fourteen
  red-proof records, and, on gx10's docker, what F14-3 left: the image's
  ID, one volume of each kind, no `kozane-d18-*` builder, and the local
  BuildKit RepoDigest equal to the Makefile's. Two acceptances:
  RM11-10, as the risk that during D18 another client names the
  predictable `kozane-d18-<oid>` in a build and a later try takes its
  layers, met by running no other build and no second D18 on that
  docker meanwhile; and, apart from RM11-10, an external TCB:
  `moby/buildkit:v0.27.1@sha256:1e110c71d389d6d24f67b9438e2f7b8da749a6ff407b22a1631e025c95599368`
  itself. The docker-container driver runs BuildKit in its own
  container, which buildx creates with `Privileged: true`, so the image
  is trusted as a whole. The digest fixes the bytes run; it proves
  neither their origin nor that they are harmless, and another digest
  is not covered. C8 and F14-3 are not run again. The buildx checks on
  z1mn and ul9c stay a condition of their D18; `make verified` refuses
  before it builds if they fail.
