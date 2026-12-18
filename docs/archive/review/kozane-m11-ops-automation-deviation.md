# Coding Deviation Log: kozane-m11-ops-automation

## Branch (Phase 1, Step 1-7)

The plan was committed on feature/kozane-m11-operate, not a new branch
from main: rc.3 continues M11's branch, and GitHub carries main and
signed tags only (no work branch is pushed).

## C17 — the port race (2026-12-17)

- Planned: keep the probe socket bound until QEMU binds, or let QEMU pick.
- Done: `free_udp_port` draws its port below the kernel's ephemeral range
  (PORT_FLOOR 20000 up to `ip_local_port_range`'s low end), still
  bind-checked and never handed out twice. QEMU must bind the port
  itself, so the probe cannot stay bound; and QEMU's hostfwd has no way
  to report a kernel-chosen port without parsing HMP output. The race
  needs another process to name the same port, which bind(0) callers
  never do below the range.
- Case: test_harness_signals "free_udp_port skips a held port and stays
  below the ephemeral range" (HARNESS-SIGNAL-FIXTURES 9 → 10). Its
  red-proof runs as a check-selftest mutant (a copy of the tree), since
  run.py needs the whole tree to import.

## Batch E — C13, C14, N6 (2026-12-17)

- verify-tag is Python (3.10-compatible), not sh: the monitor's tests
  and the drivers import its record writer/reader, and release_seq must
  come from release.py's own `release_seq()`, which gains an optional
  `root=` (another checkout); default behaviour unchanged.
- Added `verify-tag install --tag T`: C13 names `installed-from` but no
  writer; this checks the checkout it runs from with D18's checks and
  writes the row, `installed-from` and verified.env.
- Added `--tag T [--commit X]` beside `--latest`: the explicit form keeps
  D18's reviewed-commit check available and gives "equal is a no-op,
  older refuses" a subject.
- `--build` runs before the rename (in `.new-<tag>`), so "rename only
  after every check" covers `make verified`; the step table's order
  differs accordingly.
- "`make verified` failing the same way twice": make always exits 2, so
  the first failure is transient and marks `.build-failed-<oid>`; the
  second blocks.
- A refused (tag, oid) is not re-checked (one log entry: ul9c alerts
  once); a blocked one stops each run until the tag leaves the remote.
- No separate ssh-keygen presence check: a missing binary fails the first
  clean command, which is transient (an explicit check would be an
  untestable duplicate).
- Preflight choices where the plan is silent: MTU by `ip route get` and
  `ping -M do -s <ifmtu-28>` against `--mtu-target`; clock by
  `timedatectl NTPSynchronized` (Linux) and `sntp` offset ≤ 60 s (macOS);
  Docker Desktop space ≥ 32 GiB; credential helpers on PATH; Python 3.11
  (3.10 on the monitor); sigsum tools per role.
- No mutant for the annotated-tag check: a lightweight tag carries no
  signature and is refused regardless.
- The "every driver calls preflight" case covers existing drivers only
  until Batch F adds them.

## Batch C — C5, C6, finish-from-ledger (2026-12-17)

- C5's "never root" is enforced as "the effective uid owns NODEDIR":
  production NODEDIR is never root's, so root is refused there, while the
  rehearsal (root-owned NODEDIR, dev steps as root) can call it.
- Node-file keys: `[gateway] rp_pub_path`, `[gateway] tls_cert`,
  `[policy] mldsa65_pub`, `[transparency] submitter` (NODE_FILE_KEYS),
  from package's writer and the gateway.toml mksecrets writes.
- C6's render mount is public/ read-only plus the current directory
  (every input must lie there, outside KEYDIR; the cwd may not be in or
  hold KEYDIR), not one mount per input: per-input mounts collide, and
  the cwd must be writable for the peers copy and the draft.
- `release --existing` is left to keyhost-ops (Batch F): keyhost has no
  `verify` subcommand to wrap.
- C6's "the rehearsal lists the container's mounts" and C5's "rebuild
  accepts it (R)" belong to C15; at unit level test_nodehost runs
  rebuild's own `stage_inputs` over the output.
- The obsolete check-selftest mutant `rehearse-rebuild-inputs-named`
  (anchored in the removed twin) is removed.

## Batch B — C7a, C7, install-exchange, the re-pin rule (2026-12-17)

- The ACL table (`WRITES`, `READS`, `PEERS`) lives in tools/xfer.py, not
  tools/exchange: host-setup validates `--peer` names and cannot import
  a file without a `.py` suffix. tools/exchange re-exports it.
- Peers are fixed names: `gx10-node`, `z1mn`, `mrx33`. ul9c is not a
  peer (the monitor link, C8, reaches it); the plan's "gx10" reader
  column is served to gx10-node, and root reads the spool by `copy_in`.
- Arrivals are recorded in `.arrival/KIND/ID` from one spool-wide
  `.counter`. A put unpacks into `.tmp-*` at the spool top, then renames
  into `KIND/ID` (the plan put the temp inside the kind): a refused put
  then creates no kind directory, so "spool unchanged" holds. The lock
  is `.lock`, 0644, opened read-only for flock, so root's `prune` can
  create it.
- An inputs entry is pending until an attestation exists for a release
  whose manifest names its commit. `status`/`status-sig` IDs are decimal
  seconds; `bundle` IDs are decimal versions.
- A peer line deleted by hand from the exchange keys file reads as a new
  peer and is appended again; the "line removed" refusal is tested on
  monitorhost's inbox, which re-renders every gateway. A peer in the
  file but not given as `--peer` is refused.
- The re-pin rule applies to the production install only; `install
  --prefix` keeps `pinned()`. New monitorhost key lines encode the key
  blob canonically (base64 of the blob), as the loopback lines do.
- `exchange store` is refused inside an ssh session. The request
  deadline (1800 s, SIGALRM) has no case: a case would need timing.
- host-setup's `ssh_fingerprint` moved to hostspec; rehearse-deploy calls
  hostspec's.

## Orchestrator integration (2026-12-17)

- C3: P48 refuses a file under tools/ that starts with `#!/` and is not
  executable, but for tools/release.py and tools/handoff.py (run as
  `python3 X`); tools/monitorhost and tools/sigsum-monitor are 0755.
- 17 mutants whose needles the suites build from tables (f-strings) are
  listed in tests/selftest-unjudged.txt; each was red-proved on a copy
  against the suite that prints it.
- Batch C's keyhost finish-from-ledger repeats log-bundle's finish
  lines, and keyhost-docker's guards now read `$online$keyless`: eight
  existing mutants (keyhost-leak, keyhost-ledger-copy,
  keyhost-ledger-attached-version, keyhost-docker-online-*,
  keyhost-docker-submit-full) and monitorhost-ping-uuid (C2's reindent)
  were re-anchored, each red-proved again.

## Batch F1 — C10 keyhost-ops, C12 rebuild-ops (2026-12-17)

- Config keys: keyhost.conf `keydir, work, verified, exchange_host,
  exchange_known_hosts, exchange_key, owner_key, gateway, status_key`
  (`gateway` names the gateway sign-status prints; `owner_key` the FIDO
  key); rebuild.conf the first six. The exchange user is `kozane-xchg`.
- Put contents the consumers (C9, C11) read: the bundle put holds
  `v<v>.message, v<v>.proof, v<v>.slot, keys-pub/, ledger/, bundle.sig`,
  the statement ending in LF; `status/<t>` exactly `status.json` and
  `status.json.monitor-sig`; `status-sig/<t>` `status.json` and
  `status.json.sig`; `fleet/<sha>` `fleet.toml` alone; `attestation/<id>`
  `attestation`, `attestation.sig`, `attestation.proof`.
- sign-status's "pinned release accepted and its match counted": the
  gateway's `last_accepted.release_seq` equals verified.env's RELEASE_SEQ
  and a release at verified.env's COMMIT has `match == "yes"`. Bounds
  refuse at their instant (≤ last signed, ≤ now − 2 × 3600, ≥ now + 300);
  the status ID must equal its signed `time`.
- Done-markers are stricter than the table: a step's outputs count only
  with a `<dir>.done` written after the command exited 0 (a killed
  `keyhost release` can leave truncated files that still pass handoff).
- Puts are repeated each run (an equal tree is the exchange's no-op);
  z1mn and mrx33 cannot list the kinds they write, so local markers record
  completion.
- `work/floor.env` drives the floor's resume; another N while one is under
  way refuses; a signed ledger version not signed by keyhost-ops refuses.
- rebuild-ops' deterministic refusal: `rebuild` failing twice in a row,
  `rebuild verify` refusing, a manifest whose sha256 is not its ID, or a
  hand-off failure records `failed/<id>`; one failure of rebuild, submit
  or put retries next run (as verify-tag's "twice" rule).
- `release --existing` could not verify release 2 under the rc.3 checkout
  (release.py verify compares release_seq with crates/release-seq). It
  now requires `--release-seq N`, passed to a new optional
  `release.py verify --release-seq N` (1–9 digits; without it verify is
  unchanged). Release 2 is the one release this serves.

## Batch D — C8 the monitor link, C9 ingest (2026-12-17)

- The bundle statement is keyhost-ops' (message = sha256 of the
  log-message output bytes, trailing LF); the monitor also checks that
  the log-message hex equals `verify --messages` for that version.
- The state holds no fleet_id: ingest takes the state's one fleet and the
  one fleet_id its record-keys pin; more than one is a wait (2), so a
  refusal after 7 days. The ledger copy lives at `ledgers/<fleet>/<v>`.
- Arrival: the receiver records its clock in `artifacts/.arrived/KIND/ID`
  before the put (removed if the put stores nothing); a missing record
  is "now" at the tick.
- Outbox: `outbox/<time>/{status.json, status.json.monitor-sig}`, made by
  a temp-dir rename so the pair changes together; `link status` packs the
  newest.
- The `artifact-refused` and `tag-refused` counts live in
  `/var/lib/kozane-mon/ingest.json` (tick.json's shape is pinned), saved
  after a delivered notification. `tag-refused` counts distinct
  (tag, oid) pairs whose verdict is refused or blocked; transient lines
  and a repeated blocked line do not alert.
- Under `--ingest`, only a verifier's own refusal (exit 1) is definite
  (3); a signal, timeout or crash is a wait (2), as C9 says.
- backfill-acks uses `MIGRATED_ACK_SEQ = 2`, not M10_RELEASE_SEQ (P48
  keeps that for floor seeds). It gives seq 2 to every ack lacking one:
  production's acks are checked before it runs (C9 resumption).
- link-ship is a host-setup subcommand (`link-ship --expect-commit`),
  reaching ul9c through the island hop; acknowledged IDs in
  `/var/lib/kozane/ship/link-acked.json`; status stored by
  `runuser -u kozane-xchg -- exchange store status <time>`;
  `--link-key` with `--prefix` refuses. The link's sshd drop-in is
  `60-kozane-link.conf`.
- Left to C15/R: the loopback install-link (the tick skips an absent
  link) and real-sshd reach checks between the inbox and link keys.
- A test_monitorhost label was renamed ("an artifact holding a FIFO")
  so test_safecopy's "deny: a FIFO" needle keeps one owner.

## Batch F2 — C11 gateway-ops (2026-12-17)

- Config `/etc/kozane/gateway-ops.conf`, root's, read by `read_root_only`
  and `parse_kv`: `nodedir, work, keys_pub, fleet, pin, xchg_host,
  xchg_port, xchg_known_hosts, xchg_key`; written once by the owner
  (documented in C16). `work/package` is nodehost-docker's working
  directory; `work/checkout/<commit>` the session checkouts.
- Every gateway-ops command takes the N6 lock (not only prepare), so
  retire cannot race prepare over `.old`.
- The current-inputs save runs only while the node is still N's (no
  `.old`, or a half set-aside); after a complete set-aside, package may
  have rewritten image.toml.
- `inputs/<id>` is skipped when root sees it in the spool; pkg-public and
  fleet are put each run (the exchange's "exists" is their done check).
  The fleet ID is the sha256 of root's copy of NODEDIR/fleet/fleet.toml.
- The status-sig's gateway name comes from root's fleet record; the
  newest is chosen by numeric ID, verified, and refused unless its time
  equals the ID.
- fence's bundle is `bundle/<last_accepted.version + 1>` with its
  `v<n>.slot`; bundle.sig is the monitor's check, write-slot verifies the
  slot against keys-pub. A kill between write-slot and its restart heals
  on the next signed status (status-seen then differs); no extra marker.
- retire with nothing set aside refuses unless status-seen equals the
  newest status-sig's time (then a no-op).
- upgrade installs root's private copies (the release from the spool,
  the envelopes in `--package`), so what is installed is what was
  compared; done also requires the done-marker check after host-setup.
- A NODEDIR owned by uid 0 is refused; owner commands run with PATH, LANG
  and KOZANE_IMAGE only.
- host-setup records the image it built in (`build/host-setup/image`);
  the build done-marker is the commit record plus that image equal to
  KOZANE_IMAGE.
- Not covered by a case: package exiting 0 without a complete
  pkg-public (refused in code). gateway-ops has no `--prefix`; the
  loopback drive is C15's.

## Batch G2 — C4, C16, RM11-10/11/12 (2026-12-17)

- deploy.md gains step 14 "Later releases: the drivers" (each release,
  verified checkout, exchange, link, configs, timers, one-time items,
  moving a host's tools); allowed_signers is
  `namespaces="git,kozane-tags,kozane-evidence,kozane-bundle"` on every
  host, pinned by test_deploy_doc against the tools' own namespace
  constants; the island's hop Match block is a superset of the
  rehearsal's twin, enforced by the suite.
- RM11-11 and RM11-12 are added "for the owner's acceptance, pending";
  RM11-10 is restated with N6, its 2026-12-15 acceptance kept.
- Unit texts, `ForceCommand exit 1` on the island, the launchd label and
  PATH, 15-minute timer periods and `/etc/kozane/ops/` are this batch's
  choices; the units and the plist have no rehearsal twin (their command
  lines are parsed by the suite).
- Ten of its mutants' needles are built from table prefixes; they are in
  tests/selftest-unjudged.txt.

## Batch G1 — C15, the drivers rehearsal (2026-12-17)

- A `drivers` phase after `ticks` runs the drivers' own code against the
  loopback: a rehearsal exchange (account kozane-rehearsal-xchg, its own
  sshd on 127.0.0.1:51824, a 64 MiB loop filesystem) and a rehearsal
  link (`monitorhost install-link --prefix`, a 32 MiB loop filesystem).
  Scenarios: a dropped connection per carrier, a kill at each of nine
  step boundaries, a kill inside the exchange's rename, a second run, a
  full spool, a corrupted release. Its six named mutant runs apply each
  mutant to a copy of `tools/` under the prefix, so the tree stays clean.
- Judges read recorded transcripts in tests/rehearsal/c15/; each carries
  a digest over the C15 sources, and check-selftest refuses a missing or
  stale transcript (non-dry runs only). Any later change to a source
  needs the whole rehearsal recorded again, so the recording is the last
  step before the gates.
- Key operations stand in: keyhost-docker's log steps reach the public
  Sigsum log and `KOZANE_TAG_OID` volumes need `make verified`, so the
  drivers' keyhost-docker, rebuild and sigsum-submit calls are replaced
  by copies of what legs 1-3 made with the real tools; `rebuild verify`
  is real. The real paths stay proven by legs 1-3 and C9.
- The drivers' fixed exchange account and port are injected by the
  runner; no driver gained a configuration key for them.
- gateway-ops is not driven (its commands need `host-setup build
  --image` and nodehost-docker from a verified clone, with no prefix
  mode); gx10-node's writes are exercised through puts. gateway-ops stays
  covered by test_gateway_ops and by C9.
- The plan's "lock" mutant has no verdict that fails it and is not made.
- allowed_signers in the rehearsal renders its namespaces from the tools'
  constants, as test_deploy_doc does.

## A0 gaps found while writing the procedure (2026-12-17) — Batch H

Writing the per-release procedure showed owner actions beyond A0's four.
Decided (security first: each automated step acts only on an owner
signature already given):

- H1. `gateway-ops retire` refuses when there is nothing to do, so it
  cannot run on a timer, making it a fifth per-release command. It
  becomes timer-safe: nothing set aside and status-seen current → exit 0
  "nothing to do"; a status-sig not yet qualifying → exit 0 "waiting";
  it runs only on an owner-signed status-sig, as now. `fence` stays an
  owner command (it restarts the gateway, as upgrade does).
- H2. Each restart (upgrade, fence) raises `unverified-tail`, cleared
  today by the custodian on ul9c. The owner's signed status export
  (`status-sig`, kozane-evidence) becomes the clear: link-ship carries
  `status-sig/<t>` to the link; the monitor verifies the owner's
  signature over a status.json byte-equal to one it signed itself, and
  clears that gateway's `unverified-tail` findings raised at or before
  that status's time. sign-status prints the open findings it would
  clear before the touch.
- H3. Moving a host's forced commands and units to a new verified tag is
  manual (C13's "its driver re-runs the role's installer" has no
  implementation). A `repin --to <new checkout>` in host-setup and
  monitorhost rewrites each installed forced-command line and unit path
  under the re-pin rule (existing == render(old) from the line's own
  fields), run by the role's verify-tag unit after a new tag is
  recorded.
- H4. keyhost-ops signs with an `ssh_keygen` from its config (default
  `ssh-keygen` on PATH), so z1mn uses the build the owner signs tags
  with; preflight keyhost checks that binary runs and that the owner
  key is an `sk-` key (a signature itself needs the touch).
- Left as one-time owner steps: the driver timers and launchd plists,
  `preflight monitor --mtu-target`.

## Batch H — what was built (2026-12-17)

- H1. `gateway-ops retire` exits 0 with "nothing to do" (nothing set
  aside) or "waiting" (no status-sig yet, the newest at another
  release_seq than verified.env's, no rebuild match yet); a bad
  signature or an ID off its time still refuses. On the gateway the
  units run as one OnSuccess chain verify-tag → repin → retire →
  prepare, so retire never overlaps prepare on the docker lock; a
  refusing retire stops the chain.
- H2. status.json lists a gateway's standing `unverified_tail` cause
  keys. `sigsum-monitor clear-tails --ingest` clears only causes the
  owner-signed status lists and that were raised at or before its time,
  and only over a status byte-equal to the monitor's own outbox copy
  (the outbox keeps the newest four). ssh-keygen `-Y verify` refuses
  with 255, not 1, so any non-zero exit of a verifier that ran is
  definite; a signal is a wait. The sweep found `ledger --ingest`'s
  owner check counting a killed ssh-keygen as a refusal; it now waits
  too. A fence's tail is cleared by the owner's next signed status,
  since the signature authorizing a fence precedes it. `replay` of a
  record made before this change fails if that record held tails.
- H3. `repin --to` in host-setup and monitorhost accepts only
  `<base>/<TAG of verified.env>` with a verified-tags row whose commit
  equals the checkout's HEAD, so a host never moves backwards. It moves
  key lines and units whose text is exactly the render for their own
  checkout, decides every file before writing any, and refuses
  otherwise; a release that changes a unit's template needs a manual
  re-install first (deploy.md 14.8). The key host's and rebuilder's
  launchd jobs and capture-ship's copied files stay manual.
- H4. keyhost-ops resolves `ssh_keygen` (an optional last config line;
  default `ssh-keygen` on PATH, resolved once to an absolute path) and
  uses it for every sign and verify. `preflight keyhost` runs
  `<ssh_keygen> -l -f <owner_key>.pub` and requires an `sk-` key type;
  it needs no touch, so it cannot prove the FIDO middleware.

## Phase 2 self R-check — fixes (2026-12-17)

Three reviewers (functionality, security, testing) read Batches A-H
together; two fix batches followed.

- One verdict rule for every verifier: a verifier that ran and refused
  (any non-zero exit) is definite; one that could not run, or ended by
  a signal or a timeout, is a wait and is never persisted.
  sigsum-monitor's three ssh-keygen calls share one `ssh_verify`;
  verify-tag, rebuild-ops and keyhost-ops follow the same rule.
  `verified_release` rejects only the artifact's own faults; any other
  OSError waits.
- rebuild-ops runs its tools with `python3 -I -B`, and preflight checks
  `/usr/bin/python3 -I` on Linux. preflight reads keyhost.conf with the
  same parser and key list as keyhost-ops.
- Copies into a host's tree (link-ship, gateway-ops) go through
  `safecopy.copy_in(top=)`, which opens every path component below
  `top` with O_NOFOLLOW. xfer refuses sparse members. monitorhost reads
  its counters with O_NONBLOCK. `repin --to` checks the new tree
  (`check_tree`) before moving anything; a repin therefore needs the
  new checkout's tools/ present. teardown removes the drop-ins.
- keyhost-ops `sign-status` prints the tails it is about to clear,
  so the owner sees them before the touch. BUNDLE_NS and MONITOR_NS
  are pinned by tests against the consumers' namespaces.
- Left as is, with the reason:
  - ingest_one composes LINK_ARTIFACTS paths; the owner=link_uid check
    bounds it.
  - read_count's S_ISREG check has no mutant of its own; O_NONBLOCK
    carries the case it guards.
  - C15_PEERS (= xfer.PEERS) has no test; a drift fails the drivers
    phase.
  - rebuild-ops and keyhost-ops keep separate fetch code: they differ
    (fetch creates directories in one only).
  - tools/rebuild keeps its own ssh_fingerprint copy: it reaches keys,
    and the key-reaching set stays unchanged.
  - A socket file inside a release is a wait, bounded by the 7-day
    staleness alarm.

## Phase 3 round 1 — fixes (2026-12-17)

Three reviewers (functionality, security, testing) read the whole
change; four fix batches followed.

- verify-tag's health no longer reads `installed-from` (plan C13 names
  it). It checks the tag object of the newest `verified-tags` row for
  its own checkout's HEAD, under `git`, with its commit equal to HEAD.
  A repin then needs no record rewritten, so a crash between unit moves
  cannot wedge the chain; before, the first repin stopped verify-tag
  for good. `install` records only the row and verified.env.
- verify-tag exits 3 when a tag blocks. The gateway's and monitor's
  verify-tag units set `SuccessExitStatus=3`, so what was verified
  before the blocking tag still repins, retires and prepares; the tag
  stays loud (stderr, verify-tag.log, `tag-refused`). Exit 1 and 2
  still stop the chain; the launchd jobs keep `&&`. `read_env` checks
  each verified.env value's shape.
- rebuild-ops: `rebuild verify --authentic` exits 3 for an authentic,
  manifest-bound attestation that is not a match with ct=pass.
  rebuild-ops logs and puts it like a match and records failed/<id>
  only after the put, so the monitor raises `mismatch`/`ct-fail`; any
  other refusal still logs and puts nothing. `rebuild` runs from the
  checkout and image of the newest verified-tags row at the manifest's
  commit, else the newest tag's pair; the two are never mixed.
- Retire needs proof of the upgrade, not only an accepted release_seq
  (an rc and its release share one): host-setup upgrade's root-owned
  `upgraded-<manifest sha256>` for a release of pkg-public's commit,
  and a status signed strictly after the marker's mtime; a tie waits; a
  marker that is unreadable or not root's alone refuses. upgrade and
  retire judge the prepared package (pkg-public's commit and its row),
  not the newest tag, so a tag signed mid-release no longer deadlocks.
  sign-status accepts any verified release the gateway accepted.
- sign-status needs the status's sha256 typed when it would clear an
  unverified-tail, and takes no docker lock (only release and floor
  do). gateway-ops puts root's fleet.toml, refusing when NODEDIR's
  differs, and checks the verify-tag base as verify-tag does.
- C1/C2: `retried <url> after <n>` (sigsum-monitor, stderr, because
  replay compares stdout) and `notify retried after <n>` (monitorhost,
  no URL: it holds the token).
- C15_SOURCES is the transitive closure over tools/ of the drivers and
  rehearse-deploy (35 files), pinned by an import walk in
  test_check_selftest. test_preflight derives the drivers from the
  units, the launchd job and C15_DRIVERS; each runs preflight first or
  carries a one-line exemption (verify-tag, link-ship, both repins, the
  tick, notify, capture-ship).
- preflight's credentials and vm-disk checks run on macOS only. The
  Linux docker lock moved from /run/lock (1777) to /run/kozane/docker.lock
  in a 0700 directory; a link, another owner or a looser mode is Busy.
  link-ship names an `exchange store` timeout and retries next run.
- Kept, for the owner at X: `gateway-ops upgrade` installs before a
  rebuild match. Requiring one would add an owner signature per release
  (A0); the rebuild stays detection (D17), now with the mismatch logged.

## Phase 3 round 2 — fixes (2026-12-17)

- verify-tag's health uses the row of its own checkout: `<base>/<tag>`
  directly under the base, that row at HEAD, its tag object under
  `git`, and a tree with no tracked edits or untracked files (ignored
  files allowed: the units' `__pycache__`, host-setup's `build/`). The
  newest row at HEAD was wrong: an rc's older clone lacks its release's
  tag object. `--build` builds the last recorded tag's missing image in
  a fresh D18-checked clone even when newer tags wait; a second failure
  or a moved remote tag blocks that tag alone. A held docker lock is a
  wait (exit 2). Both verify-tag units' `SuccessExitStatus` is pinned to
  `BLOCKED`.
- `keyhost-ops release` releases each offered pkg-public at a verified
  commit not yet put, from that row's own checkout, image and tag oid
  (rebuild-ops' pairing); a missing pair or an unverified commit
  refuses. Before, a tag signed between X's prepare and X's release
  left X unreleased for good.
- `gateway-ops prepare` records the package in root's
  `/var/lib/kozane/prepared` (tag, oid, commit); upgrade and retire take
  it only from there and refuse when pkg-public differs or the record
  is missing, so the session account cannot choose the tag root
  upgrades to.
- Retire is bound to the acceptance, not to clocks: upgrade records the
  boot last accepted before it and that owner-signed status's time
  (`host-setup upgrade --accepted-boot/--accepted-time`, kept in the
  marker); retire needs a strictly later status showing another boot
  accepted; a tie or the same boot waits. Residual: an unplanned VM
  restart between that status's capture and the upgrade counts as the
  new boot; closing it needs gx10-local boot evidence.
- Retire acts only on the whole set-aside (a half one waits for
  prepare; a pkg-public.old left by a killed retire is removed);
  nodehost refuses when either directory is missing. prepare waits,
  exit 0, while another commit's package is set aside.
- sign-status needs every release at the accepted release_seq matched
  (a mismatch refuses, a missing match waits) and prints the commits.
- Test contracts: rebuild-ops' stand-ins follow `rebuild verify`'s
  (`--authentic` with the attestation's manifest, else 1), with the
  NotCounted exit pinned to NOT_COUNTED; rehearse-deploy's stand-in runs
  verify through rebuild-ops' own run_tool. An unreadable `.image-<oid>`
  takes the newest tag's pair, never a mixed one.
- C15 boundary: the crates under tools/ (C15_OUTSIDE) build from crates/
  too and are outside the digest; the closure walk names any tools/
  directory and refuses one not listed; tools/timer-scan joined
  C15_SOURCES. test_preflight counts an ExecStart it cannot read as
  unread.
- Left for the owner at X (S2-4): a tag blocked only on gx10 (its own
  `make verified`) is not visible off-host; no existing channel carries
  it. Either a new link kind for verify-tag log lines or a monitor cause
  "verified but not released after N days"; both need the owner's call.

## Phase 3 round 3 — fixes: the boot before an upgrade, prepared (2026-12-17)

- Round 2's "boot before the upgrade" from the newest owner-signed status
  is replaced by gx10's own console (func F22, F24, sec S3-3, S3-4). It
  deadlocked the first automated upgrade from release 2 (no status-sig
  can be signed at seq 2), went stale across a fence restart and failed
  reruns, and took --accepted-* on form alone. `host-setup upgrade` now,
  after the install and right before the restart, takes the boot= of the
  last `audit: checkpoint` line in console.log, else in the newest
  console.log.<gen> holding one (`none` when none does), notes it in
  root's `upgrading-<manifest sha256>` and after the restart writes
  `upgraded-<manifest sha256>` as `manifest_sha256=…`,
  `before_boot=<32 hex>|none`. A rerun takes before_boot from that marker,
  else the note, never the console again. An unreadable, linked or
  writable log directory or generation refuses before the restart; a
  note or marker not root's alone or not that text refuses before the
  install. --accepted-boot/--accepted-time, gateway-ops' accepted_before
  and prepared's boot/status_time are gone; upgrade reads no status-sig.
- Retire (gateway-ops pre-check, nodehost retire-package): the newest
  signed status's last acceptance at the package's release_seq, naming a
  boot other than before_boot (any boot for none). No time is compared:
  every boot other than before_boot began after the install, so runs
  the new package. A status naming no boot, or a malformed one, waits in
  gateway-ops (F27) and refuses in nodehost, which gateway-ops then never
  runs.
- What remains: (1) a boot that began before the read but logged its
  first checkpoint between the read and the restart (milliseconds) is
  taken for an upgraded one; (2) a status whose last acceptance is from
  a boot older than before_boot also differs: reached only when an rc and
  its release share a release_seq, the boot running at the upgrade never
  logged a verified acceptance, and the upgraded boot's acceptance is not
  yet in a status; (3) `none` is recorded when the running boot has
  logged no checkpoint yet and every earlier generation was shipped and
  removed, and then case (2) is open for any older boot; (4) the console
  is the guest's output: a guest able to print a forged checkpoint line
  chooses before_boot. Each moves only when N's package is removed (the
  rollback copy), never what is installed.
- F23: prepared is written as soon as prepare decides its target (not
  while it waits), before build and package, so a run stopped part way
  leaves upgrade and retire judging that package. Retire waits (exit 0)
  when pkg-public is at another commit than prepared, or prepared is
  absent, while the .old pair is set aside; prepare, next in the chain,
  records the package or waits on another commit's. Upgrade keeps its
  refusal; prepared not root's alone still refuses both. A session
  account rewriting pkg-public still installs and retires nothing.
  Left: prepared absent (only before the first prepare of this code)
  with a .old pair and a newer tag recorded makes prepare and retire both
  wait; the owner writes prepared by hand.
- F26 is void: the upgrade's state is host-setup's, keyed by the
  manifest sha256, not prepared's; a same-commit tag recorded
  mid-upgrade rewrites prepared and loses nothing.
- Tests: the marker grammar is one twin (host-setup's before_text
  fullmatches nodehost's UPGRADE_MARKER; BOOT_ID equal in host-setup,
  nodehost and gateway-ops; the checkpoint boot equal to audit-verify's
  SIGNED); gateway-ops' host-setup stand-in refuses any argument the real
  one does not take; test_rehearse_deploy pins C15_TAG's order, the row
  C15.prepared records, the runner's tool() through rebuild-ops'
  run_tool (Later otherwise) and leg 1's argv through host-setup's own
  parser.
- `keyhost-ops release` keeps a high-water mark (`work/release/high-water`,
  the newest tag it released and put, moved before the put marker; how
  it is first set is in round 4 below). A commit is released only when its newest row's tag is above the
  mark and at or below verified.env's tag; any other offer, and one at a
  commit no row holds, is named on stderr and nothing of it runs, so the
  session account cannot have an older release re-signed and logged, and
  a stray offer no longer blocks the rest.
- `sign-status`: a mismatch refuses, one match is required; releases
  still `no` at the accepted release_seq (an abandoned rc) are printed
  and pass only when the owner types the status's sha256, once for them
  and the unverified tails. A match value other than yes/no/mismatch
  refuses.
- Tests pin run_docker's KOZANE_IMAGE / KOZANE_TAG_OID hand-off through a
  keyhost-docker stand-in, pair_for's newest-row and `.image` link or
  directory cases, `rebuild verify`'s "--authentic needs --manifest", and
  the closure walk's exclusion of C15_OUTSIDE. C15's no-skip-second
  mutant forgets all three keyhost-ops records (put marker, .done
  markers, high-water).
- At 21:40 one run applied check-selftest's injections to the repository
  itself (36 files outside tools/ and tests/, 4 fixtures deleted); the
  files were restored from HEAD and tools/ and tests/ scanned for every
  injection's text (none). The cause, found when it recurred on
  2026-12-18 01:57: a fix agent's anchor-check script called
  check-selftest's case functions with the repository as the tree,
  stubbing only `edit`; the other helpers wrote in place. Restored the
  same way; agent briefs now forbid it and anchor checks are static.

## Phase 3 round 4 — fixes (2026-12-18)

- Retire evidence (F29/S4-1): `host-setup upgrade --status-before` takes
  the signed time of the newest owner-signed status gateway-ops sees
  (`none` before the first) and records it, with every other checkpoint
  boot found in console.log and its generations (`held_boots`, at most
  256, else refused), in the note and the marker. Retire needs a status
  signed strictly after status_before (the monitor's clock on both
  sides; a tie keeps N) whose last-accepted boot is neither before_boot
  nor held. Round 3's marker grammar refuses.
- The log directory must be root's (or the trusted uid's), not
  group/other-writable and, in production, mounted; an unreadable
  directory or generation refuses, never `none` (S4-2/F32). Only the
  pre-restart note is reused; a re-upgrade of the same release re-reads
  the console and replaces the marker (S4-3). prepare refuses a
  pkg-public complete at a commit neither prepared nor verified names
  (F33). The runbook lists nodehost's marker/time/boot refusals and
  states there is no rollback (F34).
- Residuals: with status_before=none (the first upgrade from release 2)
  only the boot exclusion applies; a boot whose checkpoint never reached
  the capture cannot be held; the console is guest output (a forged
  checkpoint line chooses before_boot). Each moves only when N's package
  is removed, never what is installed. The real-host rehearsal judges
  the boot read (it must be leg 0's accepted boot, never none) but has
  no leg where a status of N's boot waits; that wait is pinned in the
  gateway-ops and nodehost suites.
- keyhost-ops' release high-water mark is never seeded: the key host
  cannot list or get the exchange's releases (xfer.READS), so it cannot
  tell what was released by hand; a guess below verified.env's tag
  deadlocked a pending X (F30) and a lower one would re-release a
  hand-made release (S4-4a). The owner writes `tag=<newest tag released
  by hand>` or `tag=-` once (deploy.md 14.7); an absent, empty or
  malformed mark refuses and nothing runs (S4-4b). An offer at the
  mark's own tag whose logged hand-off (proof attached) is on the key
  host is put again and marked put, nothing signed or logged (F31).
- One release per commit is intended (S4-A1): the monitor refuses a
  second manifest at a commit and gateway-ops installs the commit's one
  release, so a final tag on a released rc's commit is not released
  again.
- Tests: the console guards (FIFO, foreign uid, directory link, mode,
  owner, unlistable) have cases; gateway-ops' and rehearse-deploy's
  upgrade argv are parsed by host-setup's real parser; the twins
  (marker grammar, MARKER_MAX, BOOT_ID, the checkpoint against
  audit-verify's SIGNED) and the C15 contract pins have mutants; the
  console fixtures include an unsigned checkpoint and one inside another
  PD's line. Four duplicate selftest mutants were removed. C15's driver
  writes the owner's `tag=-`; its no-skip-second mutant resets the mark
  to `-`.

## Phase 3 round 5 — fixes (2026-12-18)

Round 5 found no Critical or Major; the review rounds stop. Its Minor
findings were fixed in one batch.

- host-setup bounds the held-boot set while it reads (it refuses as
  soon as the set passes HELD_MAX + 1, not after a whole forged
  generation), and holds boots found inside a skipped over-long line,
  including one split across a piece edge.
- `host-setup upgrade` takes a required `--status-boot BOOT|none`:
  gateway-ops passes the last-accepted boot of the newest signed
  status it verified, and host-setup holds it unless it is the running
  boot. deploy.md: sign only a status exported after the upgrade.
  Residual (steady state): capture-ship ships and removes older
  generations, so a boot gone from the capture that is not the newest
  signed status's boot cannot be held; signing only post-upgrade
  exports covers it.
- A hand run takes `--status-before` and `--status-boot` from the
  newest verified status-sig (host.md gives the commands); host-setup
  trusts root's arguments.
- deploy.md 14.7: the high-water mark is the newest tag at a
  hand-released commit, including a final tag placed later on a
  hand-released rc's commit.
- Tests: option-rename mutants only the real parser catches; an lstat
  wrapper proves the S_ISDIR clause (install fails first on a file at
  the log path); an impossible leg-1 case and its mutant were deleted;
  an interleaved checkpoint makes the rehearsal's upgrade check fail
  loudly (a false alarm, never a false pass).

## /simplify before X

One read-only analysis pass over the tools diff found no dead code and no
behavior bug. Applied: keyhost-ops `conf_keys(text)` now holds the
keyhost.conf optional-key rule, and preflight calls it instead of keeping a
copy (mutant `preflight-keyhost-conf-keys` re-anchored; it and
`keyhost-ops-ssh-keygen-optional` red-proved). Not applied, because each
moves mutant-anchored, security-path lines for a few saved lines after the
review rounds closed: a shared tool loader, shared keyhost-ops/rebuild-ops
helpers (sha256, attempts, fetch, conf path checks), an `ssh-keygen -Y
verify` helper, a shared preflight launcher, `BOOT_ID = NH.BOOT_ID` in
gateway-ops (each copy has its own mutant), one durable-write helper, and
nodehost's marker read over `read_root_only` (its absent case would need a
second lookup).

## C15 real run at 2a66330 — fixes

The first real run of the rehearsal at X passed every phase through `ticks`,
then:

- `drivers` refused at its first copy: `C15.setup` copied the stand-ins'
  sources into `c15/user/src`, which nothing made (the unit suite's
  stand-ins never reach it). setup now makes it first, root's 0700, before
  handing the tree to the invoking user.
- teardown's inventory failed on `/var/lib/kozane/ship` and its `state`:
  production's own shipper (installed in C9 A) keeps its one-minute timer
  while the rehearsal stops the gateway, and renames its state into place
  each tick. That file and its directory are now held to type, mode and
  owner (INVENTORY_LIVE); every other production path keeps the full
  comparison. Cases: allow a rewritten ship state, deny its mode;
  mutants `rehearse-inventory-live-off` and `rehearse-inventory-live-mode`.
- The next run (7a25cbc) reached gx10-node's first put, which runs as the
  invoking user and could not read root's new `c15/user/src`: setup now
  hands the user directory to that user before the puts, not after.
- The run at fc61eeb got through the first carrier's drop and failed to
  bind the second dropper on the same port: `Dropper.__exit__` closed its
  socket while `serve()` sat in `accept()`, which keeps a Linux socket
  listening. It now shuts the socket down first and joins the thread (case:
  a second dropper binds the port the first one left; mutant
  `rehearse-dropper-close-only`). That run's teardown, started a second
  after the crash, found the exchange account still in use by its sshd
  child; a later teardown with production stopped removed everything
  (host-clean ok).
- The run at 38de662 failed in `drivers`:
  - each mutant's tree held only `tools/`, while `release.py` and
    `measure.py` read `crates/` and `build/` on import; the tree now links
    every other top-level entry of the checkout (teardown unlinks the
    links, never follows them).
  - the stand-in link store's 32 MiB image could not hold a release; it is
    128 MiB (production's store is unchanged).
  - production bug: the monitor tick runs under `UMask=0077`, so its
    outbox directory came out 0700 and its files 0600, and the link, which
    reads them through the outbox's group, got Permission denied.
    `sign_status` now sets 0750 and 0640 explicitly (case: status signing
    under UMask=0077; mutants `monitorhost-outbox-dir-umask` and
    `monitorhost-outbox-file-umask`).
- The run at f02babf passed every kill scenario and failed the link's
  status read again: the outbox is setgid with the link's group, and
  `fchmod(sub, 0o750)` by kozane-mon, not in that group, dropped the bit,
  so the files took the monitor's group. The directory is now made under
  umask 027 and never chmod-ed, so it keeps the bit (case: outbox/<time>/
  keeps the setgid bit, 2750; mutant `monitorhost-outbox-dir-chmod`, and
  `monitorhost-outbox-dir-umask` re-anchored). Sweep: every other chmod in
  `xfer.py` and `monitorhost` sets a regular file, or is a no-op under a
  setgid parent (xfer's receive).
- The run at 69141b1 passed the drop, rename and every keyhost-ops and
  rebuild-ops kill scenario, and failed two ways:
  - link-ship's kill scenarios read `ids=differ`: `tree_digest` skipped
    only the entry named in `skip`, not what it holds, so the link's
    `arrived/<kind>/<id>` clocks entered the digest and no rerun could
    match the reference. A skipped entry now skips its whole subtree
    (cases: allow a changed arrival, deny a changed stored byte; mutant
    `rehearse-digest-skip-top-only`).
  - the exchange's 64 MiB stand-in filesystem held one release but not
    a second carrier's upload beside it (second keyhost-ops, corrupt:
    ENOSPC). It is 256 MiB, and the stand-in link's 256 MiB for the
    corrupt release beside X's (production's 4 GiB and 1 GiB unchanged).
- The run at 6cffb42 passed every scenario but link-ship's kills, still
  `ids=differ`: besides the link's arrival clocks, its spool keeps its
  own count (`.counter`) and arrival order (`.arrival/<kind>/<id>`), which
  run on across C15's resets. The link digest now skips those too, and
  `link_reset` clears `.arrival/<kind>` with the entries (case through
  `C15.link_digest`; mutants `rehearse-link-digest-arrivals` and
  `rehearse-link-digest-counter`).
- The run at 9ed93b9 passed (REHEARSAL-OK 9ed93b9a5d4e…, production
  restarted): its eight C15 transcripts are recorded in
  tests/rehearsal/c15/ (REHEARSE-CASES 751 → 759), current over the C15
  sources. Gates over them: `make check` green; every mutant whose anchor
  lies in a line changed since 2a66330 is one of the run fixes' own,
  each red-proved.
