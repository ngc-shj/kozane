# Plan: kozane-m11-ops-automation (M11 rc.3)

Status: locked after seven plan-review rounds (triangulate Phase 1), 2026-12-17. Replaces
C9a's R6 and R7 in kozane-m11-operate-plan.md; C9a's R1-R5 become C1-C6.
Round 1's findings and their dispositions: kozane-m11-ops-automation-review.md.

## Project context

- **Type:** mixed. Python and POSIX-sh operator tools (tools/), the
  systemd units they render, and the operations documents. No Rust crate
  and no launcher change.
- **Test infrastructure:** unit + integration: tests/tools/test_*.py per
  tool, counts pinned in tests/manifest.txt, `make check`,
  `tools/check-selftest` red-proofs (a needle is a literal case label of
  one suite), `tools/rehearse-deploy` (the deployment on gx10's loopback,
  C8), QEMU integration. No hosted CI; gates run on gx10 and the workers.
- **Verification environment constraints** (each contract is classed by
  them in the Go/No-Go table: **L** local suite, **R** the loopback
  rehearsal, **P** the owner's production run):
  - **E1.** One production gateway (gx10); real runs there are C9's.
  - **E2.** The session reaches no ul9c, ul9c-island, z1mn or mrx33
    (M11 O2). Their real runs are the owner's, in C9.
  - **E3.** FIDO touches are the owner's.
  - **E4.** The public Sigsum logs: network; ginkgo drops 10-15 % of TLS
    handshakes (measured 2026-12-16).
  - **E5.** mrx33's environment is unknown to the session.
  - **E6.** The rehearsal runs every role on gx10's Linux; macOS and WSL
    branches run there only through seams. Their real runs are P.

## Objective

Per release, the owner does only what needs a human (**A0**, the measure):

1. reviews the diff and signs the tag (FIDO touch);
2. for a floor, approves the policy diff (types its digest) and signs
   the logged bundle (FIDO touch);
3. signs the monitor-signed status export (FIDO touch);
4. starts the gateway's upgrade (one command on gx10).

Nothing else: no file copied by hand, no value retyped, no digest compared
by eye after the first deployment. C9 steps 4-8 record every owner action
and class it 1-4; any other action is a defect. Machine time is not the
measure: D18 may take 90 minutes per host, unattended.

## Requirements

- **Functional:** C1-C17.
- **N1 (resumable).** Every driver step has a done-marker and a resume
  action (the per-driver step tables in C10-C13). A second run changes
  nothing; a run killed at a step boundary or inside the exchange's
  rename is finished by the next run. "Finished" means: every put tree's
  verified, ID-bearing part equals an uninterrupted run's (the manifest
  bytes, the ledger's versions, the attestation's fields); its proof
  files may differ and each must verify against its log; a killed log
  step may leave at most one extra leaf in the public log (a new `--out`
  logs again, keyhost:658), which the monitor accounts like any other.
  Byte-identical spool and records are required only of a clean second
  run.
- **N2 (transient faults).** Every unattended network call retries a
  dropped connection with C1's shape; a refusal, a certificate failure or
  a status is final.
- **N3 (preflight).** Every driver runs C14 first and names what is
  missing.
- **N4 (no new trust).** No consumer accepts an artifact for who carried
  it. Authorisation stays with the owner's FIDO key: the signed tag, the
  signed bundle statement, the signed status (C9, C10). Reach: this stops
  KEYDIR's file keys being used without the owner's touch; it does not
  stop a live compromise of z1mn's account at the moment of the touch,
  which composes what the owner signs (RM11-12, RM11-7). keyhost-ops
  prints each statement next to the digest the owner typed, before the
  touch.
- **N5 (one form per role).** Host values come from the host's own
  state (C13's record, the role's config written once); none is typed.
- **N6 (one docker job at a time).** A host-wide lock is taken by every
  step that builds or runs build containers (verify-tag `--build`,
  keyhost-ops, rebuild-ops, gateway-ops prepare); a second refuses and
  names the holder. This keeps RM11-10's condition when no operator
  watches. The lock is `flock` on one file per host (the kernel releases
  it when the holder dies, so no stale lock exists); the holder's name is
  written beside it. Acceptance: a second run, started after the first
  signals that it holds the lock, refuses and names it; after the holder
  exits, and after it is killed with SIGKILL, the next run proceeds; a
  red-proof removes the lock.

## Technical approach

- **Exchange (C7)** on gx10: a spool on its own filesystem, reached by
  z1mn and mrx33 through a forced-command account; gx10 is the hub.
- **Monitor link (C8)** on ul9c: its own account, filesystem and key
  line (the inbox and its F35 rule stay untouched); gx10 pushes the kinds
  the monitor ingests and pulls the monitor-signed status.
- **Ingest (C9)** in the tick, authorised by the owner's signatures only.
- **Drivers (C10-C12)**, one per role, on the existing tools.
- **Code per host (C13):** D18 as a tool; a signed tag is the approval to
  move; each role's installer is re-run from the new tag to move its
  units.
- **One validator (C7a):** tools/xfer.py, imported by every side that
  writes or reads an exchange payload (exchange serve, its clients, the
  monitor link). One verdict site for names, tar members and bounds.

## Contracts

Control classes: **EB** enforceable boundary; **FC** fail-closed gate;
**TW** tripwire; **DA** detection/audit only.

### C1 — sigsum-monitor fetch retries (done, uncommitted)

- `fetch(base, path, limit) -> str`; FETCH_TRIES = 3, FETCH_WAIT = 2.
- Invariant: an http(s) `OSError` other than an HTTP status is retried;
  HTTPError, IncompleteRead and `file://` are final.
- Acceptance: a log dropping connections is examined; dropping every
  connection: three requests, then the cause; a 503 is asked once
  (no `(try`); a cut body is asked once; `file://` is not retried. A
  red-proof per clause (the HTTPError clause included).
- Each retry that later succeeds logs one line (`retried <url> after
  <n>`), so the P observable counts recoveries, not an absence. C2 the
  same (`notify retried`). Cases: exactly one line after a recovered
  retry, none on a first-try success; a red-proof deletes the line.

### C2 — monitorhost deliver_http retries (done, uncommitted)

- NOTIFY_TRIES = 3, NOTIFY_WAIT = 2, DROPPED = (SSLEOFError,
  ConnectionResetError, ConnectionAbortedError, BrokenPipeError), all
  within ADAPTER_TIMEOUT.
- Acceptance, none timing-dependent: drops then delivered; dropping
  every connection: three, then failed; a TLS stub that ends the
  handshake early raises SSLEOFError and is retried; refused and
  untrusted carry no `(try` and the untrusted stub sees one handshake;
  5xx is one request. A red-proof per clause, SSLEOFError's membership
  included.

### C3 — executable tools

- Predicate (R42): `git ls-files -s tools | awk '$1=="100644"{print $4}'`
  whose first bytes are `#!/`. Members on 2026-12-17: tools/monitorhost,
  tools/sigsum-monitor, tools/release.py, tools/handoff.py. The first two
  become 100755 (the docs run them directly); release.py and handoff.py
  stay 100644, because every doc and tool runs them as `python3 X`
  (recorded with the grep that shows it).
- A check-pins rule fails on a 100644 file with `#!/` outside a listed
  exception; a fixture each way and a red-proof.

### C4 — documents for what C9 found (K3, K4)

- deploy.md and host.md: `/etc/kozane/allowed_signers` (root, 0644) on
  every host with `git`, `kozane-tags`, `kozane-evidence` and
  `kozane-bundle` (ul9c's ingest reads it as kozane-mon); the hop's whole `Match` block (as monitorhost writes
  the rehearsal's); WSL interop and /mnt/wsl; the path-MTU check; the
  custodian's commands as `sudo -u kozane-mon`; M10's container paths.
- Member set (R42) of owner-written files: the grep for "No tool", "the
  owner writes", "by hand" over docs/operations, each compared with
  rehearse-deploy's twin.
- test_deploy_doc pins each new line (cases named in Phase 2).

### C5 — `nodehost rebuild-inputs NODEDIR --out DIR`

- Run as NODEDIR's owner, never root. Writes DIR/image.toml and the node
  files it names. The node-file keys are those nodehost writes:
  `[policy] mldsa65_pub`, `[transparency] submitter`, and the
  `<name>.toml` keys that name node files (listed in Phase 2 from
  nodehost's writer). Each value under NODEDIR/node is rewritten to its
  bare name and copied; a value with `/` after that, a link or a missing
  file refuses. `[transparency] policy` (a checkout path) is left as is
  and not copied.
- The output passes `handoff.check` with the mksecrets spans of
  NODEDIR/node's BLOBS (nodehost:94), as `handed_on` does; refuses when
  mksecrets cannot run.
- Control class: **FC**, adjudicated by the TOML parser and handoff.
- Forbidden: `copytree(` in this command — a unit case asserts no file
  outside the named set is read.
- Acceptance: one deny case per BLOBS member (derived from the constant),
  a link, a `/` name, a missing named file, mksecrets not runnable, an
  unnamed sentinel FIFO beside the files (reading it would hang: proves
  "not read"), a name only in a TOML comment not copied (parser vs
  regex); allow: a real package's
  node passes and `rebuild` accepts it (R). rehearse-deploy calls this
  command; its own rebuild_inputs is removed (no twin).
- The FIFO sentinel check is bounded: a writer thread with a timeout
  reports whether the FIFO was opened; the suite never hangs.

### C6 — `keyhost render KEYDIR --work DIR --peers FILE --fleet FILE --min-release N --out DRAFT`

- Sets the single `min_release = 0` line of a copy of FILE (beside it) to
  N (zero or several such lines refuse), then `policy render` with the
  build pinned to KEYDIR's roster, ledger `DIR/ledger`.
- keyhost-docker runs `render` with only `public/` and the named inputs
  mounted, offline: no key is mounted (a new mount mode, not a claim).
- Control class: **FC**; key-reaching (formal review).
- Acceptance: zero, two lines refuse; one accepted; another roster
  refuses; `keyhost sign --draft` accepts the draft (R); a unit case
  asserts the docker argv for `render` mounts no KEYDIR path but
  `public/` (red-proof: add the KEYDIR mount); the rehearsal lists the
  running container's mounts.

### C7 — the exchange (gx10)

- `tools/exchange serve PEER` (forced command, as `kozane-xchg`); the
  library `tools/xfer.py` (C7a) with `put`, `get`, `list`.
- Requests (SSH_ORIGINAL_COMMAND, parsed by C7a, fullmatch): `list KIND`,
  `get KIND ID`, `put KIND ID`. One request per connection.
- **Kinds, writer, readers, ID:**

  The exchange checks an ID's syntax per kind; the consumer checks, after
  verifying the artifact, that the ID equals the verified field, and
  refuses otherwise (one mismatch and one match case per kind).

  | Kind | Writer | Readers | ID (must equal the verified field) |
  |---|---|---|---|
  | pkg-public | gx10-node | z1mn | commit (40 hex; `commit` file) |
  | inputs | gx10-node | mrx33 | commit |
  | fleet | gx10-node | z1mn | sha256 of fleet.toml |
  | status | root on gx10 (from ul9c) | z1mn | the export's signed `time` |
  | release | z1mn | gx10, mrx33, ul9c | manifest sha256 |
  | bundle | z1mn | gx10, ul9c | ledger version |
  | status-sig | z1mn | gx10 | the export's `time` |
  | attestation | mrx33 | gx10, ul9c | manifest sha256 |

- Put: a tar stream, validated member by member by C7a (regular files
  and directories; no link, device, absolute or `..` name; at most 4096
  members, 256 MiB, depth 8), extracted into a temp directory, fsynced,
  renamed to `KIND/ID`. A put of an existing ID succeeds when the stored
  tree's digest is equal and refuses otherwise. Each kind keeps 16 IDs,
  pruned oldest first by an arrival counter, except an ID still pending
  by an observable the exchange can see: a `pkg-public/<commit>` with no
  `release` whose manifest names that commit; an `inputs/<commit>` or a
  `release/<id>` with no `attestation/<id>`. A `status` is consumed once a
  newer `status` exists. `exchange prune KIND ID` (root, the owner)
  removes an abandoned ID. `list` returns the newest 1000 IDs first.
  Temp debris from a killed put is removed by the next request.
- Install: `host-setup install-exchange --peer NAME PUB FINGERPRINT ...`
  from the root-owned verified checkout (`check_tree`): the account; a
  4 GiB loop-image filesystem at `/var/lib/kozane-exchange` (16 IDs x 8
  kinds of a 25 MiB release-sized artifact is 3.2 GiB); the root-owned
  AuthorizedKeysFile (`restrict,command="/usr/bin/python3 -I
  <checkout>/tools/exchange serve <peer>"`); the sshd drop-in with
  monitorhost's SSHD_TEXT restrictions line for line. Fingerprints
  compared once, as install-ship does. Re-running with the same peers is
  a no-op; a new peer is appended keeping existing lines byte-equal.
- **Re-pin rule (every installer whose key lines embed a checkout path:
  monitorhost install's inbox lines, install-link, install-exchange):**
  re-run from a new verified tag's checkout, an existing line may differ
  from the rendered one only in the checkout path inside `command="..."`;
  the key blob and every other option must be byte-equal, and the new
  path must be a verified, root-owned checkout (`check_tree`). Then the
  file is rewritten atomically. Any other difference refuses, as today.
  Cases: a new tag re-points; a changed key blob or option refuses.
- Root on gx10 reads the spool only through `safecopy.copy_in` with
  `total` and `depth` set.
- Control class: writer and reader ACLs **EB** against a peer without
  root on gx10; authenticity **DA** (consumers verify).
- Forbidden (each enforced as stated): `extractall(` in tools/xfer.py,
  tools/exchange, tools/monitorhost — check-pins rule, fixture,
  red-proof; `shell=True` in the new tools — same; the ssh client's argv
  — a unit case asserts `StrictHostKeyChecking=yes`,
  `UserKnownHostsFile=<pinned>`, `BatchMode=yes`.
- Acceptance: the ACL matrix from the kinds table, both columns (each
  peer allowed its written kinds and refused the rest; each peer allowed
  `get`/`list` of its read kinds and refused the rest; spool unchanged
  after a refusal); pruning: the 17th arrival prunes the oldest consumed
  ID, a pending ID survives past 16, an older status is pruned once a
  newer exists; one deny
  case per tar rule with a valid tree as the allow case; each bound at
  the limit (allowed) and one past (refused); put-existing equal (ok)
  and differing (refused); one request per connection; the forced
  command through a real sshd (R).
- **The gx10 writer.** The kinds `pkg-public`, `inputs` and `fleet` are
  written through the forced command by a peer `gx10-node`, whose key
  the NODEDIR owner holds (`install-exchange --peer gx10-node`); root
  writes `status` locally through C7a's `put` run as kozane-xchg
  (`runuser`), with directory descriptors, O_NOFOLLOW and O_EXCL (a case:
  a planted link in `status/` is not followed).
  The ACL matrix has both rows.
- **Re-pin, completed.** Every installer that writes a forced-command
  line refuses a checkout path outside `[A-Za-z0-9/._-]+` (monitorhost's
  rule, now shared). The existing line must equal `render(old_path)`
  byte for byte; the new line is `render(new_path)`; no span is
  substituted. Deny cases: a path that is not a verified checkout, not
  root's, with `"` or a space; a line added or removed; a kill during
  the rewrite leaves the old file intact. Allow: the normal re-point.
  An old `<base>/<tag>` is kept while a key line or unit names it.
- `exchange prune` cases: a peer's prune request refuses; root's removes
  the ID.

### C7a — tools/xfer.py, the one validator

- `request(text) -> (verb, kind, id)`, `pack(dir) -> stream`,
  `unpack(stream, dest, bounds)`, `client(host, user, known_hosts, key)`
  for ssh calls with ConnectTimeout=20, ServerAliveInterval=15, a
  whole-call timeout and C1's retry shape on connection-level failures.
  The forced commands never exit 255 (ssh's own failure code): a refusal
  exits 1 and is final; 255 is retried. Cases: a remote refusal is not
  retried; a dropped connection is.
- Unpack modes: directories 2770 and files 0640 with the destination's
  group (kozane-mon on ul9c), so the consumer account can move and remove
  what the writer account stored.
- Every get, on every host, extracts through `unpack` into a new
  directory outside KEYDIR, NODEDIR and any checkout (S3).
- Acceptance: the get side refuses each tar rule (z1mn's client run
  against a malicious server stub); one red-proof per rule.
- ssh's exit 255 is retried only when its stderr is not a host-key
  verification failure or `Permission denied`; those are final. Cases:
  a host-key mismatch is not retried; a dropped connection is. Units use
  a stand-in printing OpenSSH's own words; the rehearsal runs both with
  real ssh (R).

### C8 — the monitor link (ul9c)

- `monitorhost install-link --uid N --link-key gw1 PUB FINGERPRINT`: an
  account `kozane-link` (uid N, free on the host; 59004 on ul9c, checked
  as H0 did), its own 1 GiB loop-image filesystem at
  `/var/spool/kozane/link` (`artifacts/` setgid kozane-mon 2770,
  `rejected/` holding the newest 16 entries — the 17th removes the oldest,
  counted — and `outbox/` 2750 kozane-mon:kozane-link),
  its own root-owned AuthorizedKeysFile with one line,
  `restrict,command="/usr/bin/python3 -I <checkout>/tools/monitorhost
  link gw1"`, and an sshd `Match` block with SSHD_TEXT's restrictions.
  The inbox, its keys and INBOX_FS are not changed.
- `monitorhost link gw1` parses SSH_ORIGINAL_COMMAND by C7a: `put KIND ID`
  (release, bundle, attestation only) or `status` (prints
  outbox/status.json and its signature).
- The monitor signs each status.json it writes with its own key
  (`/var/lib/kozane-mon/status-key`, Ed25519, made at install-link, its
  fingerprint printed for the owner to pin on z1mn once) under namespace
  `kozane-monitor-status`; the tick copies status.json and
  `status.json.monitor-sig` to outbox/. Control class of this signature:
  **DA** — it binds the status to the monitor account, which a compromise
  of kozane-mon could forge; the owner's signature (C10) is the evidence.
- Acceptance (status signing): the tick writes the signature and it
  verifies under the printed fingerprint (allow); a status altered after
  signing refuses at C10 (deny); red-proofs for both.
- gx10: `install-ship --link-key` adds `/etc/kozane/ship/link-id` and
  `kozane-link-ship.service`/`.timer` (5 min): pushes each new release,
  bundle and attestation not yet acknowledged by the link, and stores
  `status` as `status/<time>`.
- Control class: the key's reach on ul9c **EB** (forced command);
  authenticity **DA**.
- Acceptance: the link key cannot put another kind, `status` with
  arguments refuses, the inbox key cannot reach the link and the link key
  cannot reach the inbox (paired allow cases); segment receive still
  works with the link installed; a killed push is resent and the second
  put of an equal tree is a no-op.

### C9 — the monitor ingests

- In `monitorhost tick`, before `sigsum-monitor run`, ingest in a fixed
  order — release, bundle, attestation — each entry copied first into a
  private directory by `safecopy.copy_in` with a new `owner=` argument
  (fstat of every component: no link followed, owner kozane-link,
  bounds), then:
  - **release** → `sigsum-monitor ack --ingest`, which, in addition to
    every existing check, acks only when (a) the manifest's `commit` is
    the commit of a tag in ul9c's own `verify-tag` record
    (`/opt/kozane/verified-tags`, root-owned; a file not root's or not
    readable is transient, 2), and that tag is not older than the tag of
    the last acked release; (b) the manifest's `release_seq` equals
    RELEASE_SEQ in that tag's verified checkout; (c) no other manifest is
    acked at that commit (a second, different one refuses, 3). S1: the
    owner's tag signature authorises the release, not KEYDIR's ack key.
    Content trust beyond the commit rests on D17's rebuild (mismatch,
    unrebuilt), as before.
  - **bundle** → requires `bundle.sig`: the owner's FIDO signature under
    `kozane-bundle`, verified against `/etc/kozane/allowed_signers`, over
    the statement `kozane-bundle v1 fleet=<fleet_id> version=<v>
    message=<sha256>`. The ledger is extracted into a new
    `ledgers/<v>` directory owned by kozane-mon; then: v is exactly the
    current head + 1 (equal: a no-op; anything else refuses); every
    version the current copy holds is byte-equal in the new one;
    `policy verify --ledger` passes; `policy log-message --version v`
    recomputed from the new ledger equals the signed `message`, and the
    fleet equals the state's. Then `ledger FLEET NEWDIR` re-points and
    clears the `unaccounted` findings whose checksum the new ledger
    accounts (a change to `ledger`, also for the custodian), and the old
    copy is removed.
  - **attestation** → `receive-attestation --ingest`; its exit 1 (a
    recorded mismatch) is ingested; "no acked release yet" is transient.
- `--ingest` exits (ack, ledger, receive-attestation): 0 ingested; 3
  refused for good (a bad signature, a second manifest at a commit, a
  skipped bundle version, a forked prefix, a digest or fleet mismatch,
  malformed); 2 wait (busy, a tool missing, internal, "commit not yet
  verified", "no acked release yet"). Any other outcome of the command
  (another exit, a signal, the tick's timeout) is 2. A wait older than
  7 days from the entry's arrival becomes 3. Only 3 moves the entry to
  `rejected/` and raises `artifact-refused` (alerted when its count
  changes).
- C13 records every signed tag newer than the last verified, in order,
  so an intermediate tag is never skipped.
- Control class: **FC**; authorisation by the owner's tag or bundle
  signature (N4).
- Tests build `verified-tags` with verify-tag's own writer (no hand-made
  fixture).
- Acceptance: release at a verified commit with its seq acked once
  (second arrival a no-op); a release arriving before its tag is
  verified waits (2) and is acked on the first tick after; one never
  verified is refused after the bound (the bound instant refuses); an
  older verified commit, a wrong seq, a second manifest at a commit:
  refused (3); verified-tags not root's: wait; bad ack.sig refused; busy
  stays (2); a signal-killed command stays (2); attestation before its
  release in one tick succeeds by the fixed order; bundle without or
  with a bad `bundle.sig` refused; a valid sig with a forked ledger, a
  skipped version, a changed prefix or another fleet refused; v+1 with
  the owner's sig accepted; equal bundle no-op; failing
  verify keeps the old copy; a kill between extract and re-point leaves
  the old copy in use; a bundle leaf seen first by `run` is cleared by
  the ingest; a link or a FIFO in an artifact refused. A red-proof per
  clause.
- An entry's arrival time is assigned by the receiver (the link's
  counter record at put, its own clock), never read from the tar's
  mtimes. Case: an artifact whose members carry a 2001 mtime still
  waits.
- Order of checks for a release: an already acked, same checksum is a
  no-op first (release 2, acked in M10, arrives as a no-op); (a)
  compares only with acks that carry a tag (a migrated ack has none).
  "That tag" is the newest verified tag naming the commit; its
  `release_seq` is the one verify-tag recorded with release.py's own
  `release_seq()` at verification (no second parser; no checkout needs
  to be kept).
- **Ack fields.** `ack --ingest` stores, beside `manifest_sha256`,
  `commit` and `time`, the verified manifest's `release_seq` and the
  verified-tags row's `tag`. A one-time state step (`sigsum-monitor
  backfill-acks`, the custodian's, logged in the cleared log) gives the
  existing migrated acks `release_seq = M10_RELEASE_SEQ` (2) and no tag;
  nothing infers them later. An entry lacking `release_seq` with no
  backfill makes (d) transient (2), never a pass. `replay` of records
  made before the change is unaffected (it reads the recorded state).
  Cases: X at seq 3 after the backfilled release 2 acks; seq 1 refuses;
  a missing field without backfill waits. `backfill-acks` itself: a
  second run changes nothing; an ack already holding the fields is
  untouched; the cleared log names the backfill (red-proof each).
- (d) The manifest's `release_seq` is at least the highest acked
  `release_seq`, migrated acks included. An equal seq at another commit
  passes (d) and is decided by (a) and (c): allowed when that commit's
  tag is newer than the last acked tag (rc.3 then the final release at
  one seq), refused (3) when it is not. Cases (each with a red-proof),
  including both sides of that equal-seq boundary (allow: seq N from a
  newer tag at another commit, rc.3 then the final release; deny 3: seq
  N from a tag not newer than the last acked, at another commit):
  X at seq 3 after migrated release 2 acks; a recorded older tag whose
  seq is below the highest acked refuses (red-proof).
- Cases: a migrated ack (no tag) does not block (a); two tags on one
  commit use the newer one's `release_seq`; release 2's re-arrival is a
  no-op before (a) is evaluated.
- Time bounds are tested through a clock seam: at the instant and one
  second either side, no sleep. C10's bounds the same.

### C10 — `tools/keyhost-ops` (z1mn; key-reaching)

- Config `~/.config/kozane/keyhost.conf`, written once: KEYDIR, the work
  directory (ledger, peers.toml), gx10's address and pinned host key, the
  monitor's status-key fingerprint. KOZANE_IMAGE and KOZANE_TAG_OID come
  from C13's record.
- `release`: get `pkg-public/<commit>` (commit = the verified tag's);
  `keyhost-docker release`, `log-release`, `release-pub-sums`; put
  `release/<manifest sha256>` from the `--out` that `handed_on` passed,
  re-checked by `handoff.check` just before packing.
- `floor --min-release N`: the one `fleet/*` (more than one refuses,
  naming them; its sha256 is printed with the diff); `keyhost render`;
  `keyhost sign` (the owner types the digest); `log-bundle --version`
  (ledger height); the statement `kozane-bundle v1 fleet=<id>
  version=<v> message=<sha256 of policy log-message>` signed with the
  owner's FIDO key under `kozane-bundle` → `bundle.sig` (touch); put
  `bundle/<version>`.
- Every z1mn put packs a directory that `handoff.check` with KEYDIR's
  secrets passes just before packing (release, bundle, status-sig alike);
  any other source refuses. Cases: a key file copied into the put
  directory refuses; a normal `--out` passes.
- `sign-status`: get the newest `status/*` by signed time into one
  private copy; verify the monitor's signature (`kozane-monitor-status`)
  with the pinned fingerprint on that copy; refuse a time older than the
  last signed, older than now minus two tick periods, or later than now
  + 5 min (each boundary instant refuses); refuse until it shows the
  pinned release accepted and its match counted; print the gateway,
  time, sha256, release_seq, match and last accepted version; sign that
  same copy under `kozane-evidence` (touch); put `status-sig/<time>`
  holding `status.json` and `status.json.sig`.
- Acceptance (sign-status): a fresh monitor-signed status signs (allow);
  a wrong monitor signature, a time older than the last signed, older
  than two periods, later than now + 5 min, and a status before the
  accept and match: each refused, with a red-proof per clause.
- Step table (done-marker / resume):

  | Step | Done when | Resume |
  |---|---|---|
  | release: keyhost release | `--out` exists and passes handoff | skip |
  | release: log-release | proof attached in `--out` | a failed phase: new `--out` (keyhost:658) |
  | release: put | exchange has an equal tree | skip |
  | floor: sign, pending draft | `draft.bin` held, not signed | `--restart` only when its digest equals a fresh render's; else refuse |
  | floor: sign | ledger height > last logged bundle | skip to log |
  | floor: log-bundle, proof in ledger, `--out` incomplete | the ledger's `v<n>.proof` attached | `keyhost finish-from-ledger` into a new `--out` (logs nothing) |
  | floor: log-bundle | `v<n>.proof` attached and `--out` complete | skip |
  | floor: bundle.sig | file exists and verifies | skip |
  | sign-status | status-sig for that time exists | skip |

- Control class: no new key operation; every one is keyhost-docker's.
- `keyhost finish-from-ledger KEYDIR --ledger DIR --version N --out OUT`
  (a separate keyhost entry point, key-reaching; never combined with
  check or submit): refuses unless `proofs/<n>.proof` exists and
  `policy verify --ledger` passes over the whole ledger; skips
  `log-attach`; writes finish's outputs; keeps `handed_on`; logs
  nothing. Normal finish's `phased` and `bound` stay byte-unchanged (a
  case: finish without a check record still refuses). Deny cases: no
  attached proof; a ledger failing `policy verify` (red-proof each). Allow: the leaf count is
  unchanged and `--out` is complete; deny: no attached proof refuses.
- `release --existing DIR`: puts an already logged release hand-off
  (release 2 for C9 step 4) after `release.py verify`; no key is used.
- `release --existing` cases: allowed when `release.py verify` passes,
  refused when it fails; the docker argv mounts no KEYDIR path.
- Floor cases: more than one `fleet/*` refuses; a pending draft restarts
  only when its digest equals a fresh render's (allow), else refuses
  (deny); each with a red-proof.

### C11 — `tools/gateway-ops` (gx10)

- Accounts: root for `host-setup` steps; the NODEDIR owner (via
  `runuser`) for every nodehost step and for the puts of what nodehost
  wrote; root reads NODEDIR only through `safecopy.copy_in` (today's D4
  pattern, as `host-setup upgrade --package` already does), including the
  envelope comparison of the done-marker (an allow case and a
  link-refusal case). The session checkout is made
  by the NODEDIR owner with `git -c safe.directory=<verified> clone
  --no-local` from the verified root-owned checkout, HEAD checked equal
  (an R case on gx10's git). `KOZANE_IMAGE` from C13's record goes to
  nodehost-docker and to a new `host-setup build --image sha256:<64 hex>`
  (validated as keyhost-docker validates it; a tag or a short ID
  refuses).
- `prepare`: first resolves the `.old` state as "prepare's state order"
  below says; when `inputs/<commit of the current package>`
  is absent, first runs `rebuild-inputs` on the current node (image.toml
  is still that package's) and puts it, refusing if that fails (the
  first run after rc.3 and K6); set-aside (D11's two moves, resumable by
  which of the four directories exist); `host-setup build`;
  `nodehost-docker package`; then `rebuild-inputs` of the new package and
  put `inputs/<commit>`, `pkg-public/<commit>`, `fleet/<sha256>`.
- `upgrade`: candidates are releases whose manifest commit equals C13's
  record commit and whose seq is at or above the pin; more than one
  refuses and names them; none: nothing to do. A candidate is installed unless its done-marker (below) holds. Refuses when
  `/etc/kozane/release-keys` is absent; the sums come from it
  (byte-equality is the check); `--expect-commit` from C13's record.
- `retire`, `fence`: the newest `status-sig` by signed time;
  `retire-package` as the NODEDIR owner; `write-slot` with the bundle's
  `v<n>.slot`, the v0 hand-off `keys-pub` and `fleet.toml` recorded at
  install, `--expect-pin` from the root-owned roster pin.
- Step table:

  | Step | Done when | Resume |
  |---|---|---|
  | current inputs saved | `inputs/<current commit>` in the exchange | skip |
  | set-aside | `.old` pair exists, pkg absent | finish the second move |
  | build | the image ID's tools present | rebuild |
  | package | pkg-public complete with its commit | refuse if partial: remove pkg/pkg-public only when `.old` holds the previous, then repackage |
  | puts | exchange has equal trees | skip |
  | upgrade | launcher, media, envelopes equal and `upgraded-<manifest sha256>` exists | run `host-setup upgrade` again, then restart and write the marker |
  | retire | `.old` absent and `status-seen` at that time | skip |
  | fence | slot written and `status-seen` at that time | skip |

- Acceptance: `.old` with a complete pkg-public at another commit
  refuses (state iii; allow: no `.old` proceeds); missing
  current inputs saved then proceeds (deny: a failing save refuses
  before the set-aside); release-keys absent refuses; upgrade: no
  candidate, one, two (refuses), a killed half-install completed (done
  is the done-marker paragraph below); the
  session checkout's HEAD equal (deny: a moved HEAD refuses); a
  `--image` tag refuses. A red-proof per clause.
- **prepare's state order** (replacing the plain `.old` refusal): (i)
  `.old` present and pkg-public complete at the commit being prepared:
  the package is done; the remaining steps (rebuild-inputs of the new
  package, the three puts) run, each judged by its own done-marker, so a
  clean second run changes nothing and a run killed after `package`
  finishes its puts (a case asserts the three puts after such a kill); (ii) `.old` present and pkg or pkg-public absent or
  partial: resume the set-aside or the package (a partial package is
  removed only when `.old` holds the previous complete one); (iii)
  `.old` present and pkg-public complete at another commit: refuse,
  naming `retire`. Cases for each of the four directory states, (i)-(iii)
  and the removal guard's deny (`.old` incomplete: nothing removed).
- **upgrade's done-marker:** the installed launcher, media and envelopes
  equal the release's and `--package`'s, and the marker
  `/var/lib/kozane/upgraded-<manifest sha256>` written after the restart
  exists. Cases: a kill after the media completes the install; a kill
  before the restart restarts; a restarted install is a no-op.
- retire and fence cases: the newest status-sig by signed time is used
  (an older one present is ignored); each `status-seen` done-marker
  makes a rerun a no-op.

### C12 — `tools/rebuild-ops run` (mrx33)

- For each `release/<id>` with `inputs/<commit>` and no
  `attestation/<id>`: `rebuild`, `rebuild verify`, `sigsum-submit
  --rebuild`, put `attestation/<id>`. A deterministic refusal records
  `failed/<id>` and is not retried until the release changes; the
  monitor's `unrebuilt` alerts after REBUILD_GRACE.
- Step table: rebuild done = `work/attestation` present and `rebuild
  verify` passes (skip); submit done = proof present (else submit again:
  at most one extra leaf); put done = equal tree in the exchange.
- Acceptance: a rerun after a failed submit submits and puts; a
  `failed/<id>` is not retried (allow: a new release is); red-proofs.

### C13 — `tools/verify-tag`

- D18's checks unchanged, plus: `--latest` verifies, in semver order
  (pre-release below release; `-rc.N` by N numerically; a name that does
  not parse is skipped and reported), every signed tag newer than the
  last verified; an equal tag is a no-op; an older one refuses; a newer
  tag that fails is handled by its failure class (below). It appends each verified
  tag to `<base>/verified-tags` (tag, oid, commit; written by one
  function the monitor's tests also use) and the current one to
  `<base>/verified.env`.
- Acceptance: v0.4.0-rc.3 < v0.4.0, rc.10 > rc.9; an unparsable name
  skipped; equal no-op, older refused; an intermediate tag recorded; the
  rename only after every check (a failing check leaves no `<tag>` and
  the old record); a killed `--build` removes only its own oid's volumes;
  root-owned base on Linux and owner base on macOS through a seam. A
  red-proof per clause.
- **Changed control (declared):** `--latest` has no typed reviewed
  commit; the owner's tag signature is the approval (RM11-11, for the
  owner's acceptance). The tag object's signed `tag` header must equal
  the ref name (D18's check, kept).
- Layout: per-tag directories `<base>/<tag>`, made in `<base>/.new-<tag>`
  and renamed after every check; the record written last (temp, fsync,
  rename). A killed `--build` run: the next run removes this oid's
  volumes and builder when none is in use, then redoes it.
- Base: `/opt/kozane` root-owned on gx10 and ul9c; on z1mn and mrx33 the
  owner's `~/kozane-verified`, owned by the owner (keyhost-docker's git
  needs it).
- Moving a host to a new tag: its driver re-runs the role's installer
  from the new checkout under C7's re-pin rule (keys and options
  byte-equal; only the checkout path changes).
- **Verifier health first.** Before any tag, once per run: ssh-keygen
  is present, `/etc/kozane/allowed_signers` is root's and readable, and
  a known-good signature verifies under it (the pre-M11 tag list and its
  `kozane-tags` signature from the current verified checkout). A failure
  here is transient and stops the run. The check also verifies, under
  namespace `git`, the tag object of the verified checkout verify-tag
  itself runs from (it was installed from one; the install writes the
  tag's name and object id to root's `<base>/installed-from`, and that
  object is the one checked, never chosen by ref order; a case puts a
  junk tag beside it at HEAD), so a signer line that
  lost `git` stops the run on every run, the first included. Once the
  check passes, any non-zero `ssh-keygen -Y verify` on a tag is a
  definite refusal, whatever key its SSHSIG blob claims (the claimed key
  is the signer's surface data, not proof): skipped, never recorded,
  `tag-refused`. No stderr is read. Cases: a tag whose blob claims the
  owner's key with a garbage signature is skipped and the owner's tag
  above it verifies; a signer line missing `git` stops the run at the
  check and records nothing, and after the fix the tag verifies (not
  refused as older); the first run on a host proves `git` the same way. Cases: a junk tag with a truncated signature block is skipped and
  the owner's tag above it verifies; a missing ssh-keygen stops the run;
  a broken known-good check stops the run.
- **Failure classes** (replacing "stops the run"): a tag with a definite
  negative outcome (ssh-keygen ran and refused the signature, the object
  is not annotated, the name mismatches) is
  reported (printed and written to `<base>/verify-tag.log`; on ul9c the
  tick alerts each new entry once, as the cause `tag-refused`, added to
  the cause set; cases: a new entry alerts once, the next tick without
  one does not, a second entry alerts again), skipped and never
  recorded; a transient
  failure (network, docker, and any failure of the verifier to run:
  ssh-keygen missing, or the health check failing; a non-zero
  verify on a tag after the check is never transient) stops the run to be retried, recording and
  skipping nothing (cases for an unreadable signer file and a missing
  ssh-keygen). Each transient failure also writes one `verify-tag.log`
  line per day, so a misconfigured host is visible off ul9c too; a tag whose
  signature verifies under `git` but fails a later D18 check
  deterministically (the pre-M11 list's `kozane-tags` signature at the
  tagged commit, the clean-checkout check, or `make verified` failing the
  same way twice) stops later tags until the owner deletes that tag from
  the remote (a tag absent from the remote is skipped). Cases: a junk
  tag above the owner's is skipped and the owner's verified; an
  owner-signed tag whose commit's pre-M11 list signature fails blocks
  the next; after its deletion the next verifies.
- verified-tags rows carry `release_seq` read by release.py's
  `release_seq()` at verification.
- Step table: fetch tags (done: remote list read); per tag verify (done:
  row in verified-tags); checkout rename (done: `<base>/<tag>` exists
  with HEAD equal); `--build` (done: KOZANE_IMAGE line in verified.env);
  record (done: verified.env names the tag).

### C14 — `tools/preflight ROLE`

- Checks per role: WSL interop binfmt and /mnt/wsl, the path MTU against
  the link (monitor); Docker Desktop's credential helper and free VM disk
  (macOS builders); Python ≥ 3.11 where `tomllib` is imported;
  `/opt/sigsum/bin` tools; the clock. Every driver calls it first.
- Control class: **TW**.
- Acceptance: each check red and green on fixture roots; a case that
  each driver's entry calls it (red-proof by removing the call).

### C15 — the rehearsal drives the drivers

- `rehearse-deploy` runs every driver on the loopback through the
  exchange and the link, the exchange and link under the rehearsal prefix
  with small loop images, and injects: a dropped connection per carrier
  (verdict: retried, delivered); a kill at each driver step boundary
  (verdict: N1's "finished", as N1 defines it); a kill inside the
  exchange's rename (verdict: debris removed, the put completes on
  rerun); a clean second run of every driver (verdict: spool and records
  byte-identical); a full exchange (refused, spool unchanged); a
  corrupted artifact (refused, alerted). Each verdict is a REHEARSE case
  judged on the real rehearsal's recorded transcript (test_rehearse_deploy's
  REAL pattern), and each red-proof mutates the judge against a failing
  transcript the producer recorded.
- Teardown checks, also on the failure path: no mount, loop device,
  account, sshd drop-in or key line left.
- Each verdict's failing transcript comes from a named mutant run of the
  rehearsal (the mutant that removes the step's skip-if-done check, the
  retry, the lock, the debris cleanup), recorded with the real run; a
  driver change to a verdict's step re-records both (a check-selftest
  rule refuses a stale transcript by its recorded source digest, over
  the driver files and tools/rehearse-deploy; a fixture each way and a
  red-proof).

### C16 — operations documents

- deploy.md, host.md, the runbook and audit-map describe the drivers as
  the procedure (A0) and the manual commands as their reference; RM11-11
  (the signed tag replaces the typed commit) and RM11-12 (SC8) added for
  the owner's acceptance; RM11-10's condition restated with N6.

### C17 — the test port race

- `free_udp_port` keeps its socket bound until QEMU binds (the port is
  passed with the socket closed only at QEMU's start), or QEMU picks it.
- Acceptance: a held port is never handed out.

## Testing strategy

Each contract ships with its cases (allow and deny paired) and a
red-proof per control; new suites (test_exchange, test_xfer,
test_keyhost_ops, test_gateway_ops, test_rebuild_ops, test_verify_tag,
test_preflight) are wired into the `pins` gate with manifest keys. Stubs
of host-setup, nodehost-docker and keyhost-docker in unit suites state
their contract; C15 is their real-path proof (R). macOS and WSL branches
run in units through seams and for real in C9 (P), where the owner
records the observable each Go/No-Go row names.

## Considerations & constraints

### Scope contract

- **SC1.** `pkg-public` stays signed as received; the rebuild detects.
- **SC2.** The ack.sig file key stays; C9 no longer relies on it alone.
- **SC3.** Two-person approval stays one person (RM10-P1).
- **SC4.** An unattended upgrade window.
- **SC5.** A script for the island's one-time hop setup (C4 documents).
- **SC6.** Cross-host reproducibility of the monitor's tools (P6).
- **SC7.** D18's retries on deterministic failures.
- **SC8.** The exchange client on z1mn (macOS) runs as the KEYDIR
  owner; C7a's validator is its control. A separate account is later
  work. Recorded as RM11-12 for the owner's acceptance (C16).
- **SC9.** mrx33 verifies a release under the release-pub carried with
  it; the monitor's ack closes it end to end.

### Risks

- The exchange is a new listener on gx10. Bounded by the forced command,
  its filesystem and the ACLs.
- Automation moves a bad release faster. Every step still verifies; the
  monitor acks only owner-signed commits; the upgrade stays the owner's
  command (SC4).

## User operation scenarios

- **S1. A routine release.** The owner signs tag X. Timers: verify-tag
  on every host; `gateway-ops prepare` on gx10; `keyhost-ops release` on
  z1mn (run by the owner or its timer); mrx33 attests; ul9c acks (X is
  verified there) and counts the match. The owner: `gateway-ops
  upgrade`, then `keyhost-ops sign-status` (touch), then
  `gateway-ops retire`.
- **S2. The fence.** `keyhost-ops floor --min-release 3` (digest typed,
  bundle touch), `keyhost-ops sign-status` (touch), `gateway-ops fence`.
- **S3. A flaky log.** ginkgo drops a handshake: C1 retries.
- **S4. A host was off.** mrx33 wakes: `rebuild-ops run` finds the
  release without an attestation.
- **S5. A tampered artifact.** A release at an unsigned commit or with a
  bad ack.sig reaches ul9c: refused once, kept in rejected/, alerted.

## Go/No-Go Gate

Env: **L** local suite, **R** loopback rehearsal, **P** the owner's
production run in C9 (the observable the owner records is named).

| ID  | Subject                          | Env     | P observable (C9) | Status  |
|-----|----------------------------------|---------|-------------------|---------|
| C1  | fetch retries                    | L, P    | the day's count of `retried` lines in `journalctl -u kozane-monitor.service`, and no `cause log` from a drop | locked |
| C2  | notify retries                   | L, P    | the day's count of `notify retried` lines in the kozane-notify journal | locked |
| C3  | executable tools                 | L       | — | locked |
| C4  | documents for C9's findings      | L       | — | locked |
| C5  | nodehost rebuild-inputs          | L, R, P | `inputs/<commit>` on gx10's exchange holds only image.toml and its named files (`exchange list`, file listing) | locked |
| C6  | keyhost render                   | L, R, P | `keyhost-ops floor` prints the diff; `docker inspect` of the render container shows no KEYDIR mount | locked |
| C7  | the exchange                     | L, R, P | `host-setup install-exchange` output; a peer's refused put of another kind (its stderr) | locked |
| C7a | the one validator                | L, R, P | (through C7, C8) | locked |
| C8  | the monitor link                 | L, R, P | `monitorhost install-link` output; gx10's link-ship journal "put … stored"; `status/<time>` on gx10 | locked |
| C9  | the monitor ingests              | L, R, P | the tick's journal: release acked, attestation received, bundle ledger re-pointed; `status` shows match | locked |
| C10 | keyhost-ops                      | L, R, P | the owner's transcript of `release`, `floor`, `sign-status` with only digest typing and touches | locked |
| C11 | gateway-ops                      | L, R, P | `prepare`, `upgrade`, `retire`, `fence` transcripts on gx10 | locked |
| C12 | rebuild-ops                      | L, R, P | mrx33's `rebuild-ops run` transcript; `attestation/<id>` on the exchange | locked |
| C13 | verify-tag                       | L, R, P | each host's `verify-tag --latest` output and `verified-tags` | locked |
| C14 | preflight                        | L, R, P | `preflight ROLE` output on each host | locked |
| C15 | the rehearsal drives the drivers | R       | — | locked |
| C16 | operations documents             | L       | — | locked |
| C17 | the test port race               | L       | — | locked |

## Implementation Checklist

No hosted CI: `.github/workflows` is absent; the gates are the Makefile's
`make check` (pins, transparency, test, manifest) plus `tools/check-selftest`
(dry and red-proofs). Parity gap: none.

**Batches** (each with its cases, manifest counts and check-selftest
mutants; shared files — tests/manifest.txt, tools/check-selftest's case
table and gate registration, Makefile wiring — are edited by the
orchestrator only, from each batch's report):

| Batch | Contracts | Files |
|---|---|---|
| A | C1, C2 (done), C3, C17, C4 | tools/sigsum-monitor, tools/monitorhost (modes), tools/check-pins (mode rule), tests/integration/run.py, docs/operations/deploy.md, host.md, tests/tools/test_deploy_doc* |
| B | C7a, C7, exchange install | tools/xfer.py (new), tools/exchange (new), tools/host-setup (install-exchange, re-pin rule), tools/hostspec.py (shared charset rule, re-pin render helper), tools/monitorhost (re-pin for inbox lines), tools/check-pins (extractall/shell=True rules), tests/tools/test_xfer.py, test_exchange.py, test_host_setup* |
| C | C5, C6, finish-from-ledger, `release --existing` support | tools/nodehost, tools/keyhost, tools/keyhost-docker (render mount mode), tools/rehearse-deploy (call rebuild-inputs; remove rebuild_inputs), tests/tools/test_nodehost*, test_keyhost* |
| D | C8, C9 | tools/monitorhost (install-link, link, status signing, tick ingest, tag-refused, artifact-refused), tools/sigsum-monitor (ack/ledger/receive-attestation `--ingest`, ack fields, backfill-acks, ledger clears findings), tools/safecopy.py (`owner=`), tools/host-setup (install-ship `--link-key`, link-ship unit), tests/tools/test_monitorhost.py, test_sigsum_monitor.py, test_safecopy*, test_host_setup* |
| E | C13, C14, N6 | tools/verify-tag (new), tools/preflight (new), tools/oplock.py (new, the flock), tests/tools/test_verify_tag.py, test_preflight.py |
| F | C10, C11, C12 | tools/keyhost-ops, tools/gateway-ops, tools/rebuild-ops (new), tools/host-setup (`build --image`, upgrade marker), tests/tools/test_keyhost_ops.py, test_gateway_ops.py, test_rebuild_ops.py |
| G | C15, C16 | tools/rehearse-deploy, tests/tools/test_rehearse_deploy*, docs/operations/*.md, audit-map.md (RM11-11, RM11-12, RM11-10 restated) |

**Reuse (must, not reimplement):**
- tools/safecopy.py:27 `copy_in` — every root read of another account's
  tree; gains `owner=` (C9).
- tools/hostspec.py:551 `check_tree` — verified root-owned checkout.
- tools/hostspec.py:204 `parse_kv` — key=value config files.
- tools/handoff.py:273 `check` and tools/keyhost:267 `handed_on` — every
  put from z1mn and C5's output.
- tools/release.py:157 `release_seq()` — the one RELEASE_SEQ parser
  (host-setup:1336 parses a manifest field, a different input; kept).
- tools/monitorhost:741 `SSHD_TEXT` and :795 `check_tree` (with its
  charset rule) — the restrictions and the path charset, shared.
- tools/host-setup:1906 `ssh_fingerprint` — one fingerprint helper
  (monitorhost's inline copy moves to hostspec with it; R1).
- tools/monitorhost:1232 `read_entry` — the segment-read discipline the
  link side mirrors.
- tests: test_monitorhost `Stub`/`World`, test_sigsum_monitor `served()`,
  check-selftest `edit()`.

**Patterns:** argv lists only (no shell); `python3 -I` for forced commands
and units; temp + fsync + rename for every written record; every refusal
names itself on stderr and exits 1 (never 255 from a forced command).
