# Plan: M11 — operate it as a security product

M10 left one gateway running on gx10 (v0.3.0, `release_seq` 2). Its controls
are only as good as their operation, and three operations do not exist yet:

- nobody watches the log continuously (SC60), so a misused signer is
  detectable but undetected;
- no release has ever replaced a running one, so the first real fix would
  ship by an unrehearsed path;
- nothing shows that a release was built from its source (SC55).

The owner set the direction on 2026-11-18: "as a security product, as it
should be". M11 makes the three operations tools that run, rehearses them
on the test log, and runs each once in production.

Review record: [kozane-m11-operate-review.md](kozane-m11-operate-review.md).
Finding IDs (F*, S*, T*) cite it.

## Project context

- **Type:** mixed. seL4/Microkit gateway (Rust PDs), host launcher, Linux
  client, Python operator tools, operator documentation.
- **Test infrastructure:** unit, Kani, Verus, bolero, laws, ct, MIR, repro,
  QEMU integration (TCG and KVM), client suites, tool suites, gate
  self-test, all behind a local `make check`. No CI.
- **Topology:**
  - **z1mn**, the key host and the owner's desk (macOS, Docker, the
    YubiKey);
  - **gx10**, the gateway host (arm64 Ubuntu 24.04, KVM), also the
    development host;
  - **ul9c**, the client and monitor host (x86_64 WSL2 Ubuntu 22.04,
    systemd as PID 1), reached through its Windows host ul9c-island;
  - **mrx33**, the rebuilder (macOS arm64, Docker).
- **Trust of the automated session (O2, done 2026-11-18; S1, S14, S16):**
  - The session is root-equivalent on gx10 (RM10-P6). It can push to
    GitHub (RM11-4).
  - Off gx10 it holds one key, `id_kozane_session`:
    - on ul9c-island it is forwarding-only;
    - on ul9c it reaches `kozane-session`, with no sudo, no docker, WSL
      interop off and `/mnt/c` 077;
    - mrx33 and z1mn refuse it.
  - **That ul9c access ends** after P8 and C8 leg 8, before C9 step 1
    (S27). From then on, the session reaches nothing off gx10 except the
    forwarding hop.
  - The owner's key is the YubiKey key `id_ecdsa_sk_owner`
    (SHA256:j4OkBF61…), used from z1mn. Password ssh is off on all four
    hosts.
  - P7 showed each of these with its failure text and a positive control.
- **Consequence:** everything the session writes is input to be checked:
  gx10's files, GitHub, gx10's allowed_signers. No owner host runs it or
  trusts it until D18's signed-source check has passed.
- **Verification environment constraints:**
  - **VE41:** root on ul9c and Windows is the owner's. Root on gx10 is the
    owner's for production; the session runs the rehearsal's root legs on
    gx10 while the owner has production stopped (F45).
  - **VE42:** private keys are used only by the owner: fleet keys on z1mn,
    rebuilder keys on mrx33, and the YubiKey key.
  - **VE43:** a seasalp entry is permanent and public. Nothing is
    submitted before the rehearsal (C8) is green at the same commit.
  - **VE44:** alerts and heartbeats reach the owner through an external
    service the owner names (O1). Suites use a file notifier and a local
    stub of that service.
  - **VE45:** the session cannot read the monitor's state or run anything
    on mrx33. Owner-run steps hand the session artifacts it verifies on
    gx10; the evidence table names them.

## Objective

1. **Monitoring runs by itself.** Captures reach the monitor over a
   root-only channel. Bytes are not lost, or the loss is reported (S40).
   The monitor runs hourly. Every finding, every unexaminable state and
   every missed run reaches the owner.
2. **An upgrade has a procedure, and it has run.** The production gateway
   moves from `release_seq` 2 to 3 by tools. The pin refuses 2, and the
   floor bundle fences 2 once it is accepted.
3. **Rebuilds are attested and logged.** The owner rebuilds releases 2 and
   3 on mrx33 from their commits and published inputs. The signed
   attestations are logged on Sigsum. The monitor accounts for them and
   reports a release that has none.
4. **Defects found on the way are fixed with tests that fail first.** The
   new proofs are committed as OWN fixtures and gated. Then M11 closes.

## Requirements

- **R1:** A secret is used only on its host and by its account.
  - The shipping key stays with root on gx10.
  - The monitor's state belongs to `kozane-mon` on ul9c.
  - The notifier tokens belong to `kozane-notify` (S35). They are read
    from file, and never appear in an argv, an environment or any
    evidence handed over (S21, S31).
- **R2:** What a component trusts comes from a tool run. The owner's named
  acts:
  - the notifier;
  - the host-key fingerprints of ul9c and ul9c-island (S13, S32);
  - the trust-bearing fields of the migrated state, compared with z1mn's
    public files (S17);
  - the rebuilder keys' fingerprints at enrolment (S37);
  - reviewing a diff and signing its tag (D18).
- **R3:** Repeatable by someone else from an unmodified checkout, one
  command per step.
- **R4:** No silent failure. Every tick ends in a heartbeat or an alert. A
  tick that cannot end so fails its unit. A run that does not happen is
  caught by the external missed-heartbeat alarm.

## Technical approach and decisions

### Signed source (S25, S26)

- **D18, no owner host runs repo code before a signed-tag check.** z1mn
  (keyhost, make, the dev image), ul9c (`make client`, the monitor's
  build) and mrx33 (the rebuild) run code that the session can write
  until it is checked. Before any of them runs a checkout:
  - the owner reviews the diff from the last verified tag; the session
    prepares a summary, but the review is the owner's;
  - the owner signs tag X on z1mn with the YubiKey key;
  - the first X's review base is the listed v0.3.0 tag object 99775f5,
    never a base the session proposes. The tree up to it is trusted under
    RM11-5, not reviewed (S48).
  - after the clone below, and once the tag is resolved, each host takes
    the pre-M11 list and its sig out with `git show <commit of
    $oid>:docs/...`. It writes them into a directory outside the clone.
    The signature binds their content. It checks them with `ssh-keygen -Y verify -f
    /etc/kozane/allowed_signers -I github.com@jpng.jp -n kozane-tags -s
    <sig> < <list>` (S64).
  - It then resolves the tag once, as `oid=$(git rev-parse refs/tags/X)`,
    and checks that object id three ways:
    - `git -c core.hooksPath=/dev/null -c
      gpg.ssh.allowedSignersFile=/etc/kozane/allowed_signers verify-tag
      $oid`, with `GIT_CONFIG_NOSYSTEM=1`;
    - the tag object's `tag` header equals X;
    - its commit equals X's.
  - **The checked object is what gets built (S49):** `git clone
    --no-checkout` into a new, empty directory. Every check runs in that
    clone, followed by `git -c core.hooksPath=/dev/null -c
    core.autocrlf=false -c core.attributesFile=/dev/null checkout
    --detach <commit of $oid>`. Then `git rev-parse HEAD` must equal that
    commit, and `git status --porcelain` must be empty.
  - **Every git command of the D18 sequence** runs under one environment
    (S73): `env -i PATH=… HOME=<empty dir> GIT_CONFIG_NOSYSTEM=1
    GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1`. That covers clone,
    verify-tag, show, checkout, rev-parse and status. No system or global
    config, attribute or filter applies.
  - **Nothing from before the check is reused (S42, S51):**
    - the clone above, new for each verified tag;
    - `docker rm -f kozane-dev` first, to remove any container left from
      an earlier tag;
    - the dev image built from that tree on a builder of the run's own,
      `kozane-d18-<oid>` (docker-container driver, the BuildKit image
      pinned by digest), made new and found empty (`docker buildx du`;
      a record refuses) and removed at the end, every step through
      buildx on it (`--builder`; the image `--load`ed), so
      `DOCKER_BUILDKIT=0` sends none to the legacy builder (the docker
      driver's builder shares the daemon's records, which a prune leaves
      while images hold them: gx10 at b22c119); a failed build is run
      again, ten tries in all, on the layers the earlier tries made
      (v0.4.0-rc.1's D18), with no other build on that docker meanwhile
      (RM11-10); and run by
      image ID (`KOZANE_IMAGE=<sha256 id>`), never by `:latest`;
    - a cargo registry volume named after the oid; the step refuses if
      that volume already exists (S65);
    - tools/keyhost-docker and docker/Makefile gain the D18 path: the
      volume name is taken from the oid; `KOZANE_IMAGE` has no default
      (no `:latest`) and is required; and the image is built on a new,
      empty builder and run by its ID;
    - no `build/`, `target/` or `__pycache__` carried over.
  - **No unreviewed code beside the keys (the D18 split, 2026-12-06;
    deviation log "D18 split").** tools/keyhost-docker runs each step in
    a container of its own: the tools' crates fetched with network and no
    key, built with `--network none` and no key into a second volume
    named after the oid (`kozane-tools-<oid>`, made by `verified` beside
    the registry volume); for `release`, the launcher fetched and built
    the same way into per-run volumes, its build info checked there; then
    keyhost with `--network none`, which copies the launcher once (no
    link, a regular file, bounded), recomputes its digest, compares the
    build's record and never runs it. log-bundle and log-release run as
    check (offline, all of KEYDIR), submit (network; public/, the config,
    the submitter key and its .pub; the cwd read-only, --out alone
    writable) and finish (offline), bound by the check's record of the
    inputs, carried on the host. The owner's review at X covers the code
    that runs with a key reachable and what builds it; the launcher is
    signed without it (RM11-7). The image and the two volumes are bound
    to the tag by its oid, not by how they were made (RM11-9).
  - `/etc/kozane/allowed_signers` is written by the owner from the
    compared fingerprint, root-owned, outside any checkout.
  - The steps are written in deploy.md as shell, not as a repo tool,
    because a check inside the checkout is circular.
- Release 2's commit 6d2deba is anchored as an ancestor of the commit of
  the listed tag object 99775f5 (`git merge-base --is-ancestor`), which
  the signed pre-M11 list vouches for (F53).
- gx10's allowed_signers and C10's tag-list gate are regression checks,
  not provenance (S26).

### Capture: rotation, shipping, reassembly

- **D1, push over confined accounts.** gx10's root pushes to ul9c as
  `kozane-inbox`, via ul9c-island.
  - **On ul9c-island:** a dedicated non-admin Windows account
    `kozane-hop` that does not own the distro. Its key is
    `restrict,port-forwarding,permitopen="127.0.0.1:3843",command="exit
    1"`, and its host key is pinned (S32, F50).
  - **On ul9c:** a root-owned `AuthorizedKeysFile` with
    `restrict,command="monitorhost receive <gateway>"`. The gateway is
    fixed by the key line (F35).
  - `kozane-inbox` has `/bin/sh` as its shell and a root-owned home, and
    no group but its own (S34).
- **D2, what the chain proves.** `audit-verify` from the stored anchor is
  the only continuity adjudicator.
  - A forged, reordered or gapped capture is an exit-2 cause.
  - A boot whose tail never verified, followed by a later boot, is a
    **standing cause**. It is keyed by (gateway, boot id, reset, restart),
    taken from the new boot's first verified signed checkpoint, and only
    `clear <exact key> --reason` removes it (S20, S36).
  - A boot missing entirely shows as a skipped reset or restart count,
    and so as a gap (F52). What stays undetected is the latest boot's
    tail, or a whole boot together with a swtpm swap: RM11-1, closed by
    SC67.
- **D3, lossless rotation by the root launcher (F21, S18, S28, F37,
  F47, F51).**
  - **The channel:** the reader and the launcher share a `SOCK_SEQPACKET`
    socketpair. The reader sends a fixed one-byte request and blocks until
    the reply, so no byte lands in a renamed generation.
  - **Rotation is at a line boundary (F54):**
    - once past `ROTATE_AT`, the reader writes up to and including the
      last newline it holds, makes the request, and writes the rest into
      the new generation;
    - it defers the request while no newline arrives and the generation
      is below `ROTATE_AT + MAX_LINE`. At that size or past it, it rotates
      mid-line and closes the generation with the cut marker (F64, T91);
    - a line of normal length is never split, and so the audit chain is
      never broken.
  - **The launcher's checks:**
    - it receives with no control buffer; `MSG_CTRUNC` or any other byte
      is a reader failure;
    - it rotates only when its own `fstat` shows the current generation
      at or past `ROTATE_AT`, and at most once per `ROTATE_AT` written.
  - **The order (S47):**
    1. fsync the counter (gen + 1);
    2. `renameat2(RENAME_NOREPLACE)` console.log to `console.log.<gen>`,
       then fsync the directory;
    3. open the new file with
       `O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`;
    4. write its header line, with the gen and a 128-bit nonce from
       getrandom, and fsync the file. Then write the sidecar by temp
       file, fsync and rename (S54, S71);
    5. fsync the directory;
    6. reply with the fd over SCM_RIGHTS.
  - **The sidecar (S33):** gen and nonce are also kept in a root-only
    sidecar per generation. The shipper reads the sidecar, never the
    header.
  - **The counter (F57):** root-only, `O_NOFOLLOW`.
    - At each start, the current generation is named by its sidecar, not
      by the counter.
    - The start refuses on any of these: a counter that is missing or
      corrupt, one that is behind the highest sidecar or more than one
      ahead of it, or a generation with no sidecar (F89).
    - The recovery is `host-setup reseed-gen`, run by the owner:
      - it sets the counter to the highest sidecar gen + 1;
      - a console.log with no sidecar is removed when it holds only a
        header or nothing. When it holds data, it gets a sidecar with its
        header's gen and nonce if the header parses; otherwise
        `reseed-gen` refuses (F65, F74);
      - it refuses while kozane-vm runs.
    - **A missing console.log (F75):** when the counter is the highest
      sidecar + 1 and console.log is absent, the start creates gen =
      counter by D3 steps 3-5 and resumes.
  - **The first rotating start (F37, F88):** the counter is created by
    `upgrade` (in production, through install-release) when it installs a rotating
    launcher, with gen 0. An existing counter is kept. When there is no
    counter but a `console.log.*`, a sidecar or a header exists, it
    refuses (F57, F66).
    - The first start writes sidecar 0 (gen 0, nonce 0) for the
      headerless console.log before anything else. An absent console.log
      is treated as an empty headerless gen 0: it is created with O_EXCL,
      then sidecar 0 is written (F96).
    - With the counter at 0 and no sidecar, a console.log that has a
      header, or a `console.log.*` that is present, refuses the start
      (T114).
    - From then on it is an ordinary rotation from gen 0: a crash before
      sidecar 0 is the seeded state again and the start retries; a
      crash after it is one of the C1 crash rows with g = 0.
  - **Closing a generation (F47, F54):** rotation never leaves a partial
    line. At start, a generation that ends mid-line is closed with
    ` kozane-vm: cut\n`, a marker that cannot end in a seq trailer;
    `audit-verify` reads it as a cut line. A generation's end is its size
    when it was renamed.
  - **`ROTATE_AT`** = 48 MiB, **CAPTURE_MAX** = 64 MiB and **MAX_LINE**
    all move into crates/layout, with SEGMENT_HEADER_MAX. A const assert
    holds `ROTATE_AT + MAX_LINE + READ_BUF + cut marker +
    SEGMENT_HEADER_MAX < CAPTURE_MAX`. The reader's 4096-byte buffer
    becomes READ_BUF in crates/layout, and kozane-vm depends on layout
    (F58, F64, F78, F84).
  - capture-ship, `monitorhost receive` and `sigsum-monitor receive` read
    CAPTURE_MAX from there. A segment is at most CAPTURE_MAX including its
    header (F68).
    A seams build takes `KOZANE_TEST_ROTATE_AT` for C1 and C8 (T35).
  - **Retention (F22):** the shipper deletes generation g only after g's
    end is acknowledged. Below a free-space floor the launcher stops
    rotating and falls back to M10's cap and drop marker, which reads as
    a gap.
  - host.md's logrotate advice is withdrawn.
- **D4, the shipper is byte-level.** Root never parses guest output.
  - A segment is a header (version, gateway, gen, nonce, offset, length)
    plus bytes up to the last newline, at most CAPTURE_MAX.
  - The offset advances only on a durable acknowledgement. Nothing new
    sends nothing.
  - Release 2's launcher has no generations: its log is gen 0, nonce 0,
    and a size below the offset is refused. `install-ship` refuses while
    a logrotate rule names /var/log/kozane.
- **D5, the monitor reassembles from a spool.** `sigsum-monitor receive`
  appends a segment by (gen, nonce, offset). Inbox files are opened
  `O_NOFOLLOW` and must be regular, owned by kozane-inbox, with one link
  (S34).
  - **Candidate streams (S29):** a disagreement is never decided on
    unverified bytes. A conflicting overlap, a regressed gen, or a nonce
    change within a gen starts a candidate stream and raises `conflict`.
    - The first copy and the first conflicting copy are kept; further
      copies are only counted.
    - `run` keeps the stream that `audit-verify` accepts, whichever
      arrived first.
    - If neither verifies, the conflict stays as a cause. If both verify,
      it is an `equivocation` finding (T52).
    - At most K = 2 candidate streams per gateway. Past that, one standing
      `conflict-flood` cause is raised, and `receive` refuses (and
      counts) further conflicting segments. The spool has its own quota
      (S44).
    - `clear <conflict id> --reason` removes only an unverified stream.
  - **Log-side accounting runs first on every tick, and is recorded
    before any spool work.** Spool verification has its own deadline.
    So `unaccounted`, `unrebuilt` and `mismatch` are reported even when
    spool verification fails or times out (S44, S52).
    - Expiry raises a `spool-timeout` cause.
    - Spool verification runs in a child process in its own process
      group. The child only returns a result; the parent writes all
      state, atomically (temp file and rename).
    - At `SPOOL_DEADLINE` the whole group is killed (S68, S75). Any exit
      of the child other than a clean result raises a cause:
      `spool-timeout` on expiry, `other` otherwise. It is never read as
      "nothing to verify".
    - Log accounting has its own timeout, `ACCOUNT_DEADLINE`.
    - The budget is `ACCOUNT_DEADLINE + SPOOL_DEADLINE + NOTIFY_TIMEOUT <
      TimeoutStartSec < the timer period`, all named constants. It is
      checked on the rendered units (S63, S68, T81, T86).
    - A segment refused at the spool quota raises the `spool-quota` cause
      (T90). It is refused when the spool's size plus the segment would
      exceed the quota (T103).
  - **The cut (F20, F46):** `run` starts after the anchor.
    - If the anchor boot's continuation holds a signed checkpoint, the
      cut includes it.
    - Otherwise, when a later boot exists, it starts at that boot's seq 0
      and raises D2's standing cause.
    - The cut ends at the last signed checkpoint of the last boot that
      has one.
  - Bytes past the cut wait; they become a `waiting` cause per D6.
  - **Initial alignment:** a migrated gateway's spool is skipped up to
    and including the exact anchor line. An absent line is a cause.
  - **The custodian commands:**
    - `drop-spool --to <gen:offset> --reason`;
    - `reanchor GATEWAY --to <gen:offset of a seq-0 boot> --reason`. This
      is the recovery from a gap, such as a boot outside the launcher or a
      crash-looping boot (F39):
      - it verifies that boot from seq 0 under h0, through a new
        `audit-verify --fresh-boot ANCHOR_LINE` mode. The anchor line is
        verified under `--pub`, or under `--anchor-pub` after a rotation,
        and the srk and reset are taken from it (F77). audit-verify's
        guard becomes "`--anchor-pub` needs `--after` or
        `--fresh-boot`". `--fresh-boot` joins the existing mutually
        exclusive group with `--after` and `--from-provisioning` (F83).
        The mode:
        - requires the boot's srk to equal the gateway's anchor srk and
          its reset to be above the anchor's;
        - requires seq 0 and a signed first checkpoint;
        - leaves out the provisioning record's reset and restart equality;
        - cannot be combined with `--after` or `--from-provisioning`
          (F67);
      - the boot's lines before its first checkpoint feed D8, so its
        acceptance or BelowFloor is not lost (F55);
      - it records a discontinuity finding;
      - it refuses without a reason, and refuses a boot that has no
        signed checkpoint yet (T58);
    - `enrol --rotate` requires no signed checkpoint in the spool past
      the anchor, and the new key's first boot goes through the cut
      (F40);
    - `--reprovision` discards the spool;
    - `migrate` takes M10's held captures into the spool, or refuses.
- **D6, one clock (F30, F41).** The time base is the receipt time of the
  last verified signed checkpoint. Every value derives from crates/layout's
  `HEARTBEAT_S` and `CHECKPOINT_EVERY`:
  - `waiting` after `WAIT_CHECKPOINTS` = 4 intervals (≈ 4.3 h);
  - `lagging` when the verified lines in the window fall below half the
    heartbeat rate. The window is min(24 h, time since the gateway's
    history began), with the threshold prorated, so there is no alert
    while warming up;
  - per-receipt verified-line counts are persisted;
  - M10's `last_received` stale rule is retired.
- **D7, the monitor service.** It runs as system units with root-owned
  files.
  - `kozane-monitor.service`: `User=kozane-mon`, `PrivateTmp=yes`,
    `ProtectHome=yes`, `NoNewPrivileges=yes`, `UMask=0077`,
    `TimeoutStartSec=` below the period. It runs `python3 -I` (S27,
    S34).
  - An hourly timer with `Persistent=true`.
  - **The notifier:** the tick passes its exit code and the enumerated
    causes to `kozane-notify.service` (its own uid, which alone reads
    the tokens) (S35).
    - **The socket (S45):** it sits in a 0750 directory with mode 0660,
      group `kozane-notify-clients`. kozane-notify checks `SO_PEERCRED`
      against exactly the uid of kozane-mon. The OnFailure unit runs with
      `User=kozane-mon`, never as root (S55).
    - kozane-notify itself enforces the cause set, the exit-code range
      and the length.
    - **The reply (T50):** kozane-notify answers on the socket only after
      the external service's verdict. The tick's exit follows that
      answer, not the success of its write.
  - **Notifications:** one per tick, a heartbeat (0) or an alert (1, 2 or
    anything else). The tick exits 0 only when that notification was
    delivered. `OnFailure=` sends one "tick failed" alert.
  - **The payload:** the gateway, finding ids, and cause codes from an
    enumerated set (unknown → `other`), marked new or standing,
    length-bounded, in the body only (S22).
  - **The code (S15):** the owner builds the monitor on ul9c from the
    D18-verified tag, in a directory private to the owner. The checkout
    and the static `release`, `policy` and `sigsum-verify` tools are
    installed root-owned. Their sha256 go into C9's evidence.
- **D8, floor and status.** Per gateway, persisted, in chain order. The
  key is (receipt index, boot index, seq).
  - **floor:** the highest `release_seq` from any verified line. A lower
    acceptance after it is a `downgrade` finding.
  - **last_accepted:** {boot, seq, version, slot, release_seq, receipt,
    group verdict}, from verified acceptances only.
  - `status GATEWAY` prints both, and for each acked release its
    manifest sha256 and whether it has a counted match (F59).
  - The tick also writes all of this to a status file that the evidence
    export carries.
  - `policy: unavailable reason=BelowFloor` in a verified capture is a
    finding. Other reasons are causes.
- **D9, the migrate member set (R42, F48).** New state enters only
  through `migrate`, never through `load_state`'s defaults. `load_state`'s
  existing `setdefault` fix-ups move into `migrate`. Members:
  - per gateway: floor (seeded 2), last_accepted, spool and candidate
    streams, standing causes, the receipt counter, the waiting time
    base, the line history;
  - fleet-wide: per-ack manifest sha256, manifest commit and ack time
    (both `ack` and `migrate --release` record them; F70), rebuilders,
    and counted attestations.
  - `migrate --release DIR...` takes the acked releases' directories. It
    recomputes each one's checksum, and refuses when an acked checksum has
    no directory, or a directory matches no ack. A migrated ack's time is
    the migrate time (F42, F56).

### The upgrade

- **D10, release N at its own commit.**
  - Rehearsal: N is v0.3.0 (42a9db0).
  - Production: release 2 is at 6d2deba. N+1 is X, with
    `RELEASE_SEQ = 3`.
  - Refusals: at X, `install-release` and `upgrade` refuse N in
    `release.py verify`'s tree check; the rehearsal's install of N is not
    that check (F99). The pin refusal is shown by `kozane-vm pin-firmware`. The
    seq check is shown in a suite on a seams tree.
- **D11, the upgrade, split by who may do what (F25, F49).**
  - Session (NODEDIR): moves `pkg/` and `pkg-public/` aside, then runs
    `nodehost package` against the existing provisioning outputs.
  - Owner:
    - D18 on X;
    - keyhost release and log-release on z1mn;
    - the monitor ack on ul9c;
    - `host-setup upgrade` on gx10: in production, install-release (which
      seeds the gen counter, D3), then a restart.
  - After `status` shows N+1 **and a counted rebuild `match` for N+1**
    (S38), the owner signs the status export, and the session runs
    `nodehost retire-package --status <signed export>`. The export is
    verified under the YubiKey key with namespace `kozane-evidence`. The
    rehearsal uses a test signer and a rehearsal-prefix allowed_signers
    file instead (T51).
    - **The gate (S56, S62, T79, F80, S67, F87, F91):** the gate is
      evaluated before any write, in this order (S78, F98):
      1. The path is checked first: the prefix's parents, the prefix,
         and every component down to the launcher file itself must be
         root-owned and not group- or other-writable, with no symlink. The
         check also runs `hostspec.rehearsal_prefix_problem(prefix,
         also=CLIENT_STATE)`.
      2. Only then is the launcher already at the prefix opened (O_NOFOLLOW)
         and executed. It must report `SEAMS=1`. A launcher that is absent,
         or that fails to run, is refused (T112).

      `parent_problems` moves from rehearse-deploy into hostspec, and both
      tools import it from there. This avoids an import cycle, and leaves
      one predicate (F95). `CLIENT_STATE` moves into hostspec too, and
      every caller passes it, `teardown-rehearsal` included (F103).
    - **Who installs under the prefix (F93):** X's rehearse-deploy owns
      the whole rehearsal: one log, one manifest, REHEARSAL-OK at X, one
      teardown, no ul9c step.
      - It installs N under the prefix with its own
        `install_under_prefix`, from N's seams release, N's package and
        v0.3.0's seams launcher. All three are built in a v0.3.0 worktree
        under the prefix's `work/`, which the existing teardown removes.
        The dev container mounts X's `.git` for those steps, and teardown
        runs `git worktree prune`. N's package comes from v0.3.0's nodehost
        after provisioning (F101).
      - **N's verification (F99):** N is verified by v0.3.0's `release.py
        verify` and seams release binary, run from that worktree, so the
        seq is checked against N's own tree. The artifacts' sha256 are
        pinned in the run state and checked before anything is installed
        (T122). The writes and pin-firmware use X's code with v0.3.0's
        seams launcher.
      - `install-release` never takes a prefix. Its own entry refuses one
        (S79).
      - The M11 rehearsal does not run the client phases. The client is
        unchanged since M10, which rehearsed it.
        - The ledger's peer entry is a throwaway made on gx10 by the dev
          step.
        - `verdict` and `finish` check the gateway checks plus the new
          legs' checks, not the client checks (F100).
        - Leg 8 on ul9c is separate P8 evidence. VE43 needs both
          REHEARSAL-OK and P8 (F104).
    - **`upgrade` under the prefix (F94, S79),** once the gate passes,
      calls the shared install step with the prefix and does what M10's
      `install_under_prefix` does:
      - verifies every envelope with the seams release verifier against
        the test policy;
      - checks the release's own kozane-vm (sha256 and `SEAMS=0`), then
        installs X's seams launcher in its place;
      - runs pin-firmware from that launcher with `--root-prefix`;
      - seeds the gen counter itself (D3);
      - stops, then starts, the rehearsal's transient unit, never
        `kozane-vm.service`. rehearse-deploy records that unit's fixed
        name in the manifest before `upgrade` runs (F102).

      A read after the install confirms what was installed; it is not
      the gate.
    - **The seams launcher and the seams release verifier (F97)** are
      built by `host-setup build` into their own target directory
      (`build/host-seams`). They are covered by BUILD_COMMIT and
      check_tree, and checked for SEAMS=1 at build time.
      `KOZANE_TEST_ROTATE_AT` is a runtime setting of the seams build. The
      release build compiles no read of it. rehearse-deploy sets it on
      the rehearsal unit for leg 4 only (F102).
    - When the check fails, the prefix is refused, not ignored. Without a
      prefix, the root-owned `/etc/kozane/allowed_signers` is the only
      signer file (S77).
    - The crash-point hook (C1) is compiled only under `test-seams`, like
      `KOZANE_TEST_ROTATE_AT` (S77).
    - **Control class:** on gx10, the export check is a guard against
      mistakes. The session is root-equivalent there and owns NODEDIR,
      and gx10 root can rewrite the signer file, as for D13 (S67).
  - Health is never claimed on gx10. Recovery on a KVM host is
    fix-forward only.
- **D12, the reseal.** `nodehost package` needs the four secret blobs.
  P4 checks they are in NODEDIR, and the runbook's zeroize step is
  reconciled.
- **D13, fencing is a slot write (F38).**
  - `host-setup write-slot FILE` targets the slot other than
    `last_accepted.slot`, read from the signed status export. It never
    takes a slot argument.
  - It verifies the export the way retire-package does: under
    `kozane-evidence`, for this gateway, and not older than the gateway's
    last export (T54).
  - Before writing, it checks:
    - that the version is `last_accepted.version + 1`;
    - that `prev_sha256` matches the body of the slot `last_accepted`
      names (F60). Both values come from `policy verify --slot`, extended
      to print `prev_sha256` and `body_sha256`, so the wire format is not
      reimplemented in Python (F69);
    - that `policy verify --slot --fleet --keys-pub` passes, using
      NODEDIR's fleet.toml and the keys-pub from the M10 hand-off, whose
      digests the owner compared in M10 (R2).

    Then it restarts.
  - The fence is claimed when `status` shows the new version accepted
    under N+1.
  - **Control class:** prevention against non-root on gx10 and through
    the tools. Against gx10 root, it is detection as far as D2 holds
    (RM10-7, extended).

### Rebuilds

- **D14, what a rebuild compares.** Every manifest field unless excluded
  by name. A new field fails `rebuild` until it is classified.
  - boot.desc is rebuilt by a new `tools/package --descriptor-only`
    mode. It shares `build()`'s steps 1-2 over urandom stand-ins and
    needs no secrets (F44).
  - `--descriptor-only` runs steps 1-2 only, and skips the CT check.
    The rebuilder runs `make ct` itself and records its own result (F61).
  - **Which tools (F62, F63):** X's verified tools/rebuild drives a
    worktree at the release's commit.
    - **Where descriptor-only runs (F71):** inside the build container,
      under `--network none`.
      - X's tools/package, measure.py, ct_record.py, waivers.py and
        crates/limits come in as a separate read-only `git archive` mount
        of X.
      - `laws` runs from the release source, with the working directory
        set there. `CARGO_TARGET_DIR` and the Makefile's `BUILD` point at
        the output directory.
      - descriptor-only skips package's waiver and lock-binding checks,
        which would resolve into X's mount. The rebuilder's own `make ct`
        covers that ground (F81).
      - microkit is the image's SDK.
    - These must be identical between the release's commit and X:
      measure.py, crates/limits, the Dockerfile, `.cargo/config.toml` and
      `rust-toolchain.toml`. measure reads X's crates/limits, which the
      rule makes equal (F72, S59).
    - **The freeze (F73):** M11 must not change those files relative to
      6d2deba. A pins check, `git diff --quiet 6d2deba HEAD -- <those
      files>`, enforces it. P6's static x86_64 tools therefore build from
      a separate `docker/Dockerfile.monitor`.
    - tools/package may differ. C6's descriptor-only equality case, and
      the owner's D18 review of `git diff <release> X -- tools/package`,
      cover it.
  - **Containment (S43, S50, S57):** every step that runs the rebuilt
    tree's code (the build, `make ct`) runs only inside a container:
    - the source enters as a `git archive` export, with no `.git`,
      mounted read-only;
    - the writable mounts are a fresh output directory and a fresh cargo
      volume, with no host path; there are no others (S61);
    - X's checkout and the worktree's git directory are never mounted;
    - there is no key mount;
    - `--network none`.
    - **The fetch (S59)** runs before it, in a container of its own:
      - built from X's image;
      - the source read-only, and the fresh cargo volume the only
        writable mount;
      - network on, no keys, no checkout or `.git`;
      - its working directory outside the tree, with `--manifest-path`,
        `CARGO_HOME` on the volume, and `RUSTUP_TOOLCHAIN` pinned to X's
        channel;
      - it covers every manifest the build and `make ct` use, including
        the ct-harness manifest, the git dependencies, and
        `-Zbuild-std --target` for the build-std targets. The build
        container uses the same `CARGO_HOME` (F82).

      The identity rule above keeps the tree's cargo and rustup config
      equal to X's;
    - a fresh volume for each rebuild, and D18's image, built on a
      new, empty builder;
    - the reference manifest and artifacts are not visible to it.
    - X's tools read the output directory only as data. pcrs are
      computed with X's measure.py.

    The comparison, the attestation and the signing run outside the
    container, from X's tools.
  - pcrs are computed by measure.py from the rebuilt descriptor and
    loader.
  - `dev_image` is the Dockerfile sha256. The image digest is
    information only.
- **D15, its inputs.** The commit is D18-verified (release 2 by
  ancestry). The manifest is the logged, acked one and passes `release
  verify`. Every file that image.toml names is published in
  tests/fixtures/own with relative paths, and privacy.txt is extended.
- **D16, the attestation.** Canonical `key=value` lines: the domain line
  `kozane-rebuild-v1` first, then the manifest sha256, the commit, the
  result (`match`, or `mismatch` with the first differing field), the
  image digest, and the rebuilder's own `make ct` result (T74). A
  `match` counts only with a CT result of pass (D17). `ct=fail` is
  reported as a `ct-fail` finding (T84). A missing or unknown CT value is
  refused (T100).
  - It is signed with raw 64-byte Ed25519.
  - Leaf: `SHA-256("kozane-rebuild-v1\0" ‖ attestation ‖ sig)`.
  - It is logged with a new `sigsum-submit --rebuild` under the
    rebuilder's own submitter key (F43). `--rebuild` checks the signature
    against the rebuilder's public key before it submits, as `--release`
    does (T63).
- **D17, when the monitor counts one.**
  - Both rebuilder keys are enrolled, after the owner compares their
    fingerprints (S37).
  - `receive-attestation` takes the attestation and its Sigsum proof. A
    new `release check-rebuild-proof` checks the proof over the rebuild
    message (`sigsum_wire::verify`), and sigsum-go's `sigsum-verify`
    checks it too, installed on ul9c by D7 (F43). If the two verifiers
    disagree, the attestation is refused, as release.py does.
  - A `match` counts only if it:
    - verifies under an enrolled signing key, which is the identity;
    - names a manifest sha256 that is an acked release's (D9);
    - names a commit equal to that manifest's `commit` (S37);
    - has a proof under the same rebuilder's submitter key;
    - has the domain line first;
    - carries a CT result of pass. Fail, missing and unknown are refused,
      and fail is reported as `ct-fail` (T95).
  - Then its leaf is accounted. An acked release with no counted `match`
    `REBUILD_GRACE` (7 d) after its ack time is `unrebuilt`. A `mismatch`
    is a finding.
  - **Control class:** detection only (SC64).
- **D19, independence, stated honestly.** The owner on another host is
  not an independent party (RM11-2). SC65 enrols one.

## Contracts

### C1 — rotation (kozane-vm) and the shipper (gx10)

- kozane-vm per D3. `tools/capture-ship` per D4. `host-setup
  install-ship` installs the root service and timer, the key, and the
  known-hosts pins for ul9c-island and ul9c.
- **Acceptance (suite, no root, no QEMU; T36):**
  - **Rotation:**
    - the production rotate handler and the reader run over a real
      socketpair, under test-seams with the owner mapped to the euid
      (resolve.rs's seam);
    - each generation's header and sidecar carry its gen and nonce;
    - the generations with headers stripped, plus console.log, equal the
      input, checked by a positive byte count;
    - one chunk straddles `ROTATE_AT` mid-line; the line is not split, and
      `audit-verify` passes across the rotation (F54).
  - **The launcher's refusals:**
    - a request below `ROTATE_AT` rotates nothing;
    - a flood of requests creates exactly one generation, at or above
      `ROTATE_AT` (T59);
    - a malformed request, or one with a control message, fails the
      reader.
  - **The counter:**
    - install-release seeds it on a host with no generations. It refuses
      on a host that has generations but no counter (F76);
    - an existing counter is left unchanged by `upgrade` (T60);
    - gen increases across a restart; the first rotating start turns a
      headerless log into gen 0;
    - one case per crash point, with a fixed outcome for each (T65):

      | Crash after | Start | reseed-gen |
      |---|---|---|
      | counter written (counter ahead by one; console.log present) | resumes gen g; the next rotation writes counter g+1 again and creates g+1 (F79) | not needed |
      | rename, before open | creates gen = counter, resumes | not needed |
      | open, before header | refuses: generation without sidecar | removes the empty file; then the start creates gen = counter |
      | header, before sidecar is durable | refuses: generation without sidecar | removes the header-only file; then as above (S66, T75) |
      | sidecar | resumes | not needed |
      | data present, sidecar deleted (abort after the sidecar, then delete it) | refuses | writes the sidecar from the header; an unparsable header refuses |
      | sidecar torn or unparsable | treated as missing, so as the row above | as the row above (S71) |
      | console.log absent, counter equal to the highest sidecar | refuses | sets counter + 1; then the start creates gen = counter (F86) |
      | counter > 0, no sidecar at all | refuses | refuses; the owner restores from the shipped generations (F88) |

      Rows 1-5 are produced by aborting the production handler after step
      k, through the test-seam hook. Rows 6-8 are built from row 5's
      state by deleting or truncating one file (F92). Row 9 deletes every
      sidecar; its console.log keeps a parseable header and data, so that
      only the no-sidecar refusal can decide it. A mutant whose reseed
      writes a sidecar from the header is red (T115). The first start
      adds three cases (T114):
      - a crash before sidecar 0's rename, with its temp file left, is
        followed by a start that produces gen 0 and then gen 1;
      - a fresh host with no console.log gets gen 0 (F96). console.log is
        then empty with no header, sidecar 0 holds (gen 0, nonce 0), the
        counter is 0, and the next rotation makes gen 1 with the counter
        at 1. A crash after the O_EXCL create and before sidecar 0 is
        followed by a start that produces gen 0 (T120);
      - counter 0 with a header-bearing console.log, or with a
        `console.log.*`, refuses. Each resume row
      asserts that the next rotation creates the gen after the resumed
      one, with no gen skipped or reused (T76, F90).

    - the D3 refusal states, each a deny case: counter missing, corrupt,
      behind the highest sidecar, more than one ahead, and a generation
      without a sidecar. Each is paired with a counter one ahead, which
      resumes;
    - `reseed-gen` refuses while kozane-vm runs;
  - **A generation ending mid-line** is closed with the cut marker, which
    `audit-verify` reads as a cut line, and is deletable. A generation
    that ends at a newline gets no marker. A second start adds no second
    marker (T71). A run with no newline rotates mid-line with the marker
    at or past `ROTATE_AT + MAX_LINE` (F64). At `ROTATE_AT + MAX_LINE −
    1` it still defers; at exactly `ROTATE_AT + MAX_LINE` it rotates
    (T102). The remainder fragment at the
    head of the next generation reads as a gap cause, never as verified
    (T82).
  - **The shipper:**
    - a deterministic hook renames between its open and its read, and no
      byte is lost;
    - regrowth past an old offset is lossless; a same-gen shrink is
      refused;
    - a failed acknowledgement keeps the offset; a re-sent segment is
      harmless;
    - g is deleted only after its acknowledged end; below the floor, the
      cap path runs;
    - wrong owner, wrong mode or a symlink is refused, each paired with
      the allowed shape;
    - `install-ship` refuses while a logrotate rule exists.

### C2 — the monitor host (`tools/monitorhost`, ul9c)

- **`install` (root):**
  - the accounts and units (D1, D7);
  - the inbox, setgid, on its own quota;
  - the notifier config and tokens (R1);
  - the WSL check: interop's binfmt entry absent, `/mnt/c` mode 077 with
    a drvfs uid and gid that belong to no kozane-* account, and `/mnt/wsl`
    not writable by them (S41);
  - a check-root seam for that WSL check (T42).
- **`receive <gateway>`:**
  - `SSH_ORIGINAL_COMMAND` is ignored;
  - the file name is a monotonic counter;
  - temp file, fsync, link, then acknowledge;
  - size ≤ CAPTURE_MAX, with no partial file;
  - the count is capped, and refusals are counted into the next tick's
    exit-2 cause.
- **`tick`** per D7. An inbox file leaves only after `receive` succeeds.
- **Acceptance (suite):**

  | Case | Notification | Tick exit |
  |---|---|---|
  | monitor exit 0 | 1 heartbeat | 0 |
  | exit 1, new finding | 1 alert marked new | 0 |
  | second tick, same finding | 1 alert marked standing | 0 |
  | exit 2 | 1 alert, its own label | 0 |
  | crash, signal or unexpected code | 1 alert, code `other` | 0 |
  | receive fails | 1 alert; the inbox file stays (paired: success removes it) | 0 |
  | count-cap refusals since the last tick | the next tick's exit-2 alert | 0 |
  | notifier non-zero, hung, missing | none | non-zero |
  | tick past `TimeoutStartSec` | `OnFailure=` alert | failed unit |

  Also:
  - **The real notification path (T41, T50):** the tick, the real socket,
    the real kozane-notify and the production adapter, with a local stub
    of the service behind them:
    - stub 2xx: the tick exits 0;
    - stub 5xx, stub hung past the shortened timeout, connection
      refused, kozane-notify hung or absent: the tick exits non-zero;
    - a mutant that exits 0 once its write succeeds is red;
    - the token reaches the stub, and is in no child's cmdline or
      environ;
    - a foreign uid's connection is refused, paired with kozane-mon's
      accepted; an out-of-range code or an over-long cause is normalised
      by kozane-notify (S45).
  - **The units:** the rendered `OnFailure=` handler gives one alert.
    `systemd-analyze verify` passes on the rendered units, and is
    red-proved with an unknown directive (T47).
  - **The budget (T86, T101):**
    - a deadline sum one second under `TimeoutStartSec` is accepted; a
      sum equal to it is refused;
    - `TimeoutStartSec` = the period − 1 s is accepted; equal to the
      period is refused.
  - **Every cause reaches the service as itself (T103):** each cause code
    the monitor emits (the set derived from its source) reaches the stub
    without being mapped to `other`. The derived set must not be empty,
    must include `spool-quota`, `spool-timeout`, `conflict-flood` and
    `other`, and its count is printed (T110).
  - **The payload:** an unknown cause maps to `other`, and the length is
    bounded.
  - **Inbox and WSL checks:**
    - key A naming gateway B is refused, paired with A naming A;
    - the count cap and one over;
    - CAPTURE_MAX + 1 leaves no file;
    - each `SSH_ORIGINAL_COMMAND` variant is ignored;
    - a symlinked, hard-linked or foreign-owned inbox entry is refused;
    - each WSL check refuses its bad shape and allows the good one.
  - Token files are readable by kozane-notify only.

### C3 — sigsum-monitor

- The spool (D5), causes and clock (D2, D6), floor and status (D8),
  migrate (D9), and rebuilders (D17).
- **Acceptance (suite), each an allow and deny pair:**
  - **The spool:**
    - a continuation across rotation verifies;
    - the cut includes a signed continuation; without one, the cut starts
      at seq 0 with the standing cause;
    - candidate streams:
      - an equal overlap is accepted, a conflicting one starts a
        candidate;
      - a lower gen, and a changed nonce within a gen, start a candidate,
        while the same nonce and the next gen are accepted (T37);
      - `run` keeps the verified stream in both arrival orders (genuine
        first, forged first), and a first-wins mutant is red (T52);
      - neither verifies: the conflict stays a cause; both verify:
        `equivocation`;
      - further copies are counted, not kept;
      - the candidate cap and one over it: `conflict-flood`, with further
        segments refused;
      - log-side accounting reports `unaccounted`, `unrebuilt` and
        `mismatch` while the spool's verification fails, and while it is
        hung past its own deadline (T68, S52). The hung case runs under a
        suite timeout, so a mutant with no deadline fails rather than
        hangs. The alert carries `spool-timeout` (T81).
      - **After expiry (T89, T96):** the spool directory and the spool
        members of the state are byte-identical to their state before
        the tick. The hang hook sits between the child's work and its
        result. A mutant in which the child consumes a segment from the
        spool directory is red (T108). A child that crashes raises
        `other`. So does a child that exits 0 with an empty or truncated
        result; a mutant that reads empty as "no work" is red (T109). A
        complete result with zero items raises no cause, and the tick
        sends a heartbeat (T121);
      - **the process group (T107):** a stub `audit-verify` grandchild
        sleeps while holding the result pipe. The tick ends within the
        budget, no process of the group survives, `spool-timeout` is
        raised, and a single-pid kill mutant is red;
      - a segment that lands exactly at the quota is accepted, and one
        byte over is refused with `spool-quota` in the alert;
    - alignment at the exact anchor line; an absent line is a cause.
  - **The clock:**
    - `waiting` is absent at WAIT − 1 s and raised at WAIT + 1 s;
    - `lagging` is absent at its threshold and raised one line under it;
    - during warm-up, it is absent at the prorated threshold and raised one
      line under it (T59).
  - **The custodian commands (T38, T39):**
    - `drop-spool`: a good `--to`; a bad `--to`; a missing reason;
    - `reanchor`:
      - a gap is recovered, with a discontinuity finding;
      - refused: a forged line before the first checkpoint, a checkpoint
        under another key, one flipped byte, another srk, a reset not
        above the anchor's. The same refusals are tested in an
        audit-verify `--fresh-boot` suite case (T66, F67). That case also
        refuses `--fresh-boot` combined with `--after` or
        `--from-provisioning`. It refuses `--anchor-pub` alone, and
        `--anchor-pub` with `--from-provisioning` (T97). It accepts a good
        seq-0 boot whose reset
        differs from the provisioning record (T77). Anchor-line cases
        (T85): a line with one flipped byte is refused; a line valid only
        under the other key is refused; after a rotation, a line accepted
        under `--anchor-pub` is paired with the same line refused under
        `--pub`;
      - the boot's `policy: accepted` updates `status`, and a BelowFloor in
        it is raised (F55);
      - refused: a `--to` that is not a seq-0 boot, a missing reason, a boot
        with no signed checkpoint (T58);
    - `clear`:
      - the exact key clears its cause;
      - a non-matching key, a partial key, or another gateway's key
        leaves it;
      - with two causes, one is cleared;
      - a missing reason is refused;
      - a conflict is cleared only while it is unverified;
    - `enrol --rotate`: refused with a signed checkpoint past the anchor;
      allowed with only unsigned lines;
    - `--reprovision`: discards the spool.
  - **Floor and status:**
    - 2 then 3 is clean; 3 then 2, in one capture or across runs, is
      `downgrade`;
    - gateway A's floor does not move gateway B's;
    - `status` ignores unverified bytes;
    - per-release match state: no match shows "no", a counted match turns
      it to "yes", and a `mismatch` does not (T72);
    - BelowFloor is a finding, other reasons are causes.
  - **Rebuilders:**
    - one deny case per D17 condition (six), and the allow case. The CT
      condition has three deny cases: `ct=fail` reports `ct-fail`; no `ct`
      line, and `ct=garbage`, are refused. None of the three is counted
      (T99);
    - a proof for another leaf is refused;
    - each verifier refusing alone is refused (T53);
    - `mismatch` is a finding at once;
    - `unrebuilt` at grace ± 1 s, including a migrated ack (T48);
    - attestation before leaf, and leaf before attestation.
  - **Replay (T56):**
    - a recorded tick replays to an identical status;
    - a one-byte change to a recorded response makes the replay refuse;
    - the replay completes with the network blocked.
  - **Migrate:**
    - an M10-shaped state refuses `run`;
    - each D9 member is preserved or seeded, checked against an
      independent fixture;
    - `--release`: an acked checksum without a directory, and a directory
      matching no ack, are both refused (F56);
    - a second migrate is a no-op.

### C4 — release N+1 and the upgrade

- `RELEASE_SEQ = 3` at X.
- `host-setup upgrade`, which installs the counter (D3).
- `nodehost retire-package --status`.
- The rehearsal-prefix seam for `upgrade`, `write-slot` and
  `retire-package`; `install-release` refuses any prefix (F87). For each
  of the three tools:
  - **The launcher already at the prefix:** with SEAMS=0 (the real
    release build) the prefix is refused and the test-signer export is
    refused. With SEAMS=1 it is accepted (T70, T79, S62). Absent, or
    exiting non-zero: refused (T112). A launcher at a writable path is
    refused and never executed; a marker-writing launcher leaves no
    marker (S78).
  - **Nothing is written on any gate deny, path cases included (T104,
    T111):** for `upgrade` the prefix tree, for `write-slot` both slots,
    and for `retire-package` `pkg/` and `pkg-public/` are byte-identical
    before and after.
  - **`install-release` with a prefix that would pass the gate** (root-owned
    under the seam, with a marker-writing SEAMS=1 launcher) is refused,
    the prefix is unchanged, and no marker is written (T113, T119).
  - **A prefix overlapping CLIENT_STATE** is refused, paired with a
    disjoint one (T119).
  - **`upgrade` under the prefix (T116),** each case paired with the good
    install:
    - an envelope the test-policy verifier refuses;
    - a release kozane-vm with the wrong sha256, and one reporting
      `SEAMS=1`;
    - a state with no counter but a `console.log.*` or a sidecar, which
      the seed refuses;
    - the started unit is the transient one, and a mutant that starts
      `kozane-vm.service` is red.
  - **`build/host-seams` (T118):** check_tree refuses an artifact whose
    BUILD_COMMIT is not HEAD's, paired with a fresh build. `host-setup
    build` fails when it puts a SEAMS=0 artifact there.
  - **The path (T98):** under a trusted-uid seam, a component owned by
    another uid, a group- or other-writable component, and a symlinked
    component are each refused, paired with the all-trusted path
    accepted.
  - **The order:** the gate runs before any write. A mutant that
    installs the seams launcher first and then reads it is red (F87).
- **Acceptance:**
  - at X, `install-release` refuses N in the tree check, paired with N+1
    accepted;
  - on a seams tree, the seq check refuses a lower seq;
  - the pin refuses N, with the pin's sha256 unchanged;
  - `upgrade` from a release-2 launcher seeds the counter, and the next
    start makes gen 0 and gen 1. An `upgrade` with a counter at gen k
    leaves it at k;
  - `retire-package`:
    - keeps the package with a status export showing 2, or without a
      counted match;
    - removes it at 3 with the match;
    - refuses an export that does not verify under `kozane-evidence`.

### C5 — fencing

- `host-setup write-slot` per D13. The runbook's Code patches section is
  rewritten.
- **Acceptance:**
  - N+1 under the floor bundle shows `accepted` with release_seq 3;
  - write-slot derives the target both ways: an export showing slot A
    writes B, and one showing B writes A (T54);
  - write-slot refuses each of these, paired with the correct write:
    - a version other than + 1;
    - a mismatched `prev_sha256`, including prev equal to the other
      slot's body; the fixture's two slots hold different bodies (T73);
    - a file `policy verify` refuses;
    - an export that fails `kozane-evidence`, an export for another
      gateway, a stale export;
  - N booted from its own media on the rehearsal's own swtpm, with its
    console captured by the rehearsal into the spool, shows BelowFloor,
    and the monitor raises it.
  - The same boot outside any capture reads as a gap, which `reanchor`
    recovers (F39).

### C6 — `tools/rebuild` (mrx33, the owner)

- `rebuild init`, `rebuild`, `rebuild verify`.
- `tools/package --descriptor-only`.
- The monitor imports the same verifier.
- **Acceptance (suite):**
  - a seeded CT failure is recorded as a failure in the attestation, and
    the monitor reports `ct-fail` rather than counting it (T84);
  - one mismatch per compared field, naming it, with the field names
    derived from the manifest's keys;
  - an artifact absent on both sides is not equal;
  - an unclassified field refuses;
  - dirty-tree and Dockerfile mismatch denials, each paired with an
    allow;
  - a commit not reachable from a D18 or listed tag refuses (F53); an
    ancestor of a listed tag (6d2deba's shape) is accepted (T60);
  - a release commit with any member of D14's identity set different
    from X's refuses (F85); release 2's shape (tools/package differs only by the
    new mode) is accepted (F62, F63);
  - each container's inspect output against its own allowed set (S69):
    - fetch: the read-only source and the cargo volume. Its WorkingDir is
      outside the tree, and its Env holds `CARGO_HOME` and
      `RUSTUP_TOOLCHAIN`;
    - build: the read-only source, the read-only X tools mount, the output
      directory and the cargo volume, with no network;
    - neither has a key mount. A read-write source mount is refused, paired with the allowed
    shape (S43, S50);
  - a reference manifest tampered with and signed with a test key, under
    seams, attests `mismatch`;
  - `--descriptor-only` gives the same descriptor as `package` for the
    same build, with no secrets present.

### C7 — the rebuild leaf domain and proof tools

- `kozane-rebuild-v1` in crates/sigsum-wire.
- `release check-rebuild-proof`.
- `sigsum-submit --rebuild`. A bad signature is refused with nothing
  submitted; a good one submits the expected message to the test log
  (T63).
- A law that the three domains give distinct messages for the same bytes.
- The Python producer and consumer are checked against
  `sigsum-wire-check`, red-proved by a one-byte domain change on the
  Python side.

### C8 — rehearsal (the session; the owner stops production first)

The owner stops production with `systemctl stop kozane-vm`, and restarts
it after teardown. The restart is a reboot cause that the owner clears in
C9 step 1. Expected stop: up to one working day (F45).

| Leg | Covers |
|---|---|
| 1. D11 in order on the rehearsal NODEDIR: N installed by X's rehearse-deploy (`install_under_prefix`, N's seams release and v0.3.0's seams launcher from a v0.3.0 worktree, pinned); pkg moved aside; `nodehost package`; `upgrade` to N+1, which seeds the counter; status; `retire-package` refused at 2, and refused at 3 without a match; the pin refuses N | C4 |
| 2. floor written by `write-slot` with an export signed by the rehearsal's test signer, N+1 accepted; N booted on the rehearsal swtpm with its console captured, BelowFloor raised; a gap recovered by `reanchor` | C5, C3 |
| 3. N+1 rebuilt on gx10 with `--descriptor-only` in the contained build, attested, logged on the test log, and received; then `retire-package` at 3 runs, with an export signed by the rehearsal's test signer (T51) | C6, C7, C3, C4 |
| 4. shipping through `install-ship`'s units, key and pins, over leg 5's loopback, with `KOZANE_TEST_ROTATE_AT` small: two rotations, a reboot cut, a cleared standing cause, a `drop-spool`, and a known-hosts mismatch refused | C1, C3, C2 |
| 5. loopback accounts made under the rehearsal prefix, with deny probes: shell, pty, port forward, writes outside the inbox, kozane-inbox connecting to the notify socket; the WSL check seamed off, recorded | C2 |
| 6. `migrate` on a copy of an M10-shaped state | C3 |
| 7. ticks: heartbeat, finding alert, waiting alert (seam builds for time), the notifier stub, and a tick killed so that `OnFailure=` fires under real systemd (T59) | C2, C3 |
| 8. on ul9c as `kozane-session`: the monitor suites on `python3` (P8) and `systemd-analyze verify` on the rendered units. Afterwards the owner deletes the account (C9 step 1). A rerun at a new X is the owner's, as a fresh unprivileged account, with the transcript handed over (T57) | D7, C2 |

C10 has its own gate. Everything the loopback creates is in the rehearsal
manifest and its teardown. test_rehearse_deploy gains synthetic pass and
fail transcripts for the new legs.

### C9 — the production run (the owner)

Each step records what it observed and what would have failed it, as
listed in the evidence table.

1. **Monitor host.**
   - **first,** the owner deletes `kozane-session` (S46, S53, S60), in
     this order:
     1. remove the key line from wherever `sshd -T -C
        user=kozane-session,host=…,addr=…` says `AuthorizedKeysFile`
        points;
     2. `loginctl disable-linger`, then `terminate-user` or `pkill -u`;
     3. remove the crontab and `at` jobs;
     4. `userdel -r`;
     5. check that `find / -uid <uid>` is empty on every filesystem
        except /mnt/c, and that the linger file is absent;
     6. `wsl --shutdown`.

     P7-style probes then show that the session no longer reaches ul9c.
     The kozane-* accounts are created with explicit uids that differ
     from the deleted one;
   - D18 on X; the monitor is built and installed (D7);
   - `monitorhost install`;
   - the trust-field comparison, then `migrate`;
   - deny probes against ul9c and ul9c-island with the shipping key;
   - the gh token's scopes are recorded (RM11-4);
   - C8's reboot cause cleared.
2. **Shipping.** `install-ship` on gx10 with both fingerprints compared,
   and no logrotate rule left. The first segments, a tick, and the
   heartbeat.
3. **Alarms.**
   - A deliberate alert: a segment with one byte flipped, raising a
     `conflict`, which is cleared with `clear`;
   - a tick killed once, so that `OnFailure=` fires and its alert
     arrives;
   - the timer stopped past O1's grace: the missed-heartbeat alarm, then
     the timer restarted.
4. **Release 3 and the rebuilds.**
   - Release 3 is made, logged and acked.
   - Releases 2 (at 6d2deba) and 3 are rebuilt on mrx33 (P5 first),
     attested, logged and received.
   - The counted `match` for 3 shows in `status`.
5. **The upgrade (D11).**
   - The upgrade runs; the gen counter is seeded; gen 0 and gen 1 appear.
   - The reboot cause is cleared; `status` shows 3; `retire-package`
     runs.
6. **The refusal.** The pin refuses 2; the pin's sha256 is unchanged.
7. **The fence.** The floor bundle is issued, logged and written by
   `write-slot`. The reboot cause is cleared. `status` shows the new
   version under 3.
8. **24 hours** of hourly heartbeats, starting from a tick that sent one.

### C9a — rc.3: what the production run found (2026-12-16)

C9 steps 1 and 2 and two of step 3's alarms ran at v0.4.0-rc.2. They
found defects that C8 could not see, because a tool wrote there what the
owner writes by hand here, or because the environment differed. A
desk-run of steps 3 to 8 found more of the same kinds. The owner chose
(2026-12-16) to fix them in rc.3 before step 4, and to make every
remaining step a command the owner pastes, with no `<...>` left to fill.

The kinds, and the sweep each one gets:

- **K1. A dropped connection is final.** ginkgo drops 10-15 % of TLS
  handshakes (measured from gx10 and ul9c; seasalp none), and ul9c's
  path drops a Healthchecks POST now and then. Each one alerted. Swept:
  every unattended network call (tools/).
- **K2. A tool the docs run directly is not executable.** tools/monitorhost
  and tools/sigsum-monitor are 100644. Swept: every shebang file.
- **K3. A hand-written file lacks what its tool-written twin has.** The
  hop's `Match` block lacked `AllowTcpForwarding local` (an `-R` forward
  opened on the island); gx10's `allowed_signers` lacked
  `kozane-evidence`, which `retire-package` and `write-slot` verify
  under. Swept: every file the docs have the owner write, against what
  tools/rehearse-deploy writes in its place.
- **K4. An environment the docs do not state.** WSL registers WSLInterop
  despite `[interop] enabled=false`; `/mnt/wsl` is 1777; a path MTU below
  eth0's blackholes large TLS records; M10's state records paths inside
  its container (`/in/ledger`); the kozane-mon account cannot read
  /home. Swept: every host the remaining steps use (mrx33 included).
- **K5. A step the docs give only as prose.** The rebuild's `--inputs`
  (whose obvious copy, the node directory, would carry its four secret
  blobs off gx10), the floor bundle's draft, status.json's export and
  signature, the ledger's replication to the monitor, the deliberate
  `conflict`, the heartbeat export, RM11-4's token scopes. Swept: every
  remaining step, command by command.
- **K6. An input destroyed before its consumer succeeded.** Release 2's
  rebuild inputs are rewritten by release 3's `package`. Swept with K5.

The changes:

- **R1 (K1).** `sigsum-monitor fetch` asks an http(s) log again on an
  `OSError` (not an HTTP status, a body cut short, or `file://`), up to
  FETCH_TRIES times FETCH_WAIT apart, within ACCOUNT_DEADLINE.
  `monitorhost deliver_http` makes a connection the service's end dropped
  again (SSLEOFError, ConnectionResetError and kin; not a refusal, a
  certificate or a status), up to NOTIFY_TRIES times within
  ADAPTER_TIMEOUT. Each with its cases and red-proofs (nine mutants).
- **R2 (K2).** Both tools become 100755.
- **R3 (K3, K4).** deploy.md and host.md: the `allowed_signers` line's
  three namespaces; the hop's whole `Match` block, as monitorhost writes
  the rehearsal's; WSL's two units and the MTU check; the custodian's
  commands as `sudo -u kozane-mon`; M10's container paths.
- **R4 (K5, secrets).** `nodehost rebuild-inputs NODEDIR --out DIR`: the
  release's image.toml with the node directory's prefix stripped and the
  files it names, and nothing else (rehearse-deploy's rebuild_inputs, made
  a command). Run before each `package`, which closes K6.
- **R5 (K5).** `keyhost render KEYDIR --work DIR --peers FILE --fleet FILE
  --min-release N --out DRAFT`: the floor's draft rendered by the policy
  build pinned to the roster, in keyhost-docker's offline container
  (rehearse-deploy's dev_floor's first half). keyhost is key-reaching:
  the owner's formal review covers it.
- **R6, R7: replaced (2026-12-17).** The owner judged a pasted runbook
  still too much manual work and chose machines carrying signed
  artifacts: kozane-m11-ops-automation-plan.md. The text below is kept
  as what was first planned.
- **R6 (K5).** The remaining steps as commands in deploy.md and the
  runbook. Every host-specific value is a variable from one site file,
  `docs/operations/kozane-site.env` (sh, for Linux and macOS) and its
  twin `kozane-site.ps1` (PowerShell, for the island), with documentation
  values (RFC 5737 addresses); the owner's copies hold the real ones. No
  private address enters the repository.
- **R7.** The owner's runbook for this deployment, every value filled in,
  lives outside the repository (`~/kozane-ops/` on gx10).

Order: R1-R6 in slices with their cases; one review round per the risk
tiers (R5 and R4 at the key-reaching tier); gates once; X; the owner's
formal review; v0.4.0-rc.3. Then C9 resumes: D18 at rc.3 on gx10, z1mn,
ul9c and mrx33; `monitorhost install` and `install-ship` from the new
checkout; step 3's remaining alarms; steps 4-8.

### C10 — OWN fixtures and gates

- Into tests/fixtures/own:
  - release 3 with its proof;
  - the floor bundle with its proof;
  - both attestations with their proofs;
  - the published rebuild inputs;
  - the signed tag list.
- Gated as in M10 C10: the oracle, `policy verify`, `verify_release`,
  `rebuild verify` and `check-rebuild-proof`, the monitor accounting,
  and the tag list's signature (a regression gate), each with a one-byte
  tamper refused.

### C11 — documents

- **host.md:** Upgrade, Capture shipping, rotation (logrotate withdrawn).
- **deploy.md:** D18's shell steps; the monitor host; ul9c-island's hop
  account.
- **The runbook:**
  - Code patches rewritten;
  - Rebuilds;
  - the audit-blob step reconciled;
  - `reanchor`, `drop-spool` and `clear`.
- **README and host.md:** the signed-tag anchor is the YubiKey key plus
  the signed pre-M11 list; GitHub's "Verified" and release assets are
  not provenance (S39).
- **audit-map:** RM10-2, RM10-4, RM10-5 and RM11-*.
- **PLAN.md:** the M11 row.
- **test_deploy_doc:** extended to host.md and the runbook.

## Probes (slice 0)

| Probe | Who | What |
|---|---|---|
| P1 | session (done) / owner | systemd and Docker on ul9c (done). The owner shows the distro keeps running with no session, and records the networking mode |
| P2 | settled | `run` needs a capture to start right after the anchor |
| P3 | owner, after C6 | rebuild of release 2 at 6d2deba on mrx33 (evidence table) |
| P4 | session | the four blobs are in gx10's NODEDIR; a reseal with the existing srk.pub works |
| P5 | owner | seasalp accepts the rebuilder's submitter key under the domain's token, or the rebuilder needs a token of its own |
| P6 | session, then owner | the static `release`, `policy` and `sigsum-verify` build for x86_64. Pass: the owner's build on ul9c and the session's on gx10 have equal sha256. If they differ, the owner's build stays the pin, the difference is a finding to resolve before C9, and the binaries run on glibc 2.35 |
| P7 | session (done) | O2's access |
| P8 | session (C8 leg 8) | the monitor suites on ul9c's `python3` as `kozane-session` |

## Evidence for owner-run steps (VE45)

Every artifact is signed by the owner with the YubiKey key under namespace
`kozane-evidence`, which is distinct from `git` and `kozane-tags` (S30).
Notifier config, tokens and ping URLs are stripped from every artifact
(S31).

| Step | Artifact | The session verifies on gx10 |
|---|---|---|
| P3, C9 step 4 (rebuilds) | attestation, sig, Sigsum proof; rebuilder pubs and the compared fingerprints | `rebuild verify`, `check-rebuild-proof` |
| C9 steps 2-8 (status) | the status file per tick; each tick's stdout and exit code; the log responses `run` fetched; the state before and after each tick; the spool bytes of the range (T56) | `status` offline, compared field by field; `run` replayed with seams `--now <recorded>`, network blocked, against the recorded responses |
| C9 step 1 (install) | tag object id, `verify-tag` output, binaries' sha256, the trust-field comparison, the deny-probe transcripts, the account-deletion transcript | sha256 against a gx10 build (P6), failure texts |
| D18 on z1mn, mrx33, ul9c (every use) | each host's D18 transcript: list check, oid, verify-tag, header, commit, image ID | oid and image ID against the tag; failure texts absent (T61) |
| C9 step 6 (refusal) | the pin-firmware refusal text, and the pin's sha256 before and after | refusal text; sha256 unchanged |
| P1, P5 | P1 is covered by step 8's 24 hours; P5 by step 4's logged attestation proof | as those rows |
| C9 step 2 (shipping) | both compared fingerprints; the first tick's status file | fingerprints against install-ship's pins |
| C9 step 3 (alarms) | the service's export of the alert, the OnFailure alert and the missed-heartbeat alarm; journal excerpts for both units | ids and codes against the ticks' exits |
| C9 step 8 (24 hours) | the service's export of 24 h of heartbeats | 24 hourly entries, no gap |

## Testing strategy

- Every new suite prints a count key. Each key is in its gate's grep
  allowlist (Makefile `transparency` and `pins`) and in
  tests/manifest.txt.
- Each guard below gets a self-test case, red-proved on a scratch copy.
  Its needle is the first catcher's line in its gate.

| Guard | Gate |
|---|---|
| rotation keeps every byte; header and sidecar; launcher refuses below ROTATE_AT, floods and control messages; counter fails closed, is seeded, and each crash point; `reseed-gen`; cut marker; the real release (SEAMS=0) build with `KOZANE_TEST_ROTATE_AT` set small makes no generation below ROTATE_AT, paired with the seams build rotating, and a mutant that reads the variable outside the cfg is red (T117) | host |
| shipper: rename hook, same-gen shrink, offset kept on failed ack, retention after ack, free-space fallback, O_NOFOLLOW, owner and mode, logrotate refused | pins |
| receive: SSH_ORIGINAL_COMMAND ignored, key binds gateway, size and count caps, inbox entry hygiene | pins |
| tick: the time budget on rendered units (T86); one notification per row of the matrix, inbox file kept on failure, OnFailure alert, payload bound, tokens off argv and environ, real adapter against the stub, WSL checks | pins |
| spool: candidate streams and `conflict-flood`, cut, waiting and lagging boundaries and warm-up, alignment, quota, accounting first | transparency |
| custodian commands: drop-spool, reanchor with `--fresh-boot` (refusals, exclusivity, allow, `--anchor-pub` guard), clear, enrol --rotate, reprovision | transparency |
| floor in chain order; status from verified lines; BelowFloor finding; per-release match state (T83) | transparency |
| migrate required; each member preserved or seeded; `--release` refusals | transparency |
| rebuilder: six conditions (with CT pass); `unrebuilt` grace including migrated acks; `mismatch`; `ct-fail` | transparency |
| rebuild: per-field match; absent on both sides; unclassified field; dirty tree; Dockerfile; unreachable commit; descriptor-only equality; tool-equality set; container mounts | pins |
| rebuild domain and proof tools against the oracle; `--rebuild` signature check; distinct-domain law (sigsum-wire unit tests) (T64) | transparency, unit |
| D18's shell, extracted from deploy.md by test_deploy_doc and run in a throwaway repo: good tag allowed; another signer, a lightweight tag, a header different from the ref, another commit, a clone whose default branch differs from X (a build-HEAD mutant is red), a dirty checkout (a modified tracked file, and an untracked file) (T94), a pre-M11 list with one byte changed, a list signed under another namespace, an existing oid volume — all refused by failure text (T55, T67, T80, S49, S65); a hostile caller environment (exported `GIT_DIR` to another repo, `GIT_CONFIG_GLOBAL` with a marker-writing hook and `url.insteadOf`) still checks out the verified commit, with no marker, and a mutant without `env -i` is red (T106) | pins |
| keyhost-docker and docker/Makefile D18 path: unset `KOZANE_IMAGE` refused, `:latest` refused, volume name equal to the oid-derived one, the image built on a new builder of the run's own from the pinned BuildKit image, found empty (a record, or a builder of that name left, refused), its start and the build each tried again up to ten tries, every step through buildx on it, the image loaded, under `DOCKER_BUILDKIT=0` too, the builder removed at the end, a failed build tried again up to ten tries and no volume after the tenth, an existing oid volume refused; each paired with the image-ID run (T78, T92) | pins |
| the frozen files: `git diff --quiet 6d2deba HEAD` over measure.py, crates/limits, the Dockerfile, `.cargo/config.toml`, `rust-toolchain.toml` (F73) | pins |
| upgrade: tree and seq refusals; counter seeding; retire-package's signed status | pins |
| write-slot: other slot, version + 1, prev, policy verify, export verification | pins |
| SEAMS gate for upgrade, write-slot, retire-package, and install-release refusing any prefix; the SEAMS=0 side runs the real release build's report, not a stub; path ownership cases; path checked before exec (marker); gate before any write; upgrade's prefix install checks; build/host-seams checks (T93, T98, F87, T116, T118, T119) | pins |
| forbidden patterns: a new check-pins rule, one hit and one near-miss fixture per pattern (T49) | pins |
| the signed tag list verifies under the YubiKey key (regression) | pins |

- Kani and Verus are untouched except sigsum-wire's new domain law. Never
  run Kani concurrently.

## Forbidden patterns

- pattern: `StrictHostKeyChecking=no|UserKnownHostsFile=/dev/null` in tools/ — reason: both hops pin their host keys.
- pattern: `M10_RELEASE_SEQ` outside `migrate`'s seed — reason: D8.
- pattern: `--force|--allow-downgrade|--skip-pin|--slot` in tools/host-setup — reason: fix-forward only; write-slot derives the slot.
- pattern: `result=match` written outside the all-fields-equal path in tools/rebuild — reason: C6.
- pattern: `|| true|2>/dev/null` after a sigsum-monitor or notifier call in tools/monitorhost — reason: R4.
- pattern: `copytruncate` in docs/operations or tools/ — reason: D3.
- pattern: `setdefault` in sigsum-monitor's `load_state` — reason: D9.
- pattern: a notifier token in an argv list or an `env=` mapping in tools/monitorhost — reason: R1.
- pattern: `id_ed25519\b` in tools/ or docs/operations — reason: O2.
- pattern: `kozane-dev:latest` in tools/keyhost-docker or docker/Makefile — reason: D18 runs images by ID (T78).

## Scope contract

- **SC50:** DMA isolation. Unchanged.
- **SC53:** an independent witness on seasalp. The owner's request.
- **SC54:** split-view prevention at the gateway. After M11.
- **SC61, SC62:** a router and second client; an HSM. Unchanged.
- **SC64:** the gateway requires rebuild attestations.
- **SC65:** an outside rebuilder enrolled.
- **SC66:** image A/B on the gateway host.
- **SC67:** a gateway-signed end-of-boot checkpoint (closes RM11-1).

## Residuals

- **RM11-1:** gx10 root can withhold the latest boot's tail, or a whole
  boot combined with a swtpm swap (D2).
- **RM11-2:** the rebuilder is the owner on another host (D19).
- **RM11-3:** while the notifier is down, alerts are lost until the
  missed-heartbeat alarm fires (D7).
- **RM11-4 (owner, 2026-11-18):** the session can push to GitHub; gx10's
  GitHub key and gh token stay. No owner host runs or trusts branch
  contents before D18's signed-tag check. The gh token's scopes are
  recorded in C9 step 1, and a fine-grained token limited to this
  repository's contents is preferred (S39).
- **RM11-5:** these are trusted on a procedural control, not under D18:
  - keys and state made from M5 to M10, while the session could reach
    z1mn and ul9c;
  - the tree up to v0.3.0, which is D18's first review base;
  - release 2's code, which is rebuilt contained.

  C9 step 1 compares the monitor's trust-bearing fields. Fleet keys are
  not rotated in M11.
- **RM11-6 (O1):** Healthchecks.io notifies on a change of state alone
  (audit-map).
- **RM11-7 (the D18 split):** the owner's D18 review at a tag covers the
  code that runs with a key reachable and what builds it (tools/keyhost-
  docker, docker/Makefile and the image, tools/keyhost, tools/release.py
  and what they import or run, the policy and release tools), not the
  launcher. `kozane-vm` and its crates are built from the tag in a
  container with no key, no network and no capability, and `release`
  signs the bytes that build made without the owner having reviewed
  their diff. The launcher's record is written by that same build: it
  checks consistency, not origin. A launcher build that escapes its
  container reaches the key host as the dev user, who can read the keys.
  Mitigated: the release is logged and rebuilt (D15, RM11-2). Accepted
  by the owner before the tag, or the tag is not signed: accepted by the
  owner, 2026-12-13.
- **RM11-8 (owner, 2026-12-08): keyhost-docker's checkout guard is an
  accident guard.** It refuses a checkout D18 did not leave as it is: not
  at the tag's commit, edited, ignored or untracked files, a `.git` or
  `.git/config` a D18 clone does not write. It is not a defence against
  someone who writes the key host's `.git` on purpose: that person
  already reaches the key host. Findings of that kind after review round
  18 are out of scope.
- **RM11-9 (Codex review at 1894980; widened at the owner's review of
  4f93c93): the image, the cargo registry volume and the tools' build
  volume are bound to the tag by its oid, not by how they were made.**
  keyhost-docker runs the image whose ID is `kozane-dev:<oid>`'s, mounts
  `kozane-cargo-<oid>` in the containers that fetch and build the policy
  and release tools, and runs the tools built into `kozane-tools-<oid>`
  beside the keys. It checks the image's ID and the volumes' names;
  nothing proves the image or what either volume holds came from the D18
  clone of that tag. (The launcher is fetched and built into volumes
  made for each run, `kozane-launcher-cargo-<oid>-<run>` among them, and
  removed after it; its build is RM11-7's.) `make verified` run from
  another checkout, or volumes made and filled beforehand, would pass.
  The first is an operator's mistake the D18 steps do not make (they run
  `make` in the clone); the second needs docker on the key host, which
  is root there (RM11-8's class). Accepted by the owner before the tag,
  or the tag is not signed: accepted by the owner, 2026-12-13, for the
  dev image, the policy and release tools' cargo registry volume and the
  tools' build volume used beside the keys, each bound by a name or ID
  that carries the oid without its making being checked.
- **RM11-10 (the owner's review of 2f5443d): `make verified` reuses no
  cache from before it only while nothing else builds on its builder.**
  It builds on a builder of its own, `kozane-d18-<oid>`, made from the
  pinned BuildKit image, refused if one of that name exists or its cache
  holds a record, and removed at the end, so nothing from before the
  run is reused; a failed try is run again on the layers the earlier
  tries made. A build another client sends to that builder by name can
  add layers a later try would take,
  and nothing in `make verified` sees it. D18 is run with no other build
  on that docker (deploy.md). Accepted by the owner, 2026-12-15, at
  64422b88321b3dbaa13f0af29590c94f8684e885: the risk that, during D18,
  another client names the predictable `kozane-d18-<oid>` in a build and
  a later try takes its layers; met by running no other build and no
  second D18 on that docker meanwhile.
- **D18's external TCB: the pinned BuildKit image (the owner's review of
  64422b88321b3dbaa13f0af29590c94f8684e885).** The docker-container
  driver runs BuildKit in a container of its own, which buildx makes
  privileged, so the image is trusted as a whole, not only as a cache.
  Accepted by the owner, 2026-12-15:
  `moby/buildkit:v0.27.1@sha256:1e110c71d389d6d24f67b9438e2f7b8da749a6ff407b22a1631e025c95599368`
  itself is trusted as D18's external TCB. The digest fixes the bytes
  run; it proves neither where they came from nor that they are
  harmless. Another digest is not covered and needs its own acceptance.

## User operation scenarios

1. **Quiet day.** Each hour a segment ships, the tick verifies up to the
   last checkpoint, exits 0 and sends a heartbeat.
2. **The signer is misused.** A bundle is logged without being acked or
   ledgered. The next tick alerts with `unaccounted`.
3. **gx10 goes down.** No checkpoint verifies, and after 4.3 h there is a
   `waiting` alert. If ul9c dies, the heartbeat stops and the external
   service alarms.
4. **A fix ships.** The owner and the session follow D18 and D11, then
   D13 fences N.
5. **Someone boots the old image.** The pin refuses it. Booted past the
   launcher, it stays closed (BelowFloor). The monitor sees a gap, and
   BelowFloor too when that boot's console reaches the spool.
6. **A modified build is published.** Its rebuild attests `mismatch`, or
   no counted `match` arrives within 7 days.
7. **The session pushes a malicious commit.** No owner host runs it:
   D18's review and signature come first.

## Carried-Forward Plan Findings

The review reached its 10-round cap on 2026-11-18. Security had been
saturated since round 7. Every round-10 finding was then fixed in the
text above; none was skipped. Those edits were made after the cap, so
no expert has reviewed them. Phase 2 Step 2-1 reads this section and
checks each edit against the code before implementing it. Phase 3
reviews them with the rest of the diff.

| ID | Severity | Where it was fixed | What settles it |
|---|---|---|---|
| F99 | Major | D10; D11 "N's verification" | Leg 1 installs N, with v0.3.0's verify accepting N and X's verify refusing it |
| T116 | Major | C4 "`upgrade` under the prefix" | Each listed case red on its mutant |
| T117 | Major | guard table, host row | The release build ignores the variable; the cfg mutant is red |
| F100 | Minor | D11 client phases | Leg 1 reaches `finish` with REHEARSAL-OK |
| F101 | Minor | D11 N's install | The worktree builds in the container and teardown leaves nothing |
| F102 | Minor | D11 upgrade; F97 | The rehearsal unit restarts cleanly, recorded in the manifest |
| F103 | Minor | D11 gate | One `also=` set, in hostspec, for every caller |
| F104 | Minor | D11 client phases | VE43 names both REHEARSAL-OK and P8 |
| S80 | Minor | not adopted as text (build-reachable) | Trust files under the prefix are read as `hostspec.read_manifest` reads them, and the launcher is run from the checked fd |
| S81 | Minor | not adopted as text | See the entry below |
| T118 | Minor | C4 | A stale artifact is refused |
| T119 | Minor | C4 | Marker absent; overlap refused |
| T120 | Minor | C1 first-start cases | The F75-path mutant is red |
| T121 | Minor | C3 | A zero-item result sends a heartbeat |
| T122 | Minor | D11 N's verification | An artifact with one byte changed is refused before install |

### S81 Minor Absent console.log at the first start creates gen 0 with no witness — Accepted
- **Anti-Deferral check:** acceptable risk.
- **Justification:**
  - Worst case: root on gx10 deletes the pre-M11 headerless console.log
    between `upgrade` and the restart. Lines from before M11 that were
    never shipped are lost without an alert.
  - Likelihood: low. It needs root, during the minutes of C9 step 5. The
    session is already root-equivalent there (RM10-P6), and no shipper
    runs until C9 step 2. That log holds release-2 lines the monitor has
    already received through M10's manual capture.
  - Cost to fix: about 30 minutes plus a test. The seed record would note
    whether console.log was present, and the start would refuse when the
    record says present but the file is absent.
  - **Taken instead:** that fix will be made in Phase 2. It is under 30
    minutes, so the 30-minute rule applies. `TODO(kozane-m11-operate):
    S81 seed-witness`.
- **Orchestrator sign-off:** the cost is under the 30-minute threshold,
  so the finding will be fixed in Phase 2, not accepted. The TODO marker
  tracks it.

## Implementation Checklist

Written at Phase 2 Step 2-1 (2026-11-18), from the code at 1244ae0. The
carried-forward findings are dispositioned in
[kozane-m11-operate-deviation.md](kozane-m11-operate-deviation.md), one
entry per ID.

### Code check of the carried-forward findings

- **F99:** confirmed against the code. `release.py verify` compares the
  manifest's `release_seq` with `crates/release-seq` of the tree that holds
  that release.py (its `ROOT` is its own file's parent), so X's verify
  refuses N, and a v0.3.0 worktree's release.py accepts it. The plan text
  omits one need: that verify also runs the worktree's `mksecrets`
  (`--envelope`) and `measure`, and N's release is made by the worktree's
  nodehost, `release.py make` and keyhost. So the worktree runs the whole
  M10 `prepare`/`package` dev steps (`policy-tool`, `release-seams`,
  `mksecrets-tool`, `vm-seams`, `host-launcher`), not only the three named
  artifacts. Implemented that way; recorded as a deviation.
- **F103:** confirmed as a live R3 gap: `tools/host-setup` teardown-rehearsal
  (`rehearsal_prefix_problem(m["prefix"])`, no `also=`) and
  `tools/rehearse-deploy` `check_prefix` (`also=CLIENT_STATE`) disagree
  today. `CLIENT_STATE` is defined in `tools/client-setup`.
- **F102:** `boot()` already records `VM_UNIT` in the manifest before the
  unit starts; `upgrade` reuses that name.
- **T117:** `host/crates/kozane-vm/src/resolve.rs` already gates every seam
  on `cfg(feature = "test-seams")`; the rotate override follows it.
- **T118:** today the seams launcher is `build/host/target/debug/kozane-vm`
  (`make vm-seams`), not under `host-setup build`. F97 moves it.
- The rest (T116, T119-T122, F100, F101, F104, S80, S81) describe code that
  does not exist yet; each is checked as its slice lands.

### Files and locations

| Slice | Files |
|---|---|
| 0 probes | P4 on gx10's NODEDIR (no repo change); P6 `docker/Dockerfile.monitor` (new). `docker/Dockerfile` frozen (F73) |
| 1 layout + rotation | `crates/layout/src/lib.rs` (ROTATE_AT, CAPTURE_MAX, MAX_LINE, READ_BUF, SEGMENT_HEADER_MAX, const assert), `host/crates/kozane-vm/{Cargo.toml,src/serial.rs,src/main.rs,src/files.rs,src/resolve.rs}`, new `src/rotate.rs`; `tools/host-setup` (`reseed-gen`, counter seed in install-release); `host/crates/kozane-vm/tests/`; `tools/audit-verify` (cut marker) |
| 2 shipper | new `tools/capture-ship`; `tools/host-setup install-ship`; `tests/tools/test_capture_ship.py` |
| 3 monitor | `tools/sigsum-monitor` (spool, candidates, causes, clock, floor, status, migrate, custodian commands, child deadline); `tools/audit-verify --fresh-boot`; `tests/tools/test_sigsum_monitor.py`, `test_audit_verify.py` |
| 4 monitor host | new `tools/monitorhost` (install, receive, tick, notify); `tests/tools/test_monitorhost.py` |
| 5 rebuild domain | `crates/sigsum-wire` (`kozane-rebuild-v1`, law), `tools/release` (`check-rebuild-proof`), `tools/sigsum-submit --rebuild`, sigsum-wire-check cross-check |
| 6 rebuild | new `tools/rebuild`, `tools/package --descriptor-only`, sigsum-monitor D17 |
| 7 upgrade + fence | `crates/release-seq` (3), `tools/host-setup` (`upgrade`, `write-slot`, `build` → `build/host-seams`, install-release prefix refusal), `tools/hostspec.py` (`parent_problems`, `CLIENT_STATE`, prefix gate), `tools/nodehost retire-package`, `tools/policy verify --slot` output |
| 8 rehearsal | `tools/rehearse-deploy` (v0.3.0 worktree, legs 1-7, verdict/finish without client), `tools/client-setup` (CLIENT_STATE import), `tests/tools/test_rehearse_deploy.py` |
| 9 D18 + gates | `docs/operations/deploy.md` (shell), `tools/keyhost-docker`, `docker/Makefile`, `tools/check-pins` (frozen files, forbidden patterns, tag list), `tests/tools/test_deploy_doc.py`, `tests/manifest.txt`, Makefile `transparency`/`pins` allowlists, `tools/check-selftest` cases |
| 10 docs | `docs/operations/{host,deploy,peer-policy-runbook,audit-map}.md`, README, PLAN.md |

### Shared code to reuse (not reimplement)

- `tools/hostspec.py`: `Seam`, `writable_by_others`, `check_tree`,
  `read_manifest`, `rehearsal_prefix_problem`, `parse_kv`/`render_kv`,
  `touches_production`, the path constants (`LOG_DIR`, `NODE`, `LAUNCHER`,
  `SLOTS`, `ENVELOPES`).
- `tools/safecopy.py` `copy_in` for anything read from a user-writable
  inbox.
- `tools/release.py` `release_seq`, `checked_release_bin`, `checked_launcher`;
  `tools/host-setup` `release_seq(text, what)`, `Host.write/mkdir/change`.
- `tools/sigsum-monitor` `verified`, `fetch`, `check_head`, `consistent`,
  `audit_verify`, `finding`, `save_state` (atomic).
- `host/crates/kozane-vm/src/resolve.rs` for every test seam; `files.rs`
  for root-owned opens.
- `crates/sigsum-wire` for every leaf message (no Python reimplementation
  beyond the checked twin).

### Patterns every site follows

- A seam is `cfg(feature = "test-seams")` in Rust and `--root/--trusted-uid`
  in Python; the release build compiles no seam read.
- Root never parses guest output.
- Every new suite prints a count key, listed in tests/manifest.txt and in
  its gate's allowlist; every guard gets a check-selftest case whose needle
  is the first catcher's failure line.

### Gates

- No CI (`.github` absent): the local gate set is `make check` plus the
  split self-test. Nothing to diff; no parity gap.

## Open items

- **O1:** the alert and heartbeat service. It must alarm on a missed
  heartbeat, and the owner chooses it. C2's real-adapter cases need it,
  or a stub with the same interface. Decided: Healthchecks.io (deviation
  log, O1; RM11-6).

## Go/No-Go Gate

| ID  | Subject | Status |
|-----|---------|--------|
| C1  | rotation and the shipper | pending |
| C2  | monitor host | pending |
| C3  | sigsum-monitor | pending |
| C4  | release N+1 and the upgrade | pending |
| C5  | fencing | pending |
| C6  | tools/rebuild | pending |
| C7  | the rebuild leaf domain and proof tools | pending |
| C8  | rehearsal | pending |
| C9  | production run | pending |
| C10 | OWN fixtures and gates | pending |
| C11 | documents | pending |
