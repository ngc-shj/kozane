# Peer-policy runbook

For the gateway fleet's operators and its two approvers. It covers who
holds which key, how a fleet and a node are set up, how a policy change or
a code patch reaches every node within 15 minutes, and how to recover from
each refusal the gateway prints. Contract IDs (C1–C13, D1–D11, RM8-n) are
those of [the M8 plan](../archive/review/kozane-m8-peer-policy-plan.md), as
amended by [its deviation log](../archive/review/kozane-m8-peer-policy-deviation.md).
Sigsum transparency (D1–D9, RM10-n, here C4–C6) is
[the M10 plan](../archive/review/kozane-m10-transparency-plan.md)'s, as amended by
[its deviation log](../archive/review/kozane-m10-transparency-deviation.md).
Auditors start from [the audit map](audit-map.md).

`policy` below is the binary `make policy-tool` builds
(`build/policy/target/release/policy`). Console lines are shown without the
` seq=<n>` trailer every `audit` line carries.

## Roles and keys

The gateway is the policy enforcement point (PEP): it verifies and enforces
a signed bundle and decides nothing itself. The decision point (PDP) is the
management service (not part of M8, SC44) and the two-person signer
`tools/policy`. The information points (PIP) are the IdP, the MDM and the
SIEM.

| Who | Holds | Where | Used for |
|---|---|---|---|
| Signing operator | the bundle signing key pair, Ed25519 and ML-DSA-65 (`policy keygen`) | target: an HSM with M-of-N custody. Today: dev key files outside the repository (RM8-1) | `policy sign`; its public halves are compiled into every node's image (`[policy]` in `gateway.toml`) |
| Approver 1, approver 2 (and any further roster members) | one Ed25519 approval key each (`policy approver-keygen`), a full ledger replica, and a head file | each on their own device; never on the signing host | `policy approve`, `policy ledger approve-restore` |
| Record operator 1, record operator 2 | one Ed25519 provisioning-record key each (PEM) | each on their own device; public halves pinned per fleet in a record-keys file passed with its sha256 (Genesis 8) | `tools/provision record-sign` |
| Delete operator 1, delete operator 2 | one ECC P-256 NV delete key each (PEM) | each on their own device; never a record key, never used for anything else | the indices' delete policy; `tools/provision nv --delete-keys` at re-provisioning |
| Release operator | the release signing keys (`make release-keys`), separate from the bundle keys (D1) | as today (RM5-1) | `make release` |
| Submitter custodian | the Sigsum submitter key (`sigsum-key`), and with it the DNS rate-limit token | its own host: never the signing or approval hosts, never the repository (M10 D4) | `tools/sigsum-submit`, for every bundle and every release |
| Owner | the release ack key (an OpenSSH Ed25519 key) | apart from the release signing and submitter keys | signing each built release's checksum for the monitor |
| Monitor custodian | the monitor's state: a ledger copy per fleet, the release keys, the ack allowed-signers file, the record keys | a host none of the signing, approval or submitter custodians can write (M10 D9) | `tools/sigsum-monitor` |
| SIEM | each node's `audit.pub` (from `make package`) and provisioning record | the SIEM | `tools/audit-verify`; ships every capture to the monitor |

No person holds two of these roles for the same fleet. The two approvers,
the two record operators and the two delete operators are distinct people
on distinct devices: every collusion of a pair is residual RM8-7.

## Genesis ceremony (once per fleet)

1. Each approver, on their own device:
   `policy approver-keygen --dir <new dir> --forbid <repository>`. They hand
   over `ed25519.pub` only.
2. The roster, `roster.toml`, one entry per approver (IDs and keys
   distinct):

   ```toml
   [[approver]]
   id = "alice"
   ed25519_pub = "<64 hex>"
   ```

3. `policy roster-digest roster.toml` prints the digest. Each approver
   recomputes it on their own copy and confirms it aloud. Write it, 64
   lowercase hex digits and a newline, to a file outside the checkout
   (`roster.sha256`), and build with `make policy-tool
   GENESIS_PIN_FILE=<roster.sha256>`. The pin is compiled in (D-4; M10
   deploy plan D5): a build without the file carries the tracked all-zero
   pin, which makes every command fail closed, and no runtime flag
   replaces it. `policy --genesis-pin` prints the compiled pin; every tool
   that uses the shipped build for a fleet compares it with the fleet's
   `roster.sha256` first (D6), and each operator compares the printed pin
   with the digest confirmed here. The tree is never edited, so the
   checkout stays clean for `make release`.
4. The signing operator: `policy keygen --dir <new dir> --forbid
   <repository>` (dev keys; on an HSM, the HSM's ceremony instead). Then
   make the public-key directory, outside the checkout: a new directory
   holding `ed25519.pub` and `ml-dsa-65.pub` from the key directory, and
   the submitter's public key as `sigsum-submitter.pub` (keygen never
   writes it; `keyhost init` writes the whole directory as
   `public/keys-pub/`). It is every
   `--keys-pub` below, and the copy handed to the approvers, the submitter
   custodian and the monitor. Every command that checks a proof refuses a
   directory without `sigsum-submitter.pub`, or with the all-zero
   placeholder.
5. The fleet file, from every node's `gateway.toml` (the file stem is the
   node's name):
   `policy fleet --out fleet.toml --fleet-id <32 hex> <node>.toml...`.
   Each node's file comes from `mksecrets --template
   config/gateway.toml --out <dir>`, which always writes
   `<dir>/gateway.toml`: copy it to `<dir>/<node>.toml`, in the same
   directory so its relative key paths hold.
6. `policy ledger init --dir <ledger> --genesis-roster roster.toml`.
7. Version 0 follows "Issuing a policy change" below: it is genesis
   (`prev_sha256` zero) and still needs two approvals.
8. Record keys: each record operator creates an Ed25519 key
   (`openssl genpkey -algorithm ed25519 -out record.pem`) and hands over
   its raw public key, the last 32 bytes of
   `openssl pkey -in record.pem -pubout -outform DER`, in hex. One line per
   key, `<fleet_id> <ed25519 public key>`, goes into a record-keys file
   outside the checkout (`keyhost record-keys` writes it, with the
   delete keys' public halves beside it, and prints its sha256).
   `tools/provision record` and `nv` take it as `--record-keys <file>
   --record-keys-sha256 <its sha256>`, refusing a file inside the node
   directory or the checkout, or one whose sha256 differs; the sha256 is
   the one the key host printed, carried across apart from the file. With
   no line for the fleet, `tools/provision` refuses every record. (Without
   `--record-keys` it reads the tracked `tools/provision-record-keys`,
   which names no fleet: do not edit it.)
9. Delete keys: each delete operator creates a P-256 key
   (`openssl ecparam -name prime256v1 -genkey -noout -out delete.pem`) and
   hands over `openssl ec -in delete.pem -pubout -out delete.pub.pem`.
10. Every approver takes a full replica of the ledger.

## Provisioning a node

Provisioning always starts with `TPM2_Clear`: the SRK changes, so no
envelope sealed before it unseals afterwards. That is what keeps every
pre-M8 release closed (SC33, D5), and it is not a step that can be
skipped: steps 2 and 4 refuse a TPM whose resetCount or restartCount is
not 0, which only that Clear leaves, so steps 1 to 4 run in one TPM
session with no reboot in between. It also means the node's package must
be re-made after every provisioning.

On a KVM host these steps are tool runs ([deploy.md](deploy.md) has the
sequence): `host-setup provision clear`, `record` and `nv` run steps 1, 2
and 4 as root on one swtpm, each input named by its own flag (`--bundle`,
`keyhost log-bundle`'s output; `--record-sigs`, `keyhost record-sign`'s;
`--record-keys` with `--record-keys-sha256`, `keyhost record-keys`'s, the
delete keys' public halves read beside it); `keyhost record-sign` is
step 3 and `nodehost package` step 5. `--expect-pin` names the fleet's
`roster.sha256`. A re-provisioning whose NV indices exist passes the two
delete keys to `provision nv --delete-keys-stdin` on stdin; they are kept
on a `noswap` tmpfs for that step only.

1. Clear, EK certificate check, SRK:
   `tools/provision --tcti TCTI --ek-root CERT --ek-intermediates CERTS --out srk.pub`.
2. The record, read from this TPM after the Clear:
   `tools/provision record --tcti TCTI --ledger <ledger> --keys-pub <keys> --node <name> --out <name>.record`.
   It holds `body_sha256`, `fleet_id`, `node`, `reset_at_provision`,
   `srk_name` and `v0`; `v0` and `body_sha256` are the head of a ledger
   `policy verify --ledger` accepts.
3. Each record operator checks the record (this fleet, this node, `v0` the
   ledger head) and signs it:
   `tools/provision record-sign --record <name>.record --key record.pem --out <name>.record.sig<N>`.
   Both signers trust the host's TPM read of `srk_name` (RM8-11).
4. The NV state and slot A:
   `tools/provision nv --tcti TCTI --ledger <ledger> --keys-pub <keys> --node <name> --record <name>.record --record-sigs SIG SIG --delete-pub delete1.pub.pem delete2.pub.pem --slot-a slot-a.bin`.
   It refuses unless both signatures are by two distinct pinned record keys
   and every field matches this TPM and the ledger head. It defines
   `NV_POLICY_CTR` and `NV_POLICY_BASE` under the platform hierarchy with
   the two-key delete policy, sets the logical version to `v0`, writes
   the head bundle into `slot-a.bin` (exactly `BUNDLE_MAX` bytes), and
   prints `nv_ctr_name`, `nv_base_name` and `reset_at_provision`. If the
   indices already exist it needs both delete operators' keys,
   `--delete-keys delete1.pem delete2.pem` (in `--delete-pub`'s order), and
   refuses without them.
5. `[policy]` and `[transparency]` in the node's `gateway.toml`
   (mksecrets writes neither). `[policy]`: `fleet_id`, `ed25519_pub`
   (the hex in `keys-pub/ed25519.pub`), `mldsa65_pub`, and the two Names it
   printed. `mldsa65_pub` names a file holding the raw 1952-byte key, not
   the hex in `keys-pub/ml-dsa-65.pub`; convert it with
   `xxd -r -p keys-pub/ml-dsa-65.pub > policy-mldsa65.pub`. `[transparency]`: as in
   `config/gateway.toml`, `policy` naming the vendored
   `crates/sigsum-wire/policy/sigsum-generic-2025-1.policy` (relative to
   the file, or absolute) and `submitter = "sigsum-submitter.pub"`, with a
   copy of the submitter's public key beside the file (`nodehost package`
   writes both by absolute path, from the fleet's `keys-pub/`). Without it the
   image carries no submitter key and `make release` refuses it
   (`release check-image`). Then `make image` with
   `KOZANE_CONFIG` naming that file and `MICROKIT_CONFIG=release`, and
   `make package` with the same two, `SRK_PUBLIC=srk.pub` and the node's
   four secrets blobs. Only a release kernel is packaged, and the package
   needs `make ct`'s pass record for this tree, so `make ct` must have
   passed first (once per tree; it is long). Zeroize the
   audit blob once the package has exported `audit.pub`. The package also
   holds `node.sha256`, the digest of the node's `NodeConfig` as the image
   compiles it (C2). Check it against the fleet file:
   `policy verify --fleet fleet.toml --package-node <package>/node.sha256`
   names the node, or refuses when the fleet file does not describe this
   image (a stale fleet file, a `gateway.toml` edited after `policy fleet`,
   or another `fleet_id`). Regenerate the fleet file and re-render before
   signing anything for the node.
6. Slot B starts as `BUNDLE_MAX` zero bytes.
7. The SIEM gets `audit.pub` and `<name>.record`. Its first capture of the
   node is checked with `--from-provisioning` (below).

Under QEMU the node is booted with
`make run PKG=<package> TPM_STATE=<swtpm state> TPM_KEY=<its key file> SLOT_A=<slot A> SLOT_B=<slot B>`.

## Issuing a policy change

Every change, revocation included, goes through the same steps. There is
no bypass: `sign` refuses fewer than two approvals from distinct roster
entries, an approval bound to any other body, version, fleet, `prev`, diff
or roster, and a version other than the ledger head + 1 (C2). A revocation
is "a bundle without that peer", nothing faster.

1. Draft `peers.toml` (peers with `wg_pub`, `rp_pub_path`, `allowed_ips`,
   `groups`; groups with rules; `min_release`; `fleet_id`) and render it:
   `policy render --input peers.toml --fleet fleet.toml --ledger <ledger> --out draft.bin`.
   `render` checks the draft against every node of the fleet file as the
   device would.
2. Each approver, on their own device and their own replica:
   `policy verify --ledger <replica> --keys-pub <keys>`, then
   `policy diff --ledger <replica> --draft draft.bin`. (`approve` re-checks
   the chain, the roster and the approvals but not the bundle signatures,
   because an approver need not hold the public keys; `verify --ledger`
   does.)
3. Each approver checks, independently:
   - the diff line by line: every peer line (`peer <wg_pub> rp=<digest>
     groups=<indices> allowed=<prefixes>`) and rule line (`rule
     group=<index> <dst> <proto> <ports>`) marked `+` (added) or `-`
     (removed; a changed peer is its old line removed and its new one
     added), `min_release`, and `roster_sha256`. Group indices are the
     order of `[[groups]]` in `peers.toml`. Check each new `rp=` against
     the peer's own key file with `policy rp-digest <file>`;
   - when `roster_sha256` changes: get the new `roster.toml` from the
     drafter, check that `policy roster-digest <roster.toml>` prints the
     new `roster_sha256`, and check every entry (id and key) against the
     IdP. The diff shows only the digest;
   - that each change matches a request they can trace to the IdP and MDM
     (a peer's device and owner), not just to the person who drafted it;
   - that the version is the ledger head + 1.
4. Each approver approves:
   `policy approve --ledger <replica> --draft draft.bin --diff-sha256 <the diff_sha256 line they reviewed> --approver-key <key> --approver-id <id> --head <own head file> --out <id>.approval`.
   `approve` prints the diff again and refuses unless it is the one
   reviewed.
   The head file is the approver's own record of the newest ledger head
   they have verified and of the last version and body they approved.
   `approve` refuses a ledger that is behind that head or disagrees with
   it, and a ledger that does not hold the version they last approved, or
   holds another body at it: that version was either signed and cut off
   this ledger (truncation), signed in a fork, or abandoned (another draft
   was signed instead). Only the approver can say it was abandoned, by
   passing that approval back with `--supersede <file>`, so each approver
   keeps every approval file they make. Approving the same draft again
   (a lost approval file) needs nothing. `--supersede` verifies under the
   ledger's current roster: an approver whose key was rotated since
   cannot hand back an older approval (D-24).
5. The signing operator:
   `policy sign --ledger <ledger> --draft draft.bin --approvals A B --keys <keys> --out v<n>.bin`.
   `v<n>.bin` has no proof yet, and no gateway accepts it.
6. The new ledger is replicated to every approver and to the monitor's
   copy, then logged ("Logging a bundle" below).
7. The slot media, after the proof is attached:
   `policy slot --ledger <ledger> --keys-pub <keys> --version <n> --out v<n>.slot`,
   then `policy verify --keys-pub <keys> --slot v<n>.slot --fleet fleet.toml`,
   with `--package-node <package>/node.sha256` for each node's package.
   Every slot written to a node comes from `policy slot`; a ledger entry
   (`entries/`) alone is refused as `Unlogged`.

## Transparency (Sigsum)

A node accepts a bundle only with a Sigsum proof that the entry is in a
public log, cosigned by a witness quorum, under the trust policy and
submitter key compiled into its image (M10 C3). A release verifies only
with one too (C5). The logs, the witnesses and the monitor make a signed
bundle or release visible; they do not stop the signers. What stops an
entry nobody approved is the monitor reporting it (C6).

The tools run from the repository at the release's tag:
`tools/sigsum-submit` on the submitter's host, `tools/sigsum-monitor` on
the monitor's, each with sigsum-go v1.0.0 in `/opt/sigsum/bin` (the dev
image builds it).

### The key host

`tools/keyhost` runs the custodian's side of the steps below on one key
host, for an operator who holds the keys alone (a trial fleet, or a single
owner). `tools/keyhost-docker` runs it in the dev image, so the host needs
only Docker and a checkout; run it from a directory outside the checkout
that holds the ledger or the release and receives `--out`:

```
tools/keyhost-docker init <keys> --domain <domain> [--approver <id>]... [--submitter-key <file>]
tools/keyhost-docker add-operators <keys>
tools/keyhost-docker record-keys <keys> --out <dir>
tools/keyhost-docker log-bundle <keys> --ledger <ledger> --version <n> --out <dir>
tools/keyhost-docker log-release <keys> --release <release dir> --out <dir>
```

The full first deployment, `peers`, `genesis`, `record-sign` and
`release` included, is [deploy.md](deploy.md).

- `init` makes the key directory once (new or empty, outside the
  checkout, 0700): the submitter key (or `--submitter-key`, an existing
  one), the approver keys `--approver` names, the policy and release
  signing keys, the ack key, `sigsum-submit.toml`, and `public/` with
  every public half under the names the steps below use (`keys-pub/`,
  `release-pub/`, `ack.allowed-signers`, `roster.toml`,
  `roster.sha256`). It prints the TXT value for "The submitter key and the
  DNS token" and the roster digest for Genesis 3. Approvers generated here
  are one person's; a fleet with real approvers has them run
  `approver-keygen` on their own devices.
- A `--submitter-key` kept outside the key directory stays where it is:
  `sigsum-submit.toml` names it, and `keyhost-docker` mounts its directory
  read-only into the container. It must not lie inside a checkout.
- `add-operators` adds the two record and two delete keys, the fleet ID
  (`public/fleet-id`) and `genesis_pin` in `sigsum-submit.toml`, writing
  no file the key directory already holds. `record-keys` writes the
  record-keys file, `delete-1.pub.pem` and `delete-2.pub.pem`, and prints
  the record-keys file's sha256 (Genesis 8, 9). `release-pub-sums` prints
  the release public keys' `sha256sum` lines, `host-setup install-release
  --expect-release-pub-sha256`'s anchor.
- Every subcommand but `init` builds the shipped policy tool pinned to
  `public/roster.sha256` and refuses unless its `--genesis-pin` prints
  that digest.
- `log-bundle` is "Logging a bundle" 2–4 after `policy sign`;
  `log-release` is "Logging a release" 1–3 after `make release`.
- Only `--out` is handed on. Each run refuses an `--out` inside the key
  directory, and refuses one that ends up holding a link or the bytes of
  any private key. The key directory itself is never copied anywhere.

### The submitter key and the DNS token

- The submitter custodian generates the key once, with `sigsum-key
  generate -o <file>` on the submitter host, outside any checkout of the
  repository (`tools/sigsum-submit` refuses a key inside it). The host
  holds no signing or approval key.
- The rate-limit token: the TXT record `_sigsum_v1.<domain>` holds the
  submitter's public key in hex (`sigsum-key to-hex -k <file>.pub`), and
  `sigsum-submit` signs a token with the same key. seasalp accepts 288
  entries per 24 h per domain (RM10-5).
- `/etc/kozane/sigsum-submit.toml` on the submitter host (or the file
  `--config` names; `keyhost` passes `<keys>/sigsum-submit.toml`):
  `key = "<file>"`, `domain = "<domain>"` (default `jpng.jp`) and
  `genesis_pin = "<the fleet's roster.sha256>"`. Logging a bundle with
  the shipped `tools/policy` refuses without `genesis_pin`, and refuses a
  build whose `--genesis-pin` prints another digest.
- The public half, `<file>.pub`, goes to four places, each named
  `sigsum-submitter.pub`, none of them in the checkout:
  - beside the `gateway.toml` each node's image is built from, named by
    its `[transparency]`, so the image carries it (`nodehost package`
    names the fleet's `keys-pub/` copy);
  - each fleet's `policy` public-key directory (`--keys-pub`);
  - the release keys' directory (`KEYS`; `make release-keys` writes only
    the release keys), and every copy of its public halves used as `PUB`;
  - `/etc/kozane/release-keys/` on every KVM host ([host.md](host.md)).

### Logging a bundle

After `policy sign` (step 5 of "Issuing a policy change"):

1. Replicate the ledger to the monitor's copy of it first. An entry the
   monitor's ledger copy does not hold when the log does is an
   unaccounted finding.
2. The submitter custodian, with a ledger replica and the fleet's public
   keys:
   `tools/sigsum-submit --bundle <ledger> <n> --keys-pub <keys> --out v<n>.proof`.
   It verifies the ledger, computes D2's message for version `n` and waits
   for a proof the trust policy accepts. A non-zero exit means nothing is
   assumed logged; run it again. Keep the message beside the proof:
   `policy log-message --ledger <ledger> --keys-pub <keys> --version <n> > v<n>.message`.
3. The signing operator attaches it:
   `policy log-attach --ledger <ledger> --keys-pub <keys> --version <n> --proof v<n>.proof`.
   It refuses a proof that sigsum-go's `sigsum-verify` and the gateway's
   own verifier do not both accept, and never replaces an attached proof.
4. Replicate the ledger again, then make the slot (step 7).

The same steps log an existing version that has no proof yet. A node
uses `n + 1` only with version `n` in its other slot, and on an M10 node
that slot needs its proof too: an unlogged `n` leaves `n + 1` without its
anchor (PrevMismatch).

### Logging a release

After `make release` (Code patches, step 1):

1. `tools/sigsum-submit --release <release dir> --keys-pub <release public keys> --out release.proof`:
   the manifest and both signatures are checked (`release check-sig`)
   before anything is logged.
2. `make release-attach PUB=<release keys> REL=<release dir> PROOF=release.proof`,
   which writes `manifest.sigsum-proof` once both verifiers accept it.
3. The owner signs the release's checksum with the ack key and sends
   `ack.sig` to the monitor custodian. In the release directory:

   ```
   { printf 'kozane-release-v1\0'; cat manifest manifest.sig; } \
     | openssl dgst -sha256 -binary | openssl dgst -sha256 -binary \
     | ssh-keygen -Y sign -f <ack key> -n kozane-release-ack > ack.sig
   ```

4. The monitor custodian:
   `tools/sigsum-monitor ack --state <dir> <release dir> ack.sig`. Until then
   the release's log entry is an unaccounted finding.

### The monitor

One monitor per deployment, on a host none of the signing, approval or
submitter custodians can write, run on demand or from cron, at least
daily. It is a report, not a gate: nothing waits for it.

- **Set up, once:**
  `tools/sigsum-monitor init --state <dir> --release-keys <release keys> --ack-signers <allowed signers> --record-keys <record-keys> --roster-sha256 <roster.sha256> --fleet <name> <keys> <ledger copy> [--fleet ...]`.
  Every input is a copy from the key host's `public/` (and `keyhost
  record-keys`' output), carried to the monitor's host by its custodian.
  `--roster-sha256` is kept in the monitor's state; the shipped policy
  build must print it as its `--genesis-pin`.
  `--release-keys` and each fleet's `<keys>` hold `sigsum-submitter.pub`
  (and `sigsum-submitter.retired-<n>.pub` while one is watched);
  the allowed-signers file is one line naming the owner's ack key. Each
  log's first run fetches every leaf from 0 to recompute its root, which
  takes long on a public log; a tree head recorded earlier
  (`--checkpoint <log>=<size>:<root>`) must then be reached exactly.
- **Where it runs:** from a checkout at the deployed commit, with
  `tools/policy` built pinned to the roster (`make policy-tool
  GENESIS_PIN_FILE=<roster.sha256>`) and `tools/release` built (`make
  release-tool`), both in the dev image. A host whose glibc is older than
  the image's runs the monitor inside the image as well, mounting the
  checkout, the inputs and the state's parent directory.
- **Each node, once:** `tools/sigsum-monitor enrol --state <dir> <node> --pub audit.pub --from-provisioning <node>.record --record-sigs <sig1> <sig2>`,
  before its first boot after provisioning. The record must carry the
  two record operators' signatures by its own fleet's record keys, as
  for `--reprovision`, so its `fleet_id` and node cannot be forged. A
  node already running (the M10 move) adds
  `--from-anchor '<anchor line>'` ("Moving a fleet to M10").
- **Captures:** `tools/sigsum-monitor receive --state <dir> <node> <capture>`,
  for every capture the SIEM takes, in the order taken ("SIEM
  operations").
- **Each run:** `tools/sigsum-monitor run --state <dir>`. For every log it
  requires a tree head cosigned by a quorum within the last 24 h, checks
  consistency with its stored checkpoint and accounts for every leaf
  under a watched submitter key. For every node it verifies each capture
  on its own, in the order received, from the node's chain anchor: a
  capture that passes `audit-verify` moves the anchor to its `anchor:`
  line and is deleted, so the SIEM's next capture, which repeats the
  unsigned tail, resumes from it. Each acceptance's `policy logged` root
  is checked against the monitor's own view of the log; one it cannot
  decide yet stays pending, with an id, and is judged again every run.

Exit codes and what to do:

- **0:** everything is accounted for.
- **1, a finding:** each is printed on every run until accounted for.
  - An unaccounted log entry: a bundle or release was signed and logged
    that the ledger copy or the ack list does not hold. Check the ledger
    replication and pending acks first. Otherwise a signing key and the
    submitter key are compromised: incident response, as for
    Equivocation.
  - A split view: a node accepted a root the monitor's log view does not
    contain. Incident response, and keep the node's captures (RM10-1).
  - A downgrade: a node accepted a bundle while running a release below
    `RELEASE_SEQ` 2 (RM10-7). Take it out of service and check its host.
  - A finding that turns out to be explained is cleared, with the reason
    kept in the cleared log every run prints:
    `tools/sigsum-monitor clear --state <dir> <finding> --reason "<text>"`.
- **2, not examinable:** a log head without a fresh quorum, a failed or
  missing consistency proof, a missing capture (more than 24 h), or a
  pending acceptance. Fix the input (fetch, ship the capture) and run
  again. Every refused command and any internal error of the monitor is
  exit 2 too; exit 1 is only ever a finding.
  - A root above the log's head not yet cosigned (the node saw a newer
    head than the monitor): it is decided on a later run once the log's
    view reaches it, with or without another capture.
  - An acceptance after its boot's last signed checkpoint waits silently
    for the next capture, which repeats it. If that capture starts a new
    boot instead, the old boot's tail can never be signed (`audit-verify`
    notes it as unverifiable; the SIEM keeps it). That, an incomplete
    group, a missing `release_seq` line, or a log not examined this run
    is printed with `(pending <id>)` on every run until it is decided or
    cleared: check the SIEM's copy of the lines, then
    `tools/sigsum-monitor clear --state <dir> <id> --reason "<text>"`.
  - A FAILED capture (an edited, deleted or forged line) stays, and the
    captures received after it wait behind it. It is an incident, as in
    "SIEM operations". Either obtain an unaltered copy, drop the bad one
    (below) and receive the copy, or re-provision the node.
  - A capture that does not resume at the chain anchor (a gap, a capture
    that skips or repeats lines, one from another boot or TPM, one
    received out of order) changes nothing and stays. Find the missing
    capture or the cause, then remove it with
    `tools/sigsum-monitor drop-capture --state <dir> <node> <capture file> --reason "<text>"`
    (the file name the run prints; the reason is kept in the cleared
    log) and receive the captures again in order.

A node re-keyed or re-provisioned is enrolled again ("Moving a fleet to
M10" and "Provisioning a node"):

- a new `audit.pub` on the same TPM, after the old key's last capture
  passed and no capture is waiting, and before the first capture under
  the new key: `tools/sigsum-monitor enrol --state <dir> <node> --pub <new audit.pub> --rotate`.
  Pending acceptances do not block it: they keep being judged. The first
  boot under the new key must be a successor of the anchor (the next TPM
  Reset with Restart 0, or the same Reset with the next Restart), so the
  first capture under the new key starts at that boot's seq 0, not after
  the anchor; the old boot's lines after the anchor stay with the SIEM;
- after a re-provisioning (`TPM2_Clear`), every capture before it
  examined (a capture that does not resume is dropped first; captures
  waiting behind a FAILED one are recorded as findings):
  `tools/sigsum-monitor enrol --state <dir> <node> --pub <audit.pub> --reprovision <node>.record --record-sigs <sig1> <sig2>`.
  It records a discontinuity finding to review and clear. Receive the
  first capture under the new record only after this.

### Moving a fleet to M10

An M8 or M9 node reads a slot with a proof as Malformed and keeps serving
its other slot. An M10 node refuses every slot without one. Per fleet, in
this order:

1. Set up the monitor and enrol every node under its current
   `audit.pub`, from the SIEM's current anchor:
   `tools/sigsum-monitor enrol --state <dir> <node> --pub audit.pub --from-provisioning <node>.record --record-sigs <sig1> <sig2> --from-anchor '<anchor line>'`,
   the record being the node's latest (signed, as in "Provisioning a
   node") and the anchor line the `anchor:` line of the last capture the
   SIEM verified. The monitor checks the line's signature under
   `audit.pub` with `audit-verify`'s own check and that it names the
   record's TPM; that it is this node's latest is the custodian's word
   (custodian-attested, as the first capture after provisioning is,
   RM8-12). Then receive each later capture until the node's anchor is
   current.
2. Log the current head version `n` and attach its proof ("Logging a
   bundle"). Do not issue `n + 1` before the move: a node that cannot
   use `n` refuses `n + 1` as PrevMismatch.
3. Write `policy slot --version <n>` into each node's inactive slot (the
   one not last accepted). The node keeps serving the active slot.
4. Build the M10 release with fresh secrets for every node: a new audit
   key above all, and new WireGuard, Rosenpass and TLS keys. Log it and
   have it acked ("Logging a release").
5. Node by node, as in "Rolling out", each step for one node before the
   next node starts:
   1. once the old image's last capture passed and the node's anchor is
      current, run `enrol --rotate` with the new `audit.pub`;
   2. on its KVM host, re-pin to the M10 release (`kozane-vm
      pin-firmware`, [host.md](host.md)) and copy the release's media
      and the node's package. Not before: an M10 pin binds the boot
      media, so the M10 launcher refuses the M9 media beside it, and the
      M9 launcher cannot read it; a node restarted between the re-pin
      and its upgrade would not start;
   3. reboot it on the M10 image. Check `policy: accepted version=<n>
      slot=<the slot written>`, `policy: release_seq=2` and the `policy
      logged` lines after it. Its first capture under the new key starts
      at that boot's seq 0.
6. Clients: install the gateway's new WireGuard and Rosenpass public keys
   on each client (`kzc`'s configuration) before the node returns to
   service; the old keys stop working at the reboot.

A host administrator can still boot the old image outside the launcher
(RM10-7): fresh secrets make its captures fail under the new `audit.pub`
and its keys untrusted by clients, as long as the host neither edits the
captures nor rolls back its swtpm state.

### When no proof can be obtained

A log or witness outage, or a burned quota, stops every new bundle,
revocations included: nodes keep enforcing the bundle they last accepted
(RM10-6). There is no unlogged bypass. Meanwhile, revoke operationally as
M8 D6 allows:

- drain the node from the load balancer, or cut the revoked peer's
  traffic there, until the revocation is logged and rolled out;
- a burned quota (288 entries per 24 h, RM10-5) means the token was
  replayed or the submitter loops: rotate the submitter key, which also
  rotates the token (below).

### Rotating the submitter key

A node trusts one submitter key, the one its image carries, and a ledger
version holds one proof. So the current head is logged again under the
new key before any node boots an image that carries it. In this order,
each step complete before the next:

1. A new key, as above; its hex replaces the old in the TXT record (the
   old token stops working).
2. The public keys:
   - every policy `--keys-pub` directory (the operators', the approvers'
     and each fleet's copy in the monitor's state,
     `<state>/fleets/<name>/keys-pub/`) and the monitor's
     `<state>/release-keys/`: the new key as `sigsum-submitter.pub`, the
     old one as `sigsum-submitter.retired-<n>.pub`. Stored proofs under a
     retired key still verify in `verify --ledger` and a restore; `slot`
     and `log-attach` take the current key only. The monitor watches both
     keys while the retired file stays;
   - every KVM host's `/etc/kozane/release-keys/sigsum-submitter.pub`:
     the new key. Only a release logged under it pins from now on.
3. Each fleet's head version `n`: move the ledger's
   `proofs/<n, ten digits>.proof` aside (`log-attach` never replaces a
   proof), log `n` under the new key ("Logging a bundle") and replicate
   the ledger. Write `policy slot --version <n>` into each node's inactive
   slot. The running image refuses that slot as `Unlogged` and keeps
   serving its active one.
4. A release whose image's `[transparency]` names the new key, logged
   under the new key and acked; re-pin each host and roll it out. Each
   node then accepts `n` from the slot written in step 3.
5. Once no node runs an image with the old key, remove
   `sigsum-submitter.retired-<n>.pub` from the monitor's state only after
   every entry under it is accounted for.

## Rolling out under the 15-minute SLA

The SLA is a hard operational control (D6, RM8-3): the gateway reports what
it runs, and the operators remove what is not compliant. HA is a
prerequisite: the fleet must carry its load with any node drained or
evicted, or the SLA cannot be kept without an outage.

For each node, from its last verified `policy:` line in the SIEM:

| Last line | Write |
|---|---|
| `policy: accepted version=<v> slot=A` | the new bundle into slot B |
| `policy: accepted version=<v> slot=B` | the new bundle into slot A |
| `policy: unavailable reason=<r> current=<n>` | slot A: version `n` (`policy slot --version <n>`); slot B: the new bundle, if it is version `n + 1` (otherwise see Skipped) |
| `policy: unavailable reason=StateRefused current=unknown` | nothing; see StateRefused |

Never overwrite the slot the node last accepted: the newer bundle is used
only if the other slot holds the version it chains from (`prev_sha256`),
and without it the node refuses as `PrevMismatch`. Slot media is always
exactly `BUNDLE_MAX` (4 718 592) bytes, the size `sign` writes; never trim
or pad it.

Then, node by node or in HA-sized batches:

1. Drain the node from the load balancer.
2. Write the slot, then reboot. The counter advances only at boot, after
   the new slot verified (C5); until then the node enforces the old
   bundle, revoked peers included (A12).
3. Version check from the SIEM, on `tools/audit-verify --events` output
   with `verified=yes` (an absence counts only over verified lines; wait
   for the next signed checkpoint if the boot's lines are still
   `verified=no`): `policy: accepted version=<new> slot=<the slot written>`
   and `policy: release_seq=<expected>`, no `policy: rejected` line for
   the written slot, and no `Halted reason=16` from a barrier PD. For a
   revocation, also check that no `PeerHandshake` line follows for the
   revoked peer: peer ids are indices in the bundle in force (ascending
   raw `wg_pub`), so map them through the new version's `peers.toml`, not
   the old one's (see "Peer attribution" below).
4. Rejoin.

At 15 minutes after the signed bundle was released, every node not
verified on the new version leaves the load balancer and loses direct
reachability (its outside address is cut off), with no exceptions, until it
passes the version check.

A node that rebooted between the advance and its `accepted` line (power
loss) needs only another reboot: the counter is already at the new version
and the same slot satisfies it (I5.1). Do not rewrite its slots.

### Code patches

A code patch uses the same procedure, with `release_seq` as the version:

1. Raise `RELEASE_SEQ` in `crates/release-seq/src/lib.rs`, build, package
   each node and `make release KEYS=<dir> PKG=<package> OUT=<dir>`.
   `release.py` signs the source's value; check-pins P30 keeps it the only
   source. Log the release and attach its proof ("Logging a release"
   below), then `make release-verify PUB=<dir> REL=<dir>`, which refuses a
   release without one. The owner acks it to the monitor.
2. Roll the release out as above; the version check is
   `policy: release_seq=<new>`.
3. To fence the old release (D5): issue a bundle whose `min_release` is the
   new `release_seq`, after every node runs the new release. A node
   reflashed with an older release then keeps its parsing PDs closed
   (`unavailable reason=BelowFloor`), and the floor cannot be rolled back
   because it rides on the bundle's counter. The NIC drivers stay outside
   that barrier (RM8-8).

A bad release is recovered by fixing forward (`release_seq + 1`), or by a
two-person-approved bundle that lowers `min_release` so the older release
may run again: rolling back is a signed decision, never a reflash alone.
The older release still needs a package sealed to its own PCRs.

## Recovery

Each case starts from the node's `policy:` lines. Every bundle written to a
slot comes from the ledger through `policy slot` (the entry with its
proof) and is checked with
`policy verify --keys-pub <keys> --slot <file> --fleet fleet.toml` first.

- **Skipped** (`rejected slot=<s> reason=Skipped`, or
  `unavailable reason=Skipped current=<n>`): the slot holds a version
  beyond `n + 1`. Replay the intermediate versions one at a time, each
  into the slot not last accepted, with one reboot and one version check
  each. If neither slot holds `n`, start by writing `n` into slot A.
- **PrevMismatch** (`unavailable reason=PrevMismatch current=<n>`): a
  version `n + 1` sits in one slot without its anchor, version `n`, in the
  other. Compare the `n + 1` slot with the ledger's entry. If they are
  identical, restore version `n` from the ledger into the other slot and
  reboot. If they differ, the node holds a version `n + 1` the ledger never
  signed: treat it as Equivocation.
- **RolledBack** (`unavailable reason=RolledBack current=<n>`): both slots
  are older than the counter (a media attacker restored old bundles, A13).
  Write version `n` from the ledger into slot A. If `n` is above the
  ledger head, the counter was advanced without authority (RM8-6):
  re-provision.
- **BadSignature, Malformed, WrongFleet** in a `rejected` or `unavailable`
  line: the slot bytes are not the ledger's. Rewrite them from the ledger
  and find out how the media changed.
- **Unlogged** (`rejected slot=<s> reason=Unlogged`; when no slot is
  left, the `unavailable` line reads `reason=BadSignature`): the slot's
  bundle verifies but carries no proof that the node's compiled trust
  policy and submitter key accept (no proof, a proof for another bundle,
  too few cosignatures, another submitter key).
  Write the slot again from `policy slot`. If `policy slot` refuses the
  version, it was never logged: log it first. If the slot held a proof
  `policy verify --slot` accepts and the node still refuses it, compare
  the node's `[transparency]` key with the submitter's current key.
- **BelowFloor**: the node runs a release older than the bundle's
  `min_release`. Update the node's release.
- **MeasureMismatch**: PCR 9 is not the measurement of the two slots as
  read. Suspect the boot path or the media; do not rewrite slots until
  the firmware and descriptor are verified (`make release-verify`).
- **AdvanceFailed**: the TPM did not confirm the increment. The node did
  not use the newer slot. Diagnose the TPM as for StateRefused.
- **StateRefused** (`unavailable reason=StateRefused current=unknown`):
  `tpm` refused the NV state: an index Name differs from the `[policy]`
  Names compiled into the image, the logical version is out of range,
  `phEnableNV` is clear, or the TPM did not answer. Write no slot. On the
  node's TPM, read both indices' public areas and compare their Names with
  `nv_ctr_name` and `nv_base_name`, and check `phEnableNV` (RM8-4). If the
  indices are wrong or missing, re-provision (two record signatures; both
  delete keys if the indices exist), which clears the TPM, so the node
  needs a new package and, if the printed Names changed, a new image.
- **Equivocation** (`unavailable reason=Equivocation`): two
  signature-verified bodies for one version. The ledger refuses a second
  body, so this means the signing key, or two approvers, are compromised
  (RM8-1, RM8-7). Stop: keep the node closed, preserve both slots, the
  ledger and every approval record, and escalate to incident response.
  Recovery needs a new signing key, which is compiled into every image.
- **Lost ledger.** Each restore approver, on their own device, runs
  `policy ledger approve-restore --from <copy> --keys-pub <keys> --approver-key <key> --approver-id <id> --head <own head file> --out R<N>.approval`.
  It refuses a copy behind or diverging from their head, and a copy that
  lacks, or holds another body at, the version they last approved: if that
  version was signed, the copy is truncated or forked. If they abandoned
  it, they say so by passing their own approval of it with
  `--supersede <file>`; nobody else's approval stands in for it, and the
  handed-back approval is then cleared from their head. It verifies the
  copy with the bundle public keys (`--keys-pub`, the approver's own
  trusted copy), as `restore` does. A restore approval is good for 24
  hours: `restore` refuses older ones, and ones dated more than 5 minutes
  ahead of the restore host's clock, so approve right before the restore
  and keep the clocks in sync. That clock is the restore host's, so the
  window limits replay but does not prevent it. What catches a cut-back
  ledger, at the next `approve`, is a head recording a ledger head above
  the cut (always refused), or an approval of a dropped version (refused
  unless the approver hands it back or approves that same draft again). Superseding a genesis approval records the
  copy's v0 in the head. Copy the head file aside before such a
  supersede: if the copy turns out to be of the wrong ledger, put the
  saved file back and run approve-restore again against the right copy,
  with `--supersede` only if it still asks for it. Without
  the saved file, the only way out is to remove the head file. Do that
  only after confirming the mix-up against a value the approver holds:
  the `body_sha256` in the genesis approval they handed back. The
  current ledger's v0 must equal it, and the head's `body_sha256` at
  `version=0` must differ from it. Otherwise the "tampered or forked
  ledger" refusal may be a real fork: escalate it.
  An approver who removed their head cannot approve this restore; the
  other approvers must, or a two-member roster starts a new genesis. An
  approver without a head file (a wiped device) cannot approve a restore,
  so a restore needs two approvers whose head files survived: on a
  two-member roster that has lost one, the fleet starts a new ledger at a
  new genesis (D-24). Then
  `policy ledger restore --from <copy> --dir <new dir> --approvals R1 R2 --keys-pub <keys> --head <file>...`,
  with the head file of every approver that can be reached, the newest
  version's approvers above all. It refuses a copy whose chain does not
  verify, one behind or diverging from any given head, one that lacks or
  forks the last approval a given head records, and fewer than two
  distinct approvers under the roster in force at the restored head.
  Which heads reach it is the operator's choice (D-24). An approver whose
  device was wiped starts a new head file at their next `approve`.
- **Roster change.** A roster change is a bundle:
  `policy render --input peers.toml --fleet fleet.toml --ledger <ledger> --out draft.bin --set-roster new-roster.toml`
  (it saves the new roster next to the draft), two approvals under the
  current roster, then
  `policy sign --ledger <ledger> --draft draft.bin --approvals A B --keys <keys> --out v<n>.bin --new-roster new-roster.toml`.
  The genesis pin does not change. A new approver receives a ledger
  replica and starts a head file; a removed approver's later approvals are
  refused.

## SIEM operations

Every capture of a node's console is checked, and every capture is
anchored:

- The first capture after provisioning:
  `tools/audit-verify --pub audit.pub --from-provisioning <name>.record <capture>`.
  Its first boot must be the first boot after provisioning (reset =
  `reset_at_provision + 1`, restart 0, starting at seq 0, its first
  checkpoint signed). The custodian vouches that it is (RM8-12).
- Every later capture:
  `tools/audit-verify --pub audit.pub --after '<anchor line>' <capture>`,
  where the anchor line is the `anchor:` line of the previous capture's
  output. Each capture starts at the line right after that anchor, so it
  repeats the previous capture's unverified tail: a capture that starts
  where the previous one ended fails "does not resume at the anchor"
  whenever the previous one ended after its last signed checkpoint.
  Capture without gaps: a reboot (TPM Reset) or a TPM Restart is a
  successor, anything else is a gap. When the next capture starts with a
  new boot, the previous boot's lines after the anchor are not verifiable
  (`audit-verify` notes it): keep that tail from the previous capture.
- After a re-provisioning, the next capture starts again with
  `--from-provisioning` and the new record.
- Every capture also goes to the monitor, at least once a day and in the
  order taken, exactly as verified here:
  `tools/sigsum-monitor receive --state <dir> <node> <capture>` on the monitor
  host. The monitor keeps its own chain anchor, which moves with each
  capture that passes, as the SIEM's does. More than 24 h without one is
  the monitor's exit 2.
- After a key rotation (`--anchor-pub`), the first capture under the new
  key starts at the new boot's seq 0; the old boot's lines after the
  anchor stay with the SIEM, unverifiable.

Output: a `FAIL:` line means `audit-verify: FAILED` and exit 1: a sequence
hole (deleted, reordered or inserted lines), a chain mismatch (an edited
line), a checkpoint whose signature does not verify, a checkpoint from
another boot, checkpoint seqs that do not increase, a boot with no signed
checkpoint, or a continuity gap. Each is an incident: the record is
incomplete or altered. A `note:` line does not fail: `lost > 0` (the
device dropped events; investigate load), an unsigned checkpoint (`auditkey`
unavailable; its reason code says why), the unverified tail (lines after
the last signed checkpoint; they become evidence only once a later
checkpoint covers them), and an unterminated last line. Exit 2 is a usage
error. Version checks read only `c9 … verified=yes` lines. The gateway has
no wall clock: event time is the SIEM's receipt time (RM8-5).

### Peer attribution

Who connected, from where, and when (C12):

- `audit: src=hs PeerHandshake peer=<i> index=<0x…> lost=<n>`: `hs`
  completed a handshake with peer `i` and handed the session to `data`.
  `index` is the receiver index the gateway chose; it is in clear on the
  wire (the response's sender index, every transport packet's receiver
  index), so a packet capture at the load balancer can be matched to the
  line. One line per handshake: a client rekeys about every two minutes,
  and `hs` accepts at most one per peer per 1/50 s.
- `audit: src=ingress PeerEndpoint peer=<i> ip=<a.b.c.d> lost=<n>`, then
  `audit: src=ingress PeerEndpoint peer=<i> port=<p> lost=<n>`: the outer
  address and UDP port the gateway now sends peer `i`'s traffic to, on the
  first authenticated packet and on every roam after it, never per packet.
  The two lines are one change; behind a NAT or load balancer they name
  its address, not the client's.
- Peer `i` is the `i`-th peer of the bundle the node accepted (its
  `policy: accepted version=<v>` line), in ascending raw `wg_pub` order:
  take the peer's key and owner from that version's ledger entry and
  `peers.toml`. After an update the same index may name another peer.
- Time: the lines carry no clock. The SIEM's receipt time is the time
  evidence, and the signed chain fixes the order (RM8-5).
- Refusals stay counted, not attributed: `HandshakeUnknownPeer` (a key not
  in the bundle, including a revoked peer), `HandshakePskMissing`,
  `HandshakePskStale`. `InnerDenied(<reason>) peer=<i>` attributes what a
  connected peer was refused inside the tunnel.

## Residual risks the operators own

- **RM8-1** No HSM: whoever holds the dev signing key signs alone; keep
  the key files with one custodian, outside the repository, until the HSM.
- **RM8-2** Approvers are keys, not IdP identities: tie each approval to
  an IdP-authenticated request outside the tool.
- **RM8-3** The SLA and eviction are this runbook; a withheld update
  leaves a node on the old bundle until it is evicted and cut off.
- **RM8-4** On a board, platform firmware must own platform auth and keep
  `phEnableNV` set, and the operators hold lockout auth for the Clear.
- **RM8-5** Checkpoints are Ed25519 only; keep SIEM receipt timestamps.
- **RM8-6** An unauthorized counter increment wedges a node forward:
  re-provision it.
- **RM8-7** Two colluding approvers, two colluding delete operators, or an
  HSM compromise defeat the two-person rules: keep the pairs independent.
- **RM8-8** The NIC drivers are outside the barrier: an older release's
  driver bug stays reachable under the floor; keep releases current.
- **RM8-9** A compromised `audit` can get its fabricated chains signed
  within one boot; cross-check unexpected lines against other sources.
- **RM8-10** A LAN host spoofing a backend's 5-tuple can inject into a
  live flow: keep the LAN segment trusted.
- **RM8-11** Record signers trust the provisioning host's TPM read of
  `srk_name`: provision on a controlled host.
- **RM8-12** The first capture after provisioning rests on its
  custodian's word: capture from the first power-on.
- **RM10-1** A node does not prevent a split view; the monitor detects
  one afterwards: run it and act on exit 1.
- **RM10-2** The transparency layer is Ed25519 only; the bundle and
  release signatures stay hybrid.
- **RM10-3** Both logs and all three witnesses of the pinned policy share
  one parent company: the quorum is not independent of the logs.
- **RM10-4** Detection needs the monitor run, on a host the signers
  cannot write.
- **RM10-5** The DNS token is static and replayable: a captured one can
  burn the quota until the key is rotated.
- **RM10-6** A log or witness outage stops every new bundle, revocations
  included: revoke operationally meanwhile.
- **RM10-7** A host administrator with the signing keys and the old
  package can boot a pre-M10 image, which accepts unlogged bundles;
  M10 neither prevents nor reliably detects it.

The first production deployment ([M10 deploy plan](../archive/review/kozane-m10-deploy-plan.md),
[deploy.md](deploy.md)) adds its own:

- **RM10-P1** One person holds every separated role: both approvers and
  both record operators (RM8-7), both delete operators, the signing and
  submitter hosts in one place, and the monitor near them. No control,
  only hygiene: move the second key of each pair to another device
  between uses.
- **RM10-P2** A router-less outside segment frames every outside packet
  to one client host's MAC: one client host only; a second needs a
  router.
- **RM10-P3** The swtpm's EK CA (`host-setup manufacture-tpm`) stops a
  substituted TPM endpoint for anyone without root; it is no control
  against root (H1), and does not tell a clone made from the decrypted
  state from the original.
- **RM10-P4** The gateway host is shared (it stays a development host):
  A19 is not met; KSM, swap and sleep off and a reserved cpuset are the
  mitigations.
- **RM10-P5** The key host shares the gateway's outside L2 segment.
  Accepted for a home LAN whose outside reaches no internet; revisit if
  it ever does.
- **RM10-P6** An automated session on the gateway host in `sudo` and
  `docker` is root-equivalent: it can read the node's secrets and
  substitute any artifact or check output there. The checks that hold
  against it are adjudicated elsewhere: the record signing on the key
  host, log inclusion, and the monitor. A rule and a local hook are a
  tripwire, not a boundary.
- **RM10-P7** The gateway host's management address sits on the outside
  bridge (the uplink's own address was in use), so host.md's "nothing of
  the host's management network" is not met. Accepted as RM10-P5.
