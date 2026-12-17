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
The unattended monitor, the upgrade, the fence's slot write and the
rebuilds (D1–D19, RM11-n, where a section says M11) are
[the M11 plan](../archive/review/kozane-m11-operate-plan.md)'s, as amended by
[its deviation log](../archive/review/kozane-m11-operate-deviation.md).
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
| Owner | the source and evidence key (a YubiKey key; its public half is each host's `/etc/kozane/allowed_signers`) | the owner's desk; never a file on a host | signing each release's tag after reviewing its diff (M11 D18), and each status export handed to the gateway host (namespace `kozane-evidence`) |
| Monitor custodian | the monitor's state: a ledger copy per fleet, the release keys, the ack allowed-signers file, the record keys, the rebuilders' keys | a host none of the signing, approval or submitter custodians can write (M10 D9), as the account `kozane-mon` (M11 D7) | `tools/sigsum-monitor` |
| Rebuilder | the attestation signing key and a Sigsum submitter key of its own (`rebuild init`) | the rebuilder host, outside any checkout | `tools/rebuild`, `tools/sigsum-submit --rebuild` ("Rebuilds") |
| SIEM | each node's `audit.pub` (from `make package`) and provisioning record | the SIEM | `tools/audit-verify`. The monitor gets the console from the gateway host's own shipper ([host.md](host.md), "Capture shipping") |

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
   `tools/provision nv` takes it as `--record-keys <file>
   --record-keys-sha256 <its sha256>` (`record` reads no record keys),
   refusing a file inside the node directory or the checkout, or one
   whose sha256 differs; the sha256 is the one the key host printed,
   carried across apart from the file. With no line for the fleet,
   `tools/provision nv` refuses every record. (Without `--record-keys` it
   reads the tracked `tools/provision-record-keys`, which names no fleet:
   do not edit it.)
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
   `tools/provision record --tcti TCTI --ledger <ledger> --keys-pub <keys> --node <name> --expect-pin <roster.sha256> --out <name>.record`.
   `--expect-pin` names the fleet's `roster.sha256`; the shipped policy
   build refuses without it.
   It holds `body_sha256`, `fleet_id`, `node`, `reset_at_provision`,
   `srk_name` and `v0`; `v0` and `body_sha256` are the head of a ledger
   `policy verify --ledger` accepts.
3. Each record operator checks the record (this fleet, this node, `v0` the
   ledger head) and signs it:
   `tools/provision record-sign --record <name>.record --key record.pem --out <name>.record.sig<N>`.
   Both signers trust the host's TPM read of `srk_name` (RM8-11).
4. The NV state and slot A:
   `tools/provision nv --tcti TCTI --ledger <ledger> --keys-pub <keys> --node <name> --record <name>.record --record-sigs SIG SIG --delete-pub delete1.pub.pem delete2.pub.pem --slot-a slot-a.bin --record-keys <file> --record-keys-sha256 <its sha256> --expect-pin <roster.sha256>`.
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
   passed first (once per tree; it is long). Keep the node's
   four secrets blobs (`secrets.bin`, `pqkey-secrets.bin`,
   `tls-secrets.bin`, `audit-secrets.bin`) where they are: every package
   of the node needs all four, and an upgrade packages the node again
   ("Code patches"). Earlier versions of this runbook said to zeroize the
   audit blob once the package had exported `audit.pub`. That step is
   withdrawn (M11 D12); the first deployment never carried it out, so its
   blobs are whole. On a KVM host they stay in the node directory, which
   only its owner reads (RM10-P6 says what that is worth). The package also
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
- `keyhost-docker` builds nothing where a key is (M11 D18 split): the
  tools and, for `release`, the launcher are fetched and built in
  containers of their own, the builds with `--network none` and no key;
  `release` signs the launcher without running it. `log-bundle` and
  `log-release` run in three phases: only the middle one reaches the log,
  and it sees only `public/`, `sigsum-submit.toml` and the submitter key
  and its `.pub`; the phases before and after it run offline with the
  whole key directory, for the hand-off checks. Their ledger or release
  and `--out` lie outside the key directory, and they are run from a
  directory that neither holds the key directory nor lies in it.
  deploy.md, "What runs beside the keys", has the whole of it.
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

After `make release` (Code patches, step 3):

1. `tools/sigsum-submit --release <release dir> --keys-pub <release public keys> --out release.proof`:
   the manifest and both signatures are checked (`release check-sig`)
   before anything is logged.
2. `make release-attach PUB=<release keys> REL=<release dir> PROOF=release.proof`,
   which writes `manifest.sigsum-proof` once both verifiers accept it.
3. The owner signs the release's checksum with the ack key and sends
   `ack.sig` to the monitor custodian. In the release directory:

   ```sh
   { printf 'kozane-release-v1\0'; cat manifest manifest.sig; } \
     | openssl dgst -sha256 -binary | openssl dgst -sha256 -binary \
     | ssh-keygen -Y sign -f <ack key> -n kozane-release-ack > ack.sig
   ```

4. The monitor custodian:
   `tools/sigsum-monitor ack --state <dir> <release dir> ack.sig`. Until then
   the release's log entry is an unaccounted finding. A manifest is acked
   once: ack refuses a release whose manifest is acked already under
   another checksum (`ack: manifest_sha256=<…> is acked already, as
   release <checksum>; the same manifest signed again is not acked
   twice`). The log entry of such a re-signed twin stays an `unaccounted`
   finding; once the owner has confirmed it was the same manifest signed
   again, and nothing else, `clear` it by its id
   (`tools/sigsum-monitor clear --state <dir> <id> --reason "<text>"`,
   "`clear`, `drop-spool`, …" below). Otherwise it is the compromise
   `unaccounted` names.

### The monitor

One monitor per deployment, on a host none of the signing, approval or
submitter custodians can write. It is a report, not a gate: nothing waits
for it. Since M11 it runs by itself: on the monitor host a timer runs a
tick every hour as `kozane-mon`, the tick takes in what the gateway host
shipped, runs the monitor, and sends the owner a heartbeat or an alert
([deploy.md](deploy.md), "The monitor host"). The custodian's commands
below run on that host as `kozane-mon`, from the root-owned checkout the
units run, with `--state /var/lib/kozane-mon/state` (`<dir>` below).

One command at a time writes the state. Every command but `init`,
`status` and `replay` takes `<dir>/lock` before it reads anything, and the
tick's `run` holds it for as long as it runs (up to 45 minutes). A command
that finds it held changes nothing and exits 2: ``clear: `run` (pid <n>)
holds the monitor state's lock; nothing was read or changed. Try again
when it has ended``. Wait for the tick's last journal line (`monitorhost:
tick: …`), then run the command again. The other way round, a tick that
meets a custodian's command still running reports the cause `busy` (or
`receive-failed` for an inbox entry) and does that work an hour later.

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
- **A state from M10** is taken over with `migrate`, once, after its
  trust-bearing files were compared with the key host's (deploy.md):

  ```
  tools/sigsum-monitor migrate --state <dir> --release <acked release dir>
  ```

  - `--release` names the directory of every release the state has
    acked. Each checksum is recomputed: `migrate: <dir> (checksum …)
    matches no ack` and `migrate: acked checksum(s) … have no --release
    directory` both refuse, and change nothing.
  - `migrate: acked checksums A and B are one manifest (manifest_sha256=…)
    signed twice` refuses an M10 state that acked one manifest under two
    checksums, and changes nothing: `receive-attestation` finds a release
    by its manifest's sha256.
  - `migrate: M10 captures are held (…)`: the spool cannot place a
    capture, so `drop-capture` each one first, with a reason.
  - Each gateway starts with floor 2 and an empty spool that begins at
    its anchor line. A migrated ack's time is the time of the migrate,
    which starts its rebuild grace ("Rebuilds").
  - It prints `sigsum-monitor: migrated <dir>: <n> gateway(s), <m> acked
    release(s)`. A second `migrate` prints `already migrated; nothing
    changed`. Every other command refuses an M10 state: ``the monitor
    state <dir>/state.json is M10-shaped; run `sigsum-monitor migrate`
    first``.
- **Where it runs:** from the root-owned checkout at the verified tag,
  with the static `release` and `policy` builds and sigsum-go's
  `sigsum-verify` placed as deploy.md says. Both builds must report
  `SEAMS=0`, and `policy` the roster as its `--genesis-pin`.
- **Each node, once:** `tools/sigsum-monitor enrol --state <dir> <node> --pub audit.pub --from-provisioning <node>.record --record-sigs <sig1> <sig2>`,
  before its first boot after provisioning. The record must carry the
  two record operators' signatures by its own fleet's record keys, as
  for `--reprovision`, so its `fleet_id` and node cannot be forged. A
  node already running (the M10 move) adds
  `--from-anchor '<anchor line>'` ("Moving a fleet to M10").
- **The console arrives as segments.** The gateway host's shipper sends
  them to the inbox, and the tick hands each to `tools/sigsum-monitor
  receive`, in order; there is no custodian step. The monitor spools a
  segment by its generation, nonce and offset:
  - bytes it already holds are counted, and bytes that continue the
    stream are kept;
  - other bytes at an offset it holds, a lower generation, or another
    nonce within a generation are never decided on unverified bytes: they
    start a second stream, and the run keeps the one `audit-verify`
    accepts (`conflict` below);
  - a segment that leaves a hole, one past the two streams, and one past
    the spool's quota (256 MiB per gateway) are refused. A refused entry
    stays in the inbox, the node's later entries wait behind it, and
    every tick alerts `receive-failed` until the cause is gone or the
    custodian decides: `drop-segment` for an entry that is not the
    console's, `drop-spool --from-entry` when the bytes before it are
    lost (both below).
- **Each run** (the tick's `tools/sigsum-monitor run --state <dir>`):
  - **The logs first**, within 15 minutes, written before any spool
    work. For every log it requires a tree head cosigned by a quorum
    within the last 24 h, checks consistency with its stored checkpoint
    and accounts for every leaf under a watched submitter key, the
    rebuilders' included.
  - **Then every gateway's spool**, within 30 minutes in all, each
    gateway in a process of its own with an equal share of that time, so
    that one node's spool cannot cost another its verification. It is
    read from the node's
    chain anchor up to the last signed checkpoint. A stretch that passes
    `audit-verify` moves the anchor; the bytes after it wait for the next
    run. What the spool holds below the read position is then kept in
    files of 1 MiB (one a minute's segment would leave otherwise), so a
    copy sent again is still compared with it. Each acceptance's `policy logged` root is checked against the
    monitor's own view of the log; one it cannot decide yet stays
    pending, with an id, and is judged again every run.
  - **The floor.** Per gateway, the highest `release_seq` any verified
    line showed (2 to begin with), and the last verified acceptance.
- **What a gateway runs**, from verified lines only:

  ```
  tools/sigsum-monitor status --state <dir> <node>
  ```

  It prints `gateway <node>: floor=<n>`, then `last_accepted: boot=<32
  hex digits> seq=<n> version=<v> slot=<A|B> release_seq=<n> receipt=<n>
  group=<…>` (or `last_accepted: none`), then per acked release `release
  <checksum>: manifest_sha256=<…> match=<yes|no|mismatch>` (`mismatch`
  while a rebuilder's mismatch stands uncleared, whatever another
  matched). `boot` is the boot's
  ID, not a count: two boots are told apart by it, and ordered by
  `receipt`. `group` is the verdict on the acceptance's logged root:
  `consistent`, `pending`, `split-view`, or `downgrade` for an acceptance
  below the floor. Each run also writes
  the same as `<dir>/status.json`: the export that `host-setup
  write-slot` and `nodehost retire-package` take once the owner has
  signed it.

`run` prints `cleared <id> at <time>: <reason>` for everything cleared so
far, `FINDING <id> <kind>: <detail>` for each finding, and `CAUSE <code>
<key|-> <detail>` for each cause. A cause's key is what `clear` takes;
`-` marks a cause that goes by itself. The alert carries the ids and the
codes, each marked new or standing, never the details: read those in the
tick's journal on the monitor host.

Exit codes and what to do:

- **0:** everything is accounted for, and the tick sends a heartbeat.
- **1, a finding:** each is printed on every run until accounted for.
  - `unaccounted`: a bundle, a release or a rebuild attestation was
    logged that the ledger copy, the ack list or the received
    attestations do not hold. Check the ledger replication, pending acks
    and attestations not yet received first. Otherwise a signing key and
    a submitter key are compromised: incident response, as for
    Equivocation.
  - `split-view`: a node accepted a root the monitor's log view does not
    contain. Incident response, and keep the node's console (RM10-1).
  - `downgrade`: a node accepted a bundle under a `release_seq` below
    its floor: it ran an older release after a newer one (RM10-7). Take
    it out of service and check its host.
  - `below-floor`: a verified `policy: unavailable reason=BelowFloor`.
    Someone booted a fenced release. It stayed closed; find out who.
  - `equivocation`: two streams of one gateway's console differ and both
    verify under its audit key. The audit key signed two histories:
    incident response.
  - `discontinuity`: a `reanchor` or a re-provisioning. It records what
    the chain no longer spans; review it and clear it.
  - `unrebuilt`, `mismatch`, `ct-fail`: "Rebuilds".
  - A finding that turns out to be explained is cleared, with its
    reason (below).
- **2, not examinable:** one `CAUSE` line each. Every refused command and
  any internal error of the monitor is exit 2 too; exit 1 is only ever a
  finding.

  | Code | Meaning | What to do |
  |---|---|---|
  | `accounting`, `log` | the log side did not finish (15 minutes), or a log has no fresh quorum or no consistency proof | the next tick tries again; if it stays, check the network and the log |
  | `pending` | an acceptance the log's view cannot decide yet, or whose boot ended before a checkpoint signed it; the key is its id | it is judged again every run; if its boot ended, check the lines and `clear` it |
  | `waiting` | no signed checkpoint verified for more than four checkpoint intervals (4 × 64 minutes) | the gateway is down, or shipping stopped: the gateway host's `capture-ship` journal |
  | `lagging` | fewer lines verified in the last 24 h than half the heartbeat rate | as `waiting`; bytes arrive but too few verify |
  | `unaligned` | a migrated gateway's anchor line is not in its spool yet | it waits for the line; if the line was never shipped, `reanchor` |
  | `gap` | the spool does not resume at the chain anchor: a boot outside the capture, or a stream that began again past lost bytes (`drop-spool --from-entry`) | `drop-spool` or `reanchor` (below). Before the node's first anchor (`the first boot after provisioning ...`: that boot was never captured) neither recovers it: no later boot is the record's first. Re-provision the node and `enrol --reprovision` (below) |
  | `failed` | `audit-verify` FAILED the stretch: an edited, deleted or forged line, or a line cut at a rotation | an incident unless the cut is explained; it stays, and everything after it waits. `drop-spool` past it, `reanchor`, or re-provision |
  | `unverified-tail` | standing, key `<node>:<boot>:<reset>:<restart>` of the boot that began: the boot before it ended, and no signed checkpoint covers its end (its last lines, or lines that never arrived) | every restart leaves one, once the new boot's first signed checkpoint is verified. Under the drivers the owner's next signed status clears it (`clear-tails --ingest`, the status lists its key); otherwise check that the restart was yours, then `clear` its key. Unexplained, it is RM11-1's shape |
  | `conflict` | two streams differ and neither alone verifies yet; the key is the second stream's id | the run decides it when one verifies; `clear` removes an unverified stream |
  | `conflict-flood` | standing, key `<node>:conflict-flood`: conflicting segments past the two streams, refused | someone is sending with the shipping key: an incident. `clear` the key afterwards |
  | `spool-quota` | standing, key `<node>:spool-quota`: a segment refused at the quota | the spool is not being read: resolve the `failed` or `gap` before it, then `clear` the key |
  | `spool-timeout` | a node's spool verification passed its share of the 30 minutes and was stopped; that node's spool is unchanged, the other nodes were verified | the next tick tries again; if it stays, the node ships more than can be verified: `status`, then the gateway host |
  | `busy` | a custodian's command held `<dir>/lock` when the tick's run began; the run did nothing | the next tick runs. If it stays, a command is hung: the journal names its pid |
  | `anchor` | the stored anchor does not verify under the node's `audit.pub` | the audit key changed: enrol it (below) |
  | `policy-unavailable` | standing, key `<node>:policy-unavailable:<boot>:<seq>`: a verified `policy: unavailable` with another reason than BelowFloor | "Recovery", then `clear` the key |
  | `receive-failed` | the tick's own: an inbox entry the monitor refused. It stays, and the gateway's later ones wait behind it | the tick's journal names the entry and the reason. `spool-quota`, a state not migrated, a node not enrolled and a held lock pass once their cause is gone. A rejected header and `conflict-flood` never pass: `drop-segment` (below). A hole (`does not continue the spool`) never passes either: bytes between the spool and the entry never arrived. If the entry is not the console's, `drop-segment`; if the bytes are lost (a generation skipped on the gateway host, an entry dropped), `drop-spool --from-entry` (below) |
  | `inbox-refused`, `tick-failed` | the tick's own: a segment the inbox refused (not a segment, another gateway's, or past what the inbox holds of one gateway: 120 entries, twice what its shipper sends in an hour, and its share of the inbox's 2 GiB); a tick that ended without its notification | the tick's journal names the reason |
  | `other` | anything else: a crash, a signal, an unexpected exit, one node's verification that died (`gateway <node>: spool verification: …`), a spool that could not be merged (`gateway <node>: its spool's pieces below the read position … stay as they are (…)`: the bytes are all there, the next run tries again), a tick's evidence that could not be written | the tick's journal |

#### `clear`, `drop-spool`, `reanchor`, `drop-segment` and `ledger`

The custodian's decisions. Each needs `--reason`, which is kept in
the cleared log that every run prints; without one each refuses
(`clear needs a non-empty --reason`).

```
tools/sigsum-monitor clear --state <dir> <key> --reason "<text>"
tools/sigsum-monitor drop-spool --state <dir> <node> --to <gen>:<offset> --reason "<text>"
tools/sigsum-monitor drop-spool --state <dir> <node> --to <gen>:<offset> --from-entry /var/spool/kozane/inbox/segments/<entry> --reason "<text>"
tools/sigsum-monitor reanchor --state <dir> <node> --to <gen>:<offset> --reason "<text>"
tools/sigsum-monitor drop-segment --state <dir> /var/spool/kozane/inbox/segments/<entry> --reason "<text>"
tools/sigsum-monitor ledger --state <dir> <fleet> <ledger copy> --reason "<text>"
```

- **`clear <key>`** removes one finding (its id), one pending acceptance
  (its id), one standing cause (its exact key, as the `CAUSE` line prints
  it) or one unverified stream of a conflict (its id).
  - It prints `sigsum-monitor: cleared <key>`.
  - `clear: no finding <key> (nor a pending acceptance, standing cause or
    conflict stream)`: the key must match exactly. Part of a key, or
    another node's key, clears nothing.
  - `clear: stream <id> of gateway <node> verified past the conflict;
    only an unverified stream is cleared`: the run decides between
    verified streams, never the custodian.
  - Clearing a conflict's first stream keeps the second. When the second
    began behind the read position (a console that started again at a
    lower generation, after the gateway host's log directory was reset),
    it is read from where it began to differ. The next run then reports
    `gap`, and `reanchor` at that boot recovers it.
  - A cleared `unrebuilt` is not raised again.
- **`drop-spool <node> --to <gen>:<offset>`** moves the node's read
  position forward to the start of a line the spool holds. The bytes
  before it are given up unread.
  - Use it when the next boot is the direct successor of the anchor's
    boot and only the stretch between them cannot verify. If whole boots
    are missing, what follows is still a `gap`: use `reanchor`.
  - It prints `sigsum-monitor: gateway <node>'s spool is read from
    <gen>:<offset> (was <gen>:<offset>)`.
  - `drop-spool: --to … is not in gateway <node>'s spool at or past its
    read position <gen>:<offset>` and `… is not at the start of a line`:
    the position is wrong; nothing moved.
  - `drop-spool: gateway <node> has 2 spool streams, not one (clear a
    conflict first)`.
- **`drop-spool <node> --to <gen>:<offset> --from-entry <entry file>`**
  is the way past bytes that never reached the spool: a generation
  skipped on the gateway host ([host.md](host.md), `skip-generation`), or
  an inbox entry that was dropped. Every later entry of the node is then
  a hole (`receive: gateway <node>: … the segment does not continue the
  spool`), and stays one until this.
  - `<entry file>` is the node's first refused entry, the one the tick's
    journal names; `<gen>:<offset>` is the position in its first line
    (`kozane-segment v1 gateway=<node> gen=<gen> … offset=<offset> …`).
    An earlier entry of the node whose bytes the spool does not hold
    refuses it: `drop-spool: --from-entry <entry> is not gateway <node>'s
    earliest entry; <earlier entry> comes before it; nothing changed`.
    Name that one instead, or `drop-segment` it if it is not the
    console's. An earlier copy of bytes the spool holds refuses it too
    when the stream begun at the entry would not hold them (a generation
    before the entry's): `… comes before it, a copy the new stream would
    not hold; let the tick take it first; nothing changed`. The next tick
    deletes it as a copy; then run the command again. An entry not named
    as the inbox names them is refused (`… is not named as an inbox entry
    of gateway <node>'s; nothing changed`).
  - The node's stream begins again at the entry. The chain anchor stays.
    What the spool held unread and what lay between it and the entry are
    given up: the cleared log takes the reason, the old read position,
    the end of what was held, the entry's position and its sha256. The
    entry then leaves the inbox, and the next tick receives the later
    ones.
  - It prints `sigsum-monitor: gateway <node>'s spool begins again at
    <gen>:<offset>, the inbox entry <entry>; it was read from
    <gen>:<offset> and held up to <gen>:<offset>: what it held unread,
    and what lay between, is given up`.
  - The next run reads the new stream from the chain anchor. When it
    begins with the boot after the anchor's, it verifies, and leaves that
    boot's `unverified-tail`. Otherwise the run reports `gap`: `reanchor`
    at the first boot the new stream holds (its `seq=0` line), once that
    boot's first checkpoint has shipped.
  - `drop-spool: --from-entry <path> continues the spool: it is no hole,
    and the tick takes it; nothing changed` (or `is a copy of bytes the
    spool holds`, `disagrees with bytes the spool holds`, `begins the
    gateway's spool`): only a hole is taken. An entry at exactly the end
    of what the spool holds, or at offset 0 of the next generation, is no
    hole.
  - `drop-spool: --from-entry <path> is no inbox entry of gateway
    <node>'s (receive: …); nothing changed`: the file is not a segment
    `receive` reads, or it is another node's.
  - `drop-spool: --to <gen>:<offset> is not the position of --from-entry
    <path>, which is <gen>:<offset>; nothing changed`: the line names the
    entry's own position.
  - `drop-spool: gateway <node> has 2 spool streams, not one (clear a
    conflict first); nothing changed`.
- **`reanchor <node> --to <gen>:<offset>`** recovers a gap: it starts
  the chain again at a boot that begins at that position.
  - The boot is verified from its seq 0 to its last signed checkpoint
    with `audit-verify --fresh-boot` and the stored anchor: the same TPM
    (srk) as the anchor, a reset count above the anchor's, a signed first
    checkpoint. Its lines feed the floor and `status`, so an acceptance
    or a BelowFloor in it is not lost.
  - It prints `sigsum-monitor: gateway <node> re-anchored at
    <gen>:<offset>` and records a `discontinuity` finding with the
    reason. The boots between the old anchor and this one are unknown,
    and stay so: that is what the finding says. Review it, then `clear`
    it.
  - `reanchor: the spool from <gen>:<offset> holds no signed checkpoint
    yet`: wait until the boot's first checkpoint has shipped.
  - `reanchor: audit-verify --fresh-boot refused the boot at
    <gen>:<offset>: …`: the position is not a boot's seq 0 line, the boot
    is on another TPM, its reset is not above the anchor's, or a line in
    it does not verify. Nothing changed.
  - `reanchor: gateway <node> has no anchor line yet (nothing verified
    since its record); a gap before the first anchor is recovered by
    re-provisioning the node and enrol --reprovision`: nothing of this
    node was ever verified since its record. A `gap` then means the first
    boot after provisioning is not in the capture, and `drop-spool` does
    not clear it either: every later boot still is not the record's first.
    Re-provision the node (`TPM2_Clear`, a new record with two record
    signatures) and `enrol --reprovision` it.
- **`drop-segment <entry file>`** takes one inbox entry that `receive`
  will never accept out of the inbox, by its path. Nothing else removes
  an entry: the tick keeps it, and alerts `receive-failed`, until this.
  - The entry's bytes are copied to `<dir>/quarantine/<entry>`, the
    cleared log takes the reason, the entry's sha256 and its length, and
    only then is the entry removed. The next tick hands the node's later
    entries to `receive`.
  - It prints `sigsum-monitor: dropped inbox entry <entry> (sha256 <…>,
    <n> bytes), kept as <dir>/quarantine/<entry>`.
  - Use it for an entry that is not the node's console: a rejected
    header, a conflict past the two streams, a hole no later entry
    follows. The later entries are then received as before.
  - If the entry held console bytes, they are lost to the chain, and the
    node's next entry is refused as a hole: `drop-spool --from-entry`
    (above) on that entry.
  - `drop-segment: <path>: No such file or directory; nothing moved`: the
    name is wrong, or a tick has taken the entry since.
  - `… is not a regular file, so the inbox did not store it`: `receive`
    stores regular files only. A link or a directory among the entries is
    an incident: examine it, then remove it by hand.
  - `drop-segment: <dir>/quarantine holds 8 entries, the most it keeps`:
    remove the ones you have examined. Each is at most 64 MiB.
- **`ledger <fleet> <ledger copy>`** makes the monitor read a fleet's
  ledger copy from another path. `init` recorded the copy's absolute
  path and `migrate` keeps it, so a copy that moved (out of `/home`, which
  the tick cannot read) is named again here.
  - The copy must verify under the fleet's keys in the state, or it is
    refused (`ledger: policy verify …`). Every run verifies it again, and a
    copy that lacks a logged bundle shows as that run's `unaccounted`.
  - It prints `sigsum-monitor: fleet <fleet>'s ledger copy is read from
    <path> (was <path>)`.
- **`<gen>:<offset>`** is a generation of the gateway's console log and a
  byte offset in that generation's file, header line included
  ([host.md](host.md), "Running it"). A `gap` or `failed` cause prints the
  node's read position in that form. No tool lists the boots a spool
  holds yet: find the line that starts the boot (its `seq=0` line) in the
  generation's file on the gateway host, or in the bytes under
  `<dir>/spool/<node>/`.

#### The tick's evidence, and `replay`

Each tick keeps what it did in a directory of its own,
`/var/lib/kozane-mon/evidence/<tick>/`, named by its start time in
nanoseconds (20 digits). The owner hands these over when a step's result
has to be checked on another host.

| File | Content |
|---|---|
| `state-before.json`, `state-after.json` | the monitor's `state.json` when the tick began and when it ended |
| `receive` | each inbox entry handed to `receive`: its name, exit code and output |
| `run.stdout`, `run.stderr`, `run.exit` | what `run` printed, and its exit code |
| `notification` | the request as sent to `kozane-notify` (the exit and the items), and its answer |
| `run/` | the run's own record, written by `run --record`: `before/` (the state as loaded, the keys, each ledger copy, the spooled bytes), `trust.policy`, `meta.json` (the time and each log's URL), `log/<log>/<request>` (each answer of a log, as received), `after/` (`state.json` and `status.json`), `stdout` and `exit` |

- **No secret is in it.** `kozane-mon` cannot read the notifier's URL or
  token, and neither is written here.
- **Its size is bounded.** Before a tick adds its directory, the oldest
  are removed until at most 71 are left and they hold at most 2 GiB. The
  whole therefore stays within 72 ticks (three days) and 2 GiB plus one
  tick's record. One record holds at most the spools (256 MiB per
  gateway, as hard links while the spool still has the bytes) and 256 MiB
  of log answers. Whether 72 ticks fit in the 2 GiB depends on what each
  tick adds of its own: a copy of every fleet's ledger (4.5 MiB a slot),
  each node's spool that is new since the tick before (a minute's segment
  each, and one file of up to 1 MiB of what lies below the read position)
  and the log answers. A ledger of more than six slots therefore keeps
  fewer than 72 ticks: about 2 GiB divided by the ledgers' size. A run whose log answers pass that keeps none past it
  and marks the record (`run/incomplete`); the first run on a large
  public log does this, and its record cannot be replayed.
- **Copy a directory before a later tick removes it** if it is evidence
  for a step: three days at most is all that is kept, less with a large
  ledger.
- **`replay` runs a recorded run again**, anywhere the same tag is built,
  from the record alone:

  ```
  tools/sigsum-monitor replay --state <new directory> <tick>/run
  ```

  - It copies the record into a private directory beside the new one,
    following no link, and reads only that copy. The copy's `before/`
    becomes the new directory, and the run happens there, with the
    recorded time and the logs' recorded answers. The private copy is
    removed at the end.
  - It uses no network and never touches a monitor's own state. A record
    is refused before anything is made or run when its top level holds a
    name no run records, a file of it is a link, the whole passes
    REPLAY_MAX (about 3.3 GiB), it goes deeper than a record goes, or its
    state names a gateway, a fleet or a spool file by anything but a plain
    name: `replay: <record> is not a whole record of a run (…)`, naming
    the file or the name.
  - `replay: <new directory> is inside the monitor state <dir>; a record
    is replayed outside any state`: choose a directory elsewhere.
  - It prints `sigsum-monitor: replayed <record>: exit <n>, state.json
    and status.json (sha256 <…>) are the recorded ones` when the exit
    code, `state.json` and `status.json` come out byte for byte as
    recorded and the same findings and causes are printed.
  - `replay: <record> does not reproduce: … differ from the record`: the
    record was changed after the run, or the tools differ from the ones
    that ran. What the replay wrote stays in the new directory.
  - `replay: <record> was recorded under another trust policy than this
    build's`: build the same tag, with the same `policy` and `release`
    builds as the monitor host's.
  - `replay: <record> is marked incomplete: …`: see the size bound above.

A node re-keyed or re-provisioned is enrolled again ("Moving a fleet to
M10" and "Provisioning a node"):

- a new `audit.pub` on the same TPM, after a run has verified the old
  key's last signed checkpoint, and before the first boot under the new
  key ships: `tools/sigsum-monitor enrol --state <dir> <node> --pub <new audit.pub> --rotate`.
  It refuses while the spool holds a signed checkpoint past the anchor
  (`enrol --rotate: the spool holds a signed checkpoint past the anchor;
  run first`). Pending acceptances do not block it: they keep being
  judged. The first boot under the new key must be a successor of the
  anchor (the next TPM Reset with Restart 0, or the same Reset with the
  next Restart), and is read from its seq 0;
- after a re-provisioning (`TPM2_Clear`), before the node's first start
  on the new TPM, once a run has examined every segment received before
  it (`enrol --reprovision: segments received since the last run are not
  examined; run first`):
  `tools/sigsum-monitor enrol --state <dir> <node> --pub <audit.pub> --reprovision <node>.record --record-sigs <sig1> <sig2>`.
  It discards the spool, keeps the floor, the last acceptance and the
  standing causes, and records a `discontinuity` finding to review and
  clear (and a `failed-spool` one when the last stretch had FAILED).
  When the node started first anyway, its first boot reaches the spool
  and the run says `gap` until the enrol: the enrol then keeps the spool
  from that boot's first line (seq 0, the record's srk, reset 1, signed
  under `--pub`), and the next run verifies it from the record. It
  refuses, discarding nothing: a conflict holding that boot, or one whose
  stray stream cannot be read from the read position (`… has 2 spool
  streams, and one cannot be read from the read position …; clear the
  conflict first`): `clear` the stray stream first — with more than one
  stream, any stream that cannot be read (a hole or a lost piece file)
  is refused this way, even with `--discard-spool`; a boot whose seq 0
  has arrived but no first checkpoint after it yet, signed or unsigned
  for an auditkey boot error (reason auditkey-core's `CODE_BASE`, 128,
  and up, read from the checkout's `crates/auditkey-core`; a pending,
  refused or bad-reply one, reasons 1 to 3, does not count, since the
  boot may still sign) (`a boot began whose first checkpoint has not
  arrived (nothing was discarded); if it may be the new TPM's first
  boot, run again once that checkpoint has; otherwise start the node on
  the new TPM, receive and run its capture, then enrol again`); a
  checkout without `crates/auditkey-core/src/lib.rs` (`enrol
  --reprovision: auditkey-core's CODE_BASE cannot be read (…); nothing
  was discarded`). An old boot whose checkpoints are all unsigned
  because its auditkey failed does not block the enrol. A spool of one
  stream that cannot be read (`the spool cannot be read to find the new
  TPM's first boot (…)`, a hole, a lost or short spool file) is given up
  only on purpose, with `--discard-spool --reason '<why>'`, which also
  gives up any first boot it held: it is discarded as before and the
  reason kept in the cleared log (`<gw>@reprovision:<srk>`);
  `--discard-spool` is refused for a spool that can be read.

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
   `proofs/<n, ten digits>.proof` out of the ledger (any other file left
   in `proofs/` is refused by `policy verify`; `log-attach` never
   replaces a proof), log `n` under the new key ("Logging a bundle") and replicate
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

A code patch is a new release, N+1, over the running release N. It is
never a reflash alone: the source is signed first, and the release is
logged, acked, rebuilt and fenced (M11 D18, D11, D13). The steps, in
order; who runs each is in brackets. With the hosts of the first
deployment, the commands are those of [deploy.md](deploy.md) and
[host.md](host.md).

**Under the drivers** ([deploy.md](deploy.md) step 14; M11 ops automation
plan) these steps are what the drivers run, and their reference; the
owner does only what needs a person:

| Step | Run by | The owner |
|---|---|---|
| 1 | the owner | reviews the diff and signs the tag (a touch); each host's `tools/verify-tag --latest` then checks it |
| 2 | `tools/gateway-ops prepare`, on the gateway host's timer | |
| 3 | `tools/keyhost-ops release` on the key host's job; the monitor host's tick acks the release from the link, on the tag it verified (`ack --ingest`), not on `ack.sig` | |
| 4 | `tools/rebuild-ops run` on the rebuilder's job; the tick takes the attestation from the link | |
| 5 | `tools/gateway-ops upgrade` | starts it, on the gateway host |
| 6 | `tools/keyhost-ops sign-status`, then `tools/gateway-ops retire` on the gateway host's unit chain (it waits, exit 0, until the signed status arrives) | touches the key for the status |
| 7 | the owner, as below | |
| 8 | `tools/keyhost-ops floor --min-release <n>`, `sign-status`, then `tools/gateway-ops fence` | types the diff's digest and touches the key for the bundle statement, touches it for the status, runs `fence` |

Each restart (5, 8) leaves an `unverified-tail` cause. The owner's next
signed status (6; after a fence, the next one) clears it: `sign-status` prints
the keys the status lists, and the tick's `clear-tails --ingest` clears
those raised at or before its time. One nobody explains is the
custodian's, as below.

1. **Review and sign the source** [the owner]. The commit to release, X,
   raises `RELEASE_SEQ` in `crates/release-seq/src/lib.rs`: `release.py`
   signs the source's value, and check-pins P30 keeps it the only source.
   - The owner reviews the diff from the last tag they verified to X. For
     the first M11 release that base is the v0.3.0 tag object on the
     signed pre-M11 list, never a base someone proposes. A prepared
     summary helps; the review is the owner's.
   - The owner signs the tag of X with the YubiKey key.
   - From here on, no owner host (the key host, the monitor host, the
     rebuilder) runs anything from a checkout before deploy.md's
     signed-source steps have checked that tag on that host, in a new
     clone. GitHub's "Verified" badge is not that check (host.md, "The
     signed tag").
2. **Package** [the gateway host's session, then root]. In the node
   directory, set N's package aside (`mv pkg pkg.old` and `mv pkg-public
   pkg-public.old`), then package the node again at X, against the
   provisioning outputs it already has:

   ```
   tools/nodehost-docker package <NODEDIR> --keys-pub <keys-pub> --pin-file <roster.sha256> --provisioned <provisioned>
   ```

   - No provisioning: the TPM, its SRK and the node's keys stay. The
     package needs the node's four secrets blobs ("Provisioning a node",
     step 5).
   - As root, at X: `host-setup build --pin-file <roster.sha256>
     --expect-commit X`, which `upgrade` requires.
   - Hand `<NODEDIR>/pkg-public` to the key host.
3. **Release, log, ack** [the key host, then the monitor custodian].
   `keyhost release` and `keyhost log-release` as in deploy.md step 8
   (on a fleet with separate custodians: `make launcher-record` in a
   checkout at X on a host that holds no key; carry its
   `build/host/launcher/` (its two files, the launcher and its record, no
   link) to the key holder's checkout at X; there
   `make release KEYS=<dir> PKG=<package> OUT=<dir>`, with the same
   `KOZANE_TAG_OID` and `KOZANE_IMAGE` (both unset by default), signs that
   launcher and record without running the launcher. `make release` builds
   the release tool itself beside KEYS, so this path is outside the M11
   D18 split; `tools/keyhost-docker` is the D18 path), "Logging a
   release", then `make release-verify PUB=<dir> REL=<dir>`, which
   refuses a release without a proof). Then the ack, on the monitor host:

   ```
   tools/sigsum-monitor ack --state <dir> <release dir> <ack.sig>
   ```

   It prints `sigsum-monitor: acked release checksum <hex>`. Until then
   the release's log entry is an `unaccounted` finding. The ack starts
   the release's seven days of rebuild grace. A release whose manifest is
   acked already under another checksum (the same manifest signed again)
   is refused, not acked; its entry's `unaccounted` finding is cleared by
   its id with `clear <id> --reason "<text>"` once the owner has confirmed
   it was a re-signing (step 4 of "Logging a release").
4. **Rebuild** [the rebuilder]: "Rebuilds" below. It can run at any time
   after the ack, but step 6 waits for it: `status` must show the release
   with `match=yes` (not `mismatch`, which another rebuilder's standing
   mismatch shows).
5. **Upgrade** [root on the gateway host]: `host-setup upgrade` (host.md,
   "Upgrade"). The gateway restarts into N+1.
   - On the monitor, after the next tick: `status` shows `last_accepted:
     … release_seq=<N+1>` for the node.
   - The restart left an `unverified-tail` cause; `clear` it by its key.
   - With more than one node, roll out as above: drain, upgrade, check,
     rejoin, one node or one HA-sized batch at a time.
6. **Retire N's package** [the owner, then the gateway host's session].
   The owner signs a status export of a tick that shows both N+1
   accepted and its rebuild matched (`ssh-keygen -Y sign -f <the YubiKey
   key> -n kozane-evidence <status.json>`). The session then runs, on the
   host itself and not in the container, from its checkout at X:

   ```
   tools/nodehost retire-package <NODEDIR> --status <status.json>
   ```

   - It prints `nodehost: retired pkg.old, pkg-public.old: gateway <node>
     accepted release_seq <n>, release <checksum> of <commit> rebuilt
     with a match`.
   - It keeps both directories and exits 1 otherwise: `… last accepted
     under release_seq <m>, not this tree's <n>; the package set aside is
     kept`; `… holds no release of commit <commit> with a counted rebuild
     match; the package set aside is kept`; `… holds a standing rebuild
     mismatch for release <checksum> of commit <commit>; the package set
     aside is kept` (clear or resolve the mismatch first); `--status
     <file> is not signed by github.com@jpng.jp under kozane-evidence`; or
     an export older than the last one it took.
   - It also keeps them and exits 1 on the upgrade's evidence: `no
     upgrade to commit <commit> is recorded (…upgraded-<…>)` (run step
     5); `the upgrade marker … is not host-setup upgrade's …` (find out
     who wrote it); `the status export of <time> is not later than <t>,
     the newest signed status when the upgrade … began` (sign a later
     export); `… names no boot for gateway <node>'s last acceptance`, `…
     shows boot <boot> last accepted, the boot running before the
     upgrade …` or `…, a boot the console held before the upgrade …`
     (wait for the upgraded boot's acceptance, then sign a newer export).
   - Until then N's package is kept. It is no way back to N: there is no
     rollback, a bad release is fixed forward with N+2 (host.md,
     "Upgrade").
7. **Check the refusal** [root on the gateway host]. `kozane-vm
   pin-firmware <N's release directory>` must refuse with `release_seq
   <N> is below the pinned <N+1>`, and `sha256sum /etc/kozane/firmware.pin`
   must print the same digest before and after.
8. **Fence N** (D5; M11 D13) [the approvers and signer, then root on the
   gateway host]. After every node runs N+1, issue a bundle whose
   `min_release` is N+1's `release_seq` ("Issuing a policy change"; on a
   single key host, `keyhost sign` and `keyhost log-bundle`), and write
   its slot with `host-setup write-slot` (host.md, "Fencing the old
   release"), never by hand.
   - The fence holds once `status` shows that version accepted under
     N+1's `release_seq`. The restart leaves another `unverified-tail`
     cause to clear.
   - A node booted on N afterwards keeps its parsing PDs closed
     (`unavailable reason=BelowFloor`), and the floor cannot be rolled
     back because it rides on the bundle's counter. The NIC drivers stay
     outside that barrier (RM8-8).
   - The monitor reports that boot as a `below-floor` finding when its
     console reaches the spool, and as a `gap` when it was booted outside
     the capture.

A bad release is recovered by fixing forward (`release_seq + 1`, these
steps again), or by a two-person-approved bundle that lowers
`min_release` so the older release may run again: rolling back is a
signed decision, never a reflash alone. The older release still needs a
package sealed to its own PCRs.

## Rebuilds

A rebuild shows that a logged release is what its commit builds (M11
D14–D17). A rebuilder builds the release's commit again in a container
with no network and no key, compares the result with the signed manifest
field by field, signs an attestation of the outcome and logs it. The
monitor counts a `match` and reports a release that has none. It is
detection only: no gateway asks for an attestation (SC64). In the first
deployment the rebuilder is the owner on another host, which is not an
independent party (RM11-2).

**Once per rebuilder.** On the rebuilder host, from a checkout verified
by deploy.md's signed-source steps, with a key directory outside it:

```
tools/rebuild init <KEYDIR> --domain <domain>
```

- It prints `rebuilder signing key SHA256:… (<file>)`, `rebuilder
  submitter key SHA256:… (<file>)` and `TXT _sigsum_v1.<domain> = <hex>`.
- Whether the rebuilder's submitter key can use the fleet's domain token
  or needs a domain of its own is not settled yet (M11 probe P5): settle
  it before the first attestation is logged.
- The monitor custodian enrols both public keys, with the two
  fingerprints read across from the rebuilder host, apart from the files:

```
tools/sigsum-monitor enrol-rebuilder --state <dir> <name> --pub <rebuilder.pub> --pub-fingerprint <its fingerprint> --submitter <sigsum-submitter.pub> --submitter-fingerprint <its fingerprint>
```

- It prints `sigsum-monitor: enrolled rebuilder <name>: signing key
  <fingerprint>, submitter key <fingerprint>`, and watches the submitter
  key from then on. A key whose fingerprint differs is refused (`…has
  fingerprint <got>, not the compared <given>`), and so is a name or a
  key enrolled before.

**Each release**, after its ack. Under the drivers, `tools/rebuild-ops run`
on the rebuilder's job runs what follows for each release in the
exchange whose inputs are there, and puts the attestation back; the
monitor host's tick receives it (`receive-attestation --ingest`). An
authentic mismatch or `ct=fail` is logged and put like a match, so the
monitor raises it, and only then recorded in the work directory as
failed. A deterministic refusal (an attestation that does not verify, a
rebuild failing twice in a row) is recorded without logging or putting
anything. Neither is tried again until the release changes. By hand: on the rebuilder host, from the verified
checkout X, clean, with the dev image that the signed-source steps built
from X, named by its image ID:

```
tools/rebuild --release <release> --release-pub <release-pub> --inputs <inputs> --image <image id> --keys <KEYDIR> --work <work>
```

- `--release` and `--release-pub` are the key host's hand-off. `--inputs`
  holds the release's `image.toml` and the files it names. `--work` must
  not exist.
- It refuses before it builds anything when the release does not verify,
  X has uncommitted changes, the manifest's commit is neither an ancestor
  of X nor of a tag on the signed pre-M11 list, the build inputs that
  must be equal differ between that commit and X, or `--image` is a tag
  and not an ID.
- It prints the attestation, then `rebuild: wrote <work>/attestation and
  its signature; …`. The attestation is six lines: `kozane-rebuild-v1`,
  `manifest_sha256=`, `commit=`, `result=match` or
  `result=mismatch:<manifest field>`, `image=sha256:…`, and `ct=pass` or
  `ct=fail`, the rebuilder's own `make ct`.
- A difference is attested, not refused: a `mismatch` is the finding the
  rebuild exists to make.

Check it, then log it under the rebuilder's own submitter key:

```
tools/rebuild verify --attestation <work>/attestation --sig <work>/attestation.sig --pub <KEYDIR>/rebuilder.pub --manifest <release>/manifest
tools/sigsum-submit --rebuild <work> --keys-pub <KEYDIR>/rebuilder.pub --config <KEYDIR>/sigsum-submit.toml --out <attestation.proof>
```

- `rebuild verify` prints the fields and `rebuild: the attestation
  verifies: a match with CT pass`, exit 0. Anything else authentic exits
  1: `rebuild: the attestation verifies, but it is not a counted match
  (<result>, ct=<pass|fail>)`. With `--authentic` (rebuild-ops' form,
  which needs `--manifest`) that case exits 3 instead, so a caller can
  tell an authentic mismatch from a refusal.
- `sigsum-submit --rebuild` checks the signature before it logs
  anything. A non-zero exit means nothing is assumed logged; run it
  again.

Hand the attestation, its signature and its proof to the monitor
custodian:

```
tools/sigsum-monitor receive-attestation --state <dir> <attestation> <attestation.sig> <attestation.proof>
```

- `sigsum-monitor: attestation <leaf> from rebuilder <name> for release
  <checksum>: counted`, exit 0: `status` now shows the release with
  `match=yes`, unless another rebuilder's mismatch for it stands
  uncleared (`match=mismatch`).
- `… not counted`, exit 1, with a `mismatch` or a `ct-fail` finding
  (below). Its log entry is accounted for all the same.
- A refusal is exit 2 and changes nothing; the log entry then stays an
  `unaccounted` finding. It is refused unless the attestation parses,
  names an acked release's manifest and that manifest's commit, verifies
  under an enrolled rebuilder's signing key, and carries a proof under
  that same rebuilder's submitter key which both verifiers accept.

What the monitor reports:

| Finding | Meaning | What to do |
|---|---|---|
| `unrebuilt` | an acked release has no counted match seven days after its ack (a migrated ack: after the migrate) | rebuild it. It goes when a match is counted |
| `mismatch` | a rebuild differs from the signed manifest in the named field | treat the release as not built from its source until the difference is explained |
| `ct-fail` | the rebuilder's `make ct` failed at that commit; the match is not counted | find out whether the source or the rebuilder is at fault before relying on the release |

The first deployment's release 2 was made before M11. It is rebuilt at
its own commit all the same: that commit is an ancestor of the v0.3.0 tag
on the signed pre-M11 list.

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
- The monitor does not take captures from the SIEM any more (M11). The
  gateway host's shipper sends it the console as segments, and it keeps
  its own chain anchor, which moves with each stretch that passes, as the
  SIEM's does. More than four checkpoint intervals without a verified
  signed checkpoint is the monitor's `waiting` cause.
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
  cannot write. M11 makes the run a service with a heartbeat; what stays
  is RM11-3 and the missed-heartbeat alarm of the alert service.
- **RM10-5** The DNS token is static and replayable: a captured one can
  burn the quota until the key is rotated.
- **RM10-6** A log or witness outage stops every new bundle, revocations
  included: revoke operationally meanwhile.
- **RM10-7** A host administrator with the signing keys and the old
  package can boot a pre-M10 image, which accepts unlogged bundles;
  M10 neither prevents nor reliably detects it.

- **RM11-1** Root on the gateway host can withhold the latest boot's
  tail, or a whole boot together with a swtpm rollback: treat an
  unexplained `unverified-tail` or `gap` as that.
- **RM11-2** The rebuilder is the owner on another host: a `match` shows
  the build is repeatable, not that a second party saw it.
- **RM11-3** While the notifier is down, alerts are lost until the alert
  service's missed-heartbeat alarm fires: keep that alarm on.
- **RM11-4** The automated session can push to GitHub: no owner host runs
  or trusts a checkout before the signed-tag check.
- **RM11-5** Keys and state made before M11, the tree up to v0.3.0 and
  release 2's code are trusted on procedure, not under the signed-tag
  check.
- **RM11-6** Healthchecks.io notifies on a change of state alone: while
  the check is down after an alert, a later alert reaches its log but no
  one. Act on the first alert, and read the check's log until it is up.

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
