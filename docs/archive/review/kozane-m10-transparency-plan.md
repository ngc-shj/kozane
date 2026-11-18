# Plan: kozane-m10-transparency

M10: every peer-policy bundle and every release Kozane accepts must be
publicly logged and witnessed. A signing key used outside the two-person
process then either fails at the gateway (no proof) or shows up in a
public log a monitor watches. This is the first pillar of the ecosystem
framing the owner agreed on 2026-11-01: independent parties who can check
each other, not a single trusted signer.

The owner fixed the scope on 2026-11-07:

- the public Sigsum log (seasalp, with ginkgo as a second log) and its
  witnesses, not a self-hosted log and not Rekor;
- the submitter's rate-limit token on `jpng.jp` (`_sigsum_v1.jpng.jp`);
- riding along: a libvirt domain (M9 SC51) and the client-level stack
  residue measurement M9 left (M9 D-29).

"Mn Cn" cites a milestone's plan; laws L1–L14 are in
[secureos-pq-vpn-architecture-plan.md](secureos-pq-vpn-architecture-plan.md).
Research sources (checked 2026-11-07) are cited where used; sigsum-go
behaviour is cited from its v1.0.0 source. Review rounds are in
[kozane-m10-transparency-review.md](kozane-m10-transparency-review.md).

Process: contract-first, risk-tiered review, vertical slices with fast
gates, one solo `make check` at the end, then the split self-test.

## Project context

- **Type:** `mixed`. seL4/Microkit image (no_std Rust PDs), host tools,
  a client library, operator tooling.
- **Test infrastructure:** unit, Kani, Verus, bolero, laws, ct/ct-shape,
  MIR, repro, QEMU integration (TCG and KVM), the client suites and the
  gate self-test, all behind a local `make check`. No CI (SC9).
- **Verification environment constraints.** New IDs continue from VE28.
  - **VE2–VE28** (existing) unchanged.
  - **VE29: the public log needs the network and the owner's DNS.**
    Submitting to seasalp needs internet access from a host and the
    `_sigsum_v1.jpng.jp` TXT record, which only the owner can publish.
    `make check` and the self-test never touch the network: gates use the
    local test log (C7) and committed fixtures. Fetching P3's public proof
    and the owner's first submission are `verifiable-local` once each;
    both proofs are committed as fixtures.
  - **VE30: the public witnesses cannot be driven.** Their cosigning is
    observed through real proofs only. Quorum logic is tested with test
    witness keys (C7).

## Objective

1. The `policy` PD accepts a bundle only with a valid Sigsum proof, under
   a pinned trust policy, for exactly that signed bundle.
2. `release verify` and `kozane-vm pin-firmware` accept a release only
   with a valid Sigsum proof for exactly its signed manifest, and only for
   an image built with the production trust policy.
3. The fleet's tooling submits, attaches and keeps proofs, and a monitor,
   holding its own view of each log, reports any logged entry under
   Kozane's submitter keys that a verified ledger or the release ack
   list does not account for, and any gateway root outside its view.
4. Ride-alongs: a libvirt answer for the KVM host (C8); the client-level
   residue measurement (C9).

## Threat model changes

- **New capability for the defender: detection.** An attacker holding a
  bundle or release signing key, or both approvers' keys, can still sign.
  To be accepted the result must now also be logged under the submitter
  key, and a logged entry is public: a monitor that holds its own
  consistent view of the log, a ledger and a release ack list the attacker
  cannot write reports it (C6). Without the submitter key it cannot be
  logged at all, provided the submitter key is held apart from the
  signing keys (D4).
- **New trusted parties, not independent ones.** A 2-of-3 witness quorum
  and one of two logs. A dishonest log alone cannot forge a proof. But
  under `sigsum-generic-2025-1` both logs (seasalp: Glasklar Teknik;
  ginkgo: Mullvad) and all three witnesses share one parent company
  ([announcement](https://www.glasklarteknik.se/post/named-policies-for-sigsum/)),
  so one entity, or one legal order served on it, can show a gateway a
  tree nobody else sees (split view): RM10-1, RM10-3. The gateway's audit
  stream carries the accepted root so a monitor can detect it (C3, C6).
- **New availability dependency.** Every new bundle, including a
  revocation, needs log inclusion and a witness quorum before a gateway
  accepts it. A log, witness or quota outage keeps the previous bundle in
  force: RM10-6, with an operational fallback in the runbook (C10).
- **Image downgrade.** A pre-M10 image accepts proof-less bundles. Booting
  one needs control of the host (trusted, M9 H1) and the old package. The
  pin now binds the media and `RELEASE_SEQ` rises (C5), which closes the
  supported launcher path; against the host administrator itself M10
  neither prevents nor reliably detects a downgrade: RM10-7.
- **Not post-quantum.** Sigsum leaves, tree heads and cosignatures are
  Ed25519 only. The bundle and release signatures stay hybrid
  (Ed25519 + ML-DSA-65); a quantum attacker who forges the transparency
  layer still needs those: RM10-2.
- **Not a rollback defence.** A logged old bundle still verifies; the NV
  version floor (M8) stays the rollback control.

## Feasibility probes (slice 0)

- **P1: Ed25519 strictness.** For each class C7 can build (S + L of a
  valid signature; the identity as R, canonical and as the non-canonical
  `y = 1 + p`; a small-order public key under its own test policy),
  record whether libcrux's HACL* `verify` and sigsum-go v1.0.0 (Go's
  `crypto/ed25519`) accept it. The observed sigsum-go verdict is each C7
  variant's expected verdict; where libcrux accepts more, `sigsum-wire`
  adds the check.
- **P2: sigsum-go v1.0.0 in the dev image.** The dev image has no Go
  toolchain. Add one, pinned by hash, and build `sigsum-key`,
  `sigsum-submit`, `sigsum-verify` and `sigsum-token` (and `sigsum-monitor`
  if v1.0.0 ships one) from source at the tagged commit; and add
  `openssh-client` from the image's pinned apt snapshot (C6's `ack` uses
  `ssh-keygen -Y`; the dev image has none), `--network host`
  for the module fetch. The arm64 (gx10, z1mn) and amd64 (ul9c) images
  all get them (R16). Every error of `sigsum-verify` exits 1
  (`log.Fatal`), so record the refusal messages that tell a proof refusal
  from a usage or IO error. It is always invoked as
  `sigsum-verify -k <submitter key file> -p <policy file> --raw-hash`,
  with exactly the one submitter key, never resolving a named or key-file
  policy.
- **P3: a public proof with a public message.** A proof only verifies
  against its 32-byte message (checksum = `SHA-256(message)`), which a
  log never serves. Pick a seasalp entry whose message is public (the
  hash of an artifact its owner publishes with the proof), and commit the
  message, its source, the third party's published submitter public key
  (C1 step 4 and `sigsum-verify -k` need it) and the proof together; the
  fixture asserts the
  message hashes to the logged checksum. Its size checks C1's
  `PROOF_MAX`, and its cosignature lines show what witnesses seasalp
  returns and in what order. If no such entry is found, P3 records that,
  and production-policy acceptance before OWN is withdrawn in this plan
  (the Testing strategy and C1, C7 say so), not shipped as a skipped
  fixture.
- **P4: a local log.** Whether sigsum-go (or log-go) can run a local log
  and witness for the scenario rehearsal. Not gating.
- **P5: migration through the selection machine.** Recorded once, not
  gated: on a test gateway, the v0.2.0 release (M9 image) with proof-less
  N in both slots; write N with a proof into the inactive slot (the M9
  PD reads it as Malformed and keeps serving the other); boot the M10
  image (it serves the proofed slot). The code walk already confirms each
  step (review round 2); C3's migration case gates the M10 half.
- **P6: libvirt and `kozane-vm`.** Whether a libvirt domain can run
  `kozane-vm` at all: libvirt drives its emulator over QMP, and
  `kozane-vm` has none and renders its own argv. Decides C8's form.
- **P7: submit-to-proof latency.** Time from `sigsum-submit` to a proof
  carrying a quorum on seasalp, a few samples (owner, network). Checks the
  M8 15-minute revocation budget (RM10-6).

## Decisions

- **D1: Sigsum proof v2, verbatim.** The proof is the
  [sigsum-proof v2](https://git.glasklar.is/sigsum/core/sigsum-go/-/blob/main/doc/sigsum-proof.md)
  text format, unchanged, so sigsum-go verifies the same bytes.
- **D2: what is logged.** The Sigsum message for a bundle is
  `SHA-256("kozane-bundle-v2\0" ‖ slot[..sig_end])`, where
  `sig_end = sig_start + 64 + 3309` is the end of `sig_mldsa65` as
  `policy_wire`'s walk computes it (`sigs_end`). For a release it is
  `SHA-256("kozane-release-v1\0" ‖ manifest ‖ manifest.sig)`. The domain
  strings keep a bundle digest from ever matching a release digest. The
  leaf's checksum is `SHA-256(message)`, as in Sigsum.
- **D3: the proof lives in the slot's zero tail; the format does not
  change.** `format` stays 1. After `sig_mldsa65`, the tail that M8
  requires to be zero becomes `proof_len u16 ‖ proof ‖ zero tail`. A slot
  with `proof_len = 0` and an all-zero rest is exactly an M8 slot, so
  every existing slot, ledger entry and signed head stays valid, and an
  already-deployed head N can be logged and given a proof afterwards
  without a re-issue (which the ledger forbids). The signatures do not
  cover the proof (it is self-authenticating), and PCR 9 measures the
  whole slot as before; re-attaching a fresher proof changes PCR 9 for the
  same bundle, harmless while PCR 9 is unsealed (M8). An M8/M9 PD reads a
  proofed slot as Malformed (non-zero tail): fail-closed.
- **D4: a submitter key of its own, held apart.** The Sigsum leaf is
  signed by a dedicated Ed25519 submitter key, not by the bundle or release
  signing keys. It lives on a different host and custodian from the
  signing keys; otherwise one host compromise yields both and only
  detection remains. Its public key is pinned in the gateway's config and
  the host's `/etc/kozane/release-keys/`. The DNS token is made with this
  key (`sigsum-token`, P2), so rotating it also rotates the token.
- **D5: stateless verification at the gateway, state at the monitor.**
  The gateway keeps no log state (no stored checkpoint, no consistency
  proof): an NV checkpoint would cost a new index, its provisioning and a
  write path, and with log and witnesses under one parent (RM10-3) it
  would not remove the split-view risk anyway, only narrow it. Instead the
  gateway reports the root it accepted (C3) and the monitor (C6) is the
  stateful party: it keeps a checkpoint per log, checks consistency and
  freshness, and checks gateway roots against its view. A split view
  shown to a gateway is then detectable, not prevented: RM10-1.
- **D6: the trust policy is a pinned build input, checked on the image.**
  Production pins Sigsum's named policy `sigsum-generic-2025-1` (two
  logs, three witnesses, 2-of-3), whose content "should not change"
  except through a code change in sigsum-go
  ([announcement](https://www.glasklarteknik.se/post/named-policies-for-sigsum/));
  pinning by content makes that moot. The gateway takes the policy and
  the submitter key from its compiled config (`[transparency]`), like
  `[policy]`'s keys, so `make test` boots the shipped PD code with the
  test policy from run.py's config. The config build renders them as one
  fixed-layout trust blob in the image (C2). The guard is on the image,
  from public files: one Rust check, run by `release.py make`,
  `release.py verify` and `pin-firmware`, requires the blob to equal the
  one the verifier binary expects, and the binary's build (shipped or
  test-seams) fixes which policy that is (C2, C5). The pin binds the
  media, so the launcher boots only the image that check passed. The
  production path is the KVM host with a pinned release (M9); a
  `make run` QEMU node is a development path.
- **D7: our own verifier.** `sigsum-wire` is in-tree no_std Rust on
  libcrux (SHA-256, Ed25519), the crates the `policy` PD already links.
  Not the `sigsum` crate: it needs `alloc` and uses ed25519-dalek's
  non-strict verify (sigsum-rs 0.4.0, `src/crypto.rs`).
- **D8: sigsum-go is the oracle, with expected verdicts per verifier.**
  Every proof the gates use carries an expected verdict for `sigsum-wire`
  and one for `sigsum-verify`, each must equal its own, and every
  `sigsum-wire` refusal names its expected `Reject` variant. They differ
  only where `sigsum-wire` is stricter, and these asymmetries are listed:
  a `version=1` proof, uppercase hex, more than `COSIG_MAX` cosignature
  lines. Nothing sigsum-go refuses is accepted by `sigsum-wire`.
- **D9: the monitor is a report, not a gate, on its own host.** It runs
  where neither the signing-key nor the submitter-key custodians can
  write, on demand or from cron, and exits 0 (all accounted for),
  1 (unaccounted entries, unseen roots, an old-release acceptance) or
  2 (could not examine).

## Contracts

### C1 — `sigsum-wire`: the proof verifier (Critical tier)

- **Signature:**
  `sigsum_wire::verify(proof: &[u8], message: &[u8; 32], submitter: &[u8; 32], policy: &Policy) -> Result<Accepted, Reject>`,
  with `Accepted { log: u8, size: u64, root: [u8; 32] }` (`log` is the
  index into the policy's log list) and a closed `Reject` enum, one
  variant per check below. `Policy` is a const-constructible table of
  logs, witnesses, groups and a quorum. `sigsum_wire::render` writes a
  parsed proof back to bytes (bolero's round trip, C4's canonicalisation).
- **Checks, all of them, in this order** (sigsum-go's order: leaf, tree
  head and cosignatures, inclusion):
  1. Length: more than `PROOF_MAX` bytes is refused before parsing.
  2. Strict parse: D1's grammar, `version=2` only; lowercase hex;
     decimals without leading zeros and at most `2^63 − 1` (sigsum-go's
     `ParseUint(s, 10, 63)`); LF only; no unknown or duplicate keys;
     nothing after the last line; at most `COSIG_MAX = 16` cosignature
     lines in any order and at most 63 `node_hash` lines (sigsum-go's
     `proofSizeLimit`). A cosignature key hash appearing twice is a
     parse `Reject`, as in sigsum-go (`ParseCosignatures`). `size = 0`
     is refused; a size-1 proof has no inclusion section.
  3. `log=` names a policy log.
  4. The leaf: key hash equals `SHA-256(submitter)`; its signature
     verifies over `"sigsum.org/v1/tree-leaf" ‖ 0x00 ‖ SHA-256(message)`.
  5. The tree head: its signature under that log's key over
     `"sigsum.org/v1/tree/<lowercase hex SHA-256(log key)>\n<size>\n<base64 root>\n"`,
     the origin taken from the policy's log key, never from the proof.
  6. Cosignatures: each line under a policy witness's key over
     `"cosignature/v1\ntime <ts>\n" ‖ <the tree head text of step 5>`. A
     witness not in the policy is skipped; a policy witness's bad
     signature is not counted and does not abort. Then the quorum.
  7. RFC 9162 inclusion of `H(0x00 ‖ leaf)`, where `leaf` is the 128
     bytes `checksum ‖ signature ‖ key_hash`, at `leaf_index < size`, path
     length exactly that of the index and size; a size-1 tree's root is
     the leaf hash.
- **`PROOF_MAX`** is derived from the grammar: the fixed lines with
  19-digit decimals, `COSIG_MAX` cosignature lines, 63 `node_hash` lines,
  rounded up to a 256-byte multiple. The plan records the largest
  grammatical proof's exact length `L_MAX ≤ PROOF_MAX`; P3's proof must
  fit; render (C3) keeps `2 + PROOF_MAX` free.
- **Control class:** fail-closed verification gate. Adjudication authority:
  the proof bytes and the given policy; nothing else is consulted.
- **Invariants (app-enforced):** no proof is accepted that sigsum-go
  v1.0.0 refuses (D8, P1); `verify` never reads past `proof`; a witness
  counts at most once.
- **Forbidden patterns** (check-pins rules with self-test cases, C11):
  - `pattern: ed25519_dalek in crates/sigsum-wire — reason: D7, one Ed25519 implementation`
  - `pattern: extern crate alloc in crates/sigsum-wire — reason: no_std without alloc in the PD`
- **Acceptance:** unit tests per check, each refusal asserting its
  `Reject` variant and paired with its accepted neighbour. Boundaries:
  the largest grammatical proof (`L_MAX` bytes, built by C7's synthetic
  path mode) accepted and `PROOF_MAX + 1` bytes refused by step 1;
  `2^63 − 1` accepted, `2^63` refused; 63 nodes accepted, 64 refused;
  `leaf_index = size − 1` accepted, `= size` refused; a size-1 tree; a
  path one node short and one long; quorum exactly met accepted, one
  short refused; a duplicated cosignature refused and the same proof
  without it accepted; an extra unknown witness accepted; a bad known
  cosignature with quorum still met accepted, with quorum short refused;
  cosignatures in another order accepted. If P3 found an entry: P3's
  proof accepted under the
  production policy with its message, and refused with the message's
  first byte flipped (step 4). Kani on the inclusion index arithmetic
  (no overflow, path length exact). bolero on the parser (never panics;
  `render(parse(p)) = p` on C7's committed proofs as seed corpus). The C7
  differential suite.

### C2 — The trust policies and the image check (Major tier)

- **Texts:** `sigsum_wire::policy::parse(text) -> Policy` (Sigsum's policy
  text); the vendored production text
  `crates/sigsum-wire/policy/sigsum-generic-2025-1.policy` (sigsum-go
  v1.0.0 `pkg/policy/builtin/`); the test policy text, rendered by
  `tools/sigsum-testlog` from its seed, the one source of both the keys
  the generator signs with and the text run.py's config and
  `sigsum-verify` read.
- **The trust blob.** `sigsum_wire::blob` defines one fixed-layout
  encoding of a trust configuration: magic `KZTP`, version, the policy
  (logs, witnesses, groups, quorum) and the submitter key. `crates/config`
  renders it from `[transparency]` as a `pub const TRUST_BLOB` (a const
  in the library, so the eleven PDs that link `config` carry no copy);
  `crates/pds/policy/src/main.rs` alone declares
  `#[used] static TRUST: [u8; N] = config::TRUST_BLOB`, as it declares
  `FAULT_INJECT_VARIANT`. `blob::decode` requires `KZTP` and the version
  at offset 0 and is the only way the PD gets a `Policy`; its comparison
  must not leave a second contiguous `KZTP` in the PD's rodata (the
  magic-count check on the real image shows it). Host tools
  render the same encoding from a policy text and a submitter key.
- **The PD-reads-`TRUST` rule** (check-pins): in `crates/pds/policy`,
  exactly one `blob::decode(` call, its argument `&TRUST`, and no
  `Policy {` literal, `policy::parse` or other `KZTP`; `TRUST` declared
  nowhere but `pd-policy`. Zero `decode` calls is a named refusal.
- **The image check, one implementation:** `release::check_image(image,
  expected_blob)` in `tools/release`, exposed as `release check-image`.
  The image must hold the `KZTP` magic exactly once, and the blob there
  must equal `expected_blob` byte for byte. The expected blob is built
  inside the verifier binary from its compiled policy (production in a
  shipped build, test under `test-seams`, C5) and the submitter key it is
  given (the release keys directory, C5). No Python copy exists;
  `release.py`, the image-check gate and `verify_release` all call it.
- **Control class:** fail-closed verification gate against an image built
  from a non-production `[transparency]`, including a self-made policy
  with attacker keys, or pinning an unwatched submitter key. It does not
  stop a modified build that embeds the production blob as a decoy and
  verifies with something else; that is detected by the release log and
  the monitor (C6), and prevented only by independent rebuilds (SC55).
- **Default config.** `config/gateway.toml` carries `[transparency]` with
  the vendored production policy and an all-zero placeholder submitter
  key (committed as `config/placeholder-submitter.pub`) from the slice
  that adds the check. `check_image` compares bytes and applies no
  non-zero rule; the PD refuses the zero key, and `release.py make` and
  `verify_release` refuse a keys directory whose `sigsum-submitter.pub`
  is all zero. An absent `[transparency]` renders a blob with an empty
  policy, which the check refuses and the PD refuses.
- **The `image-check` gate** (C11) runs the shipped `release` binary
  (`release-tool`, `--build-info` exactly `SEAMS=0`) with
  `config/placeholder-submitter.pub` on `repro`'s real default-config
  image; a missing binary, a seams binary or a missing key file is a
  named refusal.
- **Host-binary leak check** (`make leak-check`, after `host-launcher`,
  `release-tool` and `policy-tool`): the shipped `kozane-vm`, release
  verifier and `policy` tool hold no test log or witness key as raw bytes,
  lowercase hex (policy text) or base64 (OpenSSH key files). A missing or
  unbuilt binary is a named refusal.
- **Invariants:** the vendored file's SHA-256 is pinned; the production
  blob equals the encoding of the vendored file (re-rendered and
  compared); the test policy text in the tree equals the generator's
  render.
- **Acceptance:** allow: the default-config image with the placeholder
  key passes the shipped binary; the real PD source passes the
  PD-reads-`TRUST` rule; the shipped host binaries pass the leak check.
  Deny, a self-test mutation each: the same image with another key; the
  seams binary on it (it expects the test blob); `decode(&OTHER)`; a
  `Policy` literal in the PD; a decoder without the magic check (a unit
  test decoding a blob with no magic); the static placed in `config`
  (magic eleven times); an operator keys directory holding the zero key
  refused by `release.py make`; the
  vendored file's hash; the production blob's re-render; the test
  policy's re-render; magic absent; magic twice (overlapping counts as
  two); one blob byte flipped; a different submitter key; the PD reading
  a const other than `TRUST`; the leak check finding a test key raw, as
  hex (an `include_str!` of the test policy) and as base64, each its own
  case; a seams-built binary refused by the leak check. An unreadable
  image or vendored file is a named refusal. Parser fixtures: the
  production and test files parse; an unknown directive, a duplicate
  name and a quorum naming an undefined group are refused.

### C3 — The proof trailer and the `policy` PD (Critical tier)

- **The trailer (D3):** `policy_wire`'s structural walk reads
  `proof_len u16` after `sig_mldsa65`, requires `proof_len ≤ PROOF_MAX`,
  and requires every byte after the proof to be zero. `proof_len = 0` with
  a zero rest is valid structure (sign, diff, ledger entries and every M8
  slot pass through it). Proof presence is required only where a slot is
  adjudicated: the PD's `judge`, `policy slot`, `policy verify --slot`
  and `tools/provision` (through its `verify --slot` call) (C4).
- **The PD:** `judge` runs split, both signatures, parse (fleet), then the
  proof: D2's message over `slot[..sig_end]` and C1 with the config's
  submitter key and trust policy. A slot whose signatures and parse pass
  but whose proof is absent or refused is the `SlotView::BadSignature`
  view, with `refused = Some(Reject::Unlogged)`. `Reject::Unlogged` is
  appended at code 12 (so `POLICY_STATE_REFUSED = 11` holds), has
  `BadSignature`'s rank, and `classify` never produces it; `select`,
  `after_state`, `after_advance` and the I5.3 proofs are unchanged.
  `POLICY_REASONS` becomes 13; the last policy code is
  `POLICY_REJECTED_UNKNOWN = 0x0320 + 2 × 14 = 0x033c`, still below the
  `0x0340` assert. An absent `[transparency]` renders an empty policy and
  a zero submitter key, which the PD refuses before calling C1, as it
  refuses zero `[policy]` keys.
- **Audit:** values ride in `Record.a` only; `b` stays the producer's
  lost count. An accepted slot emits, one line per record, in block
  `0x03b0`: `PolicyLogged` at base + log index (`a` = size low 32 bits),
  `PolicyLoggedSizeHigh` (`a` = size high 32 bits), and eight
  `PolicyLoggedRoot` records (index in the code, `a` = 4 root bytes
  big-endian); each range keeps an unknown code, and all codes are
  asserted inside `0x03b0..0x03c0`. `tools/audit-verify` assembles a group
  only from consecutive records of the policy source and names an
  incomplete, interleaved or out-of-order group as a failure. The policy
  log page grows from 8 to 24 records (`log::SLOTS`, inside the 0x1000
  `audit_policy` region), with a const assert that a boot's worst case
  (15 records) fits.
- **Control class:** fail-closed verification gate. Adjudication
  authority: the slot bytes U-Boot measured into PCR 9.
- **Invariants:** a slot the PD reports verified carries a proof C1
  accepted for its own `slot[..sig_end]` (app-enforced in the PD, with a
  Kani harness over the walk's trailer bounds: `sig_end + 2 + proof_len ≤
  BUNDLE_MAX`, tail zero); the proof is read from the measured slot, never
  from elsewhere.
- **Member set (R42):** derived by
  `grep -rn "walk(\|header(\|contents(\|open(\|split(\|sig_mldsa65\|bundle_walk\|BUNDLE_MAX\|KZPP\|SIG_MLDSA65"`
  over `crates/ host/ tools/ tests/`, each member classed as reading the
  trailer, hashing the whole slot (consistent with PCR 9), or not reading
  past `sig_end`:
  - reads the trailer: `crates/policy-wire` (walk, Kani proofs),
    `crates/pds/policy`, `tools/policy` (`ledger.rs`, `slot`,
    log-attach, `ledger restore` through `copy_ledger_tree`;
    `approve-restore` reads the copy and copies nothing),
    `tools/provision`, `tests/integration/run.py`
    (`bundle_walk`, the bundle builder, `half_bad`, the slot-A compare
    against `fleet.v0`, which becomes the composed slot);
  - hashes the whole slot: `tools/measure.py` (`expected_pcr9`),
    `tests/tools/test_measure.py`;
  - not past `sig_end` or zero slots only: `tools/policy/src/wire_header.rs`,
    `diff.rs`, `peers.rs`, `crates/policy-client` and its users in the
    ingress, data, inner, pq and hs PDs, `crates/limits` (its tests gain
    `2 + PROOF_MAX`), `tools/package`, `tests/tools/test_package.py`;
  - edited for anchors: `tools/check-selftest` (the `policy-*` cases),
    `tests/tools/test_policy.py` (its `verify --slot` callers, `Ctx`),
    `test_provision.py`, `test_release.py`, run.py's `Fleet` and release
    key setup: each key directory a fixture makes gets the C7 test
    submitter's `sigsum-submitter.pub` copied in (keygen tools never write
    it, D4).
- **Render headroom:** `policy render` refuses a bundle leaving less than
  `2 + PROOF_MAX` bytes before `BUNDLE_MAX`; the largest renderable bundle
  with the `L_MAX` proof attached is accepted.
- **Acceptance (integration, run.py's test-policy config; every suite
  that boots a bundle, main, kzc and kvm, signs it and attaches a test-log
  proof through `policy slot`):**
  - allow: a bundle with a valid test-log proof boots, serves and prints
    `policy: ready`; its ten `policy logged` lines give the test log's
    index, the size and the root, and the boot's `lost` total is
    unchanged;
  - deny, single slot: no proof; a proof for another bundle; a release
    proof offered for a bundle; a witness short of quorum: each gives
    `unavailable reason=BadSignature` with `rejected slot=X
    reason=Unlogged`, and the boot is unserved; two slots: the same
    with N−1 valid in the other slot gives `accepted version=N-1` and the
    rejected line;
  - tie: a real bad signature in one slot and an unlogged N in the other
    both give `BadSignature`; the needles match the per-slot line;
  - every existing negative fixture (`half_bad` and the like) logs its own
    tampered prefix, so only its targeted check refuses it, and its
    self-test needle still names that check;
  - migration: proof-less N in one slot and N with a proof in the other:
    the M10 image serves the proofed slot; both proof-less: unavailable,
    with an `Unlogged` line per slot;
  - unit: the log page accepts exactly `SLOTS` pushes and refuses one
    more; size `2^32` renders high 1, low 0.
  - Self-test cases: one per refusal; `Unlogged` mapped to Valid; the
    per-slot reason dropped; a root record written into `b`; root record 7
    dropped; size-high dropped; `SLOTS` back to 8; and every existing
    `policy-*` case re-run with its needle.

### C4 — Fleet tooling: submit, attach, keep (Major tier)

- **`policy` tool:**
  - `sign` writes a proof-less ledger entry, as today; `entries/<v>.bin`
    is never rewritten.
  - `log-attach --ledger L --keys-pub K --version v --proof <file>` keeps only policy
    witnesses' cosignatures, checks the canonical proof against entry v
    with C1 and with `sigsum-verify` (D8), and stores it as
    `proofs/<v:010>.proof`.
  - `slot --ledger L --keys-pub K --version v --out <file>`, the one composer, builds
    `entry[..sig_end] ‖ proof_len ‖ proof ‖ zeros` from a verified ledger
    copy and checks the result with C1 before writing it.
  - `verify --ledger` re-checks every proof present, under the current
    `sigsum-submitter.pub` or any `sigsum-submitter.retired-<n>.pub` in
    `--keys-pub`, so history survives a submitter rotation; `slot`,
    `verify --slot`, `log-attach` and provision's head check accept the
    current key only. A key listed both current and retired is refused as
    ambiguous; an unreadable or all-zero retired file is a named refusal.
    Entries without a proof stay valid history: they can never reach a
    gateway, since the PD refuses a proof-less slot. The key is required
    even for a ledger holding no proofs (a missing input is never
    "nothing to check").
  - `ledger restore` copies `proofs/` too (`copy_ledger_tree`), into a
    sibling staging directory, runs the full `verify --ledger` check there
    (chain, signatures and proofs, on the copied bytes), then renames the
    staging directory to `--dir` without replacing anything
    (`RENAME_NOREPLACE`; a refused rename is a refusal); on a refusal it removes the staging directory and `--dir` is
    never created; an existing `--dir` is refused before any copy.
    `approve-restore` reads the copy (the same chain and proof check) and
    copies nothing. A copy without `proofs/` is valid proof-less
    history.
- **`tools/provision`** writes the composed slot and runs `verify --slot`
  on those bytes; it refuses a head without a proof.
- **Trust policy of the tool:** compiled in, production by default; the
  test policy only under a new `test-seams` feature of `tools/policy`,
  built by `make policy-seams` into its own target directory (run.py's
  integration build of the tool adds it, and so does
  `test_policy.build_binary(pin)`, whose genesis-pinned binary
  `test_provision.py` passes as `--policy-bin`). `make policy-seams`
  serves the unpinned tool tests and the monitor's tests. `--build-info`
  prints `SEAMS=`; `provision` requires `SEAMS=0` from its default
  `POLICY_BIN` and `SEAMS=1` from `--policy-bin`; missing build info is a
  named refusal. The gateway PD stays the control.
- **Submission:** `tools/sigsum-submit` wraps sigsum-go's `sigsum-submit`
  for both D2 messages (`--bundle <ledger> <v>` or `--release <dir>`),
  with the submitter key path and the DNS token domain from a config file
  (default `jpng.jp`); it never runs inside `make check`.
- **Submitter key:** generated with `sigsum-key`; outside the repo
  (refused inside it, as `release` refuses), on its own host (D4). Its
  public half goes into `config/gateway.toml` (`[transparency]`, with the
  trust policy file), `/etc/kozane/release-keys/sigsum-submitter.pub`,
  and the `policy` tool's `--keys-pub` directory as
  `sigsum-submitter.pub`, read the way C5 reads it. Every `policy` command
  that runs C1 (`log-attach`, `slot`, `verify --slot`, `verify --ledger`,
  `ledger restore`, `approve-restore`, and provision's and the monitor's
  calls) takes the key from there; the
  tool compiles in the trust policy only, never the key. An absent,
  unreadable or all-zero `sigsum-submitter.pub` is a named refusal, never
  "no proof". The PD still takes its key only from `TRUST`.
- **`verify --slot`** requires a proof and runs C1 after the signature,
  header, fleet and package-node checks: `proof_len = 0` with an all-zero
  rest is the named no-proof refusal; `proof_len = 0` with a non-zero
  tail is the structural trailer refusal; any `proof_len > 0` goes to C1.
  `test_policy.py`'s allow callers (`case_allow_sign_v1`,
  `case_package_node_in_fleet`, the S5-1 approve-restore precondition)
  verify a slot composed by `slot` from a C7 proof attached by
  `log-attach`, with the seams binary and the test submitter key, keeping
  `rc == 0` and their needles; the deny caller
  (`case_package_node_differs`) keeps its needle on a proofed slot.
- **`sigsum-verify` dependency:** at a fixed path from P2 (a test seam
  names another); missing, not executable, a usage error, a version other
  than v1.0.0, or an unrecognised refusal message is a named refusal,
  never a pass.
- **Control class:** fail-closed verification gate for `log-attach`,
  `slot`, `verify --slot`, `verify --ledger`, `ledger restore`,
  `approve-restore` and `provision`.
- **Acceptance (C7's test log, seams tool):** the genesis-pinned
  non-seams binary (below) refuses a test-log proof with C1's refusal
  text, not a genesis or path refusal, red-proved by deleting the proof
  check in that build; the pinned seams binary is
  accepted by provision `--policy-bin` and the pinned shipped binary
  refused there as `SEAMS=0` (built into its own pinned non-seams target
  directory, never `build/policy/target`); a seams binary at the default path is
  refused by provision (built in a temporary copy of the tree, see C11);
  attach accepts a matching proof and
  refuses one for another version; `slot` composes a head with a proof;
  provision writes it, and refuses a head without a proof and v−1's proof
  filed at v; an unreadable or missing proof file is a named refusal; a
  ledger whose proofs are all correct re-verifies, one with a proof
  swapped between versions is refused; a stub `sigsum-verify` disagreeing
  with C1 either way is refused; a missing `sigsum-verify` is refused
  loudly; a stub `sigsum-submit` asserts the wrapper's argv (key path,
  token domain, message); a submitter key inside the repo is refused.
  `verify --slot`'s own C1, before OWN: a proof-less slot (no-proof
  refusal); `proof_len = 0` with a non-zero tail (structural refusal); a
  slot hand-spliced byte by byte with v−1's proof under v's prefix (C1's
  text), each paired with the proofed allow on the same fixture;
  red-proofs: the no-proof check deleted, `verify --slot`'s C1 call
  deleted. The submitter key, for each C1-running command (`log-attach`,
  `slot`, `verify --slot`, `verify --ledger`, `ledger restore`,
  `approve-restore`, provision through `--policy-bin`): absent, all zero,
  and unreadable (mode 000, set explicitly), each with its own refusal
  text and nothing written (no `proofs/` file, no `--out`, `--dir` not
  created, the head byte-identical and no approval written); the
  `verify --ledger`, `restore` and `approve-restore` absent-key cases run
  on a ledger with no proofs (red-proof: the key loaded only when a proof
  exists); the same directory with the test key
  accepts; a key non-zero in one byte goes on to C1; red-proofs: a
  missing key treated as no proof, the zero check dropped. Rotation: a
  ledger with v1 proofed under a retired key and v2 under the current one
  verifies and `slot` composes v2; v2 under a key in neither file is
  refused; `slot` of v1 under a retired-only key is refused with its own
  text; a key listed both current and retired, an all-zero retired file
  and an unreadable retired file, each refused by `verify --ledger` with
  its own text; red-proofs for the retired acceptance, the current-only
  rule, the ambiguity check and the retired zero check.
  Restore: a restored ledger's head composes with `slot`; a copy with a
  proof swapped between versions is refused by `restore`, the target not
  created and no staging directory left; red-proofs for the `proofs` copy
  and the re-check.
  Targeted denies over proofed ledgers (the C3 rule, carried to
  `test_policy.py`): every deny asserts its own check's text, and every
  ledger-level call (`verify --ledger`, `restore`, `approve-restore`) on
  a proofed ledger runs the seams binary (`case_allow_sign_v1`'s
  `verify --ledger` keeps "version 1"). `case_approve_restore_of_an_unsigned_copy`
  removes `proofs/` from its copy after the precondition, asserts "the
  ML-DSA-65 signature does not verify" with the head byte-identical and
  no approval written, is paired with the unflipped copy, also without
  `proofs/`, accepted, and is
  red-proved by verifying the chain without keys.

### C5 — Releases (Major tier)

- **Offline make, then attach.** `release.py make` stays offline and
  writes no proof. `release.py attach-proof <dir> <proof>` adds
  `manifest.sigsum-proof` after checking it with C1 and `sigsum-verify`.
  `release.py verify` and `kozane-vm pin-firmware` require it.
- **One adjudicator.** `release::verify_release(keys, manifest, sig,
  proof, image, desc)` in `tools/release` (the function `pin.rs` already
  calls) checks both signatures; `published.img` and `boot.desc` against
  the signed `loader_img_sha256` and `boot_desc_sha256`; C2's image check
  against the blob of its compiled policy and `keys/sigsum-submitter.pub`;
  then D2's release message under C1. `release.py make` runs
  `release check-image` before signing; `release.py verify` and
  `pin-firmware` call `verify_release`.
- **The pin binds the media.** `pin-firmware` reads `published.img` and
  `boot.desc` from the release (`O_NOFOLLOW`, bounded by `MEDIUM_MAX`),
  and the pin gains `loader_img_sha256` and `boot_desc_sha256`. The
  launcher's `open_inputs` refuses media whose sealed copy's digest
  differs, as it already does for the firmware. An M9 pin (two keys, no
  media digests): the launcher refuses it with a named "re-pin" message;
  `pin-firmware` reads it as the current pin for its `release_seq` floor
  only and writes the M10 shape, so the migration's re-pin keeps the
  floor. A pin of neither shape is refused by both.
- **`RELEASE_SEQ` rises** to 2 (`crates/release-seq`).
- **The manifest gains `seams`,** a required 13th key in sorted position,
  canonical `0` or `1`. A v0.2.0 manifest fails as `Missing(seams)`.
- **Keys on the host.** The release keys directory (and
  `/etc/kozane/release-keys/`) gains `sigsum-submitter.pub`, read through
  the same checked descriptors.
- **Seams.** The test policy is compiled only into test-seams builds:
  `tools/release`'s new `test-seams` feature, built by `make
  release-seams` into its own target directory, and `kozane-vm`'s
  existing `test-seams`, which enables `release/test-seams`. Both print
  `SEAMS=1` in `--build-info`. `release.py` runs `RELEASE_BIN` only after
  its `--build-info` prints exactly `SEAMS=0`; `--release-bin <path>`
  (tests only) requires `SEAMS=1` there, and then `make` writes
  `seams=1`. A shipped `verify_release` refuses `seams=1`, and,
  independently, refuses the test-policy image by its blob. Missing or
  unparsable build info, a non-zero exit or a timeout is a named refusal.
  No flag selects a policy; the binary's build does.
- **Control class:** fail-closed verification gate.
- **Acceptance:** under the seams verifier (`test_release.py`, whose
  synthetic images carry the test blob; run.py's main-suite release step
  and the KVM suite's release build and `manifest_fields`, all through
  the seams binary; `pin_firmware.rs` with `kozane-vm` seams): a
  test-log proof is accepted by `verify` and by `pin-firmware`, and the
  pinned media boot. Deny, each its own case asserting its own refusal
  text, by `verify` and by `pin-firmware`: no proof; a proof for another
  manifest; a bundle proof offered for a release; a broken quorum; an
  older `release_seq` (a manifest carrying `seams`); a v0.2.0 manifest
  (`Missing(seams)`); `seams=2`, `seams=01`; an image or desc digest
  mismatch; an image over the bound, or missing (named refusals). By
  `release.py` only: a seams binary at `RELEASE_BIN` and `--release-bin`
  with a `SEAMS=0` binary, both built in a temporary copy of the tree
  (C11). By the non-seams `tools/release` unit tests on `verify_release`
  (the function `pin.rs` calls; a check-pins rule keeps that call), each
  paired with its seams allow: the test-policy image refused by blob; a
  `seams=1` manifest refused by field. M9 pin: M9 pin at seq 1 plus an
  M10 release at seq 2 is pinned in the 4-key shape, mode 0600; at seq 3
  plus a release at seq 2 refused ("below the pinned"), pin unchanged;
  an equal seq accepted; the launcher with an M9 pin refuses by name and
  QEMU does not run. The existing negatives (`case_manifest`,
  `case_other_key`) still fail on their signature check, with their
  needles; `case_release_seq_missing` still names `release_seq`.
  Production allow: none can be built before OWN (a production proof
  cannot be minted locally, and P3's is not a Kozane manifest). Until
  then the shipped path's accept side is covered only through the code it
  shares with the seams allow. OWN adds the owner's first real release
  (the whole release directory committed): accepted by the non-seams
  `tools/release` unit test calling `verify_release` (the function
  `pin.rs` calls; it does not compare against the current `RELEASE_SEQ`,
  so the fixture stays valid after later bumps), refused there with one
  byte of the proof's leaf signature flipped and with cosignatures
  removed to one below quorum (each asserting C1's refusal text), and,
  separately, with one manifest byte flipped (asserting the signature
  refusal). `pin-firmware` under production cannot run in a gate (the
  shipped launcher has fixed root-owned paths, and the seams launcher
  carries the test policy); it is a recorded owner step on the real host
  (scenario 1, VE29). Malformed pins: a 3-key pin and
  a pin with an unknown key are refused by `pin-firmware` (pin unchanged)
  and by the launcher (QEMU not run); the floor is red-proved separately
  for the M9 and the M10 pin shape (`pin-firmware-older` re-anchored).
- **Existing fixtures rebuilt** (each deny gains its needle):
  `tests/stubs/check_launch.py` (checks the media digests too);
  `pin_firmware.rs` (`set_pin`, `release()` with real media whose digests
  are signed, `seams=1`, a C7 proof, `sigsum-submitter.pub`, the test-blob
  image); `launcher.rs` (`node()` writes a 4-key pin over its media; a
  media-mismatch deny for the image and for the desc, each paired with
  its allow); run.py's `test_kvm_launcher` (the 4-key pin from the
  manifest's digests); `tools/release/src/tests.rs` (13-key manifests,
  the sorted `seams` line); check-selftest's `pin-firmware-unsigned`
  re-anchored on the new `verify_release` call, its needle confirmed;
  new self-test cases for the proof check and the media check dropped
  from `pin-firmware`.

### C6 — The monitor (Major tier)

- **Custody.** The monitor and its state live on a host neither the
  signing-key nor the submitter-key custodians can write (D9); only the
  monitor's custodian runs `init`, `enrol`, `ack` and `clear <finding>
  --reason <text>` (removes one finding by its id and appends (id, time,
  reason) to an append-only cleared log that every run reports; an
  unknown id is a named exit 2 with state unchanged). Routine operation
  never needs `clear`: `ack` removes its own release's findings (below).
  The releaser
  *requests* an ack.
- **State, per subject** (`tools/sigsum-monitor init`):
  - per policy log: size 0 or an owner-recorded checkpoint;
  - the watched submitter key hashes: every key pinned by a deployed
    gateway or host until retired (rotation leaves two);
  - per gateway: its `audit.pub`, its `fleet_id` and node name, and
    either its last `anchor:` line or its provisioning record
    (`tools/provision`'s), plus the captures received since that anchor;
  - per fleet: the provision record keys (the content of that fleet's
    `tools/provision-record-keys`; `verify_record` called with no delete
    keys), and the policy `keys-pub` directory (bundle keys and submitter
    keys, current and retired) the monitor passes to `policy verify
    --ledger`, never the delivered copy's own;
  - the release ack list, the release keys directory (with
    `sigsum-submitter.pub`) and the owner ack key's allowed-signers file;
  - the findings file: every exit-1 finding, reported on every run until
    the custodian clears it;
  - per capture, its examined outcome.
  The state is one directory replaced by rename, so the ack list and the
  findings file change in one atomic step.
  Missing or unreadable state, of any subject or the findings file, is a
  named exit 2.
- **`enrol`,** one gateway at a time, atomically, leaving log checkpoints,
  the ack list and other gateways unchanged. Three cases, because
  `tools/provision` records always carry `reset_at_provision = 0` and a
  new SRK (they follow a TPM2_Clear), while an anchor's reset is ≥ 1:
  - **new gateway:** `enrol <gw> --pub <audit.pub> --from-provisioning
    <record>`; refused (named exit 2, state byte-identical) for a gateway
    already enrolled; the first run uses `audit-verify
    --from-provisioning`;
  - **key rotation on the same TPM** (the M10 migration): `enrol <gw>
    --pub <new> --rotate` keeps the anchor and stores the old key as the
    anchor's key; `audit-verify` gains `--anchor-pub OLD`: the anchor is
    checked under OLD, the capture under NEW, and its first boot must be a
    successor of the anchor under the existing `successor()` rule (same
    srk; reset + 1 with restart 0, or the same reset with restart + 1); a
    same-boot resume across a key change is refused, and reset + 2 is a
    named gap;
  - **re-provisioning after a Clear:** `enrol <gw> --pub <audit.pub>
    --reprovision <record> --record-sigs <s1> <s2>` requires the two
    operator signatures against that fleet's record keys in monitor state
    (verified by importing `tools/provision`'s `verify_record`, not a
    copy), the record's `fleet_id` and node equal to the gateway's, an
    `srk_name` different from the anchor's and `reset_at_provision = 0`;
    it becomes a fresh anchor, and a named discontinuity finding is
    persisted for the custodian to clear, since no chain spans a Clear and
    the old TPM's boots after the anchor are unbounded.
  "Examined" means the monitor has run over a capture and persisted its
  outcome. `--rotate` is refused (named exit 2) unless the anchor is
  current, since it relies on the chain; one FAILED capture blocks it.
  `--reprovision` is refused while any capture since the anchor has not
  been examined; FAILED or gapped captures that were examined are each
  recorded as a named finding and do not block it (a failing capture is a
  likely reason to reprovision). The custodian takes
  `audit.pub` and records from the provisioner as public files and
  compares `audit.pub`'s SHA-256 with the packager over a second channel;
  beyond that its integrity rests on the packager's trust (the RM10-7
  class): after `--rotate`, the new key is that gateway's only trust
  root. A stored anchor that fails under a changed `audit.pub` is
  the named exit 2 "audit key changed; enrol". A missing old key, record
  or record-keys file, or a bad record signature, is a named exit 2.
- **`ack <release dir> <ack.sig>`** runs `verify_release` (signatures,
  proof, media, blob) with the release keys directory held in monitor
  state, then requires `ack.sig`: the owner's signature over the release's
  `SHA-256(D2 message)`, made after the release is built
  (`ssh-keygen -Y sign`, namespace `kozane-release-ack`), verified against
  the owner ack key in monitor state (an allowed-signers file). The
  owner ack key is held apart from the release signing and submitter keys
  (D4, C10); without that separation it adds nothing. Then the checksum
  is appended to the ack list and, in the same atomic write, every
  persisted unaccounted-entry finding with that checksum, in any log, is
  removed: a release is normally logged (and may be monitored) before its
  ack. Any failure, or a missing `ssh-keygen`, is exit 2 with the ack list
  and the findings file byte-identical.
- **Tool binaries.** `--release-bin` and `--policy-bin` follow C4/C5's
  rule: the default paths must print `SEAMS=0`, an override must print
  `SEAMS=1`; missing build info, a non-zero exit or a timeout is exit 2.
- **Each run, per policy log** (its state advances when its own steps
  pass, whatever other subjects do):
  1. fetch the latest tree head; count only cosignatures whose time is in
     `[now − 24 h, now + 5 min]` (both edges inclusive), and require the
     policy quorum among them;
  2. require a consistency proof from the stored checkpoint to that head
     (none when equal);
  3. fetch every leaf since the checkpoint, recompute the root and
     compare; store the new checkpoint after 1–3 pass;
  4. for each leaf under a watched key hash, look its checksum up in the
     accounted set: `SHA-256` of the D2 message of every bundle of a
     ledger copy that `policy verify --ledger` (chain, two approvals)
     passes on this host, and the ack list.
- **Each run, per gateway:** run `tools/audit-verify` (`--after <anchor>`
  or `--from-provisioning <record>`) over the concatenated captures since
  the anchor, with its `audit.pub`. FAILED, a continuity gap, or no new
  capture within 24 h of the last (exactly 24 h accepted) is exit 2; on
  FAILED, the acceptances `audit-verify` marks `verified=yes` are still
  examined for exit-1 findings, and `verified=no` lines decide nothing.
  For each acceptance:
  - `ReleaseSeq` below 2: a downgrade, exit 1, whatever else it carries;
  - otherwise the `policy logged` group must be complete (else exit 2),
    and its `(size, root)` is checked against the named log's view: equal
    to the checkpoint's size, compare roots; below it, verify a
    consistency proof from that size to the checkpoint with the gateway's
    root as the old root; above the head: if the head has a policy quorum
    of cosignatures timed at or after the capture's receipt time (recorded
    by the monitor, equal counts as after), a split view, exit 1; else
    exit 2 "not yet examinable". A root that fails is a split view,
    exit 1.
  The gateway's anchor advances only when its captures pass and every
  acceptance in them was examined; no partial advance.
- **Seams:** a base URL per log (tests: a file-backed directory serving
  recorded, empty, truncated or changing responses), `--now`, and the
  binary overrides above.
- **Exit codes:** 1 when the findings file holds any finding (listed, with
  any exit-2 causes reported alongside); else 2 when any subject could not
  be examined, each with its cause; else 0.
- **Control class:** detection or audit only. Against a host
  administrator who edits captures or rolls back swtpm state it detects
  nothing reliable (RM10-7).
- **Acceptance (fixtures: C7's log modes; captures from
  `tests/tools/test_audit_verify.py`'s signed-capture builder and from
  run.py's C3 allow boot; releases from C5's fixtures via the seams
  `--release-bin`; a test-proof ledger via the seams `--policy-bin`):**
  - exit 0: bundle and acked release entries accounted, checkpoint and
    anchor advanced; a head equal to the checkpoint, unchanged; an
    old-size honest root; a size above the head on the first fetch and
    within it on the second; an honest race (head older than receipt)
    exit 2, then 0 on the next run; cosignatures exactly 24 h old; a
    new gateway enrolled from its record, then its first capture at
    reset 1; `clear` with a reason removing a finding, then exit 0, the
    cleared log reporting it; a release logged, monitored (exit 1, the
    un-acked finding), then acked: exit 0 with no `clear`, the same
    checksum's findings in both logs removed; `--reprovision` after an
    examined FAILED capture, leaving the discontinuity and FAILED-capture
    findings;
  - per-subject advance: with log A unreachable, log B's checkpoint and
    the anchors of gateways naming only B advance (exit 2 for A only);
  - exit 1: an unaccounted entry; an entry under a retired-but-watched
    key; an un-acked logged release; a forked root at the current, an
    old, and a larger-than-head size; a downgrade in the M9 shape
    (`ReleaseSeq 1`, `PolicyAccepted`, no group), also inside a FAILED
    capture's verified part; a finding re-reported on the next run until
    cleared;
  - exit 2, each with its own message and that subject's state
    byte-identical: missing state; an unreadable findings file;
    cosignatures 24 h + 1 s old or 5 min + 1 s in the future; quorum
    short; a tampered consistency proof; empty and truncated responses; a
    ledger with a forged approval; `ack` with a wrong release key, with
    no `ack.sig`, with an `ack.sig` over another release's checksum, and
    signed by a key other than the owner ack key, each its own case; an
    M10 acceptance missing root record 7; a FAILED capture with
    no verified finding; a continuity gap; no capture for 24 h + 1 s; an
    old-key capture after a rotation; a rotation whose first boot is
    reset + 2; the anchor not verifying under the old key; a
    `--reprovision` record with one signature, with the anchor's srk,
    with `reset_at_provision = 1` (hand-signed), for another node, or for
    another fleet signed by that fleet's keys; a new-gateway `enrol` for an
    enrolled gateway; `--rotate` with the anchor not current (one FAILED
    capture); `--reprovision` with a capture never examined; `clear` of
    an unknown id, and without or with an empty `--reason`; an `ack` for
    another checksum leaving the finding; a ledger signed by bundle keys
    other than the state's (the copy's own keys directory passed instead
    reddens it); a
    same-boot resume across a key change (same boot id, seq + 1, chain
    resumed, signed by the new key); `ack` with `ssh-keygen` missing from
    `PATH`; an `ack.sig` by the owner key under another namespace; a
    seams
    binary at a default path; a `SEAMS=0` override;
  - the group reader on a real capture (in run.py, counted in the
    integration cases): run.py's C3 allow-boot capture through
    `audit-verify --events` and the monitor's group reader gives the
    `(log, size, root)` of that boot's proof; the same events output with
    root record 7's event line dropped is an incomplete group;
  - allow for `enrol`: a rotation, then a new-key capture at reset + 1,
    exit 0; a `--reprovision` with a two-signature record (made by
    `tools/provision record` on swtpm), exit 1 with only the discontinuity
    finding, then 0 once cleared;
  - red-proofs: the downgrade rule moved after the group rule; the ack
    lookup dropped; the finding removal in `ack` dropped; `ack` removing a
    finding although `ack.sig` fails; the cleared-log write dropped; the
    reason check dropped; the `ack.sig` checksum binding dropped; the ack key
    identity check dropped; a global state freeze restored (the
    per-subject case reddens); a finding not persisted; the rotation's
    successor check dropped; the anchor checked under the new key; the
    record signature check dropped; the srk-must-differ check dropped; the
    resume path allowed under `--anchor-pub`; the namespace check dropped;
    the
    larger-than-head rule dropped; an `enrol` that also resets
    checkpoints.

### C7 — The test log and the differential oracle (Major tier)

- `tools/sigsum-testlog` (Python): builds a Merkle tree over given
  messages, signs tree heads with a test log key, cosigns with test
  witness keys (any subset), writes Sigsum proof v2 files and renders the
  test policy text (C2). Deterministic from a seed. Further modes:
  a synthetic path (63 nodes, root derived from the path) for `L_MAX`;
  a forked tree (shared prefix, a divergent head with a valid quorum);
  RFC 9162 consistency proofs, honest and tampered; tree-head and leaf
  responses for C6's transport seam.
- **Variants, each with an expected verdict per verifier and, for
  `sigsum-wire` refusals, the expected `Reject`, counted per class:** one
  per C1 check; P1's buildable classes (S + L; identity R canonical and
  `y = 1 + p`; a small-order key under its own test policy), by scalar
  arithmetic and fixed encodings; grammar (leading zeros, CRLF, duplicate
  and unknown keys, trailing bytes, `2^63`); D8's asymmetries
  (`version=1`, uppercase hex, `COSIG_MAX + 1` lines); a duplicated
  witness line; an unknown witness line; a bad known cosignature with
  quorum met and short; reordered cosignatures; cross-domain (a release
  message proved for a bundle, and the reverse).
- **The oracle:** each case runs through `sigsum-wire` and
  `sigsum-verify -k <key> -p <file> --raw-hash`, each must equal its expected
  verdict, and `sigsum-wire`'s refusal must be the expected variant.
  `sigsum-verify`'s refusal is recognised by its message (P2); a missing
  or wrong-version binary, a usage error or an unreadable input fails the
  suite.
- **Production fixtures:** if P3 found an entry, its public seasalp
  proof with its committed
  message, verified under the production policy by both, with derived
  negatives (a flipped proof byte; the message's first byte flipped;
  cosignatures removed to below quorum). The owner's first real bundle
  and release proofs join them (scenarios 1 and 3, Go/No-Go OWN).
- **Acceptance:** DIFF-ACCEPT and DIFF-REFUSE counted separately in the
  manifest; self-test cases: `sigsum-wire` skipping one check reddens the
  oracle (one per P1 class too); a corrupted test policy file reddens it;
  an independent Python computation of D2's message (`hashlib`, with
  `sig_end` from `bundle_walk`'s offsets) disagreeing with the tool's
  reddens it.

### C8 — libvirt (Minor tier; M9 SC51)

- **Decided by P6.** If a domain can run `kozane-vm` as its process:
  `host/dist/kozane.xml` and `docs/operations/libvirt.md`, validated by
  `virt-xml-validate` (`libvirt-clients` added to the dev image; a missing
  validator fails `make host`), a negative fixture (an invalid domain is
  refused), and the lifecycle walked once on gx10 (VE21). If it cannot
  (libvirt drives QEMU over QMP, which `kozane-vm` deliberately lacks):
  `docs/operations/host.md` says why libvirt is not a supported way to
  run Kozane (it would bypass the launcher's pins) and how it coexists
  on a host, and SC51 closes with that reason.

### C9 — Client-level stack residue (Minor tier; M9 D-29)

- An rp-residue case that drives a whole client through an accepted
  RespHello against the in-tree responder, calling the production entry
  points that hold the scrubs, not copies:
  - client-ffi's public `kz_client_on_datagram` (client-ffi is already an
    rlib);
  - kzc: a public one-step wrapper that `net::session`'s on-datagram arm
    itself calls, so the wrapper holds the only scrub site, driven over a
    `SOCK_SEQPACKET` socketpair answered by a thread that is not scanned,
    and a loopback UDP socket.
- The responder and `Client::new` run off the scanned stack; only the
  entry-point call runs on the `OwnedStack` thread.
- **Acceptance:** allow, green with the scrubs, and the OSK was really
  handled: the kzc-psk end received one install record whose PSK equals
  the OSK, and `kz_client_on_datagram` returned it; red when the scrub in
  the kzc wrapper is removed, and, separately, the one in
  `kz_client_on_datagram`; a positive control shows the scan finds the OSK
  when nothing scrubs; a socketpair or bind failure is a named failure,
  never a skip. The case joins the rp-residue self-test partition;
  RP-RESIDUE-CASES raised; rp-residue's own lock gains client-cli's and
  client-ffi's dependencies at the root lock's versions (check-pins P39).

### C10 — Documents (Minor tier)

- PDP runbook: the submitter key and its custody (D4), the DNS token,
  submission (the ledger copy goes to the monitor host before
  `sigsum-submit --bundle`), `log-attach`, `slot`, the migration order (log the current
  head, attach, write the inactive slot, pin the M10 release, which
  needs a re-pin since the pin now binds the media, then upgrade the
  image; logging N+1 before the migration gives PrevMismatch), the
  monitor (its host, `init`, `ack` for every release, capture shipping
  at least daily), what to do on exit 1 and on exit 2.
- **Migration rotates the audit key** (and should rotate the WireGuard,
  rp and TLS keys): the M10 package is built with fresh secrets, so a
  downgraded old image's captures fail under the new `audit.pub` (monitor
  exit 2, against an honest host only) and it serves keys clients no
  longer trust (RM10-7). The order of the client-side key update is in
  the runbook. The monitor's custodian runs `sigsum-monitor enrol <gw>
  --pub <new> --rotate` after the old image's last capture has been
  examined and the anchor has advanced, and before the first M10
  capture; the first M10 boot must be a successor of the anchor (reset + 1
  with restart 0, or the same reset with restart + 1).
- Revocation under an outage (RM10-6): while no proof is obtainable,
  M8 D6's operational eviction (drain the gateway, cut the peer at the
  load balancer); quota exhaustion and token rotation (a new DNS token
  invalidates a replayed one). No unlogged bypass exists.
- The owner ack key (C6): held by the owner, apart from the release
  signing and submitter keys; the release procedure ends with the owner
  signing the built release's checksum and sending `ack.sig` to the
  monitor's custodian.
- Submitter key rotation order: host `release-keys` first, then the
  release, then the gateway config and image; the old key moves to
  `sigsum-submitter.retired-<n>.pub` in every policy `keys-pub` (the
  operator's and the monitor's); the monitor watches both keys until the
  old one is retired. After `make release-keys` and policy keygen, the
  operator copies the real `sigsum-submitter.pub` into each key
  directory (keygen never writes it, D4).
- `docs/operations/host.md`: the pin's media digests and the re-pin.
- Threat model and residuals (RM10), README, the roadmap row.
- A request to seasalp's operators for an independent witness (SC53),
  drafted for the owner to send.

### C11 — Gates (Major tier)

- **Make:** `sigsum-wire` joins `host_crates` (LINT-CRATES) and
  `kani_crates` (so MIR-CRATES 19 → 20). New targets, each in `check`
  and check-propagation:
  - `release-seams` and `policy-seams` (own target directories); `pins`,
    `test` and `test-kvm` depend on them;
  - `transparency`: the C7 oracle and the C4/C6 tool tests;
  - `leak-check` (C2), after the shipped host binaries are built;
  - `image-check`, between `repro` and `test`: `repro` copies its
    default-config image to `build/repro/loader.img` and records its
    SHA-256; `image-check` requires that digest (staleness by digest, not
    mtime) and runs `release check-image` on it; the copy absent, the
    digest mismatched, or run.py's test image put in its place is a named
    refusal, never a pass (inputs: C2's `image-check` gate).
- **Cases that need a seams binary at a default path** (`RELEASE_BIN`,
  `POLICY_BIN`, the monitor's defaults) copy the script and its `tools/`
  imports into a temporary tree (both derive `ROOT` from `__file__`) and
  put the seams binary there (`release.py` and `provision` check
  `--build-info` before reading any other `ROOT` input, so the deny
  asserts the `SEAMS` refusal text); the same tree with a `SEAMS=0`
  binary, plus the other inputs the allow needs, is
  the allow pair; cleanup in `finally`; after the suite, the real paths'
  binaries still print `SEAMS=0`. The shared build outputs are never
  overwritten.
- **Manifest keys:** UNIT-SIGSUM-WIRE (including the OWN fixtures, and
  P3's if P3 found an entry,
  under the production policy), KANI-SIGSUM-WIRE, KANI-HARNESSES,
  BOLERO-TARGETS (with the committed seed corpus), DIFF-ACCEPT,
  DIFF-REFUSE, POLICY-TEXT-CASES (C2 parser), IMAGE-CHECK-CASES and
  LEAK-CASES (C2), ATTACH-CASES and SUBMIT-CASES (C4), MONITOR-CASES (C6),
  the integration and release fixture counts, KVM-CASES for one C3 case
  under KVM, AUDIT-VERIFY-FIXTURES and UNIT-AUDIT-EVENT for `Unlogged`
  and the `policy logged` group, CHECK-PINS-RULES, RP-RESIDUE-CASES.
- **check-pins:** C2's pins and the PD-reads-`TRUST` rule; C1's
  forbidden patterns; `pin.rs` calls `release::verify_release`; the
  shipped `release` and `policy` tools print `SEAMS=0`.
- **Existing tests that change:** the audit-event test asserting
  `StateRefused` is the last reason now asserts `StateRefused` = 11 and
  `Unlogged` = 12 = `POLICY_REASONS − 1`; the Kani log-page harness
  `the_log_stays_inside_its_page` gets `unwind(SLOTS + 2)` with the
  `SLOTS + 1` assume and a `kani::cover!` for the refused push (run
  alone first).
- **Self-test:** a case per C1 check, per C2 clause, per C3 refusal and
  audit clause, per C5 guard, per C6 rule named above, and for C7; each in
  the partition map.
- **M9 lessons:** red-proofs of the Python tools run under `python3 -B`
  with `__pycache__` cleared; proof files written by tests set their modes
  explicitly (umask, TMPDIR and uid independent).

## Consumer-flow walkthroughs

- **The proof trailer (C3):** the `policy` PD reads `{slot[..sig_end],
  proof_len, proof}`; U-Boot and `measure.py` hash the whole slot (PCR 9);
  `policy slot` writes it and provision reads it; the barrier PDs read
  only `Verified` (unchanged).
- **`manifest.sigsum-proof` (C5):** `verify_release` reads it with
  `manifest` and `manifest.sig`, for `release.py verify` and
  `pin-firmware`; the monitor accounts for `SHA-256` of the message it
  proves.
- **`Accepted` (C1):** the PD logs `log`, `size` and `root` as the
  `policy logged` group (C3); `audit-verify` assembles it; the monitor
  checks it against its view (C6 step 5).

## Testing strategy

- Unit, boundary and Kani tests for C1; bolero on the parser; the C7
  differential suite with per-verifier expected verdicts; integration
  cases for C3 (TCG, and one under KVM) from run.py's test-policy config;
  the default-config image check in check-pins; release fixtures for C5
  under the seams and the shipped verifier; tool tests for C4 and C6;
  rp-residue for C9; self-test cases for every new refusal and every
  existing `policy-*` case re-run.
- No gate touches the network (VE29). Production-policy acceptance by
  `sigsum-wire` and the oracle is tested from slice 1 on P3's committed
  proof and message (if P3 finds one); acceptance by the shipped tools
  (`release.py verify`, `pin-firmware`, `policy log-attach`/`slot`) only
  from OWN on, the owner's own proofs.

## Residuals (RM10)

- **RM10-1.** The gateway does not prevent a split view (D5); one party
  controlling a log and the witness quorum can show it one. The PD
  reports the root it accepted and the monitor checks it (C6), so a split
  view is detectable after the fact. Prevention path: SC54.
- **RM10-2.** The transparency layer is Ed25519 only (Sigsum v1). The
  bundle and release signatures stay hybrid.
- **RM10-3.** Both logs and all three witnesses of
  `sigsum-generic-2025-1` share one parent company (announcement above);
  the quorum is not independent of the logs. SC53 seeks an independent
  witness.
- **RM10-4.** Detection needs someone to run the monitor on a host the
  signers cannot write (D9).
- **RM10-5.** seasalp accepts 288 entries per 24 h for each domain
  suffix ([seasalp.md](https://git.glasklar.is/glasklar/services/sigsum-logs/-/blob/main/instances/seasalp.md)),
  per log; the token is static and replayable
  ([log.md](https://git.glasklar.is/sigsum/project/documentation/-/blob/main/log.md)),
  so a captured token can burn the quota until it is rotated.
- **RM10-6.** A new bundle, a revocation included, needs the log and a
  witness quorum. seasalp states no SLA (support in Swedish office hours;
  failover is manual). During an outage the previous bundle stays in
  force; the runbook's operational eviction covers it (C10); P7 measures
  the normal latency against M8's 15-minute budget.
- **RM10-7.** A host administrator with the signing keys and the old
  package can boot a pre-M10 image, which accepts unlogged bundles.
  `min_release` does not close it (the bundle's signer sets it). The pin
  binding the media and `RELEASE_SEQ` 2 stop the supported launcher from
  booting the old image without a re-pin, which the old release cannot
  pass. But the host is trusted (M9 H1): it can run QEMU itself, the old
  envelopes stay unsealable by the old image while the SRK persists (they
  are package outputs the attacker holds), and it holds the swtpm state
  and the console log. So it can boot the old image, cut its lines from
  the capture and restore the swtpm state, and the next M10 boot is a
  valid successor of the monitor's anchor. Against a host administrator
  M10 neither prevents nor reliably detects a downgrade. Detection holds
  only while the host neither edits captures nor rolls back swtpm state:
  then the old image's captures fail under the rotated `audit.pub`
  (monitor exit 2), and an old-release acceptance in a verified capture
  is exit 1.

## Scope contract

| ID | Deferred | Owner |
|---|---|---|
| SC53 | An independent witness configured on seasalp | owner (request drafted in C10) |
| SC54 | Stored checkpoint and consistency proofs at the gateway (RM10-1) | unscheduled |
| SC55 | Logging rebuild attestations by independent rebuilders | M11 |
| SC50 | DMA isolation (vIOMMU) | M10+ research, unchanged |
| SC47, SC49 | Other client platforms; mobile publisher | unchanged |

## User operation scenarios

1. **First bundle on the public log.** The owner publishes
   `_sigsum_v1.jpng.jp`, generates the submitter key on its own host,
   logs the current head, attaches the proof, composes and writes the
   inactive slot, pins the M10 release, upgrades the image and boots
   under KVM; the PD's audit lines name seasalp, the size and the root,
   and the monitor's first run accounts for the entry and the root. The
   proof is committed as a fixture.
2. **A stolen signing key.** Someone signs a bundle outside the process.
   Without the submitter key: no proof, the gateway refuses it. With it:
   the entry is public and the monitor exits 1 with its checksum.
3. **A release.** `release.py make` offline, `sigsum-submit --release`,
   `attach-proof`, then requests an ack from the monitor's custodian;
   `pin-firmware` on a host refuses
   a release copied without its proof, or built from a non-production
   `[transparency]`, and the launcher refuses media other than the pinned.
4. **The log is down during a revocation.** No proof within the budget:
   the operator evicts the peer operationally (C10) and attaches the
   proof when the log returns.
5. **The log changes terms.** A new named policy (or a self-hosted C2SP
   log) is a new pinned policy and a gateway release; the slot format
   does not change (D1, D3).

## Go/No-Go Gate

| ID  | Subject | Status |
|-----|---------|--------|
| C1  | `sigsum-wire` proof verifier | locked |
| C2  | Trust policies, image and binary checks | locked |
| C3  | Proof trailer, the `policy` PD and its audit | locked |
| C4  | Fleet tooling: submit, attach, compose, keep | locked |
| C5  | Releases require a proof and a production image | locked |
| C6  | Monitor | locked |
| C7  | Test log and differential oracle | locked |
| C8  | libvirt (P6 decides) | locked |
| C9  | Client-level stack residue | locked |
| C10 | Documents | locked |
| C11 | Gates | locked |
| OWN | Committed: the owner's first bundle (message, proof, the composed slot, `keys-pub` with `sigsum-submitter.pub`) and first release (the whole release directory with its proof, and the owner's release public-key directory: `ed25519.pub`, `ml-dsa-65.pub`, `sigsum-submitter.pub`). Gated: both accepted under the production policy by UNIT-SIGSUM-WIRE and the oracle; the slot by the shipped `policy verify --slot` (in `test_policy.py`, POLICY-FIXTURES); the release by the non-seams `verify_release` unit test (UNIT-RELEASE-TOOL); the release with a different `sigsum-submitter.pub` refused by the blob check; each refused with a proof byte flipped and with a cosignature short of quorum (C1's text), and separately with a signed byte flipped (the signature's text); a missing fixture fails the gate by name. Recorded owner steps (VE29), not gated: `pin-firmware`, `log-attach` and `slot` under production on the real host | done: tests/fixtures/own, gated (deploy plan C10, 1d9ce58) |
