# Coding Deviation Log: kozane-m10-transparency

Plan: [kozane-m10-transparency-plan.md](kozane-m10-transparency-plan.md),
locked at 0591b89. Entries are numbered D-1, D-2, …; probe observations are
listed by probe ID.

## Slice 0: probes

### P3 — a public proof with a public message (found)

- **Entry:** age v1.3.2's `age-v1.3.2-linux-arm64.tar.gz`, from
  `github.com/FiloSottile/age/releases/download/v1.3.2/`, logged by its
  author under `sigsum-generic-2025-1` with two published submitter keys
  ([SIGSUM.md](https://github.com/FiloSottile/age/blob/main/SIGSUM.md)).
- **Message:** sigsum-verify hashes its stdin, so the message is the
  artifact's SHA-256,
  `6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4`.
  The fixture commits the message, not the 17 MB artifact.
- **Proof:** 1921 bytes; `log=c03f0518…ace47`, `size=4041`,
  `leaf_index=4037`, 10 `node_hash` lines, three cosignatures (all three
  policy witnesses), each with time `1788026603`.

### P6 — libvirt and `kozane-vm` (libvirt cannot run it)

- **Where:** a `debian:trixie` container on gx10 (libvirt 11.3.0,
  `qemu:///session` as an unprivileged user). No host here has libvirt,
  and the question needs no KVM: z1mn is macOS, ul9c-island is Windows,
  ul9c-wsl2-island has `/dev/kvm` but no libvirt and no sudo for us.
- **Stub:** a script standing in for `kozane-vm`, which ignores the argv
  libvirt passes and offers no QMP.
- **Result:** `virsh define` with the stub as `<emulator>` fails before any
  start: `Failed to read pidfile …/qmp-…/qmp.pid` (libvirt probes every
  emulator's capabilities over QMP). The same domain with the real
  `qemu-system-aarch64` as `<emulator>` defines (positive control).
- **Decision (C8):** the fallback branch. `docs/operations/host.md` says
  why libvirt is not a supported way to run Kozane (it would drive QEMU
  itself and bypass the launcher's pins) and how it coexists on a host;
  SC51 closes with that reason. No `host/dist/kozane.xml`.

### P1 — Ed25519 strictness (libcrux never accepts more)

- **Vectors:** built by plain curve arithmetic (no library signs them):
  a valid signature; S + L; R = identity, canonical and as `y = 1 + p`;
  A = identity, canonical and as `y = 1 + p`.
- **Result:** libcrux-ed25519 0.0.10 and Go 1.27.3's `crypto/ed25519`
  (sigsum-go's) agree on five: valid, R = identity and A = identity
  accepted; S + L and a non-canonical R refused. They differ on one: a
  non-canonical A (`y = 1 + p`) is accepted by Go and refused by libcrux.
- **Consequence (corrected in slice 2, D-4):** this compared libcrux with
  Go's bare `crypto/ed25519`, not with what sigsum-go runs. sigsum-go's
  `PublicKey.Verify` first requires the key and the signature's R to be
  canonical points of large order (`pkg/crypto/ed25519.go`), so it refuses
  R = identity and A = identity that the bare call accepts. The oracle
  found the gap on its first run; D-4 closes it.

### P2 — sigsum-go v1.0.0 in the dev image (built)

- **Stage:** `sigsum` in `docker/Dockerfile`: Go 1.27.3 and the sigsum-go
  v1.0.0 source by sha256, modules from go.sum, built with no network;
  `sigsum-key`, `sigsum-submit`, `sigsum-verify`, `sigsum-token`,
  `sigsum-monitor` in `/opt/sigsum/bin`; `openssh-client` appended to the
  dev stage. Both are appended after the existing layers.
- **Version:** a build from a source tarball carries no VCS stamp, so
  `--version` prints `(devel)`. The pin is `/opt/sigsum/SOURCE`
  (`v1.0.0`), which C4's and C7's version check read instead.
- **Invocation:** `sigsum-verify --raw-hash -k <key file> -p <policy file>
  <proof>`, the message on stdin as 64 hex digits or 32 raw bytes. Every
  failure exits 1. A proof refusal starts `Sigsum proof failed to verify:`
  or `Invalid proof:`; anything else (`Failed to select policy:`, a key
  file error) is a usage or IO error.
- **P3 check:** the age proof verifies under the vendored policy (sha256
  `666d9d0b…f53e3`), both with `--raw-hash` and from the artifact, and is
  refused with one message byte flipped (`invalid leaf signature`). It
  sits on ginkgo (`log=` is SHA-256 of ginkgo's key), not seasalp; a
  seasalp proof arrives with OWN. A v2 body under a `version=1` header is
  parsed as v1 and refused (`bad number of values, got 2, expected 3`):
  sigsum-go reads the v1 grammar, so D8's `version=1` asymmetry stands
  and C7 needs a real v1 proof for it.

## Decisions taken while implementing

### D-1 — keys must be canonical and of large order (stricter than sigsum-go)

- **Plan:** C1 and C2 take policy keys and the submitter key as given.
- **Change:** `sigsum_wire::policy::parse`, `blob::decode` and every
  reader of `sigsum-submitter.pub` refuse a key that is not canonically
  encoded or is of small order (one of the eight small-order points).
- **Why:** P1 shows both verifiers accept a small-order A, under which any
  message verifies. Keys are pinned, so this needs a bad pin, but the
  check is cheap and fails closed. It refuses only keys, never a proof
  sigsum-go would accept under a sound key, so C1's invariant stands.

## Slice 1: `sigsum-wire` (C1, C2 text and blob)

### D-2 — host verifiers parse the vendored policy file, no generated table

- **Plan:** C2 pins "the production table the host verifiers compile in"
  as the re-render of the vendored file.
- **Change:** host tools `include_bytes!` the vendored file
  (`crates/sigsum-wire/policy/sigsum-generic-2025-1.policy`) and run
  `sigsum_wire::policy::parse` on it; there is no second, generated table
  to drift. The pin is the file's SHA-256 alone
  (`666d9d0b…f53e3`); the PD still gets its policy from the `KZTP` blob.
- **Why:** one source instead of two removes the re-render clause and its
  failure mode; `parse` is the code under test either way.

### D-3 — `verify` relies on `root_from_path` for the path length

- The explicit length check before `root_from_path` duplicated the one
  inside it and was dropped. `root_from_path` checks the length on entry
  and that every node was consumed on exit; the red-proof removes both
  (removing one alone leaves the other refusing).

### Gate record

- **Unit:** 27 tests (`UNIT-SIGSUM-WIRE`), each refusal asserting its
  `Reject` beside its accepted neighbour; P3's public proof is accepted
  under the vendored production policy (ginkgo, size 4041) and refused for
  a flipped message and below quorum. The widest grammatical proof renders
  to exactly `L_MAX` = 8891 bytes and verifies (`PROOF_MAX` = 8960).
- **Red-proofs** (scratch copy under `build/`, one mutation each, its own
  test red): too long, duplicate cosignature, `COSIG_MAX`, 63 nodes,
  `2^63`, unknown log, unsound submitter, submitter mismatch, leaf
  signature, tree head signature, a bad known cosignature counted, an
  unknown witness counted, quorum, index range, path length (both checks),
  root, small-order keys, uppercase hex. All 18 red.
- **Kani:** `path_length_is_defined_exactly_below_size_and_at_most_63`
  (0.1 s) and `root_from_path_consumes_exactly_the_required_nodes`
  (612 s), run alone; both covers satisfied.
- **bolero:** the committed seeds (P3 proof, its size-1 form) load;
  5.9 M runs in 31 s.
- **MIR-CRATES** stays 19: the MIR gate counts `kani_crates` a PD links,
  and the `policy` PD links `sigsum-wire` from C3 on.

## Slice 2: the test log and the differential oracle (C7)

### D-4 — sigsum-wire checks R and the key as sigsum-go does

- **Found by:** the oracle's first run. `p1-r-identity` (a valid leaf
  signature whose R is the identity, nonce 0) was accepted by sigsum-wire
  and refused by sigsum-verify, breaking C1's invariant. Probe P1 had
  compared libcrux with Go's bare `crypto/ed25519`, which accepts it.
- **Change:** `ed25519()` requires `key_is_sound` of the key and of the
  signature's first 32 bytes (R) before libcrux's check, as sigsum-go's
  `validateEd25519Point` does: canonical, and not of small order. D-1's key
  rule turns out to be sigsum-go's own, not stricter.
- **Tests:** a unit test (R = identity refused, the valid proof accepted)
  and the oracle's `p1-r-identity`, `p1-small-order-witness` and
  `p1-small-order-witness-noncanonical` cases, now refused by both.
- **Sweep:** every Ed25519 verification in sigsum-wire goes through
  `ed25519()` (leaf, tree head, cosignatures); no other call site exists.

### Gate record

- **`make transparency`** (in `check`): builds `sigsum-wire-check`, runs
  `tools/sigsum-oracle` over `tools/sigsum-testlog cases` (44 cases:
  DIFF-ACCEPT 11, DIFF-REFUSE 30, DIFF-ASYMMETRIC 3 = `cosig-max-plus-one`,
  `uppercase-hex`, `version-1`), and `tests/tools/test_sigsum_testlog.py`
  (4 cases). The production cases are P3's proof under the vendored
  policy and three negatives.
- **Red-proofs:** sigsum-wire without the R check reddens the oracle
  (`p1-r-identity`); a corrupted test policy reddens it (2 mismatches);
  a missing `sigsum-verify` and a `SOURCE` other than `v1.0.0` each stop
  it with their own message; a mutated committed test policy reddens
  `test_sigsum_testlog.py`.
- **Not yet:** the forked-tree, consistency-proof and response modes C6
  needs come with the monitor (slice 6); D2's message KAT comes with the
  first D2 function (C3).

## Slice 3: the gateway's groundwork (C2 config side, C3 structure and audit)

### D-5 — the slice order: the proof requirement lands with C4's composer

- **Plan:** C3 makes the `policy` PD require a proof, with run.py's boot
  suites attaching test-log proofs through `policy slot` (C4).
- **Change:** slice 3 lands everything that keeps every gate green
  without a proof: the trailer in `policy_wire`'s walk, `Reject::Unlogged`,
  D2's messages, `[transparency]` and `config::TRUST_BLOB`, the
  `policy logged` audit group, the 24-record log page and `audit-verify`'s
  join. Slice 4 lands together what cannot be split: the PD's `TRUST`
  static and proof check (with the PD-reads-`TRUST` check-pins rule and
  the `PROOF_MAX` equality assert), C4's `log-attach` and `slot`, and
  run.py's proofed bundles. `release check-image`, `make leak-check` and
  the `image-check` gate come with C5, whose seams builds they compare
  against.
- **Why:** an M10 PD refuses every proof-less slot, so without C4's
  composer every integration boot would fail between the two slices.

### D-6 — four log codes in the `0x03b0` block

- **Plan:** `PolicyLogged` at base + log index, `PolicyLoggedSizeHigh`, eight
  `PolicyLoggedRoot` records, every indexed range with an unknown, all in
  `0x03b0..0x03c0`.
- **Change:** `audit_event::POLICY_LOGS` = 4: logs 0–3 and their unknown
  (`0x03b0..=0x03b4`), size-high `0x03b5`, root words 0–7 and their unknown
  (`0x03b6..=0x03be`). `config` refuses a trust policy naming more than
  four logs (`MAX_TRUST_LOGS`, which the PD will assert equal to
  `POLICY_LOGS`).
- **Why:** sixteen codes cannot hold `sigsum_wire::policy::MAX_LOGS` (8)
  log codes plus the rest. Production names two logs.

### D-7 — `config` refuses a policy that needs no witness

- **Change:** `[transparency]`'s policy must parse, name one to four logs,
  and have a quorum other than `none`. The submitter key file is an
  OpenSSH `ssh-ed25519` line (`sigsum_wire::ssh`); all zero (the committed
  placeholder) or a sound key, nothing else.
- **Why:** `quorum none` takes the witnesses out of the check, the point
  of M10 (security first). The zero-key blob is left undecodable on
  purpose: `blob::decode` refuses the zero key (`BadKey`), so the PD
  refuses it with the policy unread.

### D-8 — `limits::PROOF_MAX`, the blob magic as an integer

- `policy-wire` takes the trailer's bound from `limits::PROOF_MAX` (8960),
  as it takes `BUNDLE_MAX`; it links no `sigsum-wire`. The `policy` PD,
  which links both, asserts them equal (slice 4). `limits`' bundle test
  now counts `2 + PROOF_MAX`, so every encodable bundle leaves the
  trailer room; `policy render` refuses one that does not.
- `blob::decode` compares the magic as one big-endian integer, so the
  PD's rodata carries no second contiguous `KZTP` beside `TRUST`. The
  image check counts it (C5).

### The audit lines

`policy: logged log=<i> size_low=<n> lost=<b>`, `policy: logged
size_high=<n> lost=<b>`, `policy: logged root<k>=<8 hex> lost=<b>`.
`audit` prints a `policy` page in one pass on `policy`'s notification, and
`policy` notifies once, so the ten lines are consecutive; `audit-verify`
prints `logged boot=<i> seq=<n> verified=<yes|no>: log=<l> size=<n>
root=<hex>` and fails an incomplete, interleaved or out-of-order group,
or a group line with no `log=` line before it.

### Found while gating

- **Slice 2's gate had no self-test case.** `make transparency` joined
  `check` in slice 2 without a `CASES_FOR_GATE` entry, which
  `test_check_selftest.py` (in `pins`) refuses; slice 2's gates did not
  run `pins`. Three cases now cover it: the R check removed (the oracle
  names `p1-r-identity`), a sigsum-go pin other than v1.0.0, and the
  committed test policy edited.
- **Fixtures that move `gateway.toml`.** `test_config_build.py` and
  `test_policy.py` (and through it `test_provision.py`) rewrite the default
  config's relative paths to absolute ones before using it elsewhere; the
  `[transparency]` paths were missed, so the copied configs no longer
  built. Both now take the config from `tests/tools/gateway_config.py`,
  the one place that rewrites the paths. Sweep: no other tool or fixture relocates
  the config (`tools/package` digests it in place; `mksecrets` renders a
  config without `[transparency]`, so run.py's boots get the empty policy
  and the zero key until slice 4 adds the table).

### Gate record

- **Unit:** 1665 (`UNIT-POLICY-WIRE` 83, `UNIT-AUDIT-EVENT` 73,
  `UNIT-CONFIG` 49, `UNIT-SIGSUM-WIRE` 30, `UNIT-LIMITS` 5); lint 41 crates.
- **Kani** (each new or changed harness alone first, then the crates):
  `trailer_stays_inside_the_slot_and_leaves_a_zero_tail`,
  `policy_logged_kinds_encode_and_decode_exactly`, and
  `the_log_stays_inside_its_page` at `unwind(26)` with the refused push
  covered; `KANI-POLICY-WIRE` 18 (9 in each variant), `KANI-AUDIT-EVENT`
  8, `KANI-HARNESSES` 177.
- **pins:** `AUDIT-VERIFY-FIXTURES` 50 (seven for the `policy logged`
  group), `CONFIG-BUILD-FIXTURES` 9; `transparency` unchanged (44 cases).
- **Integration** (`make test` on z1mn, the slice's tree): 130 cases, the
  proof-less M8 slots booting under the new walk.
- **Red-proofs** (scratch copy, one mutation each, its own test red): the
  trailer bound, its zero tail, the proof slice, `Unlogged`'s code and
  name, both D2 domain strings, the key line's comment rule and wire
  type, size-high, root word order, `SLOTS` back to 8, the logged unknown,
  the config's log count, quorum `none`, sound key and absent-table key,
  and `audit-verify`'s interleave, incomplete, root-order and orphan
  checks. All 21 red; the wire-type mutation was green first and gained
  its test case.
- **Self-test cases:** `transparency-r-check`,
  `transparency-sigsum-version`, `transparency-test-policy`,
  `policy-trailer-bound`, `policy-trailer-tail`, `policy-log-slots`,
  `transparency-quorum-none`, `audit-verify-logged-interleave`: each ok.

## Slice 4: the proof required (C3 in the PD, C4's core, C2's PD rule)

### D-9 — C4 split across slices 4 and 5

- **Slice 4:** what the gateway's proof requirement cannot ship without:
  `log-attach`, `slot`, `log-message`, `verify --slot` requiring a proof,
  `verify --ledger`/`ledger restore`/`approve-restore` re-checking every
  stored proof under `sigsum-submitter.pub`, `proofs/` in the restore
  copy, the `test-seams` build (`make policy-seams`, `--build-info`), and
  provision writing the composed head.
- **Slice 5:** retired submitter keys, the `sigsum-verify` cross-check in
  `log-attach` (D8), `restore`'s staging directory and
  `RENAME_NOREPLACE`, provision's `SEAMS` checks on `--policy-bin` and
  `POLICY_BIN`, `tools/sigsum-submit`, and C4's remaining deny matrix.
- **Why:** the first half is the minimum every boot fixture needs; the
  second hardens the tools without changing what a gateway accepts.

### D-10 — `policy log-message`

- **Change:** a command the plan does not list: D2's message for ledger
  entry v, in hex, after the chain verifies. The submit wrapper (C4) and
  the fixtures take the message from the tool instead of walking the
  bundle themselves (run.py's `bundle_message` remains for its hand-built
  negative slots).

### D-11 — the policy tool's seam lives in `tools/policy/src/seams.rs`

- check-pins P40 keeps `test-seams` cfgs to named files; the policy tool's
  one seam (which policy text it compiles in) is a third, added to P40's
  list. `transparency.rs` reads `seams::POLICY_TEXT`.

### D-12 — P43's reach

- **Plan:** no `Policy {` literal in the PD.
- **Change:** the PD's own handler struct is `Policy`, so the rule names
  sigsum-wire's by path (`sigsum_wire::Policy {` or `::empty`) and also
  refuses importing it (an import would make a bare `Policy {` build one).
  `KZTP` is matched on the raw source, comments and literals included,
  because the shared Rust scanner blanks literals; the PD's sources never
  spell the magic.
- **P44** carries C1's two forbidden patterns (no `ed25519-dalek`, no
  `extern crate alloc` outside `#[cfg(test)]` in sigsum-wire).

### The PD

`judge` runs split, both signatures, parse, then the proof: D2's message
over `Unverified::signed()`, `sigsum_wire::verify` under
`blob::decode(&TRUST)`. No trust (a zero key, an empty policy: `decode`
refuses both) or no accepted proof is `Reject::Unlogged` with the
`BadSignature` view. The accepted slot's `Accepted` gives the ten
`policy logged` records after `ReleaseSeq`. Two const asserts: the
trailer bound equals `sigsum_wire::PROOF_MAX`, and `MAX_TRUST_LOGS`
equals `audit_event::POLICY_LOGS`.

### Review finding: the logged values compared by shape only

- **Found by:** an outside review of slice 4 before commit. run.py checked
  the ten `policy logged` lines by prefix (`root0=`…) and any `lost=`, so
  the PD passing a zero root (or the size's halves swapped) to
  `audit_event::policy_logged` stayed green; audit-event's unit test only
  splits whatever root it is given.
- **Fix:** `logged_lines(slot)` builds the ten lines from the accepted
  slot's own proof (`size=`, `root_hash=`, log 0, `lost=0`) and
  `check_logged` compares them exactly, on every boot that accepts (each
  C13 boot, the kzc and KVM updates, the first v0 boot) and requires none
  on a boot that does not. Self-test cases `policy-logged-root-zeroed`
  and `policy-logged-size-swapped` pin it.
- **Sweep:** every other value the integration suite reads off a policy
  line (`accepted version=`, `rejected … version=`, `release_seq=`) is
  already matched exactly.

### Gate record

- **Unit and lint:** 1665 tests, 41 crates; the policy tool's 31; the PD
  clippy-clean for the target.
- **pins:** `POLICY-FIXTURES` 77 (eight for proofs), `PROVISION-FIXTURES`
  28 with proofed heads, `CHECK-PINS-RULES` 43 (P43, P44),
  `CHECK-PINS-FIXTURES` 438; MIR-CRATES 20.
- **Integration** (`make test` on z1mn): 137 cases, `policy unlogged`'s
  seven boots among them and every accepted boot's logged lines exact.
  One earlier run failed `cookie boot b`'s flood survival (0.071 against
  0.167), a load-timing case; the rerun of the same tree passed.
- **Self-test cases**, each ok: `policy-proof-skipped`,
  `policy-logged-dropped`, `policy-logged-root-zeroed`,
  `policy-logged-size-swapped` (test gate), `policy-tool-no-proof-check`,
  `policy-tool-c1-skipped`, `policy-tool-ledger-proofs-skipped`,
  `pins-trust-reader` (pins gate).

## Slice 5: C4's remainder

- **Retired keys:** `sigsum-submitter.retired-<n>.pub` beside the current
  key. `verify --ledger`, `ledger restore` and `approve-restore` accept a
  stored proof under the current or any retired key; `log-attach`,
  `slot`, `verify --slot` and provision's head take the current key only.
  A key listed twice (current and retired, or two retired) is ambiguous;
  an all-zero, malformed or unreadable retired file is refused by name.
- **sigsum-go's verdict (D8):** `log-attach` runs `sigsum-verify --raw-hash`
  on the canonical proof as well as C1 and stores it only when both
  accept; either one alone accepting is "the verifiers disagree". A
  missing binary, a usage error, an unrecognised refusal or a
  `/opt/sigsum/SOURCE` other than `v1.0.0` is a refusal. The fixed paths
  are P2's; only the `test-seams` build reads `KOZANE_SIGSUM_VERIFY` and
  `KOZANE_SIGSUM_SOURCE` (`seams.rs`).
- **restore:** copies into `.<dir>.restore-<pid>` beside `--dir`, verifies
  the chain and every proof there, and renames it into place with
  `renameat2(RENAME_NOREPLACE)`; any refusal removes the staging
  directory and `--dir` never exists. The source is checked before the
  copy too, so the staged re-check is defence against a source changed
  mid-copy and has no red-proof of its own (as D-3: removing one check
  alone leaves the other refusing).
- **provision:** `tools/policy --build-info` is checked before the ledger
  is read: `SEAMS=0` at the default path, `SEAMS=1` from `--policy-bin`.
  The default-path cases run a copy of `tools/` (and limits' source, which
  `measure.py` reads) in a temporary tree, never the shared build.
- **`tools/sigsum-submit`:** D2's message (a bundle through `policy
  log-message`, a release from `manifest ‖ manifest.sig`), signed and
  submitted by sigsum-go's `sigsum-submit` with the key and the DNS token
  domain (default `jpng.jp`) from `/etc/kozane/sigsum-submit.toml`; a key
  inside the repository is refused. `KOZANE_SIGSUM_SUBMIT` names the
  fixtures' stub (a host script, no shipped binary to keep it out of).
  `SUBMIT-CASES` 8, in `make transparency`.
- **The test log** gains `--submitter N` (more keys from its seed) for the
  rotation fixtures.
- **Image:** z1mn's container was recreated from the M10 dev image (21
  layers, sigsum-go at `/opt/sigsum`), which `log-attach` now needs in
  every integration run.
- **Found while gating — the dev image lacks the stable toolchains'
  components.** A container made fresh from `kozane-dev:m10` has 1.97.1
  without `clippy` and `rustfmt`, which `host/` and `client/`'s
  `rust-toolchain.toml` require; rustup then tries the network and `make
  test` stops at `host-launcher`. gx10's container had fetched them once
  online. z1mn's was given gx10's copy (tar of the toolchain directory).
  The Dockerfile fix (install both components at build time) goes in with
  the next image rebuild, recorded in the C10 slice.
- **Gates (slice 5):** gx10 `make pins`, `transparency` (SUBMIT-CASES 8),
  `unit` and `lint` green; z1mn `make test` green (INTEGRATION-CASES 137,
  every `log-attach` cross-checked by sigsum-verify v1.0.0). Self-test: the
  six new cases red; `policy-tool-restore-no-proofs` first missed on a
  needle that did not match the fixture's name, fixed and rerun alone.

## Slice 6: C5's verifier, C2's image check

### D-13 — C5 split across slices 6 and 7

- **Slice 6:** `tools/release`'s `test-seams` build (`make release-seams`,
  `--build-info`, `src/seams.rs` added to P40's list), the `seams` manifest
  key, `RELEASE_SEQ` 2, `check_image` and `release check-image`,
  `verify_release` over the whole release (signatures, `seams`, image and
  descriptor digests, trust blob, C1 on D2's release message), `release.py
  attach-proof` with the `sigsum-verify` cross-check, `release.py`'s
  build-info checks, `pin-firmware` calling the new `verify_release`, and
  run.py's release steps through the seams verifier with a test-log proof.
- **Slice 7:** the pin binding the media (four keys), the launcher's media
  check and the M9-pin migration, the `image-check` gate and `make
  leak-check`.
- **Why:** slice 6 changes what a release is; slice 7 changes what a pin is.
  `pin-firmware` already reads the media in slice 6, because
  `verify_release` checks them.

### D-14 — what the plan leaves open, decided

- **A seams verifier accepts `seams=1` only.** The plan has the shipped
  verifier refuse `seams=1`; the converse also holds, so one release
  directory never verifies under both builds.
- **`attach-proof` stores the canonical proof and never replaces one**
  (`os.link` onto the name). The canonical form comes from `release
  check-proof`, which checks both signatures, then C1 on the canonical
  bytes; `sigsum-verify` then checks the staged file. A release is an
  artifact handed on, so a fresher proof means removing the old one by
  hand.
- **`release trust-blob`** prints the blob `check-image` expects, so the
  fixtures' synthetic images carry it without a second encoder in Python.
- **`release verify` takes `--release DIR`** in place of `--manifest` and
  `--sig`: the adjudicator needs the whole directory.
- **The KVM suite's `manifest_fields`** goes through the seams verifier's
  `verify`, so it now checks the proof and the media too.
- **Gates (slice 6):** gx10 `make pins` (RELEASE-FIXTURES 43,
  UNIT-RELEASE-TOOL 26), `make host` (UNIT-HOST 127), clippy clean on both
  release builds, `make test-kvm` green (KVM-CASES 8, the release made
  through `release_logged`); z1mn `make test` (INTEGRATION-CASES 137),
  `unit` and `lint` green. Self-test: the seven new or re-anchored cases
  red. `release-seams-field` first missed: `make pins` runs
  `test_release.py` before the release unit tests, so the mutant is caught
  by the shipped verifier's fixture; the needle now names that case, rerun
  alone.

## Slice 7: the pin binds the media; image-check and leak-check

### D-15 — decided while building slice 7

- **The pin's shape is chosen by its line count.** `kv::Stored::parse`
  reads a two-line pin as M9's (`firmware_sha256`, `release_seq`) and
  everything else under the four-key rules, so a three-key pin or one with
  an unknown key is refused with the four-key parser's text by both
  `pin-firmware` and the launcher. An M9 pin has no `Pin` value: the
  launcher cannot use it, only name it ("re-pin").
- **The launcher requires both pinned media among the embedded argv's
  media** (`vm-args.json names no …`), so a later argv without
  `published.img` or `boot.desc` refuses rather than skipping the check.
- **P45** (check-pins) is the plan's "a check-pins rule keeps that call":
  `pin.rs` calls `release::verify_release` exactly once and names no
  `release::manifest::`, `release::sig::` or `sigsum_wire::` of its own.
- **leak-check's canary:** the scan must first find every test-policy
  key's hex in the seams release verifier, so a scanner that cannot see is
  a refusal, not a clean pass (self-test `leak-check-blind`).
- **image-check's refusals are fixtures** (`tests/tools/test_image_check.py`,
  IMAGE-CHECK-FIXTURES, in `pins`): the self-test's warm tree holds no
  repro image, so the two image-check self-test cases mutate the script
  and are caught there. The gate itself runs on repro's real image in
  `make check`.
- **Gates (slice 7):** gx10 `make pins` (CHECK-PINS-RULES 44,
  CHECK-PINS-FIXTURES 441, IMAGE-CHECK-FIXTURES 6), `make host` (UNIT-HOST
  135), `make leak-check` (LEAK-CHECK 3), `make test-kvm` (KVM-CASES 8,
  the launcher on the four-key pin); z1mn `make repro image-check`
  (IMAGE-CHECK 1 on repro's real default-config image) and `make test`
  (INTEGRATION-CASES 137). Self-test: the nine new or re-anchored cases
  red. `pin-firmware-older` first missed twice: removing the floor check
  left `Stored::release_seq` dead, and `.min(0)` is an absurd comparison,
  both stopped by clippy before the tests; it now zeroes the current
  shape's floor in `kv.rs`, the twin of `pin-firmware-older-m9`, rerun
  alone.

## Slice 8: C6's monitor, the log side

### D-16 — C6 split across slices 8 and 9

- **Slice 8:** `tools/sigsum-monitor` `init`, `run` over the policy's
  logs (tree head, the 24 h / 5 min cosignature window, consistency,
  leaves, accounting), `ack`, `clear`, the findings and the cleared log,
  the tool-binary rule, and the test log's API mode
  (`sigsum-testlog`'s `write_log_dir`).
- **Slice 9:** the gateways: `enrol` (new, `--rotate`,
  `--reprovision`), `audit-verify --anchor-pub`, the per-gateway run
  (captures, the `policy logged` group against the log's view, the
  downgrade rule, the 24 h capture rule) and run.py's group-reader case.
- **Why:** the log side stands alone (D9's exit codes, the ack flow);
  the gateway side adds audit-verify and provision on top of it.

### D-17 — decided while building slice 8

- **The state is one file, `state.json`, replaced by rename**, beside
  key directories written once at `init`. The plan's "one directory
  replaced by rename" asks that the ack list and the findings change in
  one atomic step; one file does that without a directory swap.
- **The run keeps a frontier per log** (the perfect subtrees' roots), so
  the new leaves alone recompute the root. An owner-recorded checkpoint
  (`--checkpoint LOG=SIZE:ROOT`) has none: its first run fetches its
  leaves from 0 and refuses (exit 2) unless they give the recorded root.
- **No log advances while the accounted set is incomplete.** If a fleet's
  ledger copy does not verify, no leaf can be decided, so every log is
  exit 2 for that run rather than advancing past leaves it could not
  account for.
- **A head smaller than the checkpoint is exit 2;** a different root at
  the checkpoint's own size is a split-view finding (exit 1).
- **The seams (`--now`, `--log-url`, `--policy`) need both tool binaries
  to be the test-seams builds,** so a shipped monitor's clock, logs and
  policy cannot be redirected by a flag. The policy follows the binaries'
  build, as in `release.py`.
- **`ack`'s signed data is the checksum's 32 raw bytes**
  (`ssh-keygen -Y sign -n kozane-release-ack` on stdin), verified with
  `ssh-keygen -Y verify` against the allowed-signers file's one
  principal.
- **Found while gating:** `monitor-ack-lookup` survived its first needle:
  in the logged-then-acked case the leaf is already behind the
  checkpoint when the ack lands, so the ack list's lookup was never
  exercised. A case where the ack precedes the log entry now covers it.
- **Gates (slice 8):** gx10 `make transparency` (MONITOR-CASES 37 beside
  the oracle's and the submitter's counts) and `make pins` green; z1mn
  `make test` (INTEGRATION-CASES 137). Self-test: the nine monitor cases
  red, `monitor-ack-lookup` after its fixture was added (above), rerun
  alone.

## The owner's submitter key

### D-18 — the default config names the owner's key; image-check follows it

- **Owner step done (2026-11-09):** the submitter key was generated with
  `sigsum-key` on a host other than gx10 (D4; a first key made on gx10
  was discarded and deleted before anything was logged), and
  `_sigsum_v1.jpng.jp` carries its hex,
  `b41600cb7f791e0cdb5623be9652ad8f11281ec9dcc6fb567721b33983c6a660`,
  checked against the authoritative servers. The zone's negative TTL is
  86400 s, so a resolver that asked before publication may answer
  NXDOMAIN for up to a day; seasalp resolves on its own.
- **`config/sigsum-submitter.pub`** holds its public line and
  `config/gateway.toml`'s `[transparency]` names it, so the default image
  carries the production policy with the owner's key.
  `placeholder-submitter.pub` stays for the fixtures that prove the
  all-zero refusal.
- **`image-check` compares the image with the key the default config
  names,** not the placeholder (the plan's text predates the key): an
  image still built for the placeholder is refused by its blob, and a
  config naming no submitter is a named refusal (IMAGE-CHECK-FIXTURES 8).
- **Gates:** gx10 `make pins`, `unit` (the config crate's default-config
  test now pins the owner's key), `lint`; z1mn `make repro image-check`
  (IMAGE-CHECK 1 on the real default image with the owner's key) and
  `make test` (INTEGRATION-CASES 137).

## Slice 9: C6's monitor, the gateway side

### D-19 — decided while building slice 9

- **`receive GATEWAY CAPTURE` is a command.** The plan's state holds "the
  captures received since that anchor" and their receipt times but names
  no way in; `receive` stores a capture under its digest with the
  monitor's clock, refusing one already received since the anchor.
- **The record keys are one file at `init` (`--record-keys`),** in
  `tools/provision-record-keys`' format, so `pinned_record_keys` reads the
  monitor's copy (it gained a path parameter; its default is unchanged)
  and `verify_record` is imported from `tools/provision`, not copied.
- **The group reader reads `audit-verify --events`,** so an acceptance is
  judged from the lines `policy` writes in one report: `policy: accepted`,
  its `release_seq` at the next seq, then the ten-line group. A missing
  `release_seq` line or group line is "incomplete" (exit 2), except that
  `release_seq` below 2 is a downgrade whatever follows.
- **Receipt time for a size above the head is the latest receipt** among
  the captures examined together (they are verified as one stream): a
  head cosigned before it is "not yet examinable", never a false split
  view.
- **An acceptance after its boot's last signed checkpoint** in the last
  boot comes again in the next capture (captures restart after the
  anchor) and is not judged yet; in an earlier boot it never will be, so
  it is exit 2 and the anchor does not advance.
- **`--rotate` needs an anchor line and no captures since it** ("the
  anchor is current"); a gateway still anchored to its record is refused
  until its first capture is examined. A second rotation before the
  anchor advances keeps the first key as the anchor's.
- **The `--reprovision` record for the swtpm-made case is hand-written and
  signed with `tools/provision record-sign`;** `tools/provision record` on
  swtpm stays covered by test_provision.py, and the monitor checks only
  the record's signatures and fields.
- **A stored anchor that fails under the current key** with no rotation
  pending is "audit key changed; enrol"; under `--anchor-pub` it is
  audit-verify's FAILED naming the old key.
- **Found while gating:** `pinned_record_keys`' new path parameter first
  defaulted to `RECORD_KEYS` at definition time, which test_provision's
  wrapper rebinds afterwards; z1mn's `make test` failed provisioning on
  it. The default is now read at call time. Slice 8's tampered-proof
  fixture flipped a bit of a proof that differs per run (the ledger's
  keys are made per run), sometimes into a non-hex byte; it now writes
  another hex digit.
- **Gates:** gx10 `make pins` (AUDIT-VERIFY-FIXTURES 56, PROVISION-FIXTURES
  31) and `make transparency` (MONITOR-CASES 69); z1mn `make test`
  (INTEGRATION-CASES 139, the two group-reader cases on the audit-export
  boot). Self-test: the nine gateway-side cases red.

## Slice 10: libvirt (C8) and the host's pin

### D-20 — C8 takes P6's fallback branch; host.md's C10 items ride along

- **C8:** `docs/operations/host.md` gains a libvirt section: why libvirt
  is not a supported way to run Kozane (its QMP capability probe refuses
  `kozane-vm` before a domain is defined, P6; a domain running QEMU itself
  would bypass the launcher's pin, sealed copies, swtpm key and dropped
  privileges) and how libvirt coexists on a host (outside the unit, off
  the Kozane bridges and cores, KSM off). SC51 closes with that reason. No
  `host/dist/kozane.xml`, no `virt-xml-validate`, no lifecycle walk (VE21
  falls with the branch).
- **C10's host.md item done here:** the pin's four values, `pin-firmware`
  verifying the whole release (proof and media) under
  `/etc/kozane/release-keys/` with `sigsum-submitter.pub` beside the
  release keys, the launcher's media check, and the re-pin of an M9 pin.
  The migration order itself stays with the runbook (C10).
- **Gates:** documentation only. `tools/check-pins` (which reads the unit
  blocks of `docs/operations/*.md`) prints the same output before and
  after the edit.

## Slice 11: the whole client's residue (C9)

### D-21 — decided while building slice 11

- **`kzc`'s wrapper is `net::on_datagram`**, which `session`'s datagram
  arm now calls: `step`, then the scrub from its own frame. The session
  holds no datagram scrub of its own, so the scrub the case proves is the
  one the shipped loop runs. P42 counts its `step` among kzc's three.
- **The OSK is the needle, known only afterwards.** `Client::new` draws
  from the OS RNG, so the OSK is read after the scanned call, from the
  gateway's `handle_init_conf` (the responder's own value). The entry
  point really handled it: the FFI queued it as its `InstallPsk` and the
  `kzc-psk` end received it as one install record. The stack is scanned
  for it after the join.
- **The positive control is the core's `Client::on_datagram`**, which no
  outer scrub follows: it leaves the OSK on the stack, at least in the
  frame its actions return through. Its self-test case blinds the OSK
  search (an empty region), which the two entry-point cases pass on.
  Scrubbing inside the control's closure was the first mutant and stayed
  green for that reason: the copy above the scrub is the returned value's.
- **The cases with the real KEMs** run on the 1 MiB scanned stack, the
  keys from `real_key` labels, the responder's draws deterministic, the
  client's from the OS.
- **The residue scan now stops at the pad.** In the dev container the
  six refused-RespHello cases first failed with two windows of tkr after
  the scrub, a call that never computes tkr; the host's glibc passed the
  same binary. A dump (an `LD_PRELOAD` `write` hook, since stopping the
  process under gdb hid it) placed both windows in glibc's `start_thread`
  frames above the pad, next to a pointer into the main thread's stack:
  the main thread had just built the needles, and a callee-saved register
  that `clone` hands the child was spilled there. `left` now scans from
  the run's depth to the pad's bottom (`base`), where the call ran; the
  frames above it were never the call's. RP-RESIDUE-UNSCRUBBED is
  unchanged (8430).
- **Gates:** gx10 `make rp-residue` (RP-RESIDUE-CASES 27, UNIT-RP-RESIDUE
  4), `make client` (UNIT-CLIENT 14, UNIT-CLIENT-CLI 66, UNIT-CLIENT-FFI
  10), `make pins` (P39 on the new lock entries, P42 on the wrapper).
  Self-test: the three new cases and the six existing rp-residue cases
  red, and `client-shell-scrub-net` re-anchored on the wrapper.

## Slice 12: documents (C10)

### D-22 — the runbook's procedures, as written against the tools

- **Submitter key rotation re-logs the head.** C10's order (host keys,
  then the release, then the gateway config and image) leaves every node
  booting the new image with only proofs under the old key in its slots:
  both refused as `Unlogged`, no bundle in force. A node trusts one key
  and a ledger version holds one proof, and `log-attach` never replaces
  one (D-14). So the runbook rotates the `--keys-pub` copies first, moves
  the head's stored proof aside by hand, logs the head under the new key
  and writes it into each node's inactive slot (refused by the running
  image, which keeps its active slot) before the new release boots.
- **The monitor's first run reads each log from leaf 0**, with or
  without `--checkpoint` (D-17): the runbook says so rather than
  promising a start at the current head.
- **The release ack** is computed in the shell (`openssl dgst` twice over
  D2's input, then `ssh-keygen -Y sign`); no tool prints the checksum.
- **The dev image's `TOOLS_RUST` gains rustfmt and clippy:** client/ and
  host/ pin 1.97.1 with both, and `make client` and `make host` run
  without a network; z1mn had them copied in by hand. A build with the
  fix (`kozane-dev:c10check`, `--network host`) lists both components.
- **The SC53 request** is a draft in
  `kozane-m10-sc53-witness-request.md`, for the owner to send; nothing was
  sent.
- **Gates:** documents only, plus a docstring in `tools/sigsum-submit`
  (SUBMIT-CASES 8 green) and the Dockerfile (built). check-pins (P32 over
  the audit map's new row) prints what it printed before.

## Slice 13: C11's remainder

### D-23 — C11 against what the slices built

- **Manifest keys under other names.** The plan's keys landed as:
  POLICY-TEXT-CASES in UNIT-SIGSUM-WIRE (the policy-text refusals are
  `sigsum-wire` unit tests); ATTACH-CASES in RELEASE-FIXTURES
  (`attach-proof`) and POLICY-FIXTURES (`log-attach`); IMAGE-CHECK-CASES
  as IMAGE-CHECK-FIXTURES (the refusals, in `pins`) and IMAGE-CHECK 1 (the
  gate on repro's image); LEAK-CASES as LEAK-CHECK; KVM-CASES in
  `tests/manifest-kvm.txt` (`make test-kvm` is outside `make check`).
  Each count is gated where its suite runs.
- **"The shipped tools print `SEAMS=0`"** is a Make check, not a
  check-pins rule: `release-tool` and `policy-tool` refuse a shipped build
  that does not, and `pins` now asks both again after the tool suites, so
  a suite that leaves a seams build at a shipped path fails there
  (self-test `pins-shipped-after-suites`).

## Slice 14: an outside review's four findings

### D-24 — image-check's freshness, release file bounds, P45 aliases, leak-check's forms

An independent review of the branch raised four findings; all four held
against the code.

- **image-check could read a stale image (Major).** Its only prerequisite
  was `release-tool`; `check` listing `repro image-check` in order is not a
  Make edge, so `make image-check` alone, or `make -j check`, could pass on
  the previous run's `build/repro` pair. `image-check` now depends on
  `repro`, and `repro` removes `build/repro` before it builds, so a failed
  repro leaves nothing to pass on. Proved by `make -n image-check`
  (repro's removal and build come first); no self-test case: the defect is
  an ordering one that a sequential `make check` never shows.
- **`release verify` truncated at 1 GiB (Minor).** `read_release_file`
  took 1 GiB from every file and never read past it, so a larger file was
  verified as its prefix, and five files could hold ~5 GiB before any
  signature check. Each file now has its own bound, the ones pin.rs uses
  (manifest, signature, descriptor 64 KiB; proof PROOF_MAX; image
  kozane-vm's MEDIUM_MAX), read as `max + 1` and refused past it;
  `check-proof --proof` takes the same bound. RELEASE-FIXTURES 44
  (oversized proof); self-test `release-file-truncated`. Sweep: the
  `policy` tool's `fs::read` calls read whole files (no truncation), of
  the operator's own files on the signing host; left as they are.
- **P45 matched one spelling (Minor).** `use release::manifest;`,
  `use release as r;` or a re-export from `main.rs` passed it. P45 now
  scans every kozane-vm source: each `release::` path must name one of
  PIN_RELEASE_NAMES (no group, glob, `manifest` or `sig`), no `use` binds
  or renames the crate, and `sigsum_wire` never appears.
  CHECK-PINS-FIXTURES 446 (five alias shapes).
- **leak-check proved only hex (Minor).** The canary is the seams build,
  which holds the keys as hex, so a broken raw or base64 search passed.
  The scan now first finds each form of a fixed key in samples written
  out literally; self-test `leak-check-blind-{hex,raw,base64}`, and
  `leak-check-blind` now aims the canary at the shipped build.
- **Not taken:** streaming the image's hash. The bound caps the memory at
  the medium's size, which the launcher holds anyway.
- **Already done:** the review saw no monitor and no OWN fixture; the
  monitor landed in slices 8–9, and OWN is the owner's first submission.

## Slice 15: the Kani gate's target directory

### D-25 — a cache miss proves from a fresh build

- **Found by the final `make check`** (at 2f06720): boot-stage's two
  `should_panic` harnesses reported no panic. The source has not changed
  since M7; `target/kani` held boot-stage's GOTO from 2026-10-28 00:06,
  built within a second of `lib.rs`'s mtime from other bytes than it holds
  now (an M7-era edit of the work tree, restored under that mtime). Cargo
  judges freshness by mtime, so every later `cargo kani` reused it. M7–M9
  never saw it: boot-stage's key hit the cache until M10 changed
  `Cargo.lock`. The same sources proved 3/3 from a fresh target directory.
- **Why it matters beyond this crate:** the gate's key hashes the sources,
  but the proof ran on whatever `target/kani` held. A stale build can as
  well make a broken proof pass.
- **Fix:** `tools/kani-gate.sh` proves each miss with `--target-dir` set to
  a new `build/kani-target.XXXXXX`, removed on exit. The script is in the
  key, so every crate was re-proved from scratch in the `make check` that
  followed (green). No self-test case: a red-proof needs a planted stale
  build, which the fresh directory makes unreachable; the failing run and
  the fresh 3/3 are the evidence.
- **Sweep:** the other cargo gates either pass their own `--target-dir`
  under `build/` that a fresh run recreates per crate (ct, rp-residue, the
  tools) or are compiled tests whose result a stale build cannot change
  without the source being rebuilt by `cargo test`'s own mtime check —
  the same mtime weakness; they are rebuilt from a clean tree by `repro`
  and the self-test's scratch trees, which start without `target/`.

## Slice 16: the self-test's drifted controls

### D-26 — five cases the full self-test found blind

The split self-test at 2b2cca2 ran 379 cases; 374 passed. The five that
did not were not broken controls but cases that no longer reached them:

- **Three anchors drifted.** Later slices changed the code the mutants
  edit: `monitor-finding-not-persisted`'s line now appears twice (slice 9
  added the gateway side's copy), so it is anchored on the log side's
  preceding lines; `monitor-global-freeze`'s anchor lost its
  `return report(...)` neighbour (slice 9 moved the capture cleanup
  between), so it is anchored on `save_state` before that loop;
  `policy-tool-ledger-proofs-skipped` named `&submitter`, which slice 5
  made `&submitters` (retired keys).
- **Two red-proofs hidden by C3.** `policy-ed25519-skipped` and
  `policy-mldsa-skipped` skip one signature check and expect the
  half-bad v2 slot to be accepted. Since slice 4 the slot carries v2's
  own proof, which the flipped signature byte no longer matches (D2's
  message covers the signatures), so the PD refused it as Unlogged and
  the skipped check went unseen. The integration case now logs the
  half-bad slot as it stands (a test-log proof over its own message), so
  the signature alone refuses it: unmutated it is still BadSignature
  (`make test` green, INTEGRATION-CASES 139), and each mutant now accepts
  v2.
- **Why slice gates missed them:** each slice ran its own cases; these
  five belonged to earlier slices' partitions. The full split run is what
  catches drift, which is why it is the closing gate.
- **Evidence:** the five cases at the fix commit, all red as named; the
  other 374 at 2b2cca2, where these files differ only in the five cases'
  anchors and the half-bad case. The full split self-test is run again
  at the end of Phase 3.

## Phase 3 round 1: the review's fixes

### D-27 — the monitor's chain anchor, pending acceptances, enrolment of a running node, and the rest of round 1

The code review (kozane-m10-transparency-code-review.md, round 1) found
no Critical; its Majors were F1–F3 and T1–T3. Each fix is below.

- **Each capture is verified alone (F1).** Slice 9 joined every capture
  since the anchor and advanced only once every acceptance was decided.
  A SIEM capture repeats the previous one's unsigned tail, so any hold
  made the joined captures overlap and wedged the gateway forever. Now
  each capture is verified in receipt order, from a per-gateway chain
  anchor that moves to the capture's `anchor:` line whenever
  `audit-verify` passes; the capture is then deleted. D-19's receipt time
  becomes the receipt of the capture an acceptance was read from.
- **Undecided acceptances are kept (`pending`, each with an id)** and
  judged again every run: the honest race against the log's newer view,
  a log not examined, an incomplete group or a missing `release_seq`,
  and one after its boot's last signed checkpoint. The last waits
  silently while the chain anchor is in its boot. Once a capture shows
  another boot it can never be signed. The ones that cannot resolve are
  exit 2 every run until `clear <id> --reason`, logged like a finding.
- **A capture that does not resume at the chain anchor** (audit-verify's
  continuity FAILs about where it starts) changes nothing and stays
  until `drop-capture GW FILE --reason`, which is kept in the cleared
  log. A FAILED capture keeps D-19's treatment (its signed part judged,
  exit 2) and holds the captures behind it. `--reprovision` records those
  as findings; `--rotate` still needs no capture waiting.
- **audit-verify: a `policy logged` group cut by the capture's end** in
  the last boot is a note, not a FAIL: it lies in the unsigned tail (no
  checkpoint follows its first line), and the next capture repeats it.
  Otherwise an honest capture cut mid-group would be FAILED and hold
  every later capture. A group left open in a boot that ended still
  fails.
- **A node already running is enrolled with `--from-anchor` (F2),** a
  modifier of a signed `--from-provisioning`, not the plain
  `enrol --from-anchor` the review proposed. The gateway entry needs the
  record's `fleet_id` and node, which `--reprovision` later checks and S3
  says must not be forgeable. The line is checked by audit-verify's own
  parser and signature check under `--pub`, and must name the record's
  TPM. That it is the node's latest anchor is custodian-attested, as
  RM8-12 is. `--from-provisioning` itself now requires the record's two
  signatures by its fleet's record keys (S3).
- **Exit 1 is findings only (F3):** timeouts, OSError and `http.client`
  errors become exit 2 at each call site; any other exception is a named
  internal error, exit 2.
- **The ledger is read once per run (F4):** `policy verify --ledger
  --messages` prints every version's D2 message after the same
  verification, and the monitor requires versions 0..N, each exactly
  once.
- **`policy log-attach` never replaces a proof (S1, F5):** it uses
  rename-no-replace and refuses an attached version by name, as D-22 and
  the runbook already said. `ledger restore` creates its staging
  directory exclusively (S4).
- **sigsum-submit (S6):** the stand-ins (`KOZANE_SIGSUM_SUBMIT`,
  `--policy-bin`, `--release-bin`) come all together or not at all, and
  each binary's `--build-info` must match (SEAMS=1 with stand-ins,
  SEAMS=0 for the defaults). `--release` runs `release check-sig` before
  anything is logged, so only a pair whose manifest and both signatures
  verify is logged. The pair is first copied into a private directory,
  so the bytes `check-sig` accepts are the bytes hashed (S5's sweep). A
  missing binary or a hang is refused like a failure.
- **`make transparency` builds the shipped policy tool first:**
  sigsum-submit's and the monitor's default-path cases run it, and a
  fresh tree (the self-test's) does not have it yet.
- **Bounded reads (F8):** `release check-image`, `trust-blob`, the key
  files and `sign --manifest` read through `read_bounded`, as D-24's
  `verify` does.
- **Smaller fixes:**
  - the monitor watches retired release submitter keys too (S2);
  - `ack` verifies and checksums one private copy of the release's files
    (S5);
  - the Makefile comment names the submitter key `config/gateway.toml`
    names (S7, F9);
  - the migration re-pins each host at its node's turn, not all hosts
    first, and host.md says so (F6);
  - the rotation procedure says the first new-key capture starts at the
    new boot's seq 0 (F7);
  - the cosignature window's +5 min edge and the shipped builds at the
    default paths each have an allow case (T4, T5).
- **Re-runnable red-proofs (T1–T3).** These replace slice 1's and 3's
  one-off scratch runs.
  - Sixteen `c1-*` oracle cases, one per C1 check, each needled on the
    oracle's mismatch line.
  - Five unit cases: TooLong, an unsound submitter, 2^63, and the two D2
    domains.
  - Four audit-verify group cases.
  - Two absent-key cases on a ledger with no proofs (T2).
  - Nested groups, a witness as the quorum, and `any`/`all`, now in
    sigsum-testlog and the oracle: DIFF-ACCEPT 14, DIFF-REFUSE 35. Two
    cases, `c1-subgroup-counted` and `c1-all-threshold`, prove the oracle
    sees them (T3).
  - Nineteen monitor cases. `monitor-partial-advance` is replaced by
    `monitor-pending-kept`; `monitor-downgrade-order` is re-anchored.
- **State migration:** a `state.json` from before gains `pending: []`
  per gateway on load, and a capture marked `held` is read again from
  the anchor.
- **Not done (residual):**
  - S4 has no test: the pid-named staging path cannot be planted
    deterministically.
  - S8: `rp-residue` still measures only the on-datagram entry points.
    `on_timer` and `Client::new` are unmeasured.
  - C3's PD-level red-proofs remain slice 3's one-off runs: Unlogged by
    code and by name, size-high, root word order, logged-unknown. The
    host-side audit clauses are now persisted.
  - The policy tool's other reads of operator files stay unbounded. They
    are local operator inputs, not network data.
- **Evidence:**
  - fixture counts: MONITOR-CASES 96, POLICY-FIXTURES 88,
    AUDIT-VERIFY-FIXTURES 57, RELEASE-FIXTURES 45, SUBMIT-CASES 14,
    CHECK-PINS-FIXTURES 446;
  - `check-selftest --dry`: every anchor unique;
  - each new case red as named on a scratch copy, then in the closing
    full split self-test.
  - the closing run at 6d537e4: `make check` green; the full split
    self-test (rest ×4, solver, pds, then qemu, kvm, kzc alone) merged
    427/427 cases on one commit and one image (SELFTEST-LAYERS 427).

## Before OWN: the runbook rehearsed

### D-28 — seven runbook steps that did not work as written

The owner's first submission (OWN) runs the runbook's Transparency steps
on real hosts with real keys, where a wrong step costs a log entry. They
were rehearsed first at 0c1334b in the dev image, with throwaway keys
and the local test log; no network. Everything from the genesis ceremony
to a monitor run that exits 0 went through. Seven steps did not work as
written, and the runbook now says:

- **Genesis 3:** commit the roster pin; `make release` refuses a dirty
  checkout.
- **Genesis 4:** make a public-key directory (`ed25519.pub`,
  `ml-dsa-65.pub`, `sigsum-submitter.pub`). Keygen's own directory holds
  the private halves.
- **Genesis 5:** mksecrets always writes `gateway.toml`; copy it to
  `<node>.toml`, because the fleet file takes node names from file stems.
- **Provisioning 5:** add `[transparency]` beside `[policy]`. mksecrets
  writes neither, and an image without it carries no submitter key, so
  `release check-image` refuses it.
- **Logging a bundle 2:** keep `v<n>.message` (`policy log-message`);
  OWN commits it.
- **Logging a release 3:** the ack pipeline runs in the release
  directory.
- **Every monitor command:** `tools/sigsum-monitor`. In the dev image
  `/opt/sigsum/bin` comes first on PATH, and a bare `sigsum-monitor` runs
  sigsum-go's own monitor.

Not rehearsable locally: anything under the production policy, the DNS
token, `tools/provision` against a TPM, and a real `make image` /
`make package`. The rehearsal script is build/own-rehearsal/rehearse.sh;
it is not committed.

### D-29 — the key host as one tool

OWN is the owner's to run, on a host that holds the keys (z1mn). The
rehearsal of D-28 was a script of some forty commands that only a reader
of the whole runbook could adapt. Anyone else trying Kozane faces the same
script. `tools/keyhost` is those commands for one custodian, and
`tools/keyhost-docker` runs it in the dev image on any Docker host.

- **Scope:** `init` (every key the runbook names, and `public/`),
  `log-bundle` (Logging a bundle 2–4) and `log-release` (Logging a release
  1–3). Genesis, provisioning, approvals and the monitor stay the
  runbook's commands: they are other people's steps.
- **The boundary:** an automated session reaches any host its owner
  reaches, so the key host is not out of reach. What the tool adds is
  that nothing it hands on can carry a key:
  - only `--out` is handed on;
  - `--out` may not lie inside the key directory;
  - a finished `--out` is refused if it holds a link, an OpenSSH private
    key, or the bytes of any file of the key directory outside `public/`
    that is not a `.pub`.
  On gx10, the owner's key directory is out of bounds for the session by
  rule, enforced by a local hook (not in the repository).
- **Gates:** `tests/tools/test_keyhost.py`, KEYHOST-CASES 10, in
  `make transparency`.
  - `init` runs with the real key tools.
  - The log steps run against the test log through a stand-in
    `sigsum-submit`, a policy build pinned to the key directory's roster,
    and test_release's synthetic package.
  - The slot verifies under `policy verify --slot`, the release under
    `release.py verify`, and the ack under `ssh-keygen -Y verify`.
- **Self-test:** `keyhost-leak`, `keyhost-inside-repo`,
  `keyhost-out-in-keydir` and `keyhost-attach`, each red on a scratch
  copy.
- **Not gated:** `tools/keyhost-docker`, which needs Docker on the host
  and has no Docker inside the container. It was run on gx10:
  - `init` succeeded from outside the checkout;
  - the wrapper refused to run from inside the checkout;
  - `init` succeeded with a `--submitter-key` kept outside KEYDIR. The
    wrapper mounts that key's directory read-only, and the later commands
    find it through the config. The first version of the wrapper lacked
    this, which the owner's existing key would have hit.

## Before OWN: the deployment path read end to end

### D-30 — the real deployment path has not run, and three doc errors

OWN was meant as the owner's steps on a real host. Laying the whole path
out step by step showed that the production chain has never run end to
end. The chain is the shipped builds (SEAMS=0), seasalp, `pin-firmware`
and the host's own swtpm. The integration tests use the test-seams builds
and the test log, and write the pin directly. The owner chose to keep M10
open and close it with a planned first production deployment (Phase 4),
rather than move OWN to a later milestone.

Fixed here (documentation only; each checked against the code):

- **client.md, enrolment step 4:** the gateway does not print its keys at
  boot. Nothing in the PDs prints them. The keys are `public_key` in its
  `gateway.toml` and `gateway.rp.pk`, and `mksecrets client-conf` writes
  `client.conf`.
- **Runbook, provisioning step 5:** `mldsa65_pub` names a raw 1952-byte
  file, not the hex (`crates/config/src/validate.rs` `load_mldsa65_pub`).
- **Runbook, provisioning step 5:** `make image` and `make package` need
  `MICROKIT_CONFIG=release`, and the package needs `make ct`'s pass record
  (`tools/package`).

Left to Phase 4's plan, because each is a design decision rather than a
doc error:

- **The EK certificate chain on a real host.** host.md's `swtpm_setup`
  creates no EK certificate, and `tools/provision` refuses a TPM without
  one. Nothing says what `--ek-root` is on a host.
- **Where the swtpm state key lives while provisioning runs.**
- **The host's address on the outside bridge.** The owner's network has a
  single wired NIC.
- **Outside routing through `outside_router_mac`** for a client on the
  same LAN.
- **One person in every two-person role.**
