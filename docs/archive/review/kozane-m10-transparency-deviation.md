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
