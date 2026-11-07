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
- **Consequence:** libcrux accepts nothing Go refuses, so C1's invariant
  holds with no extra signature check. The one asymmetry is in the safe
  direction and goes into D8's list and C7's per-verifier verdicts.
- **D-1 below:** both accept a small-order key, which would verify a
  forged signature for any message.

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
