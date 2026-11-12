# Coding Deviation Log: kozane-m10-deploy

## Carried-forward plan findings (Phase 2 dispositions)

Each entry below is settled in the slice named. None is dropped.

| Finding | Slice | Disposition |
|---|---|---|
| T15 | C | seam declared (root path and trusted uid); smoke run asserts absolute paths; `root=/` line |
| T16 | C | synthetic fixtures labelled; real outputs added after C9 step 0 |
| T17, N13 (security) | C/F | host.md requirement IDs; drift guard both ways and on values |
| T18, A1 | B | HANDOFF-CASES per form, alignment, case, 15/16-byte boundary, unreadable secret |
| T19 | A | per-consumer pin cases plus one real pinned build |
| T20 | B | keyhost-docker under a docker argv stub |
| T21 | B/D | throwaway `git init` repositories, `make` shimmed |
| T22 | A | `policy_target` in the test's temp dir; shared target unchanged |
| T23 | A | malformed-pin `cargo check` in `transparency`, persistent target, cost recorded |
| T24, T26 | E/C10 | tie gate and parseable evidence; assertion functions red-proved on transcripts |
| T25 | C | host-setup guard cases |
| T27 | all | gate names as corrected |
| T28 | E | `wsl --shutdown` as a named owner act |
| F17 rest | B | `genesis` over an existing `--work` refuses without `--restart` |
| N14f (functionality) | C | swtpm transient unit with InvocationID |
| N12 (security) | C10 | privacy list derived by a gate; MAC rationale re-asked |
| T14 | C | shared fixture tree or recorded reason |

## D-P4 — the distribution's QEMU is too old

**Probe P4, gx10, 2026-11-13:** the apt candidates are
`qemu-system-arm 1:8.2.2+ds-0ubuntu1.18` and
`swtpm 0.7.3-0ubuntu5.24.04.1`. host.md requires QEMU 9.0 or later with
`virt-9.0`.

**Change:** C2 `install-system` no longer takes QEMU from the distribution.

- It builds QEMU 9.0.0 on the host from the pinned source the dev image
  already uses: the same URL, sha256 and configure flags, read from
  `docker/Dockerfile`. The install goes to root-owned `/opt/kozane-qemu`,
  and vm.conf points at it.
- swtpm stays from apt.
- The integration tests (M9) ran this same QEMU build in the container,
  so production runs the QEMU that was tested.

## D-P5 — gx10 keeps its wired address (D1's fallback)

**Probe P5, gx10, 2026-11-13:** the wired address 192.168.20.10 carries
established ssh in both directions with z1mn (.11), .12 and ul9c's host
(.13). The `/etc/hosts` files of gx10, z1mn and mrx33 name it
`gx10-island`.

**Change:** D1 takes its stated fallback.

- `install-system` moves `enP7s7`'s address onto `br-kozane-out` and
  records it.
- `host-check install` allows exactly the recorded address on the outside
  bridge, and none on the inside bridge.
- The owner's original two-address form is the result.

**Residual RM10-P7:** the host's management address shares the L2 of the
gateway's outside. host.md's "nothing of the host's management network"
is not met on this host. It is accepted for the same reason as RM10-P5: a
home LAN whose outside reaches no internet.
