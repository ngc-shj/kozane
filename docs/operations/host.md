# Host configuration

For the operators of a Kozane KVM host. It states the one supported host
configuration and how `kozane-vm`, the host launcher, is installed, pinned
and run. Contract IDs (C1–C15, D1–D13, H1–H3, A17–A20, RM9-n) are those of
[the M9 plan](../archive/review/kozane-m9-kvm-client-plan.md), as amended by
[its deviation log](../archive/review/kozane-m9-kvm-client-deviation.md);
C5 and RM10-n are [the M10 plan](../archive/review/kozane-m10-transparency-plan.md)'s.
Provisioning and policy updates follow
[the peer-policy runbook](peer-policy-runbook.md).

Each requirement carries a tag `[HC-<name>]`: `tools/host-check` checks
it under that name (`ok HC-<name>` or `FAIL HC-<name>: …`), and its
suite fails when a tag and a check drift apart (M10 deploy plan C1).

`tools/host-setup` makes this configuration, one root command per step,
and [deploy.md](deploy.md) runs them in order. Every step runs as root
from a root-owned copy of the tree at the commit being deployed, X, and
takes `--expect-commit X`: it refuses another HEAD, a dirty tree, a path
a non-root user can write, or a build recorded at another commit, and
`--dry-run` prints each change instead of making it:

| Step | What it does |
|---|---|
| `install-system --uplink IF --cpuset CPUS --gateway-toml F --outside-host-address CIDR\|none` | once per host, a re-run changes nothing: packages, the pinned QEMU, the users, the bridges (`netplan apply`, read back), swap, KSM and sleep off, the cpuset, `kozane.slice` and the unit in it (not enabled), the console log's filesystem, the backend |
| `install-node` | the node's directories, `vm.conf` and `swtpm.key`; refuses a re-run |
| `build --pin-file <roster.sha256>` | the shipped policy, release and mksecrets builds, the policy build pinned to the fleet's roster digest |
| `manufacture-tpm` | the TPM state with its EK certificate (below) |
| `provision clear`, `record`, `nv` | the runbook's provisioning on that state (below) |
| `install-release HANDOFF --package PKG --expect-release-pub-sha256 F` | the launcher, the release keys, the pin, the media and the node's files (below) |

`tools/host-check install` runs after `install-system`, `install-node`
and `manufacture-tpm`; `install-release` ends with `host-check start`.

**The host is trusted (H1).** The hypervisor, QEMU, swtpm and its state,
`kozane-vm` and its pin, and the host's administrators can read guest memory
and unseal. Nothing below defends against them. What it does is keep the
supported path closed: a swapped firmware file does not boot (I4.2), a
forged or older release cannot move the pin (I4.3), and stolen VM files stay
sealed (H2).

## Requirements

| What | Required | Why |
|---|---|---|
| [HC-kvm] CPU and hypervisor | arm64 with KVM and a GICv3 (`/dev/kvm`) | the machine is `virt-9.0,gic-version=3` with `-accel kvm -cpu host` (D2); the EL1 kernel is GICv3-only (D9) |
| [HC-kernel] Host kernel | Linux 6.17 or later | the version P4 (i) passed on (gx10): the supervisor's PSCI `SYSTEM_RESET` from EL1 is an in-guest reset under KVM (C3 row 1) |
| [HC-qemu] QEMU | 9.0 or later, stock, with the `virt-9.0` machine type, at `/opt/kozane-qemu/bin/qemu-system-aarch64`, root's and writable by no one else | versioned machine types keep the guest ABI fixed across later QEMU releases; no patched device (D2, C14). The distribution's QEMU is older, so `host-setup install-system` builds the dev image's pinned source there |
| [HC-swtpm] swtpm | 0.7 or later, with `--key fd=` | the TPM and its encrypted state (C4) |
| [HC-swtpm-apparmor] `/etc/apparmor.d/local/usr.bin.swtpm` | kozane's rules, where the distribution's profile confines swtpm | the state, key, sockets and socketpairs it is denied otherwise |
| [HC-systemd] systemd | any current version | the unit below |

## The host

- **A dedicated host** (A19). Another guest on the same cores can observe
  Kozane through shared caches and branch predictors. If the host cannot be
  dedicated, the rows marked A19 below are what sharing requires. The
  machine itself sets `mem-merge=off` (RM9-6).
- **Guest RAM never reaches host storage** (H2): no VM snapshots, saves or
  migrations, and the rows marked H2 below. The machine sets
  `dump-guest-core=off`.

| Requirement | Setting | Why |
|---|---|---|
| [HC-smt] SMT off | `nosmt` on the kernel command line, or `/sys/devices/system/cpu/smt/control` reads `notsupported` | A19 |
| [HC-affinity] the VM's cores pinned | `CPUAffinity=` in the unit: the cores `/etc/kozane/host.conf` records as `cpuset`, and `Slice=kozane.slice` (in `system.slice`, which holds none of them, systemd fails the unit with 215/CPUAFFINITY) | A19 |
| [HC-cpuset] the VM's cores shared with nothing else | `AllowedCPUs=` drop-ins give `system.slice`, `user.slice` and `init.scope` every online core outside `cpuset`; `kozane.slice` has `AllowedCPUs=` exactly `cpuset` | A19 |
| [HC-ksm] KSM off | `/sys/kernel/mm/ksm/run` reads 0, and `ksmtuned` masked | A19 |
| [HC-swap] swap off | `/proc/swaps` lists no entry | H2; `host-setup` keeps the swtpm CA and the delete keys on a `noswap` tmpfs and refuses to run with swap on |
| [HC-sleep] hibernation off | `hibernate.target` and `hybrid-sleep.target` masked | H2 |
| [HC-unit-limits] the unit's limits | `LimitCORE=0` (no core dumps of QEMU) and `LimitMEMLOCK=infinity` (below) | H2, P14 |
| [HC-users] the service users | `kozane-swtpm` and `kozane-qemu`, as "Users and files" says | C4 |
| [HC-log-quota] the console log's own filesystem | `/var/log/kozane` is a filesystem of its own, at least 2 GiB (the capped log and one rotated copy) | a full log exhausts nothing else (below) |
- **Guest RAM is locked.** `kozane-vm` runs QEMU with
  `-overcommit mem-lock=on` and raises QEMU's `RLIMIT_MEMLOCK` itself before
  dropping privilege; the unit's `LimitMEMLOCK=infinity` keeps the launcher's
  own limit from standing in the way (P14). Locking costs time at every
  start, proportional to guest RAM (2 GiB): on gx10 under memory pressure
  QEMU printed nothing for 86 s while it faulted in and locked the RAM (D-8).
  A slow first console line is expected; the host needs 2 GiB of free,
  lockable memory beyond its own.
- **The swtpm state key lives off the VM's storage** (H2):
  `/etc/kozane/swtpm.key`, root-owned, mode 0600. A copy of the state
  without the key cannot be read.

## Users and files

Create two system users with no login shell and no home directory:
`kozane-swtpm` (runs swtpm) and `kozane-qemu` (runs QEMU and the serial
reader). Neither may be uid or gid 0; `kozane-vm` refuses one that is.
`kozane-qemu` gets the group that owns `/dev/kvm` from the launcher, and
should not be in it otherwise.

Every input below is opened by root without following a symlink and must be
owned by root and writable by no one else; the two secrets must be exactly
mode 0600. `kozane-vm` refuses to start otherwise.

| Path | Owner, mode | What |
|---|---|---|
| [HC-etc] `/etc/kozane/` | root, 0755 or tighter | |
| [HC-vmconf] `/etc/kozane/vm.conf` | root, 0644 or tighter | the launcher's settings (below) |
| [HC-pin] `/etc/kozane/firmware.pin` | root, 0600 | written only by `kozane-vm pin-firmware` |
| [HC-swtpm-key] `/etc/kozane/swtpm.key` | root, 0600 | the swtpm state key: 64 hex digits (D-6) |
| [HC-ek-certs] `/etc/kozane/ek-root.pem`, `/etc/kozane/ek-intermediates.pem` | root, 0644 | the EK CA's root and intermediate certificates, which provisioning chains the TPM's EK to (`host-setup manufacture-tpm`) |
| [HC-host-conf] `/etc/kozane/host.conf` | root, 0644 or tighter | `host-setup install-system`'s record: `cpuset`, `outside_host_address`, `uplink` (below) |
| [HC-release-keys] `/etc/kozane/release-keys/` | root, 0755 or tighter | the release keys' public halves, `ed25519.pub` and `ml-dsa-65.pub`, and the Sigsum submitter's public key `sigsum-submitter.pub`: the key host's `public/release-pub/`, which `host-setup install-release` writes (below) |
| [HC-node-dir] `/var/lib/kozane/node/` | root, 0755 or tighter | the node's files (next row) |
| [HC-node-files] the files in it | root, 0644 or tighter | `u-boot.bin`, `published.img`, `boot.desc` (from the release, each the pinned digest); `secrets.env`, `pq_secrets.env`, `tls_secrets.env`, `audit_secrets.env` (from the node's package); `slot-a.bin`, `slot-b.bin` (the policy slots, runbook) |
| [HC-swtpm-state] `/var/lib/kozane/swtpm/` | `kozane-swtpm`, 0700 | the encrypted TPM state, `tpm2-00.permall` alone |
| [HC-log] `/var/log/kozane/` | root, 0700 | `console.log`, mode 0600 |
| [HC-launcher] `/usr/local/sbin/kozane-vm` | root, 0755 | the launcher: `--build-info` prints `SEAMS=0`, and its sha256 is the release manifest's `kozane_vm_sha256` (below) |
| [HC-ca-absent] `/var/lib/swtpm-localca`, `/etc/kozane`, `/var/lib/kozane` | no private key | the EK CA's keys lived on `manufacture-tpm`'s tmpfs only; a CA key found on disk means a new CA and a new `ek-root.pem` |

`vm.conf` is canonical `key=value` text: exactly these four keys, in this
order, one per line, LF line ends, no spaces:

```
inside_bridge=br-kozane-in
outside_bridge=br-kozane-out
qemu=/opt/kozane-qemu/bin/qemu-system-aarch64
swtpm=/usr/bin/swtpm
```

## The bridges

`kozane-vm` creates two taps, `kozane-out` (the guest's outside NIC) and
`kozane-in` (its inside NIC), joins them to the bridges `vm.conf` names and
brings them up. The taps exist only while the VM runs. The operator creates
the bridges, persistently (`host-setup install-system`, through netplan,
each link rendered by systemd-networkd: NetworkManager gives an address-less
bridge 169.254/16 and fe80:: despite `link-local: []`):

| Bridge or link | Holds |
|---|---|
| [HC-bridge-out] the outside bridge `br-kozane-out` | the uplink toward the clients and the internet, and nothing on the host's own management network; as host addresses exactly those `host.conf` records as `outside_host_address` (`none`, unless the uplink's own address was in use: RM10-P7) |
| [HC-bridge-in] the inside bridge `br-kozane-in` | the protected LAN, and no host address, link-local ones included |
| [HC-backend] the deployment's backend | `kozane-backend.service` active in its namespace, whose veth `kb-host` is a port of `br-kozane-in` (the netns unit is bound to the bridge's device, so a bridge made anew takes the veth again) |
| [HC-uplink] the uplink itself | no address: install-system moves its addresses and routes onto the outside bridge |

A tap name already in use, or a missing bridge, refuses the start.

## Installing `kozane-vm` (once)

`kozane-vm` is installed once, by the operator, and never by the release's
update path (C4). The bootstrap is ASSUMED (C5): it trusts the owner's
signed git tag.

1. Check out the owner-signed tag of the release (`git verify-tag`), at the
   commit the release's manifest names, as a root-owned copy.
2. Carry the `sha256sum` lines of the release keys' public halves
   (`ed25519.pub`, `ml-dsa-65.pub`, `sigsum-submitter.pub`) from the key
   host apart from the release's hand-off, and compare them out of band.
3. As root:
   `host-setup install-release <hand-off> --package <node dir>/pkg --expect-release-pub-sha256 <sums> --expect-commit X`.
   - It verifies the handed-on release with its `release-pub/`, and
     checks the shipped `kozane-vm` against the signed `kozane_vm_sha256`
     before it ever runs.
   - It writes `/etc/kozane/release-keys/` only when absent, and then only
     when each file's sha256 is the one the sums list; an existing
     directory must hold byte-equal files.
   - It refuses a `release_seq` below the pin's before writing anything,
     pins with the verified copy's `kozane-vm pin-firmware` (below), and
     only then renames the launcher into `/usr/local/sbin/kozane-vm`,
     root-owned, mode 0755 (`--build-info` prints `SEAMS=0`).
   - It copies the media, the package's four envelopes (each verified for
     its kind), `slot-a.bin` and a zeroed `slot-b.bin` into
     `/var/lib/kozane/node/`, and ends with `host-check start`.

To rebuild it instead of installing the shipped binary: `make host` builds
it with `cargo build --release -p kozane-vm --locked` in `host/`, without
`--features`; the result must match `kozane_vm_sha256`.

## Pinning the firmware

`kozane-vm pin-firmware <release dir>` is the only writer of
`/etc/kozane/firmware.pin`. It:

1. verifies the whole release with the linked release verifier and
   `/etc/kozane/release-keys/`: `manifest.sig`'s two signatures (Ed25519
   and ML-DSA-65), `manifest.sigsum-proof` under the policy's log and
   witnesses and `sigsum-submitter.pub`, and `published.img` and
   `boot.desc` against their signed digests;
2. refuses a release whose signed `release_seq` is below the pinned one;
3. checks the release's `u-boot.bin` against the signed `firmware_sha256`;
4. writes the pin, four values (`boot_desc_sha256`, `firmware_sha256`,
   `loader_img_sha256`, `release_seq`), to a new 0600 file and renames it
   over the old pin.

Any refusal leaves the old pin in place. Copy the release's `u-boot.bin`,
`published.img` and `boot.desc` into `/var/lib/kozane/node/` after pinning.
The launcher checks all three against the pin (C5): a firmware, image or
descriptor other than the pinned release's refuses the start, so a host
cannot boot an older image under a current firmware.

**Re-pin after upgrading from M9.** An M9 pin holds only the firmware
digest and `release_seq`. The launcher refuses it (`an M9 pin … does not
bind the boot media; re-pin`). Run `kozane-vm
pin-firmware` on the M10 release, which reads the M9 pin's `release_seq` as
the floor, then copy the release's files as above. Re-pin a host only at
its node's turn in the rollout, right before that node's reboot on the M10
image: an M10 pin beside M9 media does not start. The full migration order
is in [the peer-policy runbook](peer-policy-runbook.md).

## The swtpm key and provisioning

`host-setup install-node` creates the key once: 32 random bytes as 64 hex
digits and a newline, root's, 0600, and never over an existing one.

`host-setup manufacture-tpm` creates the TPM state with that key, as
`kozane-swtpm`, with the key handed over as a descriptor (the key stays
root's 0600: never relax its owner or mode to let `kozane-swtpm` read it;
the launcher refuses any other key). A software TPM has no manufacturer,
so it makes one (M10 deploy plan D3):

- It refuses with swap on or a state present.
- In a private mount namespace, an EK CA on a `noswap` tmpfs signs the
  state's EK certificate (`swtpm_setup --create-ek-cert`, never
  `--overwrite`).
- The CA's root and intermediate certificates are installed as
  `/etc/kozane/ek-root.pem` and `/etc/kozane/ek-intermediates.pem`; the
  CA's keys go with the tmpfs.

`host-setup provision clear`, `record` and `nv` then run the runbook's
"Provisioning a node" as root, on one swtpm run as `kozane-swtpm` in a
transient unit, its sockets in a 0700 directory of its own (the control
socket returns the decrypted state to whoever connects, so no group or
container gets either). `clear` starts it; `record` and `nv` refuse
another, and `nv`, or any failure, stops it, so a reboot in between means
starting again at `clear`. Each takes `--expect-pin <roster.sha256>`;
`record` and `nv` also `--node <name>` and `--bundle <keyhost log-bundle's
output>`, and `nv` `--record-sigs <keyhost record-sign's output>`,
`--record-keys <keyhost record-keys' file>` and `--record-keys-sha256
<its sha256, compared out of band>`, reading `delete-1.pub.pem` and
`delete-2.pub.pem` beside it. Nothing is read from the node directory
implicitly. Inputs are copied without following links into a root-only
work directory; the outputs pass `tools/handoff.py` and are published as
new 0644 files in `/var/lib/kozane/provisioned`.

Re-provisioning a state whose NV indices exist needs the two delete keys
(D8): `provision nv --delete-keys-stdin` reads them from stdin onto a
`noswap` tmpfs of its own, wiped and unmounted on every path, and refuses
with swap on. A lost state needs `manufacture-tpm` again, with a new CA
and a new `ek-root.pem`, not the delete keys.

The state and the pin belong together: a new state needs a new
provisioning, and a new pin needs envelopes sealed under that release.

## Running it

```
[Unit]
Description=Kozane gateway VM
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/sbin/kozane-vm
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30
LimitMEMLOCK=infinity
LimitCORE=0
Slice=kozane.slice
CPUAffinity=<cpuset from /etc/kozane/host.conf>

[Install]
WantedBy=multi-user.target
```

`kozane-vm` runs as root. Before any child starts it checks every input,
copies `u-boot.bin` into a sealed memfd and refuses to start unless its
SHA-256 is the pinned one; it copies each boot medium into a sealed memfd
too, so QEMU reads exactly what was checked. It creates the TPM's
socketpair and the taps itself, then starts swtpm as `kozane-swtpm`, QEMU as
`kozane-qemu` (with the kvm group) and a serial reader as `kozane-qemu`. Each
child gets no capability in any set and `no_new_privs`, an empty
environment, and only its own fds at the numbers `tools/vm.py` rendered. The
argv is `tools/vm.py`'s, compiled in; the launcher adds nothing and has no
QMP.

**The restart policy** (C3 row 1): a supervisor reset is an in-guest PSCI
reset under KVM, so QEMU keeps running. When QEMU, swtpm or the reader
exits, `kozane-vm` stops the other two and exits, and systemd starts it
again (`Restart=always`). There is no launcher watchdog. On `systemctl
stop`, `kozane-vm` asks QEMU to exit and stops the rest.

**The console is root-only.** The reader copies the guest console to
`/var/log/kozane/console.log` (root, 0600); nothing of it goes to the
journal. Ship that file to the SIEM for `tools/audit-verify`, over a channel
only root on the host can read. The reader writes one byte to the launcher
per `audit` heartbeat line, and the journal shows
`kozane-vm: guest heartbeat` after the first one: that is the only guest
liveness root sees, and root never parses guest output. QEMU's own errors
go to the journal.

**The console log is capped at 1 GiB**, since the guest decides how much it
prints:
- At the cap, the reader writes `kozane-vm: console log full; dropping
  console output until it is rotated` and drops console bytes. It keeps
  counting heartbeats, so the VM keeps running.
- When the file is smaller again, the reader first writes
  `kozane-vm: <n> console bytes dropped while the log was full`, then
  resumes.
- `audit`'s seq and chain numbers in the log show which records the gap
  took. `tools/audit-verify` reports the gap; it does not pass over it.
- Rotate with `copytruncate` (logrotate), since the reader keeps its file
  open. A rename-based rotation leaves it writing to the old file.
- `/var/log/kozane` is a filesystem of its own (HC-log-quota), so a full
  log cannot exhaust the rest of the host. A failed write stops the
  reader, and with it the VM.

Refusals print `kozane-vm: …` on stderr (the journal) and exit non-zero;
the message names the file and the check that failed.

## libvirt

libvirt is not a supported way to run Kozane. libvirt runs its emulator
itself and drives it over QMP: it probes every emulator's capabilities
over QMP before it will even define a domain. `kozane-vm` has no QMP and
renders its own argv, so libvirt cannot run it. A domain running
`qemu-system-aarch64` directly would bypass the launcher, and with it the
checks above: the firmware and media pin, the sealed copies, the
encrypted swtpm state with its root-only key, the dropped privileges and
`mem-lock`. (Probe P6 of the M10 plan: `virsh define` with a stand-in for
`kozane-vm` as `<emulator>` fails on libvirt's QMP probe.)

libvirt can coexist on the host if the host cannot be dedicated (see
"The host" for what sharing costs):

- Kozane stays under its systemd unit, outside libvirt; `virsh` does not
  list or manage it.
- Keep libvirt's guests off the Kozane bridges. Its default network makes
  its own bridge (`virbr0`); do not attach a libvirt guest to the bridges
  `vm.conf` names, or to the taps `kozane-out` and `kozane-in`.
- Pin libvirt's guests away from Kozane's cores (`<vcpupin>`,
  `<emulatorpin>`), and keep KSM off: disable `ksmtuned`, which libvirt
  hosts often run and which turns KSM back on.
- The H2 rules above (swap, hibernation) are host-wide and hold for
  libvirt's guests too.
