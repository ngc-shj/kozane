# Host configuration

For the operators of a Kozane KVM host. It states the one supported host
configuration and how `kozane-vm`, the host launcher, is installed, pinned
and run. Contract IDs (C1–C15, D1–D13, H1–H3, A17–A20, RM9-n) are those of
[the M9 plan](../archive/review/kozane-m9-kvm-client-plan.md), as amended by
[its deviation log](../archive/review/kozane-m9-kvm-client-deviation.md);
C5 and RM10-n are [the M10 plan](../archive/review/kozane-m10-transparency-plan.md)'s.
Where a section says M11, its IDs (D3, D4, D11, D13, D18, S39, RM11-n) are
[the M11 plan](../archive/review/kozane-m11-operate-plan.md)'s, as amended by
[its deviation log](../archive/review/kozane-m11-operate-deviation.md).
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
| `upgrade HANDOFF --package PKG --expect-release-pub-sha256 F` | release N+1 over a running release N: `install-release`'s steps, then a restart ("Upgrade") |
| `write-slot FILE --status EXPORT --fleet F --keys-pub DIR --expect-pin F` | a bundle into the slot the gateway did not last accept, then a restart ("Upgrade") |
| `install-ship` with its ten flags | the console log's shipper: its key, its two host-key pins, its units ("Capture shipping") |
| `reseed-gen`, `reseed-gen --as-generation-0` | the console log's generation counter, rebuilt after a refused start ("Running it") |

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
| [HC-log-quota] the console log's own filesystem | `/var/log/kozane` is a filesystem of its own, at least 2 GiB (the generations the monitor host has not acknowledged yet, 48 MiB each, above the 128 MiB below which the launcher stops rotating) | a full log exhausts nothing else (below) |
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

```text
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

1. Check out the owner-signed tag of the release, at the commit the
   release's manifest names, as a root-owned copy. Check the tag as
   "The signed tag" below says, before anything in the checkout runs.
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
     `/var/lib/kozane/node/`.
   - It seeds the console log's generation counter,
     `/var/log/kozane/console.gen`, where there is none, and keeps an
     existing one ("Running it"). It ends with `host-check start`.
   - It takes no `--prefix`: `host-setup: install-release takes no
     --prefix; a rehearsal prefix is upgrade's alone, past its gate`.

To rebuild it instead of installing the shipped binary: `make host` builds
it with `cargo build --release -p kozane-vm --locked` in `host/`, without
`--features`; the result must match `kozane_vm_sha256`.

### The signed tag

What vouches for a tag is the owner's signature on it, and nothing GitHub
shows (M11 S39):

- **The anchor is the owner's YubiKey key.** Its public half is the one
  line of `/etc/kozane/allowed_signers`, which root writes on each host
  from a fingerprint compared out of band, outside any checkout, root's
  and mode 0644, under the four namespaces [deploy.md](deploy.md)'s
  signed-source section names (`git`, `kozane-tags`, `kozane-evidence`,
  `kozane-bundle`). A tag from M11 on is signed with that key. The
  signed-source steps (M11 plan D18) check it, and every owner host runs
  them before it runs anything from a checkout; `tools/verify-tag` runs
  them for each new tag (deploy.md step 14).
- **The tags made before M11** (v0.1.0, v0.2.0, v0.3.0) were signed with
  an earlier key. They are vouched for by
  `docs/kozane-release-tags-pre-m11.txt`, one `<tag object id> <name>`
  line each, and its signature `docs/kozane-release-tags-pre-m11.txt.sig`,
  made with the YubiKey key under the namespace `kozane-tags`. Take both
  files out of the commit into a directory outside the clone, then
  `ssh-keygen -Y verify -f /etc/kozane/allowed_signers -I github.com@jpng.jp -n kozane-tags -s <sig> < <list>`
  must succeed. A pre-M11 tag counts only when its tag object id is on
  that list.
- **GitHub's "Verified" badge is not provenance.** It says only whether
  GitHub holds a verification record for a key that was on the account
  when it looked: v0.1.0 and v0.2.0 show "Verified" and v0.3.0
  "Unverified", though one key signed all three. The session on the
  gateway host can push to GitHub (RM11-4), so a branch, a tag or a badge
  there proves nothing by itself.
- **GitHub's release assets are not provenance either.** A release is
  what the key host handed on, verified by `install-release` under the
  release keys compared out of band, with its Sigsum proof.
- The gateway host's own `allowed_signers` and the tag-list gate in `make
  check` are regression checks: the session can write both.

## Upgrade

Release N+1 replaces a running release N with `host-setup upgrade` (M11
plan D11). The order across the hosts (the signed tag, the package, the
release and its ack, the rebuild, this step, the old package's removal,
the fence) is the runbook's
["Code patches"](peer-policy-runbook.md#code-patches). On this host, as
root, from the root-owned copy at X, after `host-setup build` at X.
Under the drivers ([deploy.md](deploy.md) step 14) the owner starts it
with `tools/gateway-ops upgrade`. `gateway-ops prepare` builds at X
beforehand and records X in `/var/lib/kozane/prepared` (root's); `upgrade`
takes the one release of that commit X from the exchange, the package
from `<NODEDIR>/pkg` and the sums from `/etc/kozane/release-keys`, and
runs this command from X's checkout, with `--status-before` the signed
time of the newest status-sig in the exchange and `--status-boot` the
boot it last accepted (`none` for both when there is none: no signed
status is needed). It writes
`/var/lib/kozane/upgraded-<manifest sha256>` after the restart, naming
the boot that was running right before it, the other boots the console
held and that time. That marker is gateway-ops' resume point and, with a
status signed after that time showing a boot it does not name last
accepted, `retire`'s evidence that the gateway runs X:

```
host-setup upgrade <hand-off: release> --package <NODEDIR>/pkg --expect-release-pub-sha256 <release-pub.sha256> --status-before <n> --status-boot <boot> --expect-commit X
```

`<n>` and `<boot>` come from the newest owner-signed status, exactly as
gateway-ops takes them; a hand run that gives an older one, or `none`
while one exists, lets retire take an older status's boot for the
upgraded one's. `ls /var/lib/kozane-exchange/status-sig` lists the
status-sigs by their time: the largest is `<n>`. In
`/var/lib/kozane-exchange/status-sig/<n>`,
`ssh-keygen -Y verify -f /etc/kozane/allowed_signers -I github.com@jpng.jp -n kozane-evidence -s status.json.sig < status.json`
must print `Good "kozane-evidence" signature …`, `status.json`'s `time` must
be `<n>`, and `<boot>` is its `gateways.<the gateway>.last_accepted.boot`
(`none` when it names none). Both are `none` only when no status-sig
exists.

- After the install and right before the restart it reads this host's
  console capture (`/var/log/kozane`: `console.log`, then
  `console.log.<gen>` newest first) and takes the `boot=` of the last
  `audit: checkpoint` line of the newest file holding one, or `none`
  when no file holds one, and every other boot ID of a checkpoint any of
  those files holds (one printed inside another PD's line too). It
  prints `host-setup: the boot before this upgrade: <boot> (…)` and
  `host-setup: the other boots the console capture holds: …`; the
  `--status-boot` boot, unless it is that boot or `none`, is held too
  (capture-ship ships and removes older generations, so the capture
  may no longer hold it). A checkpoint inside a line longer than 4 KiB
  is held as well. More than 256 boots held beside the one running
  refuses as soon as the reading finds them. It writes them with
  `--status-before` to
  `/var/lib/kozane/upgrading-<manifest sha256>` before the restart; the
  marker (`manifest_sha256=…`, `before_boot=<boot>|none`,
  `held_boots=<boot>,…|none`, `status_before=<time>|none`) replaces that
  note after it. A rerun takes them from the note, never from the
  console again (after a restart the console names the new boot). An
  upgrade of a release already upgraded to (its marker there, the
  install run again) reads the console again and replaces the marker.
  `nodehost retire-package` keeps N's package until a status signed
  after `status_before` (a tie keeps it) shows a boot last accepted that
  is neither `before_boot` nor in `held_boots`.
- In production `/var/log/kozane` must be root's, writable by root
  alone and its own mounted filesystem; under `--prefix` the prefix's
  directory, root's, writable by root alone.

- It runs `install-release`'s steps on the new release, every check
  before the first write, and then `systemctl restart kozane-vm.service`.
  The gateway is down from that restart until the new image has booted.
- When it works it prints `host-setup: release-pub <name> sha256 <digest>`
  for each release key, `pin-firmware`'s line, `host-setup: kept the
  existing …` for the generation counter and for each slot that is
  already installed, `host-check start`'s lines, and last
  `host-setup: restarted kozane-vm.service; the monitor's status, not
  this host, says whether it took`.
- **The first upgrade from release 2** finds no generation counter and
  seeds it (`gen=0`). The new launcher's first start then takes the
  existing `console.log` as generation 0 ("Running it").
- **Nothing on this host says the upgrade took**: its root can print any
  line. On the monitor host, after the next tick, `sigsum-monitor status`
  must show
  `last_accepted: … release_seq=<N+1>` (runbook, "The monitor").
- The restart ends a boot, so the monitor raises an `unverified-tail`
  cause for the old boot's last lines. Check that the restart was this
  one, then `clear` it by its key (runbook).

What a refusal means:

| It prints | Meaning |
|---|---|
| `host-setup: upgrade needs --expect-release-pub-sha256 FILE …` | the release keys' sums, carried apart from the hand-off, were not given |
| `host-setup: /var/log/kozane/<file>: … nothing was restarted` or `… is not a regular file of root's that only root can write; nothing was restarted` | the console capture could not be read as root's: the release is installed, the gateway not restarted and no marker written. Fix the file's owner or mode, then run `upgrade` again |
| `host-setup: /var/log/kozane, the console capture, is not a directory of root's that only root can write; …`, `… is not mounted; …` or `…, the console capture: <error>; nothing was restarted` | the log directory is a link, not root's, writable by others, not its own filesystem, or cannot be listed: installed, not restarted, no marker. Fix it, then run `upgrade` again |
| `host-setup: /var/log/kozane holds checkpoints of <n> other boots, more than 256; …` | ship and remove the older generations (`capture-ship`), then run `upgrade` again |
| `host-setup: /var/lib/kozane/upgrading-<sha256>: …; nothing was installed` or `… is not upgrade's record of the boot before it; nothing was installed` | an earlier run's note is not root's alone or not its text (round 3's note, without `held_boots=` and `status_before=`, among them); nothing was installed. Find out who wrote it before removing it |
| `host-setup: upgrade needs --status-before, the time of the newest owner-signed status …` | give the newest signed status's `time`, or `none` when none was ever signed |
| `host-setup: upgrade needs --status-boot, the boot the newest owner-signed status last accepted, or none` | give that status's last accepted `boot` (32 hex), or `none` when it names none or none was ever signed |
| `unrecognized arguments: --accepted-boot …` | round 2's arguments: upgrade takes none since the boot comes from this host's console |
| `release_seq: crates/release-seq says <n>, the signed manifest says <m>` | the release was not made at X: this tree installs only its own `release_seq` |
| `host-setup: the release's release_seq <n> is below the pinned <m>; nothing is installed` | an older release; there is no flag that installs it |
| `host-setup: /etc/kozane/release-keys differs from the release's release-pub; a key rotation is its own step, never an install` | the hand-off carries other release keys than the host trusts |
| `host-setup: /var/log/kozane holds … but no console.gen; …` | generations without their counter: `reseed-gen` first ("Running it") |
| `host-setup: /var/log/kozane/console.log has a generation header but there is no console.gen; …` | the log begins with the bytes that begin a generation. On a host that only ever ran release 2 the guest printed them: stop `kozane-vm`, run `reseed-gen --as-generation-0` ("Running it"), then `upgrade` again |
| `host-setup: host-check start failed` | the files are installed and the pin is moved, but the gateway was not restarted: read `host-check`'s `FAIL` lines |

There is no rollback. A bad release is fixed forward, with release N+2
(runbook, "Code patches"). `--prefix` is the rehearsal's
(`tools/rehearse-deploy` passes it): it is refused unless the launcher
already at the prefix reports `SEAMS=1`, which no release build does.

### Fencing the old release

After every node runs N+1, a bundle whose `min_release` is N+1's
`release_seq` keeps N closed (M11 plan D13; runbook, "Code patches").
`write-slot` writes that bundle's slot file, as root, from the root-owned
copy at X. Under the drivers the owner runs `tools/gateway-ops fence`,
which takes the newest signed status and `bundle/<its last accepted
version + 1>` from the exchange and runs this command with the values of
`/etc/kozane/gateway-ops.conf`:

```
host-setup write-slot <slot file> --status <status.json> --fleet <fleet.toml> --keys-pub <keys-pub> --expect-pin <roster.sha256> --expect-commit X
```

- `<slot file>` is `keyhost log-bundle`'s `v<n>.slot`. `--fleet` is
  `<NODEDIR>/fleet/fleet.toml`, and `--keys-pub` the fleet's `keys-pub/`
  whose digests were compared at the first deployment (the version 0
  hand-off's), not a copy that arrives with the new bundle.
- `--expect-pin` is the roster pin file `host-setup build --pin-file`
  took: write-slot refuses unless the shipped policy build reports
  `SEAMS=0` and carries that pin (a rehearsal's throwaway roster would
  otherwise verify the wrong fleet).
- `--status` is the monitor's `status.json` of a tick that ran after the
  upgrade, with the owner's signature beside it as `<status.json>.sig`:
  `ssh-keygen -Y sign -f <the YubiKey key> -n kozane-evidence <status.json>`
  (under the drivers, `tools/keyhost-ops sign-status` on the key host).
  `write-slot` verifies it under `/etc/kozane/allowed_signers` for
  `github.com@jpng.jp` in the namespace `kozane-evidence`.
- The gateway's name comes from `/etc/kozane/ship.conf`, so
  `install-ship` has run. The slot comes from the export: the one the
  gateway did **not** last accept. There is no slot argument.
- Before it writes, the file must pass `policy verify --keys-pub --slot
  --fleet`, be exactly one version above the last accepted one, and
  chain (`prev_sha256`) to the body of the slot last accepted.
- When it works it prints `host-setup: gateway <name> last accepted
  version <v> in slot <A|B> (body <sha256>); <file> is version <n>, prev
  <sha256>`, then `host-setup: wrote version <n> into
  /var/lib/kozane/node/slot-<a|b>.bin`, and restarts the gateway as
  `upgrade` does. The fence holds once the monitor's `status` shows
  version `<n>` accepted under N+1's `release_seq`. This restart leaves
  an `unverified-tail` cause to clear, too.

| It prints | Meaning |
|---|---|
| `--status <file> is not signed by github.com@jpng.jp under kozane-evidence (…)` | no signature beside it, another key, or another namespace |
| `--status <file> holds no acceptance for the gateway <name>` | the monitor has verified no acceptance of this gateway yet; wait for a tick |
| `--status <file> is from <t>, older than the export of <t'> already taken` | a stale export (`/var/lib/kozane/status-seen` records the last one taken); export a newer tick |
| `--status <file> is no newer than the last one this host took and <slot> does not hold <file>; take a fresh export. Nothing was written` | the export last taken may only retry its own write: the gateway may have accepted the other slot since |
| `write-slot needs --expect-pin F, the roster pin the shipped policy build must carry` | give the roster pin file |
| `<policy> pins <pin>, <file> says <pin>` | the shipped policy build carries another roster's pin (after a rehearsal, run `host-setup build --pin-file` again) |
| `<file> is version <n>, not <v + 1> (the last accepted + 1); nothing was written` | another bundle than the next one |
| `<node dir>/<slot> holds version <x>, the monitor's last acceptance is version <v>; nothing was written` | the host's slot and the monitor disagree: find out why before anything is written |
| `<file>'s prev_sha256 is not the body sha256 of <slot>, the slot last accepted; nothing was written` | the bundle does not chain to what the gateway runs |
| `policy verify refuses <file>: …` | the slot file does not verify, or has no proof |

Against anyone but root on this host, and through the tools, the fence
prevents a boot of N. Against root on this host it is detection, as far
as the monitor sees that boot's console (RM10-7, RM11-1).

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
journal. `tools/capture-ship` sends it to the monitor host, which checks
it with `tools/audit-verify`, over a channel only root on this host can
use ("Capture shipping"). The reader writes one byte to the launcher
per `audit` heartbeat line, and the journal shows
`kozane-vm: guest heartbeat` after the first one: that is the only guest
liveness root sees, and root never parses guest output. QEMU's own errors
go to the journal.

**The launcher rotates the console log itself** (M11 plan D3). No byte
is lost at a rotation, and no line is split. `/var/log/kozane` holds,
each file root's and 0600:

| File | What |
|---|---|
| `console.log` | the current generation, which the reader appends to |
| `console.log.<g>` | generation `g`, closed: its end is its size |
| `console.side.<g>` | generation `g`'s sidecar, `gen=<g>` and `nonce=<32 hex>`, which the shipper reads |
| `console.gen` | the counter, `gen=<n>` |

- Once `console.log` reaches 48 MiB, the reader writes up to its last
  complete line and asks the launcher for the next generation. The
  launcher renames the file to `console.log.<g>` and opens a new
  `console.log`, whose first line is `kozane-vm: generation gen=<g+1>
  nonce=<32 hex>`.
- A line that has no end 64 KiB past that size is cut: the generation
  ends with ` kozane-vm: cut`. The monitor reports the cut line
  (`failed`); it never passes as verified.
- Generation 0 is the log a release-2 launcher wrote: no header line, and
  nonce 0.
- A closed generation is removed by the shipper, and only after the
  monitor host acknowledged its last byte ("Capture shipping").
- **Do not rotate this directory with logrotate, in any mode.** The
  earlier advice on this page to do so is withdrawn. A rule that renames
  the file takes it from under the counter, and one that truncates it
  deletes bytes the shipper has not sent, which the shipper then refuses
  as replaced. `host-setup install-ship` refuses while a logrotate rule
  names `/var/log/kozane`.

**Below 128 MiB free the launcher stops rotating, and the reader caps
the generation.** The guest decides how much it prints, and free space
comes back only when the monitor host acknowledges what was shipped.
- The launcher refuses the reader's request while `/var/log/kozane` has
  less than 128 MiB free; with exactly 128 MiB it still rotates.
- The reader fixes the generation's cap at the first refusal, or
  earlier, at the first write that finds less than 128 MiB free (a
  filesystem that fills before the generation reaches 48 MiB): its size
  then, plus half of what is free. A generation never passes 1 GiB in
  any case. After a refusal the reader asks again at every line, and a
  granted rotation lifts the cap. A cap fixed below 48 MiB, where the
  launcher never rotates, lifts in place once 128 MiB is free again.
- At the cap, the reader writes `kozane-vm: console log full; dropping
  console output until it is rotated` and drops console bytes; the
  generation takes nothing more. It keeps counting heartbeats, so the VM
  keeps running.
- Once the launcher rotates again, the next generation begins, after its
  header line, with `kozane-vm: <n> console bytes dropped while the log
  was full` (a cap lifted in place writes the same line after the
  marker).
- `audit`'s seq and chain numbers in the log show which records the gap
  took. `tools/audit-verify` reports the gap; it does not pass over it.
- `/var/log/kozane` is a filesystem of its own (HC-log-quota), so a full
  log cannot exhaust the rest of the host, and the cap keeps that
  filesystem from filling: half of what was free when the cap was fixed
  stays free, and a reader started again takes half of what is left, never the
  rest. Free space comes back when the shipper's segments are
  acknowledged: look there first.
- A write that fails all the same (something other than the console log
  filled the filesystem) stops the reader, and with it the VM.

**A start is refused when the counter and the sidecars disagree** (a
crash in the middle of a rotation, a deleted file). The journal shows
``kozane-vm: …; the owner's recovery is `host-setup reseed-gen` with
kozane-vm stopped``, and systemd keeps restarting the unit. Stop it,
reseed, start it:

```
systemctl stop kozane-vm
host-setup reseed-gen --expect-commit X
systemctl start kozane-vm
```

`reseed-gen` decides every repair before it makes one, and prints each:
`host-setup: reseed-gen: sidecar <g> from its header`, `host-setup:
reseed-gen: sidecar 0 for release 2's log (nonce 0)`, `host-setup:
reseed-gen: removing /var/log/kozane/console.log (empty, header only or a torn header)`,
and last `host-setup: reseed-gen: console.gen set to <n>`.

| The start says | `reseed-gen` |
|---|---|
| `console.gen: missing`, `console.gen: corrupt (…)`, `counter <n> is behind the highest sidecar <h>`, `counter <n> is more than one ahead of the highest sidecar <h>` | sets the counter to the highest generation that has a sidecar, plus one |
| `console.log.<g> has no sidecar` | writes sidecar `g` from that file's header line; refuses when the header does not name generation `g`. Generation 0 is release 2's log and has no header: its sidecar is written with nonce 0, and its bytes are not read |
| `console.log: a generation without a sidecar` | removes a `console.log` that is empty or holds only its header, and the start then creates it; writes the sidecar from the header when it holds data; refuses when that header does not parse |
| `console.log: missing, and the counter names generation <g>` | sets the counter one past the highest sidecar; the start then creates that generation. Generation `g`'s unshipped bytes are gone, and the shipper says so when it reaches it ("Capture shipping": `generation <g> is gone`) |
| `counter at <n> and no sidecar at all; restore the generations from the shipped copies` | refuses: `no generation has a sidecar; restore the generations from the copies the monitor received, then run reseed-gen again`. A header is never trusted to say which generation came last |

`reseed-gen` refuses while the unit is neither inactive nor failed
(`host-setup: kozane-vm.service is <state>; stop it before reseed-gen`),
and a refusal changes nothing.

**The first start after `upgrade` has no sidecar yet**, so plain
`reseed-gen` has nothing to rebuild from and refuses as the last row
does. Its three refusals do not name it:

| The first start says | What to do |
|---|---|
| `counter 0 and no sidecar, but console.log has a generation header; …` | The log begins with the bytes that begin a generation. Release 2's log is the guest's from its first byte, so on a host no rotating launcher ran on, the guest printed them. `reseed-gen --as-generation-0` (below) takes the log as generation 0. `upgrade` refuses the same log the same way before it installs anything |
| `console.log: missing, but it existed when the counter was seeded; the unshipped lines are gone (S81). …` | Find out who removed it. `reseed-gen --as-generation-0` then starts an empty generation 0; the monitor shows what is missing |
| `counter 0 and no sidecar, but console.log.* exists; no tool repairs this: …` | A file named like a closed generation was put there by hand. Move it out of `/var/log/kozane` and start again |

```
systemctl stop kozane-vm
host-setup reseed-gen --as-generation-0 --expect-commit X
systemctl start kozane-vm
```

`--as-generation-0` is your statement that no rotating launcher has run
on this host: nothing of the log is read, and whatever `console.log`
holds now, even nothing, becomes generation 0 with nonce 0. It prints
`host-setup: reseed-gen: /var/log/kozane/console.log as it is now is
generation 0 (the owner's --as-generation-0)` or `… no
/var/log/kozane/console.log; generation 0 starts empty …`, then
`host-setup: reseed-gen: console.gen seeded with console_log=present`
(or `absent`). It refuses when a sidecar, a closed generation or a
counter past the seed says a rotating launcher did run (`… a rotating
launcher ran here, and this is not its recovery; nothing was changed`):
those are the first table's cases.

Refusals print `kozane-vm: …` on stderr (the journal) and exit non-zero;
the message names the file and the check that failed.

## Capture shipping

`tools/capture-ship` sends the console log to the monitor host, as root,
every minute (M11 plan D4). Root never parses guest output: the shipper
reads the sidecars, the files' sizes and their bytes. `host-setup
install-ship` installs it, once, as root, from the root-owned copy at X:

```
host-setup install-ship --gateway gw1 --island <ul9c-island address> --island-port <n> --hop-user kozane-hop --inbox-user kozane-inbox --inbox-port <n> --island-host-key <ul9c-island host key .pub> --island-fingerprint <its fingerprint> --monitor-host-key <ul9c host key .pub> --monitor-fingerprint <its fingerprint> --expect-commit X
```

- The segments travel over ssh to `kozane-inbox` on the monitor host
  (ul9c), through the forwarding-only account `kozane-hop` on its Windows
  host (ul9c-island); [deploy.md](deploy.md) sets up both. `--inbox-port`
  is the monitor host's sshd port as the island reaches it on its own
  loopback.
- **The two host keys are yours to compare.** Each `--…-host-key` is that
  host's `ssh-ed25519` public key file, and each `--…-fingerprint` its
  `SHA256:…` fingerprint, read at that host's own console and carried
  across apart from the file. `install-ship` computes the fingerprint
  itself and refuses another: `--island-host-key <file> has fingerprint
  <got>, not the compared <given>`. It never asks the network for a key.
- It writes `/etc/kozane/ship.conf` (the six values), the pins
  `/etc/kozane/ship/known_hosts` (the names `ul9c-island` and `ul9c`),
  a new key `/etc/kozane/ship/id` unless one is there, the shipper's own
  copy under `/usr/local/lib/kozane/ship`, and
  `kozane-capture-ship.service` with `kozane-capture-ship.timer`, which
  it enables.
- The service runs as root with no capability, and sees of
  `/etc/kozane` only `ship.conf` and `ship/`, of `/var/lib/kozane` only
  `ship/` (its state, writable), and writes nothing else but the console
  logs; no `/etc/ssh`, no shadow files, and no Unix sockets (no D-Bus, no
  docker). So `--island` is the island's IP address (IPv4 or unscoped
  IPv6), never a host name: install-ship refuses a name (`--island '<x>'
  is not an IP address: give the island's address, not a host name …`),
  and the shipper refuses a ship.conf that holds one at each run. What it
  can still read is
  any other root-owned file outside those trees.
- It ends with `host-setup: the shipping key for monitorhost: ssh-ed25519
  <base64> (SHA256:<fingerprint>)` and `host-setup: install-ship done`.
  That key and that fingerprint go to `monitorhost install --ship-key` and
  to the hop account's key line (deploy.md). Until both exist, each run
  fails and sends again; nothing is lost.
- A pin never changes under a re-run: `host-setup: <file> exists and
  differs; remove it first to change what is pinned`. A changed host key
  is therefore a refused connection, not a prompt.
- `host-setup: <file> names /var/log/kozane; kozane-vm rotates the console
  log itself (M11 plan D3), so remove that rule first`: a logrotate rule
  is left. Remove it and run `install-ship` again.

What a run does:

- A segment is one header line (`kozane-segment v1 gateway=… gen=… nonce=…
  offset=… length=…`) and that many bytes of one generation, ending at a
  line end, at most 64 MiB. A run sends at most 16. Only a closed
  generation is sent past a line end: at its own end, and where 64 MiB
  of it hold no line end at all.
- The monitor host stores the segment durably and answers `stored
  <sha256>`. The offset in `/var/lib/kozane/ship/state` moves only on
  that answer for exactly those bytes, so a failed send is sent again and
  a second copy is harmless.
- A closed generation acknowledged to its end is removed with its
  sidecar: `capture-ship: generation <g> acknowledged to its end;
  removed`. The current one is sent up to its last complete line. What
  a run that was interrupted between the two left behind, the next run
  removes: `capture-ship: console.log.<g> removed: generation <g> was
  acknowledged to its end by an earlier run`.
- `console.log` is sent only as the current generation, the one with the
  highest sidecar, never in place of a closed one that is missing.
- Under a rehearsal prefix the shipper's own prefix check runs inside
  its unit, after systemd has bound in `ship.conf`, `ship/` and the state
  directory and followed any link in their sources: it sees the
  sandbox's view. `rehearse-deploy` therefore checks every source the
  installed unit binds in before each start (present, no link at any
  component, root's, writable by no one else) and refuses the start by
  name. Production's unit takes no prefix and relies on `/etc/kozane` and
  `/var/lib/kozane` being root's alone.
- The shipper checks `ship.conf` again at every run, by the rules
  `install-ship` wrote it under, runs `/usr/bin/ssh`, and keeps 256
  bytes of what the far end answers and of what ssh itself says; the
  unit runs under `MemoryMax=512M`.
- Each run ends with `capture-ship: <n> segment(s) sent; at generation
  <g> offset <o>` in the journal (`journalctl -u
  kozane-capture-ship.service`). The position alone, as root:

```
tools/capture-ship status
```

| A run prints | Meaning |
|---|---|
| `capture-ship: the inbox did not acknowledge (exit <n>): b'…'` | the hop, the monitor host or its inbox refused or was unreachable; the offset stays. The monitor raises `waiting` when this lasts. What ssh said is shown escaped, its last 256 bytes: its verdict is the last line or the one before, and for a changed host key that is `Host key for <alias> has changed and you have requested strict checking.` and `Host key verification failed.` (the pin is not changed to make it pass: compare the key again, deploy.md). When ssh said nothing, the first 256 bytes of the far end's answer |
| `capture-ship: generation <g> is gone: neither /var/log/kozane/console.log.<g> nor the current generation; …` | generation `g` was never closed and a later one is current: its `console.log` was deleted and `reseed-gen` moved the counter on (the row `console.log: missing` above). Nothing is sent under `g`'s name. Skip it, below |
| `capture-ship: /var/log/kozane/console.log.<g> has no sidecar; …` | a closed generation the shipper cannot name. Nothing is sent or removed until `host-setup reseed-gen` (with `kozane-vm` stopped) has rebuilt the sidecar |
| `capture-ship: /etc/kozane/ship.conf: <key> '<value>' is not …` | `ship.conf` was changed after `install-ship` wrote it; ssh is not run |
| `capture-ship: generation <g> is <n> bytes, below the acknowledged offset <o>: shipped bytes were replaced; …` | the log was truncated or replaced after it was shipped. An incident: nothing more is sent until the owner has decided what happened and restarted the shipper, below |
| `capture-ship: generation <g>'s nonce is now …, the shipped bytes were under …; …` | the generation was made again under the same number; as above |
| `capture-ship: generation <g> (offset <o>) has no sidecar any more; …` | the generation the shipper was in is not in the log directory: the directory was emptied or put back from elsewhere; as above |
| `capture-ship: /var/lib/kozane/ship/state: not a shipper state; …` | the shipper's own state file is not what it wrote; as above |
| `capture-ship: <file> is owned by uid <n>, not root's`, `… has mode <m>, not 0600`, `… is not a regular file` | a file in the log directory is not the launcher's; nothing of it is read |
| `capture-ship: /var/log/kozane has a counter but no sidecar; kozane-vm has not started yet` | after `upgrade` seeded the counter and before the first start |

**A generation that is gone is skipped by you, with a reason.** Its
unshipped bytes cannot be sent, and the shipper does not pass it by
itself:

```
tools/capture-ship skip-generation <g> --reason <what happened>
```

- It moves the shipper to `<n>`, the next generation there is (`g+1`
  unless that one went too), and appends one line to
  `/var/lib/kozane/ship/skipped` (root, 0600): `time=… gen=<g> nonce=…
  offset=<o> next=<n> reason=…`, where `offset` is how far generation
  `g` had been acknowledged. It prints, and writes to the journal,
  `capture-ship: generation <g> skipped at offset <o> by the owner
  (<reason>); at generation <n> offset 0. …`, and then what the monitor
  will do:
  - `offset` above 0 and `<n>` is `g+1`: the monitor holds the start of
    `g`. It reads generation `g+1` after an unfinished `g`: where lines
    of `g` are lost, its run reports `failed` (audit-verify's `sequence
    hole` at the join) and waits there until the custodian moves past it
    on the monitor host with `drop-spool <node> --to <n>:<h> --reason
    "<text>"`, where `<h>` is the length of generation `<n>`'s header line
    (the message names the command with it). Inside a boot the run then
    reports `gap`, and `reanchor` at a later boot recovers
    ([peer-policy-runbook.md](peer-policy-runbook.md), `drop-spool`,
    `reanchor`).
  - `offset` 0, or `<n>` past `g+1`: `<n>` continues nothing the monitor
    holds. It refuses the segment as a hole, and every tick alerts
    `receive-failed`, until the custodian gives up the missing bytes on
    the monitor host with `drop-spool <node> --to <n>:0 --from-entry
    <entry> --reason "<text>"`
    ([peer-policy-runbook.md](peer-policy-runbook.md), `drop-spool`).
    The message names that command. The monitor's run then reports
    `gap`, and `reanchor` recovers. The same holds for a second
    generation skipped in a row.
- It refuses, changing nothing, while generation `g`'s bytes exist
  (`generation <g>'s bytes are there (console.log.<g>): …`), when `g` is
  the current generation, and when the shipper is at another one. Before
  anything was acknowledged the shipper is at the lowest generation there
  is. The reason is one line of 1 to 200 printable ASCII characters.

**A state that is no longer the log directory's is restarted by you, with
a reason.** The four rows above that end "as above" (replaced bytes,
another nonce, no sidecar, no shipper state) stop the shipper until you
have decided what happened to the log. Then:

```
tools/capture-ship restart --reason <what happened>
```

- It appends one line to `/var/lib/kozane/ship/skipped`: `time=… gen=<g>
  nonce=… offset=<o> found=<what> restart=<lowest> reason=…`: where the
  shipper was, what it found there (`size-<n>`, `nonce-<its nonce now>`,
  `no-sidecar` or `unreadable-state`) and the generation it begins again
  at. It prints, and writes to the journal, `capture-ship: shipping
  restarted by the owner (<reason>): …; at generation <lowest> offset 0.
  …`.
- It sets the shipper to the lowest generation in the log directory,
  offset 0. It removes nothing and passes over nothing: every byte there
  is sent again.
- The monitor judges what arrives against what it holds. Bytes it has
  are counted as a copy. Other bytes where it holds some, or an earlier
  generation, are its `conflict` cause, which its run decides or the
  custodian clears. Bytes past what it holds are a hole: `receive-failed`
  until the custodian's `drop-spool <node> --to <gen>:<offset> --from-entry
  <entry> --reason "<text>"`, as above. What the replaced log held and the monitor never
  got stays missing, and its run says so.
- It refuses, changing nothing, a state that fits the directory
  (`capture-ship: the state fits the log directory (…): …`), a shipper
  with no state yet, and a generation that is gone (that one is
  `skip-generation`'s). It never stands in for `run`.

The shipper holds the one key that reaches the monitor host from here,
and that key can only store segments for this gateway. What root on this
host can still do is withhold: the latest boot's tail, or a whole boot
together with a swtpm rollback (RM11-1).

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
