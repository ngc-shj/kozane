# Running the Linux client (`kzc`)

This guide is for the operator who installs Kozane's client on a Linux
machine, and for the approvers who enroll it. The design is in the M9 plan
(D6, D7, C10).

## What runs

The client is two systemd units, under two users:

- **`kozane-psk.service`** runs `kzc-psk` as the user `kozane-psk`, which
  holds `CAP_NET_ADMIN` and nothing else.
  - It creates the WireGuard interface named in the config. It marks the
    interface as its own and deletes it again when it stops.
  - It sets the interface's address, routes, private key and its one peer,
    the gateway.
  - It holds `wg.sk`.
- **`kozane-net.service`** runs `kzc` as `kozane-net`, with no
  capabilities.
  - It talks Rosenpass with the gateway and hands `kzc-psk` each fresh PSK.
  - It holds `rp.sk` and parses everything that arrives from the network.

The two talk over a socket that only `kozane-net` may connect to.

Two rules hold from first start:

- The peer never exists without a PSK. At start it gets a random one.
- When no exchange has succeeded for 180 seconds (the gateway's L8 window),
  `kzc-psk` replaces the peer with a fresh one holding a random PSK, in
  one kernel request, so no reader of the interface's configuration sees
  it without its peer. If the request fails, `kzc-psk` deletes the
  interface and exits, and systemd restarts it. That ends
  any live WireGuard session, so traffic stops instead of running on a
  stale key.

## Requirements

- Linux with kernel WireGuard. Load the module before the units start
  (`modprobe wireguard`, or `wireguard` in `/etc/modules-load.d/`). The
  unit's `ProtectKernelModules=yes` may keep it from loading on demand.
- Python 3.10 or later as root runs it (`/usr/bin/python3`; Ubuntu 22.04's
  is 3.10) for `tools/client-setup` and the rehearsal's client phases.
- systemd 249 or later. `Upholds=` restarts the pair together; an older
  systemd ignores it.
- The two users `kozane-psk` and `kozane-net`, and the group `kozane-net`.

Never `setcap` the binaries. The capability comes from the unit, and only
`kozane-psk.service` grants it.

## Install

`tools/client-setup` runs each root step as one command, with sudo from a
root-owned checkout ([deploy.md](deploy.md) has the whole sequence). It
never writes over an existing file (an equal one is left alone), never
writes a key and never sets a capability; `--dry-run` prints each change
instead.

1. `client-setup build` runs `make client` in the dev image as root (the
   dev container's seccomp profile and `/dev/net/tun`, for the kernel
   WireGuard test), which builds the shipped `kzc` and `kzc-psk`. Then
   `client-setup install`: the group `kozane-net`, the users `kozane-net`
   (in it) and `kozane-psk`, both binaries to `/usr/bin` (each must report
   `SEAMS=0`), the units from `client/dist/` to `/etc/systemd/system/`,
   and `wireguard` in `/etc/modules-load.d` and loaded.
2. Generate the keys, once, as root:

   ```sh
   kzc keygen
   ```

   This creates two directories, each 0700 and owned by its unit's user:
   - `/var/lib/kozane-psk`, holding `wg.sk` and `wg.pub`;
   - `/var/lib/kozane-net`, holding `rp.sk` and `rp.pub`.

   It refuses to overwrite existing keys. It prints the start of the
   client's `[[peers]]` entry: the Rosenpass digest and `wg_pub`. The PDP
   completes it. It copies `/var/lib/kozane-net/rp.pub` next to
   `peers.toml` (`rp_pub_path = "rp.pub"`), and adds the peer's
   `allowed_ips` and groups.
3. `client-setup export DIR`, into a new directory it makes (its parent
   must exist) or an empty one of yours, never a link: `DIR/entry.txt`,
   the entry as `kzc keygen` printed it, and
   `DIR/rp.pub`, for `keyhost peers --entry --rp-pub`. DIR passes
   `tools/handoff.py` against `wg.sk` and `rp.sk` before it is handed on.
4. `/etc/kozane/client.conf`, root-owned and not group- or world-writable,
   comes from the gateway's operator (`nodehost client-conf`) and is
   installed by `client-setup configure` (Enroll, step 5). Every key is
   required, and an unknown key is refused:

   | Key | Value |
   |---|---|
   | `interface` | the WireGuard interface to create (it must not exist) |
   | `address` | the client's tunnel address with prefix |
   | `wg_listen_port`, `rp_listen_port` | local UDP ports |
   | `wg_endpoint`, `rp_endpoint` | the gateway's WireGuard and Rosenpass addresses (IP literals, no DNS) |
   | `gw_wg_pub` | the gateway's WireGuard public key, base64 |
   | `gw_rp_pub_path` | the gateway's Rosenpass public key, a root-owned file under `/etc/kozane` |
   | `allowed_ips` | the networks behind the gateway (`/0` is refused) |

## Enroll

1. The operator sends the PDP the entry `kzc keygen` printed, and
   `rp.pub` (`client-setup export`'s directory).
2. An approver confirms the digest **out of band** with the named person:
   by phone, or face to face, never over the channel the entry came by.
   Add this to the approval checklist in the
   [peer-policy runbook](peer-policy-runbook.md).
3. Two approvers approve the diff, as for any bundle change.
4. The gateway's keys come from the files `mksecrets` wrote for it: its
   WireGuard key is `public_key` in its `gateway.toml`, and its Rosenpass
   key is `gateway.rp.pk` (`policy rp-digest gateway.rp.pk` gives its
   digest). The gateway does not print them. The operator publishes the
   key and the digest. `nodehost client-conf` (`mksecrets client-conf`
   underneath) writes `client.conf`, with `gw_wg_pub` filled in and
   `gw_rp_pub_path` naming `/etc/kozane/gw-rp.pub`, and a copy of
   `gateway.rp.pk`, into one hand-off directory.
5. `client-setup configure <hand-off>` installs exactly those two files
   as `/etc/kozane/client.conf` and `/etc/kozane/gw-rp.pub` (root's,
   0644) and runs `systemctl enable --now kozane-psk.service
   kozane-net.service`.

   At start, `kzc-psk` prints its own and the gateway's `wg_pub`, and `kzc`
   prints the gateway's Rosenpass digest. Compare them with the published
   values before trusting the tunnel.

## Revoke and replace

- **A stolen or retired machine** is revoked at the gateway: a bundle
  without its peer, under the 15-minute SLA. Group rules limit what the
  peer can reach until then.
- **New keys:**
  1. Stop the units.
  2. Move the old key directories away.
  3. Run `kzc keygen` again.
  4. Enroll the new digest.
- **After a rehearsal** (`tools/rehearse-deploy`): its
  `client-teardown --log <client log>` runs `client-setup
  teardown-rehearsal` on the log's root-owned manifest, which disables
  the rehearsal's units and removes the paths it lists;
  `client-setup clean <client log>/manifest` then checks, read-only, that nothing
  of it, no client key directory, no `client.conf` or `gw-rp.pub` and no
  enabled client unit is left (`ok`/`FAIL` per check, exit 0 only when
  all are ok).

## What is not covered

- Keys are not encrypted at rest on Linux. Protect the machine's disk.
- A `SIGKILL` of `kzc-psk` leaves its interface with the last PSK until the
  next start deletes it, or until the gateway's L8 window ends.
- Windows, macOS, iOS and Android clients are future work. They build on
  the same library, `kozane-client`, through its C ABI.
