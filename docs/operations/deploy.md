# Deploying a gateway

This walkthrough deploys one Kozane gateway, from an unmodified checkout,
on three hosts:

- **The key host** holds every private key of the fleet. It needs Docker
  and a checkout.
- **The gateway host** runs the gateway VM. It needs arm64, KVM and
  Ubuntu 24.04 or later; [host.md](host.md) lists its requirements.
- **The client** runs `kzc`. It needs Linux with kernel WireGuard;
  [client.md](client.md) has the details.

Each step is one command. The tools behind them:

- `tools/keyhost` on the key host, through `tools/keyhost-docker`;
- `tools/host-setup` and `tools/host-check` (as root) and `tools/nodehost`
  (through `tools/nodehost-docker`) on the gateway host;
- `tools/client-setup` (as root) on the client.

The background and the reasons are in the
[peer-policy runbook](peer-policy-runbook.md) and host.md.

## Before you start

Every host runs the same commit, X, the one you deploy:

- **The key host:** a checkout at X, clean. `keyhost release` refuses a
  package built at another commit.
- **The gateway host:** two checkouts at X.
  - A root-owned copy, writable by root alone down to `/`, for every
    `host-setup` and `host-check` step. `host-setup` refuses any other
    tree and any HEAD but `--expect-commit X`.
  - The session's own checkout, for `tools/nodehost-docker`. Its `package`
    records HEAD, so this one must be clean at X too.
- **The client:** a root-owned checkout at X and the dev image tagged
  `kozane-dev:latest` (on an x86_64 host, `make -C docker image`'s native
  build). `client-setup build` runs `make client` in it as root, with the
  dev container's seccomp profile and `/dev/net/tun` for its kernel
  WireGuard test; `client-setup install` installs that build.

`keyhost-docker` and `nodehost-docker` need the dev image (`make -C
docker image`) on their host.

## What is yours to do by hand

Everything else is a tool run. These steps are not:

- **The DNS record** `_sigsum_v1.<domain>` holds the submitter key's hex.
  `keyhost init` prints the value.
- **Out-of-band comparisons.** Compare each value on the two hosts named,
  each read on its own terminal:

  | Value | Printed on | Compared on |
  |---|---|---|
  | The roster pin | the key host, by `keyhost init` | each host, as `policy --genesis-pin` |
  | The record-keys sha256 | the key host, by `keyhost record-keys` | the gateway host, as `--record-keys-sha256` |
  | The release-pub sha256 lines | the key host, by `keyhost release-pub-sums` | the gateway host, as `--expect-release-pub-sha256` |
  | The commit X | the key host | the gateway host's `--expect-commit` |
  | The client's Rosenpass digest | the client, by `kzc keygen` | the key host, by `keyhost peers` |

- **Reading each policy diff** before approving it (`keyhost genesis`
  without `--diff-sha256` prints it).
- **Moving the second key of each two-person pair** to another device
  between uses, when one person holds both (residual RM10-P1).
- **Piping the two delete keys** to `provision nv`, only when
  re-provisioning a TPM state that is present (below).

Only the handed-on directories cross hosts. Each one passes
`tools/handoff.py`, which refuses any secret in it. A key directory, a
node directory and a client's key directories never leave their hosts.
The one exception is the two NV delete keys on a re-provisioning (M10
deploy plan D8): they travel over a pipe into `provision nv`, which holds
them on a tmpfs of its own, and never land on the gateway host's disk.
After each copy, compare the files' sha256 on both hosts.

`nodehost-docker` and `keyhost-docker` see only their node or key
directory and the directory they are run from. Run them from a working
directory outside the checkout, and copy each handed-on input into it
first; the commands below name those copies.

## 0. Once per gateway host: the addresses, then the system

The addresses come first, because the backend's are installed with the
system. Choose them once: the rehearsal and production share the system.

```
tools/nodehost-docker template <NODEDIR> --outside-ip <IP> --router-mac <client host's MAC> --inside-prefix <CIDR> --inside-ip <IP> --backend <IP:PORT> --backend-mac <MAC>
```

Then, on the gateway host as root, from the root-owned copy:

```
host-setup install-system --uplink <wired NIC> --cpuset <VM cores> --gateway-toml <NODEDIR>/gateway-template.toml --outside-host-address <its address/prefix, or none> --expect-commit X
host-setup install-node --expect-commit X
host-setup manufacture-tpm --expect-commit X
host-check install
```

- `install-system` builds the pinned QEMU 9.0. It moves the uplink and
  `--outside-host-address` onto `br-kozane-out` with `netplan apply` and
  reads the result back; on a mismatch it removes its netplan file,
  applies the rest and puts the address back on the uplink. The uplink
  must hold that address or none: a bare uplink takes it. Run it from a session that does not ride the uplink (Wi-Fi,
  tailscale): `netplan try` cannot revert bridge parameters, so there is
  no timed confirmation.
- If another netplan file names the uplink, move it aside first (for a
  NetworkManager connection, its `/etc/netplan/90-NM-<uuid>.yaml`): netplan
  merges files. `sudo netplan generate` must succeed beforehand; a file it
  cannot parse (one left zero-filled by a crash, say) stops every netplan
  run until it is moved aside.
- `manufacture-tpm` refuses with swap on: `install-system` turns it off.
- `host-check install` must print no `FAIL`.

## The rehearsal (before production)

Rehearse the whole sequence at X before step 1: throwaway keys, the
Sigsum test log, and a prefix of its own on the gateway host and the
client. `tools/rehearse-deploy` prints each next command, which host runs
it and what to copy between them. Production stays stopped throughout.

On the gateway host and on the client, as root, from their root-owned
checkouts:

```
rehearse-deploy prepare --log <rehearsal log> --expect-commit X --template <NODEDIR>/gateway-template.toml
client-setup build
rehearse-deploy client-keys --log <client log>
```

- Give each `--log` a path that does not exist, under parents only root
  can write (for example `/root/<name>`).
- Follow what each phase prints. It ends with `finish`, which prints
  `REHEARSAL-OK <commit>`; that commit must be X. Keep both logs.
- The rehearsal removes itself (`client-teardown`, then `teardown`), and
  checks that nothing of it is left. To check again, each must print no
  `FAIL`:

```
host-check clean --manifest <rehearsal log>/manifest
client-setup clean <client log>/manifest
```

## 1. Keys (key host)

```
tools/keyhost-docker init <KEYDIR> --domain <domain> --approver <id1> --approver <id2> --submitter-key <existing key>
tools/keyhost-docker add-operators <KEYDIR>
tools/keyhost-docker record-keys <KEYDIR> --out <hand-off: record keys>
```

- Without `--submitter-key`, `init` makes a new submitter key in
  `<KEYDIR>`.
- Publish the TXT value that `init` prints.
- Keep the roster pin it prints for the comparisons.
- Keep the record-keys sha256 that `record-keys` prints for the
  comparisons.
- Hand `<KEYDIR>/public/roster.sha256`, `<KEYDIR>/public/fleet-id` and
  `record-keys`' `--out` to the gateway host.

## 2. The node (gateway host)

As root, from the root-owned copy, then as the session:

```
host-setup build --pin-file <roster.sha256> --expect-commit X
tools/nodehost-docker config <NODEDIR> --fleet-id-file <fleet-id> --roster <roster.sha256>
```

Hand `<NODEDIR>/fleet/fleet.toml` to the key host.

## 3. The client's keys (client)

```
client-setup build
client-setup install
kzc keygen
client-setup export <hand-off: client entry>
```

- Run each as root (`sudo`).
- `export` makes its directory; the parent must exist.
- Hand the entry and `rp.pub` to the key host. Read the Rosenpass digest
  that `kzc keygen` prints to the person who approves.

## 4. Policy version 0 (key host)

```
tools/keyhost-docker peers <KEYDIR> --entry <entry.txt> --rp-pub <rp.pub> --allowed-ip <client tunnel IP>/32 --rule <proto:dst/len:ports> --fleet <fleet.toml> --out <hand-off: peers>
tools/keyhost-docker genesis <KEYDIR> --work <work> --fleet <fleet.toml> --peers <hand-off: peers>/peers.toml
tools/keyhost-docker genesis <KEYDIR> --work <work> --diff-sha256 <digest it printed>
tools/keyhost-docker log-bundle <KEYDIR> --ledger <work>/ledger --version 0 --out <hand-off: v0>
```

- Read the diff that the first `genesis` prints before you run the second.
- `log-bundle` logs version 0 on the public log.
- Hand `log-bundle`'s `--out` and `peers`' `--out` to the gateway host.

## 5–7. Provisioning (gateway host, then key host, then gateway host)

As root, from the root-owned copy:

```
host-setup provision clear <NODEDIR> --expect-pin <roster.sha256> --expect-commit X
host-setup provision record <NODEDIR> --expect-pin <roster.sha256> --node gw1 --bundle <hand-off: v0> --expect-commit X
```

`<NODEDIR>` is an absolute path. Hand `/var/lib/kozane/provisioned/gw1.record`
to the key host, and sign it there:

```
tools/keyhost-docker record-sign <KEYDIR> --work <work> --record <gw1.record> --out <hand-off: signatures>
```

Then on the gateway host, as root:

```
host-setup provision nv <NODEDIR> --expect-pin <roster.sha256> --node gw1 --bundle <hand-off: v0> --record-sigs <hand-off: signatures> --record-keys <hand-off: record keys>/record-keys --record-keys-sha256 <its sha256> --expect-commit X
```

Then as the session, from the working directory, with the provisioned
outputs copied into it, replacing any earlier copy (`rm -rf provisioned`,
then `cp -r /var/lib/kozane/provisioned provisioned`):

```
tools/nodehost-docker package <NODEDIR> --keys-pub <hand-off: v0>/keys-pub --pin-file <roster.sha256> --provisioned <provisioned>
```

- `gw1` is the node name `config` defaulted to.
- `--record-keys` must lie outside `<NODEDIR>` and the checkout.
  `delete-1.pub.pem` and `delete-2.pub.pem` are read beside it.
- `--record-keys-sha256` is the value `record-keys` printed on the key
  host, read across, never a value taken from the hand-off.
- Keep one swtpm from `clear` to `nv`: `record` and `nv` refuse another.
  A reboot in between means starting again at `clear`.
- `package` writes the envelopes into `<NODEDIR>/pkg`, where they stay.
  It writes its public part, with the commit it was built at, into
  `<NODEDIR>/pkg-public`, which goes to the key host.

## 8. The release (key host)

```
tools/keyhost-docker release <KEYDIR> --pkg <pkg-public> --out <release>
tools/keyhost-docker log-release <KEYDIR> --release <release>/release --out <hand-off: release>
tools/keyhost-docker release-pub-sums <KEYDIR> > <release-pub.sha256>
```

- `release` refuses unless the package was built at the key host's HEAD,
  with both trees clean.
- `release-pub-sums` prints the `sha256sum` lines of the three release
  public keys. Carry that file to the gateway host apart from the
  hand-off, and compare it there with what was printed here.

## 9. Install and start (gateway host)

As root, from the root-owned copy:

```
host-setup install-release <hand-off: release> --package <NODEDIR>/pkg --expect-release-pub-sha256 <release-pub.sha256> --expect-commit X
systemctl enable --now kozane-vm
```

- `install-release` ends with `host-check start` against the same lines.
- The journal shows `kozane-vm: guest heartbeat`. The root-only console
  log shows `policy: accepted version=0 slot=A`.

## 10. Connect (gateway host, then client)

As the session, with `peers.toml` from step 4 copied into the working
directory:

```
tools/nodehost-docker client-conf <NODEDIR> --peers <peers.toml> --wg-endpoint <outside IP>:51820 --rp-endpoint <outside IP>:51819 --wg-listen-port <n> --rp-listen-port <n> --out <hand-off: client>
```

On the client, as root:

```
client-setup configure <hand-off: client>
```

Reach the backend through the tunnel. Compare the gateway keys that `kzc`
prints with the published ones (client.md).

## 11. The monitor

On a host the signers cannot write, run `tools/sigsum-monitor init` with
`--roster-sha256`, then `enrol`, `ack` and `run`, as the runbook's monitor
section describes. The first `run` must exit 0.

- Its inputs are copies of the key host's public files: release-pub,
  `ack.allowed-signers`, record-keys, `roster.sha256`, the fleet's
  keys-pub and ledger. The gateway's inputs are `audit.pub`, its record and
  the two record signatures. `ack` takes the hand-off's release and
  `ack.sig`.
- The monitor runs `tools/policy` (built pinned to the roster) and
  `tools/release` from its checkout. Where the host's glibc is older than
  the dev image's (Ubuntu 22.04, say), run the monitor inside the image,
  with the checkout, the inputs and the state's parent directory
  mounted.
- The first `run` reads each log from its first leaf, which takes long
  on a public log.
- An entry the monitor cannot account for, and whose cause is known (a
  release logged but never handed on), is cleared with its reason; the
  reason is printed on every later run.

## Re-provisioning

Stop the gateway first (`systemctl stop kozane-vm`): `provision` refuses
while it runs, since both use the one TPM state. Give every step a new
`--out`: no tool writes over an earlier one.

- **The TPM state is present:** steps 5–7 again. `--bundle` is the
  hand-off of the ledger head's `log-bundle` (step 4's for version 0, or
  the latest policy change's): `record-sign` refuses a record of another
  version. `provision nv` needs the two delete keys, because the NV
  indices exist. Pipe them in from the key host, with `host-setup` run as
  root:

```
ssh <key host> cat <KEYDIR>/operators/delete-1.pem <KEYDIR>/operators/delete-2.pem | host-setup provision nv <NODEDIR> --expect-pin <roster.sha256> --node gw1 --bundle <hand-off: head> --record-sigs <hand-off: signatures> --record-keys <hand-off: record keys>/record-keys --record-keys-sha256 <its sha256> --delete-keys-stdin --expect-commit X
```

- **The TPM state is lost:** `manufacture-tpm` again (a new CA and a new
  `ek-root.pem`), then steps 5–7 without the delete keys.

Either way, `clear` makes a new SRK, so the package must be made again:
move `<NODEDIR>/pkg` and `<NODEDIR>/pkg-public` aside, replace the
working directory's `provisioned` copy, and run `package`. Then steps 8
and 9 again, with the new package; an equal `release_seq` re-pins.
`install-release` keeps the installed `slot-a.bin` and `slot-b.bin`; it
installs `provision nv`'s new `slot-a.bin` only where none is installed.
