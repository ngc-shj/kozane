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

- `tools/keyhost` on the key host;
- `tools/host-setup` (as root) and `tools/nodehost` on the gateway host;
- `tools/client-setup` (as root) on the client.

The background and the reasons are in the
[peer-policy runbook](peer-policy-runbook.md) and host.md.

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
  | The release-pub digests | the key host | the gateway host, before `install-release` |
  | The commit X | the key host | the gateway host's `host-setup` |
  | The client's Rosenpass digest | the client, by `kzc keygen` | the key host, by `keyhost peers` |

- **Reading each policy diff** before approving it (`keyhost genesis`
  without `--diff-sha256` prints it).
- **Moving the second key of each two-person pair** to another device
  between uses, when one person holds both (residual RM10-P1).

Only the handed-on directories cross hosts. `nodehost-docker` and
`keyhost-docker` see only their node or key directory and the directory
they are run from, so copy each handed-on input into that directory
first. Each one passes `tools/handoff.py`,
which refuses any secret in it. A key directory, a node directory and a
client's key directories never leave their hosts.

## 0. Once per gateway host: the addresses, then the system

The addresses come first, because the backend's are installed with the
system. Choose them once: the rehearsal and production share the system.

```
tools/nodehost-docker template <NODEDIR> --outside-ip <IP> --router-mac <client host's MAC> --inside-prefix <CIDR> --inside-ip <IP> --backend <IP:PORT> --backend-mac <MAC>
```

Then, on the gateway host as root, run every `host-setup` step from a
root-owned copy of the tree at the commit you deploy (X):

```
host-setup install-system --uplink <wired NIC> --cpuset <VM cores> --gateway-toml <NODEDIR>/gateway-template.toml --expect-commit X
host-check install
```

- `install-system` builds the pinned QEMU 9.0. It moves the uplink onto
  `br-kozane-out` through `netplan try`: confirm within the timeout, or
  it reverts.
- If another netplan file names the uplink, remove it from that file
  first. Netplan merges files.

## 1. Keys (key host)

```
tools/keyhost-docker init <KEYDIR> --domain <domain> --approver <id1> --approver <id2> [--submitter-key <existing key>]
tools/keyhost-docker add-operators <KEYDIR>
tools/keyhost-docker record-keys <KEYDIR> --out <hand-off: record keys>
```

- Publish the TXT value that `init` prints.
- Keep the roster pin it prints for the comparisons.
- Hand `<KEYDIR>/public/roster.sha256` and `<KEYDIR>/public/fleet-id` to the
  gateway host.

## 2. The node (gateway host)

```
host-setup build --pin-file <roster.sha256> --expect-commit X
tools/nodehost-docker config <NODEDIR> --fleet-id-file <fleet-id> --roster <roster.sha256> [--node <name>]
```

Hand `<NODEDIR>/fleet/fleet.toml` to the key host.

## 3. The client's keys (client)

```
client-setup install
kzc keygen
client-setup export <hand-off: client entry>
```

Hand the entry and `rp.pub` to the key host. Read the Rosenpass digest
that `kzc keygen` prints to the person who approves.

## 4. Policy version 0 (key host)

```
tools/keyhost-docker peers <KEYDIR> --entry <entry> --rp-pub <rp.pub> --allowed-ip <client tunnel IP>/32 --rule <proto:dst/len:ports> --fleet <fleet.toml> --out <work: peers>
tools/keyhost-docker genesis <KEYDIR> --work <work> --fleet <fleet.toml> --peers <peers.toml>
tools/keyhost-docker genesis <KEYDIR> --work <work> --diff-sha256 <digest it printed>
tools/keyhost-docker log-bundle <KEYDIR> --ledger <work>/ledger --version 0 --out <hand-off: v0>
```

- Read the diff that the first `genesis` prints before you run the second.
- `log-bundle` logs version 0 on the public log. Hand its `--out` to the
  gateway host.

## 5–7. Provisioning (gateway host, then key host, then gateway host)

```
host-setup manufacture-tpm --expect-commit X
host-setup provision clear  <NODEDIR> --expect-pin <roster.sha256> --expect-commit X
host-setup provision record <NODEDIR> --expect-pin <roster.sha256> --node <node> --expect-commit X
```

Then on the key host, sign the record that was handed over:

```
tools/keyhost-docker record-sign <KEYDIR> --work <work> --record <node>.record --out <hand-off: signatures>
```

Then on the gateway host:

```
host-setup provision nv <NODEDIR> --expect-pin <roster.sha256> --node <node> --record-keys <record-keys> --record-keys-sha256 <its sha256> --expect-commit X
tools/nodehost-docker package <NODEDIR> --keys-pub <keys-pub> --pin-file <roster.sha256> --provisioned /var/lib/kozane/provisioned
```

- Keep one swtpm from `clear` to `nv`: `record` and `nv` refuse another.
  A reboot in between means starting again at `clear`.
- `package` writes the envelopes into `<NODEDIR>/pkg`, where they stay.
  It writes its public part, with the commit it was built at, into
  `<NODEDIR>/pkg-public`, which goes to the key host.

## 8. The release (key host)

```
tools/keyhost-docker release <KEYDIR> --pkg <pkg-public> --out <release>
tools/keyhost-docker log-release <KEYDIR> --release <release> --out <hand-off: release>
```

`release` refuses unless the package was built at the key host's HEAD,
with both trees clean.

## 9. Install and start (gateway host)

```
host-setup install-release <hand-off: release> --package <NODEDIR>/pkg --expect-commit X
host-check start --release <hand-off: release>/release --expect-release-keys <hand-off: release>/release-pub
systemctl enable --now kozane-vm
```

The journal shows `kozane-vm: guest heartbeat`. The root-only console log
shows `policy: accepted version=0 slot=A`.

## 10. Connect (gateway host, then client)

```
tools/nodehost-docker client-conf <NODEDIR> --peers <peers.toml> --wg-endpoint <outside IP>:51820 --rp-endpoint <outside IP>:51819 --wg-listen-port <n> --rp-listen-port <n> --out <hand-off: client>
```

```
client-setup configure <hand-off: client>
```

Reach the backend through the tunnel. Compare the gateway keys that `kzc`
prints with the published ones (client.md).

## 11. The monitor (a host the signers cannot write)

Run `tools/sigsum-monitor init` with `--roster-sha256`, then `enrol`,
`ack` and `run`, as the runbook's monitor section describes. The first
`run` must exit 0.

## Re-provisioning

- **The TPM state is present:** `provision nv` with `--delete-keys-stdin`.
  Pipe the two delete keys in from the key host. Then run `package` again,
  and if the NV Names changed, a new image and release.
- **The TPM state is lost:** `manufacture-tpm` again (a new CA and a new
  `ek-root.pem`), then provision without the delete keys.
