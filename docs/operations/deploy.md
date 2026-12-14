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
  `kozane-dev:latest` (on an x86_64 host, `make -C docker build`'s native
  build). `client-setup build` runs `make client` in it as root, with the
  dev container's seccomp profile and `/dev/net/tun` for its kernel
  WireGuard test; `client-setup install` installs that build.

`nodehost-docker` needs the dev image (`make -C docker build`) on its
host. `keyhost-docker` runs only the image the signed-source check below
builds.

## The signed source (D18)

No owner host runs a checkout before this check has passed on it: the key
host, the monitor host and the rebuilder each run it, as the owner, for
every tag they use. It is written out here and is not a tool of the
repository, because a check inside the checkout it checks is circular.
Take it from a tag this check has already passed.

Before it:

- The owner has reviewed the diff from the last verified tag and signed
  the tag on the key host. `commit` below is the commit that was reviewed.
- `/etc/kozane/allowed_signers` holds the owner's signing key under the
  principal `github.com@jpng.jp`. The owner wrote it from the fingerprint
  compared out of band; it is root's, and no checkout supplies it. A
  line that names `namespaces=` must allow `git` (the tag) and
  `kozane-tags` (the pre-M11 list). GitHub's "Verified" mark is not this
  check.

Fill in the first four lines, then run it in a POSIX shell:

```sh
set -eu
tag=<the signed tag>
commit=<X>
url=<the repository's URL>
dest=<a directory that does not exist yet>

signers=/etc/kozane/allowed_signers
list=docs/kozane-release-tags-pre-m11.txt
die() { echo "D18: $*" >&2; exit 1; }
[ ! -e "$dest" ] || die "$dest exists; each verified tag gets a new clone: give dest a new name (A second run, below)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/home"
clean() {
	env -i PATH=/usr/bin:/bin HOME="$tmp/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ATTR_NOSYSTEM=1 "$@"
}
clean git clone --quiet --no-checkout -- "$url" "$dest"
oid=$(clean git -C "$dest" rev-parse --verify "refs/tags/$tag") || die "the clone has no tag $tag"
[ "$(clean git -C "$dest" cat-file -t "$oid")" = tag ] || die "$tag is not an annotated tag"
clean git -C "$dest" cat-file tag "$oid" > "$tmp/tag"
at=$(grep -n -x -e '-----BEGIN SSH SIGNATURE-----' "$tmp/tag" | tail -n 1 | cut -d : -f 1)
[ -n "$at" ] || die "tag object $oid carries no SSH signature"
head -n "$((at - 1))" "$tmp/tag" > "$tmp/tag.signed"
tail -n "+$at" "$tmp/tag" > "$tmp/tag.sig"
clean ssh-keygen -Y verify -f "$signers" -I github.com@jpng.jp -n git -s "$tmp/tag.sig" < "$tmp/tag.signed" \
	|| die "tag object $oid is not signed by the owner's key"
[ "$(sed -n -e '/^$/q' -e 's/^tag //p' "$tmp/tag.signed")" = "$tag" ] \
	|| die "tag object $oid does not name $tag"
tagged=$(clean git -C "$dest" rev-parse --verify "$oid^{commit}")
[ "$tagged" = "$commit" ] || die "$tag is commit $tagged, not the reviewed $commit"
clean git -C "$dest" show "$tagged:$list" > "$tmp/list"
clean git -C "$dest" show "$tagged:$list.sig" > "$tmp/list.sig"
clean ssh-keygen -Y verify -f "$signers" -I github.com@jpng.jp -n kozane-tags -s "$tmp/list.sig" < "$tmp/list" \
	|| die "the pre-M11 tag list at $tagged is not signed by the owner's key under kozane-tags"
clean git -C "$dest" -c core.hooksPath=/dev/null -c core.autocrlf=false -c core.attributesFile=/dev/null \
	checkout --quiet --detach "$tagged"
[ "$(clean git -C "$dest" rev-parse HEAD)" = "$tagged" ] || die "HEAD is not the verified commit $tagged"
[ -z "$(clean git -C "$dest" status --porcelain --untracked-files=all --ignored)" ] \
	|| die "the checkout of $tagged is not clean"
make -C "$dest/docker" verified oid="$oid"
```

What it holds to:

- **One object.** The tag is resolved once, to `oid`. That object is an
  annotated tag, carries the owner's signature, names `tag` in its own
  signed header, and points at the reviewed commit. The checkout is of
  that commit, detached, whatever the clone's default branch is.
- **One signature format, one principal.** The tag's signature is checked
  as the list's is: by `ssh-keygen` against `allowed_signers`, for the
  principal `github.com@jpng.jp`, in git's namespace, over the bytes
  before the object's last SSH signature. A tag signed any other way
  (OpenPGP, X.509) is refused unread, `D18: tag object <oid> carries no
  SSH signature`: no gpg or gpgsm, and no trust store of theirs, has a
  say. A key listed under another principal signs nothing here.
- **The pre-M11 list** (`v0.1.0` to `v0.3.0`, which the hardware key never
  signed as tags) is read from the verified commit into a directory
  outside the clone, and verifies under the same key in its own namespace.
- **One environment** for every git and ssh-keygen step: no system or
  user configuration, attribute, filter or hook, and none of the caller's
  variables. `PATH` is fixed; a host whose git lives elsewhere changes
  that one value.
- **Nothing reused.** The clone is new. `make verified` removes the
  `kozane-dev` container and makes a builder of the run's own,
  `kozane-d18-<oid>`, from the BuildKit image
  the Makefile pins by digest; every step goes to it with `--builder`,
  through buildx even under `DOCKER_BUILDKIT=0`, and it is removed when
  `make verified` ends. Its cache starts empty, and a record in it
  refuses; the host's other images and build cache have no part (the
  docker driver's builder shares the daemon's records, and a prune
  leaves every one an image holds). Then it builds the dev image
  (`docker buildx build --load`, into the local image store) and makes
  the cargo registry volume
  `kozane-cargo-<oid>` and the tools' build volume `kozane-tools-<oid>`;
  it refuses when either exists. A start of the builder (the BuildKit
  image's pull) or a build that fails is run again, ten tries in all, each going on from the layers the earlier ones made: a
  network that drops a few connections fails nearly every whole build,
  and the recipe's fetches have no retry of their own. The script's own
  temporary directory is removed when it ends, passed or refused.
- **No other build on this docker while it runs.** A build another
  client sends to the run's builder by its name can add layers a later
  try would take; `make verified` cannot see it (residual RM11-10). Run
  D18 alone: no build on that builder, and no second D18 of the tag, on
  the host until it ends.
- **A try that stalls** waits for the connection to fail, which has
  taken some fifteen minutes on Linux; nothing bounds it. A D18 stopped
  by hand (Ctrl-C) made no volume and may leave its builder:
  `docker buildx rm kozane-d18-<oid>` (`make verified` refuses while it
  is there), remove `dest` and run D18 again, on a new, empty builder.
- **A buildx whose `du` takes `--format`, and the docker-container
  driver.** Before the first D18 on a host, `docker buildx version` and
  `docker buildx du --help | grep -F -- '--format'`; on one without it
  the listing fails and `make verified` refuses before it builds.

It prints one line `KOZANE_IMAGE=sha256:... KOZANE_TAG_OID=...`, the
last but two: buildx's `kozane-d18-<oid> removed` and make's
`Leaving directory` lines follow it. Export
both: `tools/keyhost-docker` runs that image by its ID, with those
volumes, and refuses without them or with a tag such as `:latest`.
It checks the image's ID and the volumes' names, not how they were made
(residual RM11-9): run `make verified` only as above, in `dest`, and make
no `kozane-cargo-<oid>` or `kozane-tools-<oid>` volume by hand.
`dest` is the checkout every later step on this host uses. Keep the
transcript.

**What runs beside the keys.** `keyhost-docker` runs each step in a
container of its own, with the checkout read-only (M11 D18 split). The
owner's review at the tag covers what runs with a key reachable and what
builds it; the launcher is built from the tag and signed without that
review (residual RM11-7):

- the shipped policy and release tools' crates are fetched with network
  and no key, then built with `--network none` and no key, into
  `kozane-tools-<oid>`; only `public/roster.sha256` is shown to that
  build, for its pin;
- for `release`, the launcher (`kozane-vm`) is fetched and built the same
  way into two volumes made for that run and removed after it, without
  the tools' volume; its `--build-info` is checked there
  (`release.py launcher-record`);
- `keyhost` itself builds nothing. It runs with `--network none` and the
  whole key directory. `release` copies the launcher once, never runs it,
  recomputes its digest and checks the launcher build's record (digest,
  `seams=0`, commit, tag object, image ID) before it reads a key; it
  takes both from the root of the launcher's volume, so no link the build
  made below it can redirect them.
  `log-bundle` and `log-release` run in three containers: the checks
  before logging (log-bundle's includes the policy build's pin) and the
  attach, ack and hand-off checks after it run as above; between them, the
  one step that reaches the Sigsum log sees only `public/`,
  `sigsum-submit.toml`, the submitter key and its `.pub`, read-only, the
  directory it is run from read-only, and `--out` alone writable. What the
  first step recorded of the inputs is copied on the host before the
  networked step runs, into the directory it is run from, and named to the
  later two, so that step cannot rewrite it. Their inputs and `--out` lie outside KEYDIR, and that
  directory may neither be KEYDIR, lie in it, nor hold it. A log step that
  fails starts again with a new `--out`; a message logged once is logged
  again as the same entry. `log-release` leaves the release it is given as
  it was; `log-bundle` attaches the proof to the ledger it is given, so a
  ledger that already carries that version's proof is refused before
  anything is logged (move the proof out of the ledger to log it again:
  any other file left in `proofs/` is refused by `policy verify`).
- Every container but the one below drops every capability and runs with
  `no-new-privileges`. The root container that hands a new build volume
  to the dev user sees that volume alone, with no network and no
  capability but `CHOWN`.
- `keyhost-docker` refuses, before any container runs: a checkout that
  is not at the commit of the tag object `KOZANE_TAG_OID` names (an
  annotated tag object; a commit's id is refused), or that has changes
  or files git ignores (keyhost-docker itself makes only the empty
  `build/`, which git does not list; a `__pycache__/` left by a tool run
  without `-B` is refused by name: remove it or make a fresh D18 clone;
  git lists neither empty directories nor paths named `.git` inside the
  tree, and nothing on the key path reads them) — an accident guard
  (plan RM11-8): it catches a checkout D18 did not leave as it is, not
  one written to on purpose; run from `dest`, as it is; a checkout whose
  `.git` is a link or no directory (a linked worktree or a `gitdir:`
  file) or holds a `commondir`, which would send git to another
  directory's configuration, objects and `info/attributes`, named, or
  whose git directory, as git resolves it, is not that `.git`; a
  checkout whose `.git/config` holds any key a D18 clone on Linux does
  not write, or a value it does not write (it writes
  `core.repositoryformatversion` 0 or 1, `core.filemode = true`,
  `core.bare = false`, `core.logallrefupdates = true`,
  `remote.origin.url`/`fetch`, `branch.*.remote`/`merge`;
  `core.symlinks` may only be `true`, `extensions.objectformat` only
  `sha1`, `extensions.refstorage` only `files` or `reftable`;
  `core.ignorecase` and `core.precomposeunicode`, which a clone writes
  only on a case-insensitive or macOS file system, are refused, so the
  key host's D18 clone lives on Linux; each key is judged whole, so a
  subsection holding `=` is no `remote.origin.url`, and a value split
  over lines is refused), each named, or a non-empty
  `.git/info/attributes`: the key container's own git runs with them,
  and they can name a program (`core.fsmonitor`, `filter.*`,
  `core.hooksPath`, `core.sshCommand`) or another file or repository
  (`include.*`, a partial clone's promisor remote); the guard reads both
  as files before any git opens the checkout, since a partial clone's
  git fetches an object it lacks, running what its configuration names,
  as soon as it looks for one (its git also runs with
  `GIT_NO_LAZY_FETCH=1`, which git 2.44 and later honour); a checkout
  that holds any ref under `refs/replace/` (a D18 clone fetches none;
  the guard reads objects as they are, so a replacement the checkout
  followed shows as a change); a configuration, git directory, HEAD,
  tree, replace refs or status that cannot be read, or no fresh index
  (status is judged against an index read fresh from HEAD into a
  temporary directory in the current directory, removed on every exit
  the shell sees, a hangup included, so an assume-unchanged or
  skip-worktree mark or a cached stat in the checkout's own index hides
  no edit); no `git` on `PATH`; `KOZANE_IMAGE` other than
  `kozane-dev:<oid>`'s ID; a key directory, submitter key, path argument
  or current directory inside the checkout or holding it (the launcher's
  build sees the checkout); a path with a comma or a newline; `/` as the
  current directory; a submitter key, its `.pub`, `public/`,
  `public/roster.sha256` or `sigsum-submit.toml` that is a link; a
  `sigsum-submit.toml` that holds any line but the `key`, `domain` and
  `genesis_pin = "…"` lines init and add-operators write, a name twice,
  no key, or cannot be read; and `--kozane-vm`, `--launcher-record`,
  `--phase`, `--policy-bin` and `--release-bin`, which are its own or
  the fixtures'.
- No host that holds a Kozane private key (this key host, the
  rebuilder) may be a self-test worker (selftest-workers.md): a worker
  runs the commit under test before its review. `keyhost-docker` refuses
  to run while a container named `kozane-st` (the worker's default name)
  exists on this host;
  the worker's `command=` line in `~/.ssh/authorized_keys` is the owner's
  to remove, and before signing a tag the owner checks it is gone
  (`grep -n kozane-selftest-worker ~/.ssh/authorized_keys` prints
  nothing) on this host and on the rebuilder.

**A second run.** Nothing an earlier run made is taken up again, so a
second run for the same tag meets two refusals:

- `D18: <dest> exists; each verified tag gets a new clone: …`. A run that
  was refused left its clone behind, unverified: remove it, or give
  `dest` a new name.
- `docker: the volume kozane-cargo-<oid> or kozane-tools-<oid> already
  exists; D18 reuses none (S65). …`. Those volumes are made last, by
  `make verified`: they show it ran for this tag on this host, not that
  the signed-source steps before it passed. If you ran those steps and
  only that line was lost, nothing needs to run again: `KOZANE_TAG_OID` is the `<oid>` in
  the volumes' names, and
  `docker image inspect --format '{{.Id}}' kozane-dev:<oid>` prints
  `KOZANE_IMAGE`. To check the tag again all the same, remove the volumes
  first, `docker volume rm kozane-cargo-<oid> kozane-tools-<oid>`
  (removing them reuses nothing; the image is built again), and give
  `dest` a new name.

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
Sigsum test log, a monitor of its own, and a prefix of its own on the
gateway host, with release N (v0.3.0) installed, upgraded to X and fenced
(M11 plan C8). `tools/rehearse-deploy` prints each next command. The
client phases are not rehearsed: the client is unchanged since M10.
`host-setup build` has run at X.

On the gateway host, from its root-owned checkout, through `sudo` from
your own account (the one that runs docker), while production still runs:

```
rehearse-deploy preflight
```

- It changes nothing. It refuses, naming each one, when something a
  later phase needs is missing: a command; `/run/sshd`; docker or the dev
  image (`kozane-dev:latest`, with sigsum-go's `sigsum-verify`) for your
  account; `python3-cryptography`; 127.0.0.1 ports 51822 and 51823; the
  account ids 59980 to 59985; a `setpriv` that can run an account with no
  group but its own, no new privileges and no terminal; an account or a
  unit an earlier rehearsal left; the network the rebuild fetches over
  (crates.io, github.com); a checkout under `/home`, `/root` or
  `/run/user`, or one other accounts cannot read.
- When it passes, stop production (`systemctl stop kozane-vm`). It stays
  stopped until `teardown` has passed.

Then, the same way:

```
rehearse-deploy prepare --log <rehearsal log> --expect-commit X --template <NODEDIR>/gateway-template.toml
```

- `prepare` asks the same questions again before it makes anything.
- Give `--log` a path that does not exist, under parents only root can
  write (for example `/root/<name>`).
- Run every phase through `sudo` from that account, never from a root
  shell: `tools/rebuild` runs as that account, and a phase refuses when
  there is none. The grant names `tools/rehearse-deploy` by its path,
  never `ALL`, a shell or `env`, with sudo's `env_reset` (the default), no
  `SETENV` and no `env_keep` for `KOZANE_REHEARSAL_DEV` or `SUDO_*`: the
  dev-image steps refuse unless the marker only the dev container
  carries is set and no `SUDO_UID` is.
- `prepare` adds the account `kozane-rehearsal-legs-mon` (id 59985). The
  rehearsal's monitor of legs 1 to 3 reads the gateway's console: it runs
  as that account, never as root or as you, with no other group, no new
  privileges and no terminal. A monitor that would run with more is
  refused, naming what it holds.
- The `loopback` phase adds the other `kozane-rehearsal-*` accounts, an
  sshd on 127.0.0.1 port 51822 and a stub of the alert service on port
  51823. `teardown` removes all of them.
- Follow what each phase prints. It ends with `finish`, which prints
  `REHEARSAL-OK <commit>`; that commit must be X. Keep the log.
- A phase that fails names its check and stops. Run `teardown` with the
  same log, then start again from `preflight` with a new log: a failed
  check stays in its log.
- Leg 4 (`ship`) also probes the shipper's sandbox from inside (check
  `ship-sandbox`): a transient unit (`systemd-run --wait --pipe
  --collect`) with the installed unit's `[Service]` settings finds the
  prefix's `swtpm.key` and production's `/etc/kozane/swtpm.key`
  unreadable (production's key must be present on the host; the check
  refuses by name if it is not) and no AF_UNIX socket (EAFNOSUPPORT),
  while `ship.conf` is readable and the state directory writable. A probe
  that cannot run fails the phase by name; it writes nothing. Before
  every start of the rehearsal shipper and before the probe, `systemctl
  show` must report the unit loaded from
  `/run/systemd/system/kozane-rehearsal-capture-ship.service` alone: an
  `/etc` fragment, any drop-in, or a file changed since its daemon-reload
  refuses by name.
- Every phase from `prepare` through `seams0` refuses while production
  runs; `teardown` and `finish` do not.
- The rehearsal removes itself (`teardown`), and checks that nothing of it
  is left. It rebuilt the shipped policy build pinned to its throwaway
  roster, so teardown also removes `build/host-setup/commit`: the steps
  that run a built binary (`provision`, `install-release`, `upgrade`,
  `write-slot`) then refuse (`… commit is missing; run host-setup
  build`) until `host-setup build --pin-file <roster.sha256>
  --expect-commit X` runs again. To check again, this must print no
  `FAIL`:

```
host-check clean --manifest <rehearsal log>/manifest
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
- `log-bundle` logs version 0 on the public log. It sees only the keys
  it uses, so `<work>` lies outside `<KEYDIR>`, in the directory you run
  it from.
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
  with both trees clean. It builds the launcher apart from the keys and
  signs it without running it (What runs beside the keys, above).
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

Run by hand like this, the monitor reports only when someone runs it.
Step 12 makes it a service.

## 12. The monitor host

The gateway host pushes its console to the monitor host every minute, a
tick there runs the monitor every hour, and every tick ends in a
heartbeat or an alert to the owner (M11 plan C2, D1, D7). In the first
deployment the monitor host is ul9c, a WSL2 Ubuntu 22.04 with systemd as
PID 1, reached through its Windows host, ul9c-island (step 13). The
steps, in this order:

**12.1 A checkout the session cannot write.** On the monitor host, check
the tag X by the signed-source steps as yourself (`make verified` builds
the image under your uid), then make the checkout root-owned
(`sudo chown -R root:root <dest>`), writable by root alone down to `/`. `monitorhost install` refuses any
other tree. The units and the inbox's forced command run this checkout
with `python3 -I`, so it stays where it is.

**12.2 The static tools.** Build `release`, `policy` (pinned to the
roster) and sigsum-go's `sigsum-verify` from that tag with the command at
the head of `docker/Dockerfile.monitor`. Its output directory holds the
three and `SHA256SUMS`; keep those sums, which are compared with a build
of the same tag on the gateway host. No tool places the three yet. As
root, copy them to where the monitor looks:

| Built file | Path |
|---|---|
| `release` | `<checkout>/build/release/target/release/release` |
| `policy` | `<checkout>/build/policy/target/release/policy` |
| `sigsum-verify` | `/opt/sigsum/bin/sigsum-verify`, with `/opt/sigsum/SOURCE` holding the one line `v1.0.0` |

**12.3 WSL.** `monitorhost install` refuses (`monitorhost: the WSL check
refuses:`, then one line per finding) unless:

- interop is off (`[interop] enabled=false` in `/etc/wsl.conf`), so
  `/proc/sys/fs/binfmt_misc` holds no `WSLInterop` entry;
- `/mnt/c` is mounted with drvfs `umask=077`, under a uid and gid of no
  `kozane-*` account;
- `/mnt/wsl` is writable by none of them.

**12.4 The shipping key (gateway host).** As root, from the root-owned
copy, with the two host keys' fingerprints compared as
[host.md](host.md) "Capture shipping" says:

```
host-setup install-ship --gateway gw1 --island <ul9c-island address> --island-port <n> --hop-user kozane-hop --inbox-user kozane-inbox --inbox-port <n> --island-host-key <ul9c-island host key .pub> --island-fingerprint <its fingerprint> --monitor-host-key <ul9c host key .pub> --monitor-fingerprint <its fingerprint> --expect-commit X
```

- It prints `host-setup: the shipping key for monitorhost: ssh-ed25519
  <base64> (SHA256:<fingerprint>)`. Carry the key line to the monitor
  host as a `.pub` file, and the fingerprint apart from it.
- Its timer starts at once. Each run fails, and sends the same bytes
  again, until steps 12.5 and 13 are done.

**12.5 Install (monitor host).** As root, from the checkout:

```
monitorhost install --uid-base <n> --notify-url https://hc-ping.com --notify-token <token file> --ship-key gw1 <shipping key .pub> <its fingerprint>
```

- `--uid-base` (1000 to 60000) gives the accounts explicit ids:
  `kozane-mon` that number, `kozane-notify` the next, `kozane-inbox` the
  one after, each with a group of its own, and the group
  `kozane-notify-clients` the fourth. Choose ids
  no account of the host has held, a removed one included.
- `--ship-key` takes the gateway's name, its key file and the
  fingerprint read across; another fingerprint is refused. Repeat it for
  each gateway, at most 32. Of one gateway the inbox holds at most 120
  entries (twice what its shipper sends between two hourly ticks) and
  an equal share of its 2 GiB, so one gateway's backlog never takes
  another's place.
- `--notify-token` names a file holding, on one line, the UUID of the
  owner's Healthchecks.io check: the last part of its ping URL
  `https://hc-ping.com/<uuid>`. Anyone who has it can send the heartbeat,
  so it is a secret: the owner writes the file on the monitor host and
  hands it to no one. It is copied to `/etc/kozane/notify/token`,
  readable by `kozane-notify` alone; it is never on a command line.
- It makes the inbox a filesystem of its own, mounted at
  `/var/spool/kozane/inbox`: a loop image of 2413 MiB at
  `/var/lib/kozane-inbox.img`, which holds every gateway's share, one
  segment being written, and ext4's own part; it is made whole as
  `.img.new` and renamed into place, so an interrupted run leaves nothing
  half-made, and an existing image is never formatted again. It writes
  `/etc/kozane/inbox/authorized_keys`, one line per gateway
  (`restrict,command="… monitorhost receive <gateway>"`), and the sshd
  drop-in `/etc/ssh/sshd_config.d/60-kozane-inbox.conf`, which gives
  `kozane-inbox` public-key login only, no terminal and no forwarding.
- It installs and enables `kozane-notify.service` and
  `kozane-monitor.timer` (hourly), with `kozane-monitor.service` and its
  `OnFailure=` unit `kozane-monitor-failed.service`.
- It ends with `monitorhost: install done; the units run <checkout>;
  initialise the monitor's state as kozane-mon with …`.
- The keys, the URL and the token are pins: `monitorhost: <file> exists
  and differs; remove it first to change what is pinned`. `--dry-run`
  prints each change instead of making it.

**12.6 The monitor's state** is `/var/lib/kozane-mon/state`, and
`kozane-mon` runs the checkout's `tools/sigsum-monitor` on it.

- **A new deployment:** step 11's `init`, `enrol` and `ack`, with that
  `--state`. `init` records each ledger copy's absolute path: keep the
  copies where `kozane-mon` can read them, and not under `/home` (the
  unit runs with `ProtectHome=yes`). A copy that has to move is named
  again with `tools/sigsum-monitor ledger` (runbook).
- **A state made by hand in step 11 (M10):** copy it to that path, owned
  by `kozane-mon`. Then compare what it trusts with the key host's public
  files, sha256 by sha256, each read on its own host: `release-keys/`,
  `ack.allowed-signers`, `record-keys`, each `fleets/<name>/keys-pub/`,
  and `genesis_pin` in `state.json` against `roster.sha256` (RM11-5).
  Only then migrate it, naming the directory of every release it has
  acked:

```
tools/sigsum-monitor migrate --state /var/lib/kozane-mon/state --release <acked release dir>
```

- It prints `sigsum-monitor: migrated <dir>: <n> gateway(s), <m> acked
  release(s)`; the runbook has its refusals. Until then every other
  command refuses the state as M10-shaped.

**12.7 The first tick.** Start one by hand and read its journal:

```
systemctl start kozane-monitor.service
```

- `monitorhost: tick: heartbeat exit=0 items=0: delivered`: the monitor
  found nothing, and the alert service took the heartbeat.
- `monitorhost: tick: alert exit=<1|2|other> items=<n>: delivered`: the
  monitor's findings (1) or causes (2) went out as an alert. The lines
  above it are the monitor's own (runbook, "The monitor").
- Any other answer than `delivered` fails the unit, and
  `kozane-monitor-failed.service` sends one `tick-failed` alert.
- The tick leaves its evidence in a new directory under
  `/var/lib/kozane-mon/evidence/` (runbook, "The tick's evidence, and
  `replay`"): at most 72 ticks and about 2 GiB are kept, so copy a
  directory that a later step needs.
- Run the custodian's commands between ticks. While a tick runs they
  refuse, naming it; they wait for nothing.

**12.8 Probes.** From the gateway host, as root, with the shipping key:
asking the monitor host for a shell, a terminal or a port forward must
each fail. Whatever is sent is read as a segment and refused
(`monitorhost: receive: gateway gw1: refused: it does not begin with a
kozane-segment v1 header line`), and the next tick's alert carries
`inbox-refused`.

**The alert service is Healthchecks.io (M11 O1).** `kozane-notify` POSTs
each notification as `text/plain` to `--notify-url` + `/<uuid>` for a
heartbeat and + `/<uuid>/fail` for an alert, follows no redirect, and
counts only a 2xx answer within 90 s as delivered. The URL must be
`https` (plain `http` only to the loopback). The service keeps each body
in the check's log. The body is one head
line, `kozane-monitor v1 kind=<heartbeat|alert> exit=<0|1|2|other>
items=<n> dropped=<n>`, then one line per item: `finding <id>
<new|standing> <gateway|->` or `cause <code> <new|standing>
<gateway|->`. The check's period is 1 hour and its grace 1 hour: a tick
delivers up to 59 minutes after its start, so two heartbeats can be
almost two hours apart. The service alarms by itself when a heartbeat is
missing; that alarm is what reports a tick that never ran, and a notifier
that is down (RM11-3). It notifies on a change of state alone: after one
alert the check stays down, and a later alert, a new finding in it
included, reaches the check's log but no one (RM11-6), so act on the first
and read the log. Test the three alarms: a deliberate alert, a tick
killed so that the `OnFailure=` alert arrives, and the timer stopped
until the missed-heartbeat alarm fires.

## 13. The hop account (ul9c-island)

The gateway host reaches the monitor host's sshd only through its
Windows host. One Windows account carries that hop and nothing else
(M11 plan D1). No tool makes it: the owner does, on Windows.

- The account is `kozane-hop`: not an administrator, and not the owner
  of the WSL distro.
- Its only authorized key is the shipping key that `install-ship`
  printed, on one line with these options:
  `restrict,port-forwarding,permitopen="127.0.0.1:<inbox port>",command="exit 1"`.
  `<inbox port>` is `install-ship`'s `--inbox-port`.
- Password login over ssh is off.
- The host's `ssh-ed25519` host key is the one whose fingerprint
  `install-ship` took as `--island-fingerprint`, read at the Windows
  console.
- Probe it from the gateway host, as root, with the shipping key: a
  command or a shell must exit at once, and a forward to any other
  address or port must be refused.

## 14. Later releases

A later release is not steps 8 and 9 again. It is an upgrade:
[host.md](host.md) "Upgrade", in the order of the runbook's "Code
patches".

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
Before the gateway's first start on the new TPM, enrol it again in the
monitor with the new record (`enrol --reprovision`; runbook, "The
monitor"). A first boot that reached the monitor before the
enrol is kept from its first line and verified by the next run; until
the enrol, each run says `gap`.
`install-release` keeps the installed `slot-a.bin` and `slot-b.bin`; it
installs `provision nv`'s new `slot-a.bin` only where none is installed.
