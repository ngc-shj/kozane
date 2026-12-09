# Self-test worker hosts

The full self-test (`tools/check-selftest`, about 1,700 mutant cases) takes
about two days on one host. `tools/selftest-split` splits it into instances;
a worker host runs some of them and the `make check` host merges every log.

A worker host gives the session one thing: an ssh key whose only command is
`tools/selftest-worker`, as installed by the owner. The self-test runs
unreviewed code of the commit under test, so M11 plan D18's rule (no owner
host runs repo code before a signed-tag check) has one exception here: that
code runs only inside the container `kozane-st`, which is unprivileged and
sees nothing of the host but the work tree, the git directory read-only and
the cargo registry volume. A host that holds any Kozane private key is
never a worker: not the key host (z1mn: the fleet's keys, where tags are
signed), not the rebuilder (mrx33: its attestation and submitter keys).
The self-test runs the commit before its review; there, what D18 keeps
from beside the keys would be beside them, held off by the container
boundary alone. Both were workers until M11's review round 10; the owner
retired them (2026-12-08), and removing their `command=` lines and
`kozane-st` is the owner's step before the next tag. The worker refuses a container set up other
than step 4 makes it. Host git touches the git directory only, never the
work tree, which the container writes: a repository, configuration or
attributes a run planted there would make host git run a command (a
submodule's own git, a filter). On the host, git verifies and fetches the
bundle, refuses a commit whose tree holds a gitlink or a `.gitmodules`,
and sets HEAD and the index, with hooks, attributes, global
configuration and submodule recursion off. git inside the container then
checks the commit out over whatever the last run left and refuses a tree
that differs from it. The host opens no other path under the work tree
either (a link left there would point it at a host file): it copies the
inputs in, and reads each run's output and logs, with `docker exec`,
inside the container.

## Setup, once per worker host (owner)

1. On the `make check` host, take the two files from the commit the owner
   reviewed, and copy them over:

       git show <commit>:tools/selftest-worker > selftest-worker
       git show <commit>:docker/seccomp-userns.json > seccomp-userns.json

   Review `selftest-worker` in full, and
   `git diff v0.3.0 <commit> -- docker/seccomp-userns.json` (empty unless
   the profile changed). Install both where the session cannot write:

       sudo install -m 755 selftest-worker /usr/local/libexec/kozane-selftest-worker
       sudo install -m 644 seccomp-userns.json /usr/local/share/kozane/seccomp-userns.json

2. The work tree and the git directory, kept apart (the container must not
   write the git configuration host git reads). A non-bare repository with
   no `core.worktree`, so git inside the container finds its tree at /work:

       git init -q ~/kozane-selftest/clone
       mv ~/kozane-selftest/clone/.git ~/kozane-selftest/git

3. The image must be the `make check` host's: a pack refuses a host whose
   IMAGE or QEMU differs before any case runs. Copy it when the layers
   differ (`docker image inspect -f '{{.RootFS.Layers}}' kozane-dev:latest`
   on both):

       docker save kozane-dev:latest | ssh <worker> docker load

4. The container. `--memory` fits the host (40g, or 7g on a host whose
   Docker VM has 8 GB):

       docker volume create kozane-cargo-registry
       docker run -d --init --name kozane-st \
           --security-opt seccomp=/usr/local/share/kozane/seccomp-userns.json \
           --device /dev/net/tun --ulimit memlock=-1 \
           --memory 40g --memory-swap 40g \
           --mount type=bind,src=$HOME/kozane-selftest/clone,dst=/work \
           --mount type=bind,src=$HOME/kozane-selftest/git,dst=/work/.git,readonly \
           --mount type=volume,src=kozane-cargo-registry,dst=/home/dev/.cargo/registry \
           kozane-dev:latest sleep inf
       docker exec kozane-st git config --global --add safe.directory /work

   `start` checks this setup with `docker inspect`: not privileged, no
   `--cap-add` or `--group-add`, no `--pid`, `--network` or `--ipc` of
   `host` or of another container, no `--uts` or `--userns`, the cgroup
   namespace `private` (the default on cgroup v2), the image's user `dev`
   (no `--user`), `/dev/net/tun` as the only device and no
   `--device-cgroup-rule`, this one `--security-opt` and only these three
   mounts. docker inspect prints the seccomp option as the profile's
   compact JSON; the worker compares its sha256 with the digest it holds
   for `docker/seccomp-userns.json` of the same commit, so a profile other
   than the one step 1 installs refuses. Any other flag in that list
   refuses every start. Check the digest once the container runs; the
   two lines must show the same hex:

       docker inspect -f '{{index .HostConfig.SecurityOpt 0}}' kozane-st | shasum -a 256
       grep '^seccomp_sha256=' /usr/local/libexec/kozane-selftest-worker

   If they differ, remove the container and run step 4 again with the
   profile step 1 installed. If they still differ, do not edit the
   installed worker: tell the session the printed digest and
   `docker version --format '{{.Client.Version}}'` (the CLI may print the
   option differently); the session brings a reviewed worker for it.

5. The session's public key, in `~/.ssh/authorized_keys`, on one line:

       command="/usr/local/libexec/kozane-selftest-worker",restrict ssh-ed25519 AAAA... kozane-selftest

A changed `tools/selftest-worker` is installed again only after the same
review; until then the installed copy keeps running.

## A run (session)

On the `make check` host, after `make check` at commit C:

    git branch -f selftest C
    git bundle create build/st-C/bundle refs/heads/selftest
    docker exec -w /work kozane-dev python3 -B tools/selftest-split pack build/st-C/inputs.tar
    tar -cf build/st-C/payload.tar -C build/st-C bundle inputs.tar
    ssh -i ~/.ssh/id_kozane_selftest <worker> "start C rest 12 9,10,11,12" < build/st-C/payload.tar

The other instances run on the `make check` host itself
(`selftest-split run <partition> --instances 12 --instance 1,...,8`). On
one host, qemu refuses to start beside a running rest instance and rest
waits for qemu (their load lock): run qemu there first, or once rest has
ended. Then:

    ssh -i ~/.ssh/id_kozane_selftest <worker> "status C"
    ssh -i ~/.ssh/id_kozane_selftest <worker> "log C rest 9 12" > build/st-C/rest-9-of-12.log
    python3 -B tools/selftest-split merge build/st-C/*-of-*.log

`start` refuses while a run on that host has not ended; a run's own output
ends with `SELFTEST-WORKER-END <exit>`, or `SELFTEST-WORKER-END stopped`
after `ssh ... <worker> stop`, which restarts the container and so kills
the run. A launch that fails ends with `SELFTEST-WORKER-END exec-failed`.
`start` itself restarts the container (`docker restart`, which ends
anything an ended run left behind) before git in it checks the commit
out with the image's git (`/usr/bin`, not one a run left in the
container's `~/.cargo/bin`). The checkout keeps `build/` and the cargo
targets, whose contents the run replaces as it uses them, and removes
every other untracked or ignored file, whatever .gitignore a run left,
and any nested repository. What a run leaves outside `/work` (the
container's home and `/tmp`) outlives the restart: the check covers the
tree, not the container. To reset the container, recreate it (setup
step 4). Every request holds
`~/kozane-selftest/lock` while it runs, and refuses while another holds
it, so no `status`, `log` or `stop` lands in the middle of a start (poll
`status` only once `start` has returned). Only a request killed outright
(SIGKILL) leaves the lock, which the owner removes with `rmdir` (and
`docker start kozane-st` if docker reports it stopped). stdin is refused
over 256 MiB (the payload is about 16 MB at M11).
