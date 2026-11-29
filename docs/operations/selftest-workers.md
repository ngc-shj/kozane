# Self-test worker hosts

The full self-test (`tools/check-selftest`, about 1,400 mutant cases) takes
about two days on one host. `tools/selftest-split` splits it into instances;
a worker host runs some of them and the `make check` host merges every log.

A worker host gives the session one thing: an ssh key whose only command is
`tools/selftest-worker`, as installed by the owner. The self-test runs
unreviewed code of the commit under test, so M11 plan D18's rule (no owner
host runs repo code before a signed-tag check) has one exception here: that
code runs only inside the container `kozane-st`, which is unprivileged and
sees nothing of the host but the work tree, the git directory read-only and
the cargo registry volume. The worker refuses a container set up other
than step 4 makes it, and checks the commit out itself, with host git's
hooks, attributes and global configuration off. On the host it opens no
path under the work tree's `build/`, which the container writes and
`git clean` keeps: a link left there would point the host at a host file.
It copies the inputs in, and reads each run's output and logs, with
`docker exec`, inside the container.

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
       docker run -d --name kozane-st \
           --security-opt seccomp=/usr/local/share/kozane/seccomp-userns.json \
           --device /dev/net/tun --ulimit memlock=-1 \
           --memory 40g --memory-swap 40g \
           --mount type=bind,src=$HOME/kozane-selftest/clone,dst=/work \
           --mount type=bind,src=$HOME/kozane-selftest/git,dst=/work/.git,readonly \
           --mount type=volume,src=kozane-cargo-registry,dst=/home/dev/.cargo/registry \
           kozane-dev:latest sleep inf
       docker exec kozane-st git config --global --add safe.directory /work

   `start` checks this setup with `docker inspect`: not privileged, no
   `--cap-add`, no `--pid`, `--network` or `--ipc` of `host` or of another
   container, the image's user `dev` (no `--user`), `/dev/net/tun` as the
   only device, no `seccomp=unconfined`, `apparmor=unconfined`,
   `label=disable` or `systempaths=unconfined`, and only these three
   mounts. Any other flag in that list refuses every start.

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
`start` itself restarts the container before the checkout, ending
anything an ended run left behind, and holds `~/kozane-selftest/lock`
while it runs, so two starts cannot interleave; only a start killed
outright (SIGKILL) leaves the lock, which the owner removes with `rmdir`.
stdin is refused over 256 MiB (the payload is about 16 MB at M11).
