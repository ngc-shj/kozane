"""tools/selftest-worker: the forced command of a self-test worker host
takes only well-formed requests, runs repo code only inside a container
that sees nothing of the host but the clone, and only one run at a time.

Each case runs the real script with real git and tar; docker is a stub on
PATH that answers `inspect` from the case's container, records `restart`
and a detached `exec`, and fails an exec once the container is gone. Any
other `exec` runs its script in the clone, as the container would at
/work (the git directory linked at .git, as mounted), with the case's
host directory moved away while it runs: a path there does not resolve
in the container. A link the container leaves under build/ points there.
git on PATH records each subcommand, whether the host or the container
ran it, and whether real git sees a work tree for it, then runs the real
git. Every refusal is paired with the allow side it differs from.

Usage: python3 -B tests/tools/test_selftest_worker.py
Prints "SELFTEST-WORKER-CASES <n>" and exits non-zero on any mismatch.
"""

import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKER = ROOT / "tools/selftest-worker"
# What docker inspect prints for --security-opt seccomp=<file>: the file as
# compact JSON.
SECCOMP = "seccomp=" + json.dumps(json.loads((ROOT / "docker/seccomp-userns.json").read_text()),
                                  separators=(",", ":")) + "\n"
# The suite's stdin bound: the shipped 256 MiB would cost every pins run as
# much disk and memory.
SMALL_CAP = 65536

# The worker's two inspect formats, written here apart from the script's:
# the stub answers only these, so a field the worker stops asking for
# cannot pass on a canned answer.
SHAPE_FORMAT = ("{{.HostConfig.Privileged}} caps:{{len .HostConfig.CapAdd}} pid:{{.HostConfig.PidMode}} "
                "net:{{.HostConfig.NetworkMode}} ipc:{{.HostConfig.IpcMode}} user:{{.Config.User}} "
                "devices:{{range .HostConfig.Devices}}{{.PathOnHost}}:{{.PathInContainer}}:{{.CgroupPermissions}},{{end}} "
                "uts:{{.HostConfig.UTSMode}} userns:{{.HostConfig.UsernsMode}} cgroupns:{{.HostConfig.CgroupnsMode}} "
                "rules:{{len .HostConfig.DeviceCgroupRules}} groups:{{len .HostConfig.GroupAdd}} "
                "opts:{{len .HostConfig.SecurityOpt}}{{range .Mounts}} {{.Type}}:{{.Destination}}:{{.RW}}:{{.Source}}{{end}}")
SECCOMP_FORMAT = "{{index .HostConfig.SecurityOpt 0}}"

STUB = """#!/bin/sh
case "$1" in
inspect)
	[ "$2" = -f ] && [ "$4" = kozane-st ] && [ $# -eq 4 ] || { echo "stub: inspect $*" >&2; exit 125; }
	case "$3" in
	'@SECCOMP_FORMAT@') cat "$STUB_DIR/seccomp" ;;
	'@SHAPE_FORMAT@') cat "$STUB_DIR/seen" ;;
	*) echo "stub: inspect format" >&2; exit 125 ;;
	esac ;;
exec)
	shift
	[ -f "$STUB_DIR/running" ] || { echo "stub: container is not running" >&2; exit 1; }
	if [ "$1" = -d ]; then
		printf '%s\\n' "$@" > "$STUB_DIR/exec"
		if [ -f "$STUB_DIR/exec-gone" ]; then rm "$STUB_DIR/running"; fi
		[ ! -f "$STUB_DIR/exec-fails" ]
		exit
	fi
	[ "$1 $2 $3 $4" = "-i -w /work kozane-st" ] || { echo "stub: exec $*" >&2; exit 125; }
	shift 4
	# The container's /usr/bin holds the image's git: here the recording
	# one in $STUB_DIR. Its PATH starts with dev's ~/.cargo/bin, where a
	# run can leave a git of its own: $STUB_DIR/planted.
	for a; do
		shift
		[ "$a" != /usr/bin:/bin ] || a="$STUB_DIR:/usr/bin:/bin"
		set -- "$@" "$a"
	done
	mv "$STUB_HOST" "$STUB_HOST.away"
	(cd "$STUB_WORK" && PATH="$STUB_DIR/planted:$PATH" STUB_IN_CONTAINER=1 "$@")
	rc=$?
	mv "$STUB_HOST.away" "$STUB_HOST"
	exit $rc ;;
restart)
	shift
	[ ! -f "$STUB_DIR/restart-fails" ] || exit 1
	printf '%s\\n' "$@" > "$STUB_DIR/restart"
	echo "docker restart" >> "$STUB_DIR/calls" ;;
esac
""".replace("@SECCOMP_FORMAT@", SECCOMP_FORMAT).replace("@SHAPE_FORMAT@", SHAPE_FORMAT)

PLANTED = """#!/bin/sh
echo "planted $*" >> "$STUB_DIR/calls"
"""

# Real git judges the work tree: rev-parse --show-toplevel with the call's
# own options fails when there is none. read-tree-index-only makes the
# container's read-tree set the index alone, a checkout that left the work
# tree's files as they were.
GIT = """#!/usr/bin/env python3
import os, subprocess, sys
args = sys.argv[1:]
i = 0
while i < len(args) and args[i].startswith("-"):
    i += 2 if args[i] == "-c" else 1
sub = args[i] if i < len(args) else ""
real = os.environ["STUB_GIT"]
where = "container" if os.environ.get("STUB_IN_CONTAINER") else "host"
tree = subprocess.run([real, *args[:i], "rev-parse", "--show-toplevel"], capture_output=True).returncode == 0
stub = os.environ["STUB_DIR"]
with open(os.path.join(stub, "calls"), "a") as f:
    f.write(f"{where} {sub} {'worktree' if tree else 'none'}\\n")
if where == "container" and sub == "read-tree" and os.path.exists(os.path.join(stub, "read-tree-index-only")):
    args = [a for a in args if a != "-u"]
os.execv(real, [real, *args])
"""


def git(cwd, *args):
    # check-selftest's make sets GIT_DIR to the repository under test.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, check=True,
                          env=env).stdout.strip()


class Host:
    def __init__(self, base: pathlib.Path):
        self.base = base
        self.dir = base / "selftest"
        self.clone = self.dir / "clone"
        self.clone.mkdir(parents=True)
        self.gitdir = self.dir / "git"
        git(self.clone, "init", "-q")
        (self.clone / ".git").rename(self.gitdir)
        (self.clone / ".git").symlink_to(self.gitdir)
        src = base / "src"
        src.mkdir()
        git(src, "init", "-q")
        (src / "README").write_text("x\n")
        (src / ".gitignore").write_text("build/\n")
        git(src, "add", "README", ".gitignore")
        git(src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x")
        git(src, "branch", "selftest")
        self.commit = git(src, "rev-parse", "HEAD")
        git(src, "bundle", "create", "-q", str(base / "bundle"), "selftest")
        self.src = src
        self.stub = base / "stub"
        self.stub.mkdir()
        # Outside the container: what a link under build/ must not reach.
        self.host = base / "host"
        self.host.mkdir()
        # One entry named like a commit: a request word globbed against
        # the worker's cwd becomes a valid commit.
        self.cwd = base / "globdir"
        self.cwd.mkdir()
        (self.cwd / self.commit).write_text("")
        (self.stub / "planted").mkdir()
        for name, text in (("docker", STUB), ("git", GIT), ("planted/git", PLANTED)):
            (self.stub / name).write_text(text)
            (self.stub / name).chmod(0o755)
        (self.stub / "running").write_text("")
        self.container(self.good())
        self.seccomp(SECCOMP)

    def good(self):
        return ("false caps:0 pid: net:bridge ipc:private user:dev devices:/dev/net/tun:/dev/net/tun:rwm,"
                " uts: userns: cgroupns:private rules:0 groups:0 opts:1"
                f" bind:/work:true:{self.clone.resolve()} bind:/work/.git:false:{self.gitdir.resolve()}"
                " volume:/home/dev/.cargo/registry:true:/var/lib/docker/volumes/kozane-cargo-registry/_data")

    def bundle_with(self, path, gitlink=False):
        """A commit on selftest with one more entry at path (a gitlink, or
        a file), bundled in place of the first; returns the commit."""
        if gitlink:
            git(self.src, "update-index", "--add", "--cacheinfo", f"160000,{self.commit},{path}")
        else:
            (self.src / path).parent.mkdir(parents=True, exist_ok=True)
            (self.src / path).write_text("[submodule]\n")
            git(self.src, "add", path)
        git(self.src, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", path)
        git(self.src, "branch", "-f", "selftest")
        (self.base / "bundle").unlink()
        git(self.src, "bundle", "create", "-q", str(self.base / "bundle"), "selftest")
        return git(self.src, "rev-parse", "HEAD")

    def container(self, seen):
        (self.stub / "seen").write_text(f"{seen}\n")

    def seccomp(self, opt):
        (self.stub / "seccomp").write_text(opt)

    def payload(self, link=False, bundle_dir=False):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            if bundle_dir:
                info = tarfile.TarInfo("bundle")
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                tar.add(self.base / "bundle", arcname="bundle")
            if link:
                info = tarfile.TarInfo("inputs.tar")
                info.type = tarfile.SYMTYPE
                info.linkname = str(self.base / "secret")
                tar.addfile(info)
            else:
                data = b"pack\n"
                info = tarfile.TarInfo("inputs.tar")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def run(self, request, stdin=b"", worker=WORKER):
        env = {"PATH": f"{self.stub}:{os.environ['PATH']}", "HOME": str(self.base), "STUB_DIR": str(self.stub),
               "STUB_WORK": str(self.clone), "STUB_HOST": str(self.host), "STUB_GIT": shutil.which("git"),
               "KOZANE_SELFTEST_DIR": str(self.dir), "SSH_ORIGINAL_COMMAND": request}
        r = subprocess.run(["sh", str(worker)], input=stdin, capture_output=True, env=env, cwd=self.cwd)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")

    def executed(self):
        f = self.stub / "exec"
        return f.read_text().splitlines() if f.exists() else None

    def gits(self):
        f = self.stub / "calls"
        return f.read_text().splitlines() if f.exists() else []


def main() -> int:
    failures = 0
    ran = 0

    def check(name, ok, detail):
        nonlocal failures, ran
        ran += 1
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")

    def fresh(d):
        return Host(pathlib.Path(d))

    # The shipped values the cases below do not run as shipped: first, so a
    # changed one is named even when every start then fails.
    shipped = WORKER.read_text()
    check("pin: the shipped worker bounds stdin at 256 MiB", shipped.count("\tcap=268435456\n") == 1,
          "no line cap=268435456")
    digest = re.findall(r"^seccomp_sha256=([0-9a-f]{64})$", shipped, re.M)
    check("pin: the worker's seccomp digest is docker/seccomp-userns.json's as docker inspect prints it",
          digest == [hashlib.sha256(SECCOMP.encode()).hexdigest()], str(digest))

    # The allow side every refusal below differs from by one thing.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        rc, text = h.run(f"start {h.commit} rest 12 9,10,11,12", h.payload())
        ex = h.executed()
        ok = rc == 0 and ex is not None and ex[:4] == ["-d", "-w", "/work", "kozane-st"] \
            and ex[-5:-1] == ["rest", "12", "9,10,11,12", f"build/st-{h.commit}"] \
            and git(h.dir, "--git-dir", str(h.gitdir), "rev-parse", "HEAD") == h.commit \
            and (h.clone / "README").is_file() and (h.clone / "README").read_text() == "x\n" \
            and (h.clone / "build/selftest-inputs.tar").read_bytes() == b"pack\n"
        check("allow: a well-formed start checks the commit out and runs its instances in the container", ok, text)
        calls = h.gits()
        host = [g for g in calls if g.startswith("host ")]
        check("allow: host git names no work tree, only the git directory",
              len(host) >= 5 and all(g.endswith(" none") for g in host), "\n".join(calls))
        inside = [g for g in calls if g.startswith("container ")]
        check("allow: the checkout, clean and tree check run in the container",
              inside == ["container read-tree worktree", "container clean worktree", "container status worktree"],
              "\n".join(calls))
        check("deny: the tree check runs the image's git, not one a run left first on the container's PATH",
              not [g for g in calls if g.startswith("planted ")], "\n".join(calls))
        check("allow: the container restarts before the checkout in it",
              "docker restart" in calls and inside and calls.index("docker restart") < calls.index(inside[0]),
              "\n".join(calls))
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: a start while a run has not ended", rc == 1 and "a run has not ended" in text, text)
        out = h.clone / f"build/st-{h.commit}/rest-run.out"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("selftest-split: done\nSELFTEST-WORKER-END 0\n")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("allow: a start once the run before has ended", rc == 0 and "started rest 9 of 12" in text, text)
        out.write_text("SELFTEST-WORKER-END 0\n")
        log = h.clone / f"build/st-{h.commit}/rest-9-of-12.log"
        log.write_text("SELFTEST-CASE a ok\n")
        rc, text = h.run(f"log {h.commit} rest 9 12")
        check("allow: log prints one instance's log", rc == 0 and text == "SELFTEST-CASE a ok\n", text)
        rc, text = h.run(f"log {h.commit} rest 10 12")
        check("deny: log of an instance with no log", rc == 1 and "no log rest-10-of-12" in text, text)
        rc, text = h.run(f"status {h.commit}")
        check("allow: status prints each run's output", rc == 0 and "== rest-run.out\nSELFTEST-WORKER-END 0" in text, text)
        (h.stub / "restart").unlink(missing_ok=True)
        rc, text = h.run("stop")
        check("deny: stop with no run", rc == 1 and "no run to stop" in text and not (h.stub / "restart").exists(), text)
        out.write_text("selftest-split: running\n")
        rc, text = h.run("stop")
        check("allow: stop restarts the container and ends the run",
              rc == 0 and (h.stub / "restart").exists() and (h.stub / "restart").read_text() == "-t\n5\nkozane-st\n"
              and out.read_text().endswith("SELFTEST-WORKER-END stopped\n"), text)

    # Every request takes the lock: none may exec into or restart the
    # container while a start checks the tree out in it.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        out = h.clone / f"build/st-{h.commit}/rest-run.out"
        out.parent.mkdir(parents=True)
        out.write_text("selftest-split: running\n")
        (out.parent / "rest-9-of-12.log").write_text("SELFTEST-CASE a ok\n")
        (h.dir / "lock").mkdir()
        for name, request in (("deny: status while another request holds the lock", f"status {h.commit}"),
                              ("deny: log while another request holds the lock", f"log {h.commit} rest 9 12"),
                              ("deny: stop while another request holds the lock", "stop")):
            rc, text = h.run(request)
            ok = rc == 1 and "another request is under way" in text and "SELFTEST-" not in text \
                and (h.dir / "lock").is_dir() and not (h.stub / "restart").exists() \
                and out.read_text() == "selftest-split: running\n"
            check(name, ok, text)

    # What a run hides behind a .gitignore of its own is removed; build/
    # stays (S8-1).
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.clone / "tools").mkdir()
        (h.clone / "tools/.gitignore").write_text("*\n")
        (h.clone / "tools/json.py").write_text("planted\n")
        (h.clone / "build").mkdir()
        (h.clone / "build/keep").write_text("kept\n")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        ok = rc == 0 and not (h.clone / "tools/json.py").exists() and not (h.clone / "tools/.gitignore").exists() \
            and (h.clone / "build/keep").is_file() and (h.clone / "build/keep").read_text() == "kept\n"
        check("deny: a file a run hid behind its own .gitignore is removed by the checkout, build/ kept", ok, text)

    # A restart that fails: nothing checked out under what the last run left.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.stub / "restart-fails").write_text("")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        ok = rc == 1 and "cannot restart kozane-st" in text and h.executed() is None \
            and not (h.clone / "README").exists() and not [g for g in h.gits() if g.startswith("container ")]
        check("deny: a restart that fails, nothing checked out", ok, text)

    # Review 7 (N4): a submodule's git would run in a repository the
    # container wrote, so a commit with one is refused before anything
    # touches HEAD, the index or the container.
    for name, path, gitlink, needle in (
            ("deny: a commit with a gitlink", "sub", True, "holds a gitlink"),
            ("deny: a commit with a .gitmodules", ".gitmodules", False, "holds a .gitmodules"),
            ("deny: a commit with a .GITMODULES (a case-insensitive tree reads it as .gitmodules)", "sub/.GITMODULES",
             False, "holds a .gitmodules")):
        with tempfile.TemporaryDirectory() as d:
            h = fresh(d)
            commit = h.bundle_with(path, gitlink)
            rc, text = h.run(f"start {commit} rest 12 9", h.payload())
            calls = h.gits()
            ok = rc == 1 and needle in text and h.executed() is None and "docker restart" not in calls \
                and not [g for g in calls if g.startswith("container ") or g.split()[1] in ("update-ref", "read-tree")]
            check(name, ok, text + "\n".join(calls))

    # The container's check: a checkout that left the tree as the last run
    # did is refused, and no run starts on it.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.clone / "README").write_text("changed by the container\n")
        (h.stub / "read-tree-index-only").write_text("")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        ok = rc == 1 and f"is not {h.commit} after the checkout in kozane-st" in text and " M README" in text \
            and h.executed() is None
        check("deny: a tree that is not the commit's after the checkout, no run", ok, text)

    malformed = (
        ("a commit of 39 hex", "start {c39} rest 12 9", "commit must be 40 hex"),
        ("an upper-case commit", "start {C} rest 12 9", "commit must be 40 hex"),
        ("an unknown partition", "start {c} rest;id 12 9", "unknown partition"),
        ("a count with a leading zero", "start {c} rest 012 9", "count must be 1-999"),
        ("an instance above the count", "start {c} rest 12 13", "instances must be numbers"),
        ("an empty instance in the list", "start {c} rest 12 9,,10", "instances must be numbers"),
        ("instance zero", "start {c} rest 12 0", "instances must be numbers"),
        ("one word too many", "start {c} rest 12 9 x", "usage: start"),
        ("an unknown request", "sh -c id", "unknown request"),
        ("no request", "", "unknown request"),
        ("a glob as the commit", "start * rest 12 9", "commit must be 40 hex"),
        ("a log path outside the run", "log {c} ../rest 9 12", "unknown partition"),
    )
    for name, request, needle in malformed:
        with tempfile.TemporaryDirectory() as d:
            h = fresh(d)
            c = h.commit
            rc, text = h.run(request.format(c=c, c39=c[:39], C=c.upper()), h.payload())
            check(f"deny: {name}", rc == 1 and needle in text and h.executed() is None, text)

    config = "must be unprivileged, add no capability"
    mounts = "must mount only"
    containers = (
        ("a privileged container", lambda g, h: "true" + g[len("false"):], config),
        ("a container with an added capability", lambda g, h: g.replace(" caps:0 ", " caps:1 "), config),
        ("a container in the host's pid namespace", lambda g, h: g.replace(" pid: ", " pid:host "), config),
        ("a container on the host's network", lambda g, h: g.replace(" net:bridge ", " net:host "), "must share no host namespace"),
        ("a container on another container's network", lambda g, h: g.replace(" net:bridge ", " net:container:x "),
         "must share no host namespace"),
        ("a container in the host's ipc namespace", lambda g, h: g.replace(" ipc:private ", " ipc:host "), "must share no host namespace"),
        ("a container running as root", lambda g, h: g.replace(" user:dev ", " user:0 "), config),
        ("a container with the image's user replaced by none", lambda g, h: g.replace(" user:dev ", " user: "), config),
        ("a container with another device", lambda g, h: g.replace(",", ",/dev/kvm:/dev/kvm:rwm,", 1), config),
        ("a container with the docker socket mounted", lambda g, h: g + " bind:/var/run/docker.sock:true:/var/run/docker.sock", mounts),
        ("a container with the home directory mounted", lambda g, h: g + f" bind:/home/dev:true:{h.base}", mounts),
        ("a container whose /work is another directory", lambda g, h: g.replace(f"{h.clone.resolve()} ", "/elsewhere "), mounts),
        ("a container that can write the git directory", lambda g, h: g.replace("/work/.git:false", "/work/.git:true"), mounts),
        ("a container with no git directory mounted", lambda g, h: g.replace(f" bind:/work/.git:false:{h.gitdir.resolve()}", ""), mounts),
    )
    for name, change, needle in containers:
        with tempfile.TemporaryDirectory() as d:
            h = fresh(d)
            h.container(change(h.good(), h))
            rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
            ok = rc == 1 and needle in text \
                and h.executed() is None and not (h.gitdir / "refs/selftest").exists()
            check(f"deny: {name}, before anything is fetched", ok, text)
    # Review 6: the rest of the setup, and the one security option is the
    # setup's profile as docker inspect prints it.
    for name, change, opt in (
            ("deny: a container in the host's uts namespace", (" uts: ", " uts:host "), SECCOMP),
            ("deny: a container in the host's user namespace", (" userns: ", " userns:host "), SECCOMP),
            ("deny: a container in the host's cgroup namespace", (" cgroupns:private ", " cgroupns:host "), SECCOMP),
            ("deny: a container with a device cgroup rule", (" rules:0 ", " rules:1 "), SECCOMP),
            ("deny: a container with an added group", (" groups:0 ", " groups:1 "), SECCOMP),
            ("deny: a container with another security option", (" opts:1 ", " opts:2 "), SECCOMP),
            ("deny: a container with seccomp unconfined", None, "seccomp=unconfined\n"),
            ("deny: a container with a permissive seccomp profile", None, 'seccomp={"defaultAction":"SCMP_ACT_ALLOW"}\n'),
            ("deny: a container with apparmor unconfined in place of the profile", None, "apparmor=unconfined\n")):
        with tempfile.TemporaryDirectory() as d:
            h = fresh(d)
            h.container(h.good().replace(*change) if change else h.good())
            h.seccomp(opt)
            rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
            needle = config if change else "must have the seccomp profile docker/seccomp-userns.json: its option's sha256 is " \
                + hashlib.sha256(opt.encode()).hexdigest()
            ok = rc == 1 and needle in text \
                and h.executed() is None and not (h.gitdir / "refs/selftest").exists()
            check(name, ok, text)

    # Whatever the last run left in the tree is put back to the commit.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        rc, _ = h.run(f"start {h.commit} rest 12 9", h.payload())
        (h.clone / f"build/st-{h.commit}/rest-run.out").write_text("SELFTEST-WORKER-END 0\n")
        (h.clone / "README").write_text("changed by the container\n")
        (h.clone / "planted").write_text("x\n")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        ok = rc == 0 and (h.clone / "README").read_text() == "x\n" and not (h.clone / "planted").exists() \
            and (h.clone / f"build/st-{h.commit}").is_dir()
        check("allow: a tree the last run changed is put back to the commit, build kept", ok, text)
        (h.clone / f"build/st-{h.commit}/rest-run.out").write_text("SELFTEST-WORKER-END 0\n")
        (h.clone / "nested").mkdir()
        git(h.clone / "nested", "init", "-q")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("allow: a nested repository the last run left is removed",
              rc == 0 and not (h.clone / "nested").exists(), text)

    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.base / "secret").write_text("host secret\n")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload(link=True))
        ok = rc == 1 and "inputs.tar in stdin is no plain file" in text and h.executed() is None \
            and not (h.clone / "build/selftest-inputs.tar").exists()
        check("deny: a link member in stdin, nothing copied into the clone", ok, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        other = "0" * 40
        rc, text = h.run(f"start {other} rest 12 9", h.payload())
        check("deny: a commit the bundle does not hold", rc == 1 and "is not in the bundle" in text
              and h.executed() is None, text)
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("allow: a start after one that died, its lock gone", rc == 0 and not (h.dir / "lock").exists(), text)

    # One start at a time: a second start meets the first one's lock.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.dir / "lock").mkdir()
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: a start while another holds the lock", rc == 1 and "another request is under way" in text
              and h.executed() is None and not (h.gitdir / "refs/selftest").exists(), text)

    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.stub / "exec-fails").write_text("")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        failed = rc == 1 and "cannot start the run" in text
        (h.stub / "exec-fails").unlink()
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("allow: a start after one whose launch failed", failed and rc == 0, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.stub / "exec-fails").write_text("")
        (h.stub / "exec-gone").write_text("")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: a launch that fails with the container gone still says why",
              rc == 1 and "cannot start the run in kozane-st" in text, text)

    # stdin: bounded, and a directory it left does not stop the next start.
    # The bound is tested on a copy of the worker with a small cap.
    with tempfile.TemporaryDirectory() as d:
        small, n = re.subn(r"^\tcap=[0-9]+\n", f"\tcap={SMALL_CAP}\n", shipped, flags=re.M)
        if n != 1:
            raise SystemExit(f"FAIL the worker has {n} cap= lines, not one")
        worker = pathlib.Path(d) / "selftest-worker"
        worker.write_text(small)
        for name, size, want in (("deny: stdin one byte over the cap", SMALL_CAP + 1, 1),
                                 ("allow: stdin of exactly the cap", SMALL_CAP, 0)):
            h = fresh(pathlib.Path(d) / name.split(":")[0])
            payload = h.payload()
            rc, text = h.run(f"start {h.commit} rest 12 9", payload + bytes(size - len(payload)), worker=worker)
            if want:
                ok = rc == 1 and f"stdin is over {SMALL_CAP} bytes" in text and h.executed() is None
            else:
                ok = rc == 0 and h.executed() is not None
            check(name, ok, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload(bundle_dir=True))
        refused = rc == 1 and "bundle in stdin is no plain file" in text
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("allow: a start after a stdin whose bundle was a directory", refused and rc == 0, text)

    # The container can leave links under build/, which clean keeps. Each
    # points at a host file: the host side must neither write nor read it.
    def planted(h, name, target):
        link = h.clone / "build" / name.format(c=h.commit)
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(target)

    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        victim = h.host / "victim"
        victim.write_text("host file\n")
        planted(h, "selftest-inputs.tar", victim)
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        inputs = h.clone / "build/selftest-inputs.tar"
        ok = rc == 0 and victim.read_text() == "host file\n" and not inputs.is_symlink() \
            and inputs.read_bytes() == b"pack\n"
        check("deny: start writes no host file through a link at build/selftest-inputs.tar", ok, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.host / "dir").mkdir()
        planted(h, "st-{c}", h.host / "dir")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: start creates nothing through a link at build/st-<commit>",
              rc == 1 and "cannot copy inputs.tar into kozane-st" in text
              and not list((h.host / "dir").iterdir()) and h.executed() is None, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.host / "secret").write_text("PRIVATE-KEY-MATERIAL\n")
        planted(h, "st-{c}/rest-1-of-12.log", h.host / "secret")
        rc, text = h.run(f"log {h.commit} rest 1 12")
        check("deny: log reads no host file through a link at an instance's log",
              rc == 1 and "no log rest-1-of-12" in text and "PRIVATE" not in text, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.host / "secret").write_text("PRIVATE-KEY-MATERIAL\n")
        planted(h, "st-{c}/rest-run.out", h.host / "secret")
        rc, text = h.run(f"status {h.commit}")
        check("deny: status reads no host file through a link at a run output",
              rc == 1 and "no run at" in text and "PRIVATE" not in text, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        victim = h.host / "victim"
        victim.write_text("host file\n")
        planted(h, "st-{c}/kvm-run.out", victim)
        out = h.clone / f"build/st-{h.commit}/rest-run.out"
        out.write_text("selftest-split: running\n")
        rc, text = h.run("stop")
        ok = rc == 0 and victim.read_text() == "host file\n" and out.read_text().endswith("SELFTEST-WORKER-END stopped\n")
        check("deny: stop appends to no host file through a link at a run output", ok, text)
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        (h.host / "victim").write_text("host file, no marker\n")
        planted(h, "st-{c}/kvm-run.out", h.host / "victim")
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: a link at a run output is no run; start reads no host file", rc == 0 and h.executed() is not None, text)

    print(f"SELFTEST-WORKER-CASES {ran}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
