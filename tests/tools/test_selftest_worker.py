"""tools/selftest-worker: the forced command of a self-test worker host
takes only well-formed requests, runs repo code only inside a container
that sees nothing of the host but the clone, and only one run at a time.

Each case runs the real script with real git and tar; docker is a stub on
PATH that answers `inspect` from the case's container and records `exec`.
Every refusal is paired with the allow side it differs from.

Usage: python3 -B tests/tools/test_selftest_worker.py
Prints "SELFTEST-WORKER-CASES <n>" and exits non-zero on any mismatch.
"""

import io
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKER = ROOT / "tools/selftest-worker"

STUB = """#!/bin/sh
case "$1" in
inspect)
	cat "$STUB_DIR/seen" ;;
exec) shift; printf '%s\\n' "$@" > "$STUB_DIR/exec" ;;
restart) shift; printf '%s\\n' "$@" > "$STUB_DIR/restart" ;;
esac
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
        self.stub = base / "stub"
        self.stub.mkdir()
        (self.stub / "docker").write_text(STUB)
        (self.stub / "docker").chmod(0o755)
        self.container(self.good())

    def good(self):
        return (f"false bind:/work:true:{self.clone.resolve()} bind:/work/.git:false:{self.gitdir.resolve()}"
                " volume:/home/dev/.cargo/registry:true:/var/lib/docker/volumes/kozane-cargo-registry/_data")

    def container(self, seen):
        (self.stub / "seen").write_text(f"{seen}\n")

    def payload(self, link=False):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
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

    def run(self, request, stdin=b""):
        env = {"PATH": f"{self.stub}:{os.environ['PATH']}", "HOME": str(self.base), "STUB_DIR": str(self.stub),
               "KOZANE_SELFTEST_DIR": str(self.dir), "SSH_ORIGINAL_COMMAND": request}
        r = subprocess.run(["sh", str(WORKER)], input=stdin, capture_output=True, env=env)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")

    def executed(self):
        f = self.stub / "exec"
        return f.read_text().splitlines() if f.exists() else None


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

    # The allow side every refusal below differs from by one thing.
    with tempfile.TemporaryDirectory() as d:
        h = fresh(d)
        rc, text = h.run(f"start {h.commit} rest 12 9,10,11,12", h.payload())
        ex = h.executed()
        ok = rc == 0 and ex is not None and ex[:4] == ["-d", "-w", "/work", "kozane-st"] \
            and ex[-5:-1] == ["rest", "12", "9,10,11,12", f"build/st-{h.commit}"] \
            and git(h.dir, "--git-dir", str(h.gitdir), "rev-parse", "HEAD") == h.commit \
            and (h.clone / "README").read_text() == "x\n" \
            and (h.clone / "build/selftest-inputs.tar").read_bytes() == b"pack\n"
        check("allow: a well-formed start checks the commit out and runs its instances in the container", ok, text)
        rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
        check("deny: a start while a run has not ended", rc == 1 and "a run has not ended" in text, text)
        out = h.clone / f"build/st-{h.commit}/rest-run.out"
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
        rc, text = h.run("stop")
        check("deny: stop with no run", rc == 1 and "no run to stop" in text and not (h.stub / "restart").exists(), text)
        out.write_text("selftest-split: running\n")
        rc, text = h.run("stop")
        check("allow: stop restarts the container and ends the run",
              rc == 0 and (h.stub / "restart").exists() and (h.stub / "restart").read_text() == "-t\n5\nkozane-st\n"
              and out.read_text().endswith("SELFTEST-WORKER-END stopped\n"), text)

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

    containers = (
        ("a privileged container", lambda g, h: "true" + g[len("false"):]),
        ("a container with the docker socket mounted", lambda g, h: g + " bind:/var/run/docker.sock:true:/var/run/docker.sock"),
        ("a container with the home directory mounted", lambda g, h: g + f" bind:/home/dev:true:{h.base}"),
        ("a container whose /work is another directory", lambda g, h: g.replace(f"{h.clone.resolve()} ", "/elsewhere ")),
        ("a container that can write the git directory", lambda g, h: g.replace("/work/.git:false", "/work/.git:true")),
        ("a container with no git directory mounted", lambda g, h: g.replace(f" bind:/work/.git:false:{h.gitdir.resolve()}", "")),
    )
    for name, change in containers:
        with tempfile.TemporaryDirectory() as d:
            h = fresh(d)
            h.container(change(h.good(), h))
            rc, text = h.run(f"start {h.commit} rest 12 9", h.payload())
            ok = rc == 1 and "must be unprivileged and mount only" in text \
                and h.executed() is None and not (h.gitdir / "refs/selftest").exists()
            check(f"deny: {name}, before anything is fetched", ok, text)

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

    print(f"SELFTEST-WORKER-CASES {ran}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
