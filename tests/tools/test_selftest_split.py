"""tools/selftest-split: the partitions follow the Makefile, and the merge
accepts only logs that together are one full selftest run (post-M6 plan
P4(b)).

Each merge fixture is the valid split with one defect: the valid split
merges clean (the allow side), so each refusal is that defect's.

Usage: python3 tests/tools/test_selftest_split.py
Prints "SELFTEST-SPLIT-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import argparse
import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import os
import pathlib
import sys
import tarfile
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "tools/selftest-split"


def load(path: pathlib.Path, name: str):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


COMMIT = "c0ffee"
CASES = {"a", "b", "c"}


IMAGE = "ca72 934a"


def log(part, i, n, results, commit=COMMIT, exited=True, layers=True, image=IMAGE):
    text = f"SELFTEST-SPLIT-INSTANCE {part} {i}/{n} commit={commit}\n"
    if image:
        text += f"SELFTEST-SPLIT-IMAGE {image}\n"
    text += f"SELFTEST-SPLIT-ASSIGNED {' '.join(results)}\n"
    for case, ok in results.items():
        text += f"{'ok  ' if ok else 'FAIL'} {case}: exit=2\nSELFTEST-CASE {case} {'ok' if ok else 'FAIL'}\n"
    if layers:
        text += f"SELFTEST-LAYERS {sum(results.values())}\n"
    if exited:
        text += f"SELFTEST-SPLIT-EXIT {0 if all(results.values()) else 1}\n"
    return text


def valid():
    return {"qemu.log": log("qemu", 1, 1, {"a": True}), "rest-1.log": log("rest", 1, 2, {"b": True}),
            "rest-2.log": log("rest", 2, 2, {"c": True})}


def main() -> int:
    split = load(SRC, "selftest_split")
    st = split.load_selftest()
    failures = 0
    ran = 0

    def merged(name, logs, needle):
        nonlocal failures, ran
        ran += 1
        problems, failed, passed = split.merge(logs, CASES, COMMIT)
        ok = any(needle in p for p in problems) if needle else (not problems and not failed and passed == 3)
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} merge: {name}: {problems or 'clean'}")

    merged("the valid split merges clean", valid(), None)
    crashed = valid()
    crashed["rest-2.log"] = log("rest", 2, 2, {"c": True}, exited=False, layers=False)
    merged("a crashed instance", crashed, "rest-2.log: instance did not exit")
    refused = valid()
    refused["rest-2.log"] = log("rest", 2, 2, {"c": True}, layers=False)
    merged("an instance that printed no SELFTEST-LAYERS", refused, "rest-2.log: instance printed no SELFTEST-LAYERS")
    dup = valid()
    dup["rest-2.log"] = log("rest", 2, 2, {"c": True, "a": True})
    merged("a duplicate case", dup, "a: ran 2 times")
    missing = valid()
    del missing["rest-2.log"]
    merged("a missing case", missing, "c: never ran")
    other = valid()
    other["rest-2.log"] = log("rest", 2, 2, {"c": True}, commit="deadbeef")
    merged("a commit mismatch", other, "instances ran different commits")
    # M9 plan C6 (image identity): one IMAGE and QEMU value across the logs.
    mixed = valid()
    mixed["rest-2.log"] = log("rest", 2, 2, {"c": True}, image="ffff 934a")
    merged("two images in one merge", mixed, "mixed images")
    unnamed = valid()
    unnamed["rest-2.log"] = log("rest", 2, 2, {"c": True}, image=None)
    merged("an instance with no image record", unnamed, "rest-2.log: no image record")

    # A failed case is no structural problem, but it fails the merge.
    ran += 1
    red = valid()
    red["rest-2.log"] = log("rest", 2, 2, {"c": False})
    problems, failed, passed = split.merge(red, CASES, COMMIT)
    ok = not problems and failed == ["c"] and passed == 2
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} merge: a failed case is reported: failed {failed}, problems {problems}")

    # Classification over a Makefile whose rule head and $(MAKE) call each
    # continue onto the next line.
    ran += 1
    makefile = ("gate: a \\\n\tpds\n"
                "gate2: | $(counts)\n\t$(MAKE) \\\n\t\timage MICROKIT_CONFIG=release\n"
                "image: kernel-config pds\n"
                "plain: a\n\techo $(MAKE) is not followed after a\n")
    cases = {"x": (["gate"], None, ""), "y": (["gate2"], None, ""), "z": (["plain"], None, "")}
    parts = split.classify(cases, split.makefile_deps(makefile, st.rule_prerequisites), st.closure)
    ok = parts["pds"] == ["x", "y"] and parts["rest"] == ["z"]
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} classify: multi-line rule head and $(MAKE) call: {parts}")

    # The real Makefile and cases: integration-count runs the full suite;
    # the KVM and kzc gates' cases get their own partitions (M9 plan C6).
    ran += 1
    _, real, _ = split.selftest_parts(4)
    ok = "integration-count" in real["qemu"]
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} classify: integration-count is a qemu case")
    ran += 1
    ok = "kvm-proof" in real["kvm"] and "kzc-cookie" in real["kzc"] \
        and not set(real["kvm"]) & set(real["qemu"]) and not set(real["kzc"]) & set(real["qemu"])
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} classify: test-kvm and test-kzc cases are kvm and kzc cases: "
          f"kvm {real['kvm']}, kzc {real['kzc']}")

    # The partition locks: kvm never beside solver (or a proof run), kzc
    # never beside qemu; each refusal names the holder. The allow side: with
    # nothing held, both take their locks.
    def locked(name, part, holder, held_lock, needle, shared=False):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            paths = {k: pathlib.Path(d) / f"{k}.lock" for k in ("host", "solver", "proof", "load")}
            other = None
            if holder:
                other = open(paths[held_lock], "w")
                fcntl.flock(other, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
                other.write(f"{holder}\n")
                other.flush()
            # In a thread, bounded: a lock that waits where it should not
            # is a failing line, not a hung suite (TQ6-11).
            got = {}
            t = threading.Thread(target=take, args=(part, paths, got), daemon=True)
            t.start()
            t.join(30)
            result = "still waiting after 30 s" if t.is_alive() else got["result"]
            if other:
                other.close()
            t.join(30)
            for f in got.get("held", ()):
                f.close()
        ok = (needle in result) if needle else result == "taken"
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} locks: {name}: {result}")

    def take(part, paths, got):
        try:
            got["held"] = split.take_locks(part, paths)
            got["result"] = "taken"
        except SystemExit as e:
            got["result"] = str(e)

    def waited(name, part, holder, held_lock):
        """`part` waits while `holder` holds `held_lock`, and takes its
        locks once it is released."""
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            paths = {k: pathlib.Path(d) / f"{k}.lock" for k in ("host", "solver", "proof", "load")}
            other = open(paths[held_lock], "w")
            fcntl.flock(other, fcntl.LOCK_EX)
            other.write(f"{holder}\n")
            other.flush()
            got, said = {}, io.StringIO()
            with contextlib.redirect_stdout(said):
                t = threading.Thread(target=take, args=(part, paths, got), daemon=True)
                t.start()
                for _ in range(3000):
                    if "waiting for" in said.getvalue() or not t.is_alive():
                        break
                    t.join(0.01)
                waiting = t.is_alive() and "result" not in got
                other.close()
                t.join(30)
            result = got.get("result", "still waiting after the release")
            for f in got.get("held", ()):
                f.close()
        ok = waiting and result == "taken"
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} locks: {name}: waiting={waiting} {result} {said.getvalue().strip()!r}")

    locked("kvm with nothing held", "kvm", None, None, None)
    locked("kzc with nothing held", "kzc", None, None, None)
    locked("kvm beside solver", "kvm", "solver", "solver", "selftest-split: kvm beside solver")
    locked("kvm beside a proof run", "kvm", "kani-gate", "proof", "selftest-split: kvm beside kani-gate")
    locked("kvm beside qemu", "kvm", "qemu", "host", "selftest-split: kvm beside qemu")
    locked("kzc beside qemu", "kzc", "qemu", "host", "selftest-split: kzc beside qemu")
    # qemu never beside rest on one host (T5-5: https-syn-flood and
    # policy-proof-skipped failed under rest's load); rest beside rest.
    locked("qemu with nothing held", "qemu", None, None, None)
    locked("qemu beside a running rest refuses, naming rest", "qemu", "rest", "load",
           "selftest-split: qemu beside rest", shared=True)
    locked("qemu beside another qemu's load lock", "qemu", "qemu", "load", "selftest-split: qemu beside qemu")
    locked("rest beside a running rest", "rest", "rest", "load", None, shared=True)
    waited("rest beside a running qemu waits, then takes the lock", "rest", "qemu", "load")

    # A run on a filesystem without room for its instances refuses before
    # any case runs (round 5 filled the disk); one with room passes.
    def disk(name, free, want):
        nonlocal failures, ran
        ran += 1
        saved = split.statvfs
        split.statvfs = lambda path: argparse.Namespace(f_bavail=free // 4096, f_frsize=4096)
        try:
            got = split.disk_problem(2)
        finally:
            split.statvfs = saved
        each = split.INSTANCE_BYTES >> 20
        ok = (want in got and f"below the {2 * each} MiB 2 instance(s) need beside 0 running on this host "
              f"({each} MiB each" in got) if want else got == ""
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} disk: {name}: {got!r}")

    disk("room for two instances", 2 * split.INSTANCE_BYTES, None)
    disk("one byte short of two instances", 2 * split.INSTANCE_BYTES - 4096,
         f"{(2 * split.INSTANCE_BYTES >> 20) - 1} MiB free under /")

    def disk_run(free: int, running: bool, pid1: str = "docker-init") -> tuple:
        """cmd_run for one rest instance with `free` bytes, beside an
        instance another run holds when `running`: (rc, what it printed,
        the launches with the instances running at each). Nothing past the
        disk check touches this host: its locks, commit, image and launch
        are the fixture's (TQ7-5)."""
        saved = (split.statvfs, split.launch, split.lock_paths, split.commit_id, split.image_record, split.WORK,
                 split.reaper_problem)
        said, started = io.StringIO(), []
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "comm").write_text(pid1 + "\n")
            real_reaper = split.reaper_problem
            split.reaper_problem = lambda: real_reaper(d / "comm")
            split.WORK = d / "work"
            split.WORK.mkdir()
            split.statvfs = lambda path: argparse.Namespace(f_bavail=free // 4096, f_frsize=4096)
            split.lock_paths = lambda: {k: d / f"{k}.lock" for k in ("host", "solver", "proof", "load")}
            split.commit_id = lambda root: "0" * 40
            split.image_record = lambda: "image qemu"
            split.launch = lambda *a: (started.append((a[:2], split.running_instances())),
                                       argparse.Namespace(wait=lambda: 0), io.StringIO(), "log")[1:]
            other = open(split.WORK / "rest-2-of-4.lock", "a+")
            if running:
                fcntl.flock(other, fcntl.LOCK_SH)
            try:
                with contextlib.redirect_stdout(said):
                    rc = split.cmd_run(argparse.Namespace(partition="rest", instances=4, instance={1}, inputs=None,
                                                          log_dir=d / "logs"))
            except (Exception, SystemExit) as e:  # noqa: BLE001  (past a dropped check: this line's FAIL, not a crash)
                rc = f"{type(e).__name__}: {e}"
            finally:
                other.close()
                (split.statvfs, split.launch, split.lock_paths, split.commit_id, split.image_record,
                 split.WORK, split.reaper_problem) = saved
        return rc, said.getvalue().strip(), started

    ran += 1
    rc, said, started = disk_run(0, False)
    ok = rc == 1 and "0 MiB free under" in said and started == []
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} disk: run refuses a full filesystem before any instance starts: {rc} {said!r}")
    # kvm, qemu and rest run as separate runs on one host: each counts the
    # others' running instances (F7-5).
    ran += 1
    rc, said, started = disk_run(split.INSTANCE_BYTES, True)
    ok = rc == 1 and "1 instance(s) need beside 1 running on this host" in said and started == []
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} disk: run refuses room for one instance beside one running on this host: "
          f"{rc} {said!r}")
    ran += 1
    rc, said, started = disk_run(split.INSTANCE_BYTES, False)
    ok = rc == 0 and started == [(("rest", 1), 1)]
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} disk: run holds its instance's lock while it runs, beside a finished one: "
          f"{rc} {said!r} {started}")

    # PID 1 must reap orphans, or a multi-day run fills the container's
    # pids limit with zombies (M11 final sweep: `sleep inf` as PID 1).
    def reaper(name, comm, want):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "comm"
            if comm is not None:
                path.write_text(comm)
            got = split.reaper_problem(path)
        ok = want in got if want else got == ""
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} reaper: {name}: {got!r}")

    reaper("docker --init's PID 1 reaps", "docker-init\n", None)
    reaper("sleep as PID 1 refuses, naming --init", "sleep\n", "PID 1 is 'sleep', which reaps no orphan")
    reaper("an unreadable PID 1 refuses", None, "cannot read")
    ran += 1
    rc, said, started = disk_run(split.INSTANCE_BYTES, False, pid1="sleep")
    ok = rc == 1 and "Recreate the container with --init" in said and started == []
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} reaper: run refuses under sleep as PID 1 before any instance starts: "
          f"{rc} {said!r}")

    # The bound the disk cases above derive from: its value is reviewed
    # (the measured 2-4 GB warm tree and a GiB), not only its use (TQ8-3).
    ran += 1
    ok = split.INSTANCE_BYTES == 5 << 30
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} pin: an instance's disk bound is 5 GiB: {split.INSTANCE_BYTES}")
    # A lock path a run left as a FIFO or a link is refused by name, not
    # opened: a FIFO's read-only open hung every later run (S8-2). In a
    # thread, bounded, so a regression is a failing line.
    def odd_lock(name, make, call):
        nonlocal failures, ran
        ran += 1
        saved = split.WORK
        with tempfile.TemporaryDirectory() as d:
            split.WORK = pathlib.Path(d) / "work"
            split.WORK.mkdir()
            (pathlib.Path(d) / "target").write_text("")
            make(split.WORK / "rest-2-of-4.lock", pathlib.Path(d) / "target")
            got = {}

            def attempt():
                try:
                    f = call()
                    got["result"] = f"accepted: {f}"
                except SystemExit as e:
                    got["result"] = str(e)
            t = threading.Thread(target=attempt, daemon=True)
            t.start()
            t.join(30)
            result = got.get("result", "still opening after 30 s")
            if t.is_alive():
                # Unblock the hung open so the directory can go.
                os.close(os.open(split.WORK / "rest-2-of-4.lock", os.O_WRONLY | os.O_NONBLOCK))
                t.join(30)
            unchanged = (pathlib.Path(d) / "target").read_text() == ""
            split.WORK = saved
        ok = "rest-2-of-4.lock" in result and "remove it" in result and unchanged
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} locks: {name}: {result}")

    odd_lock("deny: an instance lock left as a FIFO", lambda p, t: os.mkfifo(p), split.running_instances)
    odd_lock("deny: an instance lock that is a link", lambda p, t: p.symlink_to(t),
             lambda: split.instance_lock("rest", 2, 4))
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "load.lock").symlink_to(pathlib.Path(d) / "elsewhere")
        got = {}
        take("rest", {"load": pathlib.Path(d) / "load.lock"}, got)
        for f in got.get("held", ()):
            f.close()
        made = (pathlib.Path(d) / "elsewhere").exists()
    ok = "load.lock" in got["result"] and not made
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} locks: deny: a partition lock that is a link: {got['result']} made={made}")

    # ... and every case lands in exactly one instance at any N.
    ran += 1
    counts = {}
    for n in (1, 4, 500):
        for _, _, _, names in split.instances(real, n):
            for case in names:
                counts[(n, case)] = counts.get((n, case), 0) + 1
    ok = all(counts.get((n, c)) == 1 for n in (1, 4, 500) for c in st.CASES) and len(counts) == 3 * len(st.CASES)
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} instances: every case exactly once at N = 1, 4, 500")

    # A worker host runs a list of rest instances; a list naming one that
    # does not exist runs none of them (tools/selftest-worker).
    def chosen(name, wanted, want):
        nonlocal failures, ran
        ran += 1
        got = split.choose(real, 12, "rest", wanted)
        got = None if got is None else [x[1] for x in got]
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} choose: {name}: {got}")

    chosen("a list of four rest instances", {9, 10, 11, 12}, [9, 10, 11, 12])
    chosen("a list with one past the count", {12, 13}, None)

    # The pack names its host's image; another host's refuses it before
    # touching build/ (its logs would not merge). The allow side unpacks.
    def unpacked(name, packed_image, needle):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            build = pathlib.Path(d) / "build"
            (build / "counts").mkdir(parents=True)
            (build / "counts/old").write_text("kept\n")
            src = pathlib.Path(d) / "src/counts"
            src.mkdir(parents=True)
            (src / "pins").write_text("PINS 1\n")
            tar = pathlib.Path(d) / "inputs.tar"
            with tarfile.open(tar, "w") as tf:
                for member, value in (("commit", COMMIT), ("image", packed_image)):
                    if value is not None:
                        info = tarfile.TarInfo(member)
                        info.size = len(value) + 1
                        tf.addfile(info, io.BytesIO(value.encode() + b"\n"))
                tf.add(src, arcname="counts")
            try:
                split.unpack(tar, COMMIT, IMAGE, build)
                result = "unpacked"
            except SystemExit as e:
                result = str(e)
            untouched = (build / "counts/old").exists()
            fresh = (build / "counts/pins").exists() and not untouched
        ok = (needle in result and untouched) if needle else (result == "unpacked" and fresh)
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} unpack: {name}: {result}")

    unpacked("a pack with this host's image", IMAGE, None)
    unpacked("a pack with another image", "ffff 934a", "was packed with image ffff 934a, this host has ca72 934a")
    unpacked("a pack that names no image", None, "was packed with image None")
    print(f"SELFTEST-SPLIT-FIXTURES {ran}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
