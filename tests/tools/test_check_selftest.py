"""check-selftest must read the whole `check` rule the way make does.

Usage: python3 tests/tools/test_check_selftest.py
"""

import contextlib
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "tools/check-selftest"


def load():
    g = {"__file__": str(SRC), "__name__": "check_selftest"}
    exec(compile(SRC.read_text(), str(SRC), "exec"), g)
    return g


def main() -> int:
    g = load()
    gates, err = g["check_gates"], g["GateParseError"]
    failures = 0
    ran = 0

    def expect(name, text, want):
        nonlocal failures, ran
        ran += 1
        try:
            got = gates(text)
        except err:
            got = "error"
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: got {got} want {want}")

    expect("prerequisites and $(MAKE) lines", "check: a\n\t$(MAKE) b c\n\t$(MAKE) d\n", ["a", "b", "c", "d"])
    expect("blank line inside the recipe", "check:\n\t$(MAKE) a\n\n\t$(MAKE) b\n", ["a", "b"])
    expect("comment line inside the recipe", "check:\n\t$(MAKE) a\n# note\n\t$(MAKE) b\n", ["a", "b"])
    expect("raw command after a blank line", "check:\n\t$(MAKE) a\n\n\ttools/foo\n", "error")
    expect("raw command", "check:\n\ttools/foo\n", "error")
    expect("recipe ends at the next rule", "check:\n\t$(MAKE) a\nother:\n\ttools/foo\n", ["a"])
    expect("no check rule", "all:\n\t$(MAKE) a\n", "error")
    expect("error-ignore prefix on a gate line", "check:\n\t-$(MAKE) a\n", "error")
    expect("error-ignore after @", "check:\n\t@-$(MAKE) a\n", "error")
    expect("allowed @ prefix", "check:\n\t@$(MAKE) a\n", ["a"])
    # sync_tree (the warm selftest tree): every case must start from the
    # real tree's sources, and cargo must see what changed.
    sync = g["sync_tree"]

    def synced(name, setup, check):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            src, dst = pathlib.Path(d) / "src", pathlib.Path(d) / "dst"
            src.mkdir()
            (src / "a.rs").write_text("a\n")
            (src / "dir").mkdir()
            (src / "dir/b.rs").write_text("b\n")
            sync(src, dst)
            old = os.stat(dst / "a.rs").st_mtime_ns
            os.utime(dst / "a.rs", ns=(old - 10**9, old - 10**9))
            setup(src, dst)
            # The copy's last build ran after the mutation: a restored file
            # must be newer than that, not carry the source's older time.
            os.utime(src / "a.rs", ns=(old - 10**9, old - 10**9))
            before = time.time_ns()
            sync(src, dst)
            why = check(src, dst, old - 10**9, before)
        failures += bool(why)
        print(f"{'ok  ' if not why else 'FAIL'} sync_tree: {name}{': ' + why if why else ''}")

    def same(src, dst):
        names = lambda r: sorted(str(p.relative_to(r)) for p in r.rglob("*") if "target" not in p.parts)
        if names(src) != names(dst):
            return f"trees differ: {names(src)} vs {names(dst)}"
        for f in src.rglob("*"):
            if f.is_file() and (f.read_bytes() != (dst / f.relative_to(src)).read_bytes()):
                return f"{f.name} differs"
        return ""

    synced("a mutated file is restored with a fresh mtime",
           lambda s, d: (d / "a.rs").write_text("mutated\n"),
           lambda s, d, t, now: same(s, d) or ("" if os.stat(d / "a.rs").st_mtime_ns >= now - 10**7
                                               else "mtime not refreshed"))
    synced("an unchanged file keeps its mtime", lambda s, d: None,
           lambda s, d, t, now: same(s, d) or ("" if os.stat(d / "a.rs").st_mtime_ns == t else "mtime changed"))
    synced("a file a case added is deleted", lambda s, d: (d / "dir/new.rs").write_text("x\n"), lambda s, d, t, now: same(s, d))
    synced("a SKIP dir in the copy is kept",
           lambda s, d: ((d / "target").mkdir(), (d / "target/obj").write_text("o\n")),
           lambda s, d, t, now: "" if (d / "target/obj").exists() else "target removed")
    # An agent worktree under .claude is no part of the source: not copied,
    # and one left in a warm copy is removed.
    synced("a LOCAL dir is neither copied nor kept",
           lambda s, d: ((s / ".claude").mkdir(), (s / ".claude/w").write_text("s\n"),
                         (d / "dir/.claude").mkdir(), (d / "dir/.claude/w").write_text("d\n")),
           lambda s, d, t, now: "" if not (d / ".claude").exists() and not (d / "dir/.claude").exists()
           else ".claude in the copy")
    synced("a mode change is synced", lambda s, d: (s / "a.rs").chmod(0o755),
           lambda s, d, t, now: "" if os.stat(d / "a.rs").st_mode & 0o777 == 0o755 else "mode not synced")
    synced("a dir replaced by a file is replaced",
           lambda s, d: (shutil.rmtree(s / "dir"), (s / "dir").write_text("now a file\n")), lambda s, d, t, now: same(s, d))
    # A timed-out case fails even with its needle in the partial output; the
    # same output with an ordinary failure passes (the allow side).
    def timed(name, code, want):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            saved = (g["warm_tree"], g["run_make"])
            g["warm_tree"] = lambda: pathlib.Path(d)
            g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(["make"], code, "selftest-needle\n", "")
            g["CASES"]["selftest-fixture"] = (["unit"], lambda t: None, "selftest-needle")
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    got = g["run_case"]("selftest-fixture")
            finally:
                g["warm_tree"], g["run_make"] = saved
                del g["CASES"]["selftest-fixture"]
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} run_case: {name}: got {got} want {want}")

    timed("a timed-out case fails though its needle printed", g["TIMED_OUT"], False)
    timed("an ordinary failure with the needle passes", 2, True)

    # An earlier control that stops make first: a case PREEMPTIBLE lists with
    # that control's line reruns under make -i and passes only if a recipe
    # still failed and the named control printed.
    def preempted(name, rerun, want, listed=r"FAIL an earlier control"):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            saved = (g["warm_tree"], g["run_make"])
            g["warm_tree"] = lambda: pathlib.Path(d)
            g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(
                ["make"], *(rerun if keep_going else (2, "FAIL an earlier control\n")), "")
            g["CASES"]["selftest-fixture"] = (["pins"], lambda t: None, "selftest-needle")
            if listed is not None:
                g["PREEMPTIBLE"]["selftest-fixture"] = listed
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    got = g["run_case"]("selftest-fixture")
            finally:
                g["warm_tree"], g["run_make"] = saved
                del g["CASES"]["selftest-fixture"]
                g["PREEMPTIBLE"].pop("selftest-fixture", None)
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} run_case: {name}: got {got} want {want}")

    ignored = "make: [Makefile:478: pins] Error 1 (ignored)\n"
    preempted("a preempted control that still fires under make -i passes", (0, ignored + "selftest-needle\n"), True)
    preempted("a preempted control silent under make -i fails", (0, ignored + "FAIL an earlier control\n"), False)
    preempted("a needle with no failed recipe under make -i fails", (0, "selftest-needle\n"), False)
    preempted("a make -i rerun that times out fails", (g["TIMED_OUT"], ignored + "selftest-needle\n"), False)
    preempted("deny: a preempted case PREEMPTIBLE does not list fails", (0, ignored + "selftest-needle\n"), False,
              listed=None)
    preempted("deny: a listed case stopped by another line fails", (0, ignored + "selftest-needle\n"), False,
              listed=r"FAIL another control")
    ran += 1
    got = g["preemptible_problems"]({})
    ok = got != [] and all("PREEMPTIBLE names" in p for p in got)
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} preemptible_problems: a name that is no case is refused: {got[:1]}")
    ran += 1
    got = g["preemptible_problems"]()
    failures += bool(got)
    print(f"{'ok  ' if not got else 'FAIL'} preemptible_problems: the real table: {got or 'every name a case'}")
    # The IGNORED line as GNU make -i prints it, not as this file believes.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "Makefile").write_text("a:\n\tfalse\n")
        r = subprocess.run(["make", "-i", "-C", d, "a"], capture_output=True, text=True,
                           env={**os.environ, "LC_ALL": "C"})
    ok = g["IGNORED"].search(r.stdout + r.stderr) is not None
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} IGNORED: matches real make -i output: {(r.stdout + r.stderr).strip()!r}")

    # M8 plan C10: needles see the console's ` seq=` trailers stripped at the
    # line end (run.py's view), except a RAW_NEEDLE case's.
    def viewed(name, case, needle, want):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            saved = (g["warm_tree"], g["run_make"])
            g["warm_tree"] = lambda: pathlib.Path(d)
            g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(
                ["make"], 2, "audit: src=hs Halted reason=3 lost=0 seq=41\r\r\nanchor: x seq=7\n", "")
            original = g["CASES"].get(case)
            g["CASES"][case] = (["unit"], lambda t: None, needle)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    got = g["run_case"](case)
            finally:
                g["warm_tree"], g["run_make"] = saved
                if original is None:
                    del g["CASES"][case]
                else:
                    g["CASES"][case] = original
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} run_case: {name}: got {got} want {want}")

    viewed("a needle reads the line without its trailer", "selftest-fixture", "Halted reason=3 lost=0\r\r\n", True)
    viewed("a needle never sees a trailer", "selftest-fixture", "anchor: x seq=7\n", False)
    raw = next(iter(g["RAW_NEEDLE"]))
    viewed("a RAW_NEEDLE case reads the trailer", raw, "anchor: x seq=7\n", True)

    # run_make itself: a make that never ends is killed with its group and
    # reported as TIMED_OUT; one that fails keeps its own code.
    def stub_make(name, body, timeout, want_code, want_err, child_dead=False):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            stub = pathlib.Path(d) / "make"
            stub.write_text(f"#!/bin/sh\n{body.replace('@DIR@', d)}\n")
            stub.chmod(0o755)
            saved = (g["CASE_TIMEOUT_S"], g["MAKE_ENV"])
            g["CASE_TIMEOUT_S"] = timeout
            g["MAKE_ENV"] = {**saved[1], "PATH": f"{d}:{saved[1].get('PATH', '')}"}
            try:
                out = g["run_make"](pathlib.Path(d))
            finally:
                g["CASE_TIMEOUT_S"], g["MAKE_ENV"] = saved
            dead = True
            if child_dead:
                # The grandchild (make's own child) must die with the group.
                # SIGKILL to the group is certain but its delivery is not
                # instant: wait, bounded, for the death rather than judging
                # the first look (a load-dependent false failure, M5 review).
                pid = int((pathlib.Path(d) / "child.pid").read_text())
                deadline = time.monotonic() + 10
                while True:
                    try:
                        os.kill(pid, 0)
                        dead = pathlib.Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z"
                    except (ProcessLookupError, FileNotFoundError):
                        dead = True
                    if dead or time.monotonic() > deadline:
                        break
                    time.sleep(0.05)
        ok = out.returncode == want_code and want_err in out.stderr and dead
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} run_make: {name}: code {out.returncode}, child dead {dead}")

    stub_make("a make that never ends times out, its children killed with it",
              "tail -f /dev/null &\necho $! > @DIR@/child.pid\nwait", 1, g["TIMED_OUT"], "timed out", child_dead=True)
    stub_make("a failing make keeps its code", "exit 2", 600, 2, "")

    # bolero's crash inputs are cleared at any depth, but not inside a SKIP
    # dir (a target dir is the build's own).
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        t = pathlib.Path(d)
        for rel in ("crates/a/src/__fuzz__/x/crashes/c1", "crashes/c2", "target/crashes/keep"):
            (t / rel).parent.mkdir(parents=True, exist_ok=True)
            (t / rel).write_text("x\n")
        g["clear_crashes"](t)
        left = sorted(str(p.relative_to(t)) for p in t.rglob("*") if p.is_file())
    ok = left == ["target/crashes/keep"]
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} clear_crashes: crash inputs removed: left {left}")

    # An injection whose anchor misses (edit()'s SystemExit) fails its own
    # case, and the next case still runs.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "x.rs").write_text("fn x() {}\n")
        saved = (g["warm_tree"], g["run_make"])
        g["warm_tree"] = lambda: pathlib.Path(d)
        g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(["make"], 2, "selftest-needle\n", "")
        g["CASES"]["selftest-anchor"] = (["unit"], lambda t: g["edit"](t, "x.rs", "absent", "x"), "selftest-needle")
        g["CASES"]["selftest-after"] = (["unit"], lambda t: None, "selftest-needle")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                got = g["run_cases"](["selftest-anchor", "selftest-after"])
        except SystemExit as e:
            got = f"aborted: {e}"
        finally:
            g["warm_tree"], g["run_make"] = saved
            del g["CASES"]["selftest-anchor"], g["CASES"]["selftest-after"]
    text = out.getvalue()
    ok = got == [False, True] and "FAIL selftest-anchor: selftest: injection anchor in x.rs matched 0 times" in text \
        and "SELFTEST-CASE selftest-anchor FAIL" in text and "SELFTEST-CASE selftest-after ok" in text
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} run_cases: a missed anchor fails only its case: got {got}")

    # A case that copies build/counts stops the run, by name, before any
    # case runs, when there is none.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        real_gates = g["check_gates"]()
        saved = (g["ROOT"], g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], sys.argv)
        started = []
        g["ROOT"], g["WORK"] = pathlib.Path(d), pathlib.Path(d) / "work"
        g["check_gates"] = lambda: real_gates
        g["layer_problems"] = lambda: []
        g["run_case"] = lambda name: started.append(name) or True
        sys.argv = ["check-selftest", "unit", "manifest"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = g["main"]()
        finally:
            g["ROOT"], g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], sys.argv = saved
    ok = code == 1 and not started and "selftest: build/counts missing; run `make check` first" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} main: build/counts missing stops the run: code {code}, started {started}")
    # A layer problem stops the run, by its text, before any case runs.
    ran += 1
    saved = (g["check_gates"], g["run_case"], g["layer_problems"], sys.argv)
    started = []
    g["check_gates"] = lambda: real_gates
    g["layer_problems"] = lambda: ["selftest: a planted layer problem"]
    g["run_case"] = lambda name: started.append(name) or True
    sys.argv = ["check-selftest", "unit"]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            code = g["main"]()
    finally:
        g["check_gates"], g["run_case"], g["layer_problems"], sys.argv = saved
    ok = code == 1 and not started and "selftest: a planted layer problem" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} main: a layer problem stops the run: code {code}, started {started}")
    # --dry (T16): each injection on a fresh copy, nothing run; a missed
    # anchor fails its case by name, an applying one passes.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        (pathlib.Path(d) / "x.rs").write_text("fn x() {}\n")
        saved = (g["warm_tree"], g["run_make"])
        made = []
        g["warm_tree"] = lambda: pathlib.Path(d)
        g["run_make"] = lambda tree, *targets: made.append(targets)
        g["CASES"]["selftest-anchor"] = (["unit"], lambda t: g["edit"](t, "x.rs", "absent", "x"), "n")
        g["CASES"]["selftest-applies"] = (["unit"], lambda t: g["edit"](t, "x.rs", "fn x", "fn y"), "n")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                got = [g["dry_case"]("selftest-anchor"), g["dry_case"]("selftest-applies")]
        finally:
            g["warm_tree"], g["run_make"] = saved
            del g["CASES"]["selftest-anchor"], g["CASES"]["selftest-applies"]
    ok = got == [False, True] and not made \
        and "FAIL selftest-anchor: selftest: injection anchor in x.rs matched 0 times" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} dry_case: a missed anchor fails, nothing is made: got {got}, made {made}")
    # M9 plan C6 (T3.7): EXTRA_GATES join the gates the cases must cover; an
    # extra gate with no cases fails, by name.
    def covered(name, cases_for_gate, cases, needle):
        nonlocal failures, ran
        ran += 1
        got = g["gate_problems"](["a"], ("test-kzc",), cases_for_gate, cases)
        ok = any(needle in p for p in got) if needle else got == []
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} gate_problems: {name}: {got}")

    covered("an extra gate with cases is covered", {"a": {"x"}, "test-kzc": {"y"}}, {"x": 0, "y": 0}, None)
    covered("an extra gate with no cases fails", {"a": {"x"}, "test-kzc": set()}, {"x": 0},
            "check-selftest: no cases for test-kzc")
    covered("an extra gate missing from CASES_FOR_GATE fails", {"a": {"x"}}, {"x": 0},
            "check-selftest: no cases for test-kzc")
    covered("an extra gate's case not in CASES fails", {"a": {"x"}, "test-kzc": {"y"}}, {"x": 0}, "case mismatch ['y']")
    # A needle one suite prints must come from a suite the case's targets,
    # or their prerequisites, run.
    def layered(name, targets, owner, want):
        nonlocal failures, ran
        ran += 1
        makefile = "a: b\n\tpython3 tests/tools/test_a.py\n\n# note\n\tcargo test\nb:\n\tpython3 tests/tools/test_b.py\nc:\n\tpython3 tests/tools/test_c.py\n"
        suites = {f"tests/tools/test_{s}.py": "" for s in "abc"}
        for rel in owner:
            suites[rel] = '("deny: the planted needle", case)'
        got = g["layer_problems"]({"x": (targets, None, "FAIL deny: the planted needle")}, makefile, suites)
        ok = got == [] if want is None else any(want in p for p in got)
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} layer_problems: {name}: {got}")

    layered("a needle from the target's own suite", ["a"], ["tests/tools/test_a.py"], None)
    layered("a needle from a prerequisite's suite", ["a"], ["tests/tools/test_b.py"], None)
    layered("a needle from a suite no target runs fails", ["a"], ["tests/tools/test_c.py"],
            "selftest: x's needle is tests/tools/test_c.py's, which ['a'] do not run")
    layered("a needle from a prerequisite-only target misses the dependent's suite", ["b"],
            ["tests/tools/test_a.py"], "which ['b'] do not run")
    layered("a needle two suites print is not judged", ["b"], ["tests/tools/test_a.py", "tests/tools/test_c.py"], None)
    ran += 1
    got = g["layer_problems"]({"x": (["b"], None, "FAIL deny: the planted needle")},
                              "b:\n\tpython3 tests/tools/test_b.py\n", {"tests/tools/test_b.py": ""}, unjudged_max=0)
    ok = any("1 FAIL needles have no single suite owner, more than the 0 reviewed" in p for p in got)
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} layer_problems: deny: unjudged needles past the reviewed count: {got}")
    # A target's recipe from every rule naming it (review 5, F5).
    ran += 1
    got = g["recipe"]("a: b\nx a c:\n\tpython3 tests/tools/test_a.py\nb:\n\ttrue\n", "a")
    ok = got == "\tpython3 tests/tools/test_a.py"
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} recipe: a split rule and a multi-target head: {got!r}")
    ran += 1
    real = g["layer_problems"]()
    failures += bool(real)
    print(f"{'ok  ' if not real else 'FAIL'} layer_problems: the real cases: {real or 'each needle in a suite its targets run'}")
    ran += 1
    real = g["gate_problems"](g["check_gates"]())
    failures += bool(real)
    print(f"{'ok  ' if not real else 'FAIL'} gate_problems: the real gates and cases: {real or 'covered'}")
    print(f"CHECK-SELFTEST-FIXTURES {ran}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
