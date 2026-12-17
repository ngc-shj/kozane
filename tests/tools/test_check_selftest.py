"""check-selftest must read the whole `check` rule the way make does.

Usage: python3 tests/tools/test_check_selftest.py
"""

import ast
import contextlib
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = ROOT / "tools/check-selftest"


def load():
    g = {"__file__": str(SRC), "__name__": "check_selftest"}
    exec(compile(SRC.read_text(), str(SRC), "exec"), g)
    return g


def tools_file(root: pathlib.Path, name: str, module: bool = True):
    """tools/<name> (or tools/<name>.py for a module's name) when a file,
    tools/<name>/ when a directory (a compiled tool's crate: named, never
    walked), else None."""
    if not re.fullmatch(r"\w[\w.-]*", name):
        return None
    for cand in (name, f"{name}.py") if module else (name,):
        if (root / "tools" / cand).is_file():
            return f"tools/{cand}"
    if (root / "tools" / name).is_dir():
        return f"tools/{name}/"
    return None


def is_tools_dir(node) -> bool:
    """`… / "tools"`."""
    return (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.right, ast.Constant)
            and node.right.value == "tools")


def tools_refs(root: pathlib.Path, tree, out: set):
    """The files of tools/ a parsed source names in code: an import, a
    "…tools/<name>…" string or f-string fragment, `… / "tools" / "<name>"`,
    `NAME / "<name>"` where NAME = `… / "tools"`, load("<name>"),
    tool("<name>") or a `-p <crate>` argument; code in a string (a runner)
    is walked too, a docstring is not. Its boundary: a name built at run
    time (`tools / name`, f"…/tools/{name}") is seen only where a literal
    reaches it (load("x"), tool("x"))."""
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    # C15_OUTSIDE records the boundary; naming a directory there is no use of it.
    docs |= {id(c) for n in ast.walk(tree) if isinstance(n, ast.Assign)
             and [getattr(x, "id", None) for x in n.targets] == ["C15_OUTSIDE"] for c in ast.walk(n.value)}
    dirs = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) and is_tools_dir(n.value)
            for t in n.targets if isinstance(t, ast.Name)}
    for node in ast.walk(tree):
        names, paths = [], []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = [node.module]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            paths = [n.rstrip(".") for n in re.findall(r"(?<![\w.-])tools/([\w.-]+)", node.value)]
            if "import " in node.value:
                try:
                    tools_refs(root, ast.parse(node.value), out)
                except SyntaxError:
                    pass
        elif (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and isinstance(node.right, ast.Constant)
              and (is_tools_dir(node.left) or getattr(node.left, "id", None) in dirs)):
            names = [node.right.value]
        elif isinstance(node, (ast.List, ast.Tuple)):
            items = [e.value if isinstance(e, ast.Constant) else None for e in node.elts]
            names = [b for a, b in zip(items, items[1:]) if a in ("-p", "--package")]
        elif (isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant)
              and getattr(node.func, "id", getattr(node.func, "attr", None)) in ("load", "tool")):
            names = [node.args[0].value]
        out |= {f for f in (tools_file(root, n) for n in names if isinstance(n, str)) if f}
        out |= {f for f in (tools_file(root, n, module=False) for n in paths) if f}


def c15_closure(root: pathlib.Path, sources) -> set:
    """Every file of tools/ that `sources` name, transitively, and each
    directory of tools/ they name (tools/<name>/, not walked). A source
    that is not Python (a shell script) is read line by line for
    tools/<name> outside comments."""
    seen, todo = set(), list(sources)
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        if not (root / rel).is_file():
            continue
        text, out = (root / rel).read_text(), set()
        try:
            tools_refs(root, ast.parse(text), out)
        except SyntaxError:
            out = {f for line in text.splitlines() if not line.lstrip().startswith("#")
                   for f in (tools_file(root, n, module=False) for n in re.findall(r"tools/([\w.-]+)", line)) if f}
        todo += sorted(out - seen)
    return seen


def c15_unlisted(closure: set, sources, outside) -> list:
    """What the closure holds that neither C15_SOURCES digests nor
    C15_OUTSIDE places outside the digest."""
    return sorted(closure - set(sources) - set(outside))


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
    preempted("deny: a make -i rerun out of disk fails though its needle printed",
              (0, ignored + "error: No space left on device (os error 28)\nselftest-needle\n"), False)
    preempted("deny: a preempted case PREEMPTIBLE does not list fails", (0, ignored + "selftest-needle\n"), False,
              listed=None)
    preempted("deny: a listed case stopped by another line fails", (0, ignored + "selftest-needle\n"), False,
              listed=r"FAIL another control")
    # A run that ran out of disk is no verdict, even with its needle printed.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        saved = (g["warm_tree"], g["run_make"])
        g["warm_tree"] = lambda: pathlib.Path(d)
        g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(
            ["make"], 2, "error: No space left on device (os error 28)\nselftest-needle\n", "")
        g["CASES"]["selftest-fixture"] = (["pins"], lambda t: None, "selftest-needle")
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                got = g["run_case"]("selftest-fixture")
        finally:
            g["warm_tree"], g["run_make"] = saved
            del g["CASES"]["selftest-fixture"]
    ok = got is False and "the run hit 'No space left on device'" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} run_case: deny: a run out of disk fails though its needle printed: got {got}")
    for name, copied, want in (("allow: ENOSPC only in a counts log copied in unchanged", True, True),
                               ("deny: ENOSPC in a counts log the run wrote", False, False)):
        ran += 1
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as d:
            src = pathlib.Path(root) / "build/counts/unit.log"
            src.parent.mkdir(parents=True)
            src.write_text("No space left on device\n")
            dst = pathlib.Path(d) / "build/counts/unit.log"
            dst.parent.mkdir(parents=True)
            shutil.copy2(src, dst)
            if not copied:
                os.utime(dst, ns=(0, src.stat().st_mtime_ns + 1))
            saved = (g["ROOT"], g["warm_tree"], g["run_make"])
            g["ROOT"], g["warm_tree"] = pathlib.Path(root), lambda: pathlib.Path(d)
            g["run_make"] = lambda tree, *targets, keep_going=False: subprocess.CompletedProcess(
                ["make"], 2, "selftest-needle\n", "")
            g["CASES"]["selftest-fixture"] = (["unit"], lambda t: None, "selftest-needle")
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    got = g["run_case"]("selftest-fixture")
            finally:
                g["ROOT"], g["warm_tree"], g["run_make"] = saved
                del g["CASES"]["selftest-fixture"]
        ok = got is want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} run_case: {name}: got {got} want {want}")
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

    # The drivers' recorded transcripts (ops automation plan C15): fresh
    # ones pass; one recorded before a source changed, one missing, one
    # naming no source each stop the run. The fixture's transcripts carry
    # rehearse-deploy's own digest, so the twin is pinned too.
    real_c15 = g["c15_problems"]
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("rehearse_deploy", str(ROOT / "tools/rehearse-deploy"))
    rd = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(rd)

    def c15_root(d: pathlib.Path) -> pathlib.Path:
        (d / "tools").mkdir(parents=True)
        (d / "tools/rehearse-deploy").write_text(f"C15_SOURCES = {rd.C15_SOURCES!r}\nC15_FILES = {rd.C15_FILES!r}\n"
                                                 f"C15_RECORDED = {rd.C15_RECORDED!r}\n")
        for rel in rd.C15_SOURCES[1:]:
            (d / rel).write_text(f"{rel}\n")
        (d / rd.C15_RECORDED).mkdir(parents=True)
        for name in rd.C15_FILES:
            (d / rd.C15_RECORDED / f"{name}.txt").write_text(
                f"c15 v1\nrun {name}\nsource {rd.c15_source_digest(d)}\ncommit {'0' * 40}\n")
        return d

    def c15(name, change, want, count=1):
        nonlocal failures, ran
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            root = c15_root(pathlib.Path(d))
            change(root)
            got = real_c15(root)
        ok = (got == []) if want is None else (len(got) == count and all(want in x for x in got))
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {got}")

    def recorded(name: str):
        return lambda root: root / rd.C15_RECORDED / f"{name}.txt"
    c15("c15_problems: transcripts recorded over the sources as they are pass", lambda root: None, None)
    c15("c15_problems: a transcript recorded before a driver changed is refused",
        lambda root: (root / "tools/keyhost-ops").write_text("changed\n"), ".txt is stale", len(rd.C15_FILES))
    c15("c15_problems: a missing transcript is refused", lambda root: recorded("no-retry")(root).unlink(),
        "no-retry.txt is not recorded")
    c15("c15_problems: a transcript naming no source is refused",
        lambda root: recorded("teardown")(root).write_text("c15 v1\nrun teardown\n"), "teardown.txt is stale")
    ran += 1
    twin = (g["c15_digest"](ROOT, rd.C15_SOURCES), rd.c15_source_digest())
    ok = twin[0] == twin[1]
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} c15_problems: the digest is rehearse-deploy's own over the real tree: {twin}")
    c15("c15_problems: a transcript recorded before a module the drivers import changed is refused",
        lambda root: (root / "tools/safecopy.py").write_text("changed\n"), ".txt is stale", len(rd.C15_FILES))
    # C15_SOURCES is pinned to the closure of what it names: a file of
    # tools/ a source imports, loads or runs and the list lacks would let a
    # stale transcript pass.
    # A directory of tools/ (a compiled tool's crate) is outside the digest
    # only when C15_OUTSIDE names it, and C15_OUTSIDE names nothing else.
    ran += 1
    closure = c15_closure(ROOT, rd.C15_SOURCES)
    missing = c15_unlisted(closure, rd.C15_SOURCES, rd.C15_OUTSIDE)
    absent = [rel for rel in rd.C15_SOURCES if not (ROOT / rel).is_file()]
    stale = [rel for rel in rd.C15_OUTSIDE if rel not in closure or not rel.endswith("/")]
    ok = not missing and not absent and not stale and rd.C15_SOURCES[0] == "tools/rehearse-deploy"
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} c15 closure: C15_SOURCES holds every file of tools/ its sources import, load "
          f"or run: missing {missing}, absent {absent}, C15_OUTSIDE not a directory the walk finds {stale}")
    # The walk itself, each way it finds a dependency, one level and
    # transitively; a comment or a docstring naming a tool is no use of it.
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d)
        (root / "tools").mkdir()
        files = {
            "driver": 'import imported\nX = ROOT / "tools/named"\nY = ROOT / "tools" / "joined"\nm = load("loaded")\n'
                      'self.tool("run")\nRUNNER = "import embedded\\n"\n"""tools/docstring"""\n# tools/comment\n',
            "imported.py": "import deep\n", "deep.py": "", "named": "", "joined": "", "loaded": "", "run": "",
            "embedded.py": "", "docstring": "", "comment": "",
            "shell": "#!/bin/sh\n# tools/comment\nexec tools/script \"$@\"\n", "script": "",
            "subdirs": 'C = ROOT / "tools/crate/Cargo.toml"\nD = ["cargo", "run", "-p", "pkg"]\nE = "tools/both run"\n',
            "idioms": 'T = ROOT / "tools"\nA = T / "aliased"\nB = f"{ROOT}/tools/fragment --x"\n',
            "aliased": "", "fragment": "", "both.py": "",
            "outside": 'C15_OUTSIDE = ("tools/unused/",)\n',
        }
        for name, text in files.items():
            (root / "tools" / name).write_text(text)
        for crate in ("crate", "pkg", "both", "unused"):
            (root / "tools" / crate).mkdir()
        for name, sources, want in (
                ("a tools/ directory, by a path into it, cargo -p or its own path beside a .py, is named with a /",
                 ["tools/subdirs"], {"tools/subdirs", "tools/crate/", "tools/pkg/", "tools/both/"}),
                ("NAME / \"x\" with NAME = … / \"tools\", and an f-string fragment", ["tools/idioms"],
                 {"tools/idioms", "tools/aliased", "tools/fragment"}),
                ("one level and transitively", ["tools/driver"],
                 {"tools/driver", "tools/imported.py", "tools/deep.py", "tools/named", "tools/joined", "tools/loaded",
                  "tools/run", "tools/embedded.py"}),
                ("a shell script outside its comments", ["tools/shell"], {"tools/shell", "tools/script"}),
                ("C15_OUTSIDE's own names are no use of a directory", ["tools/outside"], {"tools/outside"})):
            ran += 1
            got = c15_closure(root, sources)
            ok = got == want
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} c15 closure walk: {name}: {sorted(got ^ want)}")
        closure = c15_closure(root, ["tools/subdirs"])
        for name, outside, want in (
                ("deny: a directory the walk finds that C15_OUTSIDE lacks is named", ("tools/crate/",),
                 ["tools/both/", "tools/pkg/"]),
                ("allow: a directory C15_OUTSIDE names is outside the digest",
                 ("tools/crate/", "tools/pkg/", "tools/both/"), [])):
            ran += 1
            got = c15_unlisted(closure, ["tools/subdirs"], outside)
            ok = got == want
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} c15 closure: {name}: {got}")
    # The tests of main below plant their own problems; the real
    # transcripts are the rule's above.
    g["c15_problems"] = lambda: []

    # A case that copies build/counts stops the run, by name, before any
    # case runs, when there is none.
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        real_gates = g["check_gates"]()
        saved = (g["ROOT"], g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"],
                 sys.argv)
        started = []
        g["ROOT"], g["WORK"] = pathlib.Path(d), pathlib.Path(d) / "work"
        g["check_gates"] = lambda: real_gates
        g["layer_problems"] = lambda: []
        g["space_problems"] = lambda: []
        g["run_case"] = lambda name: started.append(name) or True
        sys.argv = ["check-selftest", "unit", "manifest"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = g["main"]()
        finally:
            g["ROOT"], g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], \
                sys.argv = saved
    ok = code == 1 and not started and "selftest: build/counts missing; run `make check` first" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} main: build/counts missing stops the run: code {code}, started {started}")
    # A layer problem stops the run, by its text, before any case runs.
    ran += 1
    saved = (g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], sys.argv)
    started = []
    g["check_gates"] = lambda: real_gates
    g["layer_problems"] = lambda: ["selftest: a planted layer problem"]
    g["space_problems"] = lambda: []
    g["run_case"] = lambda name: started.append(name) or True
    sys.argv = ["check-selftest", "unit"]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            code = g["main"]()
    finally:
        g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], sys.argv = saved
    ok = code == 1 and not started and "selftest: a planted layer problem" in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} main: a layer problem stops the run: code {code}, started {started}")
    for fn in ("preemptible_problems", "space_problems", "c15_problems"):
        ran += 1
        saved = (g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], g[fn], sys.argv)
        started = []
        g["check_gates"] = lambda: real_gates
        g["layer_problems"] = lambda: []
        g["space_problems"] = lambda: []
        g[fn] = lambda: [f"selftest: a planted {fn} problem"]
        g["run_case"] = lambda name: started.append(name) or True
        sys.argv = ["check-selftest", "unit"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = g["main"]()
        finally:
            g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], g[fn], sys.argv = saved
        ok = code == 1 and not started and f"selftest: a planted {fn} problem" in out.getvalue()
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} main: a {fn} problem stops the run: code {code}, started {started}")
    # A dry run applies anchors alone: a c15 problem does not stop it (the
    # pre-commit dry run before any transcript is recorded).
    ran += 1
    with tempfile.TemporaryDirectory() as d:
        saved = (g["WORK"], g["check_gates"], g["dry_case"], g["layer_problems"], g["space_problems"],
                 g["c15_problems"], sys.argv)
        started = []
        g["WORK"], g["check_gates"] = pathlib.Path(d) / "work", lambda: real_gates
        g["layer_problems"] = g["space_problems"] = lambda: []
        g["c15_problems"] = lambda: ["selftest: a planted c15 problem"]
        g["dry_case"] = lambda name: started.append(name) or True
        sys.argv = ["check-selftest", "--dry", "unit"]
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                code = g["main"]()
        finally:
            g["WORK"], g["check_gates"], g["dry_case"], g["layer_problems"], g["space_problems"], \
                g["c15_problems"], sys.argv = saved
    ok = code == 0 and started == ["unit"] and "a planted c15 problem" not in out.getvalue()
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} main: --dry proceeds past a planted c15_problems problem: code {code}, "
          f"started {started}")
    # The run lock is never opened through a link or as a FIFO a run left
    # under /tmp (review 8): refused by name, no case started. In a thread,
    # bounded, so a FIFO's hung open is a failing line.
    for kind in ("link", "FIFO"):
        ran += 1
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d) / "work"
            work.mkdir()
            if kind == "link":
                (work / ".lock").symlink_to(pathlib.Path(d) / "elsewhere")
            else:
                os.mkfifo(work / ".lock")
            saved = (g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], sys.argv)
            started, got = [], {}
            g["WORK"], g["check_gates"] = work, lambda: real_gates
            g["layer_problems"] = g["space_problems"] = lambda: []
            g["run_case"] = lambda name: started.append(name) or True
            sys.argv = ["check-selftest", "unit"]
            out = io.StringIO()

            def locked_main():
                with contextlib.redirect_stdout(out):
                    got["code"] = g["main"]()
            t = threading.Thread(target=locked_main, daemon=True)
            t.start()
            t.join(30)
            if t.is_alive():
                os.close(os.open(work / ".lock", os.O_RDONLY | os.O_NONBLOCK))
                t.join(30)
            g["WORK"], g["check_gates"], g["run_case"], g["layer_problems"], g["space_problems"], sys.argv = saved
            made = (pathlib.Path(d) / "elsewhere").exists()
        ok = got.get("code") == 1 and not started and not made and f"{work}/.lock" in out.getvalue() \
            and "remove it" in out.getvalue()
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} main: deny: a run lock that is a {kind}: code {got.get('code')}, "
              f"started {started}, {out.getvalue().strip()!r}")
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
        got = g["layer_problems"]({"x": (targets, None, "FAIL deny: the planted needle")}, makefile, suites,
                                  {"x"} if len(owner) != 1 else set())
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
    for name, reviewed, want in (("deny: an unjudged needle not listed", set(), "not reviewed: ['x']"),
                                 ("deny: a listed case whose needle is judged or gone", {"x", "y"},
                                  "lists cases whose needle is judged or gone: ['y']")):
        ran += 1
        got = g["layer_problems"]({"x": (["b"], None, "FAIL deny: the planted needle")},
                                  "b:\n\tpython3 tests/tools/test_b.py\n", {"tests/tools/test_b.py": ""}, reviewed)
        ok = any(want in p for p in got)
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} layer_problems: {name}: {got}")
    ran += 1
    saved = g["UNJUDGED"]
    g["UNJUDGED"] = g["ROOT"] / "tests/selftest-no-such-list.txt"
    try:
        got = g["layer_problems"]()
    except OSError as e:
        got = [f"raised {e!r}"]
    finally:
        g["UNJUDGED"] = saved
    ok = len(got) == 1 and got[0].startswith("selftest: tests/selftest-no-such-list.txt cannot be read: ")
    failures += not ok
    print(f"{'ok  ' if ok else 'FAIL'} layer_problems: deny: a missing unjudged list is a problem line: {got}")
    # Free space under WORK (round 6): below SPACE_MIN refuses, at it runs.
    for name, free, want in (("deny: one byte below SPACE_MIN", g["SPACE_MIN"] - 1, True),
                             ("allow: exactly SPACE_MIN", g["SPACE_MIN"], False)):
        ran += 1
        saved = g["os"].statvfs
        g["os"].statvfs = lambda p, free=free: os.statvfs_result((4096, 1, 0, 0, free, 0, 0, 0, 0, 255))
        try:
            got = g["space_problems"](pathlib.Path("/"))
        finally:
            g["os"].statvfs = saved
        ok = bool(got) is want and (not want or "below the 16 GiB a run needs" in got[0])
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} space_problems: {name}: {got}")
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
