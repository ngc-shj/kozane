"""docs/operations/deploy.md against the tools it names (M10 deploy code
review F7): every command in a fenced block is parsed by its tool's own
argparse, host-setup's arguments pass its `check_args`, and a docker
wrapper's line runs through the wrapper's guards under a `docker` stub.
A fenced line naming no known tool is refused, so a new step cannot slip
past unchecked.

Placeholders are filled in: `<NODEDIR>` and `<KEYDIR>` with directories,
`<n>` with a port, `X` with a commit, `<its sha256>` and `<digest it
printed>` with a digest, any other `<...>` with a relative
name in the directory the wrapper runs from; `[...]` keeps its contents,
so optional flags are checked too. A `|` pipeline is checked command by
command, and a `>` redirect's target is dropped.

Usage: python3 -B tests/tools/test_deploy_doc.py
Prints "DEPLOY-DOC-CASES <n>" and exits non-zero on any mismatch.
"""

import argparse
import contextlib
import importlib.machinery
import importlib.util
import io
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
DOC = ROOT / "docs/operations/deploy.md"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
# Run by hand or by another program; nothing to parse.
EXTERNAL = {"kzc", "systemctl", "ssh"}
TOOLS = {"host-setup": "host-setup", "host-check": "host-check", "client-setup": "client-setup",
         "rehearse-deploy": "rehearse-deploy",
         "tools/keyhost-docker": "keyhost", "tools/nodehost-docker": "nodehost"}


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Parsed(Exception):
    def __init__(self, ns):
        self.ns = ns


def parse(module, argv: list) -> tuple:
    """(namespace, None) when `module.main`'s parser takes argv, else (None, why)."""
    real = argparse.ArgumentParser.parse_args

    def stop(self, args=None, namespace=None):
        raise Parsed(real(self, args, namespace))

    err = io.StringIO()
    argparse.ArgumentParser.parse_args = stop
    try:
        with contextlib.redirect_stderr(err):
            module.main(argv)
    except Parsed as p:
        return p.ns, None
    except SystemExit:
        return None, err.getvalue().strip().splitlines()[-1]
    finally:
        argparse.ArgumentParser.parse_args = real
    return None, "the parser never ran"


def commands(text: str) -> list:
    """Every non-empty line inside a fenced block, with its line number."""
    out, fenced = [], False
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("```"):
            fenced = not fenced
        elif fenced and line.strip():
            out.append((n, line.strip()))
    return out


def fill(line: str, nodedir: pathlib.Path, keydir: pathlib.Path) -> list:
    """The line's commands, placeholders filled in: one word list per
    segment of a `|` pipeline, a `>` redirect and its target dropped."""
    line = line.replace("<NODEDIR>", str(nodedir)).replace("<KEYDIR>", str(keydir))
    line = re.sub(r"\[([^\]]*)\]", r"\1", line)
    line = re.sub(r"<n>", "51820", line)
    line = re.sub(r"<(its sha256|digest it printed)>", "ab" * 32, line)
    line = re.sub(r"<([^>]*)>", lambda m: "ph-" + re.sub(r"[^a-z0-9.]+", "-", m.group(1).lower()).strip("-"), line)
    lexer = shlex.shlex(line, posix=True, punctuation_chars="|>")
    lexer.whitespace_split = True
    segments, words, redirect = [], [], False
    for w in lexer:
        if w == "|":
            segments.append(words)
            words = []
        elif w == ">":
            redirect = True
        elif redirect:
            redirect = False
        else:
            words.append(COMMIT if w == "X" else w)
    return [*segments, words]


class World:
    def __init__(self, base: pathlib.Path):
        self.here, self.nodedir, self.keydir = base / "here", base / "node", base / "keys"
        for d in (self.here, self.nodedir, self.keydir / "public"):
            d.mkdir(parents=True)
        (self.keydir / "public/roster.sha256").write_text("ab" * 32 + "\n")
        self.shim, self.log = base / "bin", base / "docker.argv"
        self.shim.mkdir()
        (self.shim / "docker").write_text('#!/bin/sh\nfor a; do printf "%s\\0" "$a"; done > "$DOC_DOCKER_LOG"\n')
        (self.shim / "docker").chmod(0o755)
        self.modules = {}

    def module(self, name: str):
        if name not in self.modules:
            self.modules[name] = load(name)
        return self.modules[name]

    def wrapper(self, tool: str, argv: list) -> str | None:
        """None when the wrapper reaches `docker run`, else what it said."""
        prev = None
        for arg in argv:
            # The pin a wrapper builds from must exist; the doc names it.
            if prev in ("--roster", "--pin-file") and not os.path.isabs(arg):
                (self.here / arg).write_text("ab" * 32 + "\n")
            prev = arg
        self.log.unlink(missing_ok=True)
        r = subprocess.run(["sh", str(ROOT / tool), *argv], cwd=self.here, capture_output=True, text=True,
                           env=dict(os.environ, PATH=f"{self.shim}:{os.environ['PATH']}",
                                    DOC_DOCKER_LOG=str(self.log)))
        if r.returncode == 0 and self.log.exists():
            return None
        return (r.stdout + r.stderr).strip() or f"exited {r.returncode}"

    def check(self, line: str) -> str | None:
        """None when every command of `line` conforms, else why not."""
        for words in fill(line, self.nodedir, self.keydir):
            if not words:
                return "an empty command"
            why = self.check_command(words)
            if why:
                return why
        return None

    def check_command(self, words: list) -> str | None:
        if words[0] in EXTERNAL:
            return None
        if words[0] not in TOOLS:
            return f"{words[0]} is no tool this check knows"
        name = TOOLS[words[0]]
        if words[0].endswith("-docker"):
            why = self.wrapper(words[0], words[1:])
            if why:
                return why
        module = self.module(name)
        ns, why = parse(module, words[1:])
        if why:
            return why
        if name == "host-setup":
            try:
                module.check_args(ns)
            except module.Refused as e:
                return str(e)
        return None


def cases(w: World) -> list:
    out = []
    for n, line in commands(DOC.read_text()):
        why = w.check(line)
        out.append((f"allow: deploy.md:{n} {line}", why is None, why))
    denials = {
        "a path outside NODEDIR and the cwd (F3)": (
            "tools/nodehost-docker package <NODEDIR> --keys-pub <keys-pub> --pin-file <roster.sha256> "
            "--provisioned /var/lib/kozane/provisioned", "outside NODEDIR and the current directory"),
        "a flag the tool lacks": ("host-check start --release <r> --expect-keys <k>", "unrecognized arguments"),
        "a missing required flag": ("host-setup install-release <h> --expect-commit X", "--package"),
        "provision record without --bundle (F2)": (
            "host-setup provision record <NODEDIR> --expect-pin <p> --node gw1 --expect-commit X", "needs --bundle"),
        "provision record without --node": (
            "host-setup provision record <NODEDIR> --expect-pin <p> --bundle <b> --expect-commit X", "needs --node"),
        "--record-keys without its sha256": (
            "host-setup provision nv <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> --record-sigs <s> "
            "--record-keys <k> --expect-commit X", "needs --record-keys-sha256"),
        "--delete-keys-stdin on record": (
            "host-setup provision record <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> --delete-keys-stdin "
            "--expect-commit X", "belongs to provision nv"),
        "install-release without the release-pub sums (S5)": (
            "host-setup install-release <h> --package <NODEDIR>/pkg --expect-commit X", "--expect-release-pub-sha256"),
        "a keyhost-docker --out outside KEYDIR and the cwd": (
            "tools/keyhost-docker record-keys <KEYDIR> --out /srv/record-keys", "outside KEYDIR and the current directory"),
        "a wrong subcommand": ("tools/keyhost-docker sign-record <KEYDIR> --out <o>", "invalid choice"),
        "a command no tool names": ("make deploy", "no tool this check knows"),
        # Round 2 N6: forms that would slip the wrappers' guards.
        "--provisioned=VALUE": (
            "tools/nodehost-docker package <NODEDIR> --keys-pub <keys-pub> --pin-file <roster.sha256> "
            "--provisioned=/var/lib/kozane/provisioned", "not --flag=value"),
        "an abbreviated --prov": (
            "tools/nodehost-docker package <NODEDIR> --keys-pub <keys-pub> --pin-file <roster.sha256> "
            "--prov /var/lib/kozane/provisioned", "--provisioned"),
        # Round 2 T15: the forms check_args holds --node and the sha256 to.
        "--node climbing out": (
            "host-setup provision record <NODEDIR> --expect-pin <p> --node ../gw1 --bundle <b> --expect-commit X",
            "needs --node NAME"),
        "--node in capitals": (
            "host-setup provision record <NODEDIR> --expect-pin <p> --node GW1 --bundle <b> --expect-commit X",
            "needs --node NAME"),
        "--record-keys-sha256 of 63 digits": (
            "host-setup provision nv <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> --record-sigs <s> "
            "--record-keys <k> --record-keys-sha256 " + "a" * 63 + " --expect-commit X", "needs --record-keys-sha256"),
        "--record-keys-sha256 in capitals": (
            "host-setup provision nv <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> --record-sigs <s> "
            "--record-keys <k> --record-keys-sha256 " + "AB" * 32 + " --expect-commit X", "needs --record-keys-sha256"),
        # A pipeline is checked segment by segment.
        "a bad command after a pipe": ("ssh <key host> cat <x> | host-setup provision nv <NODEDIR> --expect-commit X",
                                       "--expect-pin"),
    }
    for name, (line, needle) in denials.items():
        why = w.check(line)
        out.append((f"deny: {name}", why is not None and needle in why, why))
    allowed = {
        "--node gw-1_a": "host-setup provision record <NODEDIR> --expect-pin <p> --node gw-1_a --bundle <b> "
                         "--expect-commit X",
        "a lowercase 64-digit --record-keys-sha256": (
            "host-setup provision nv <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> --record-sigs <s> "
            "--record-keys <k> --record-keys-sha256 " + "ab" * 32 + " --expect-commit X"),
        "a pipeline into --delete-keys-stdin and a redirect": (
            "ssh <key host> cat <a> <b> | host-setup provision nv <NODEDIR> --expect-pin <p> --node gw1 --bundle <b> "
            "--record-sigs <s> --record-keys <k> --record-keys-sha256 <its sha256> --delete-keys-stdin "
            "--expect-commit X > <log>"),
    }
    for name, line in allowed.items():
        why = w.check(line)
        out.append((f"allow: {name}", why is None, why))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="deploy-doc-") as d:
        results = cases(World(pathlib.Path(d)))
    bad = 0
    for name, ok, why in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {why}"))
    print(f"DEPLOY-DOC-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
