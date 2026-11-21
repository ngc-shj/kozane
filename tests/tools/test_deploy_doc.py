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
        return shape(name, module, ns)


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


# ---------------------------------------------------------------- M11 plan C11
#
# host.md and the runbook against the tools they name, and the M11 tools'
# own rules for every document:
#
# - A bare fenced block of host.md or the runbook is commands, each checked
#   as deploy.md's are (an indented fence included). A block that starts
#   with `[Unit]` is check-pins P41's; one opened as ```text, ```toml or
#   ```sh is not parsed, and their number per document is pinned here, so a
#   new step cannot hide in one.
# - An inline span that begins with a tool's name names a subcommand that
#   tool has and only flags that subcommand takes.
# - Past its parser, a tool's own rule decides (as host-setup's check_args
#   does): install-ship's ship_conf, monitorhost's check_url, and
#   sigsum-monitor's count of positional arguments, read from its source.
#   What sigsum-monitor refuses only once it runs is held in MONITOR_NEEDS,
#   and a case checks that the tool's own refusals name each flag there.
#
# `<gen>:<offset>` is filled with a position and the runbook's `<keys>` with
# the key directory, before `fill`.

import ast  # noqa: E402

OPERATIONS = {"host.md": 2, "peer-policy-runbook.md": 2}
NOT_COMMANDS = ("text", "toml", "sh")
TOOLS.update({"monitorhost": "monitorhost", "tools/sigsum-monitor": "sigsum-monitor",
              "tools/capture-ship": "capture-ship", "tools/nodehost": "nodehost", "tools/rebuild": "rebuild",
              "tools/sigsum-submit": "sigsum-submit"})
INLINE = {t: name for name in ("host-setup", "host-check", "sigsum-monitor", "monitorhost", "capture-ship", "nodehost",
                               "keyhost", "rebuild", "audit-verify", "sigsum-submit")
          for t in (name, f"tools/{name}")}
INLINE.update({"tools/keyhost-docker": "keyhost", "tools/nodehost-docker": "nodehost"})
MONITOR = ROOT / "tools/sigsum-monitor"
MONITOR_NEEDS = {
    "init": ("--release-keys", "--ack-signers", "--record-keys", "--roster-sha256"),
    "enrol": ("--pub",),
    "clear": ("--reason",),
    "drop-spool": ("--to", "--reason"),
    "reanchor": ("--to", "--reason"),
    "enrol-rebuilder": ("--pub", "--pub-fingerprint", "--submitter", "--submitter-fingerprint"),
}
POSITION = re.compile(r"(0|[1-9][0-9]*):(0|[1-9][0-9]*)")
SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", re.S)
FLAG = re.compile(r"(--[a-z][a-z0-9-]*)(=.*)?")


def monitor_positionals() -> dict:
    """sigsum-monitor's own count of positional arguments per command, read
    from its source as tools/monitorhost reads its constants."""
    for node in ast.walk(ast.parse(MONITOR.read_text())):
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["want"] \
                and isinstance(node.value, ast.Subscript) and isinstance(node.value.value, ast.Dict):
            return ast.literal_eval(node.value.value)
    return {}


def monitor_drift() -> list:
    """Each (command, flag) of MONITOR_NEEDS that no refusal in
    sigsum-monitor's source names, and each command it does not count."""
    texts = [n.value for n in ast.walk(ast.parse(MONITOR.read_text()))
             if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    counted = monitor_positionals()
    return [f"{command} {flag}" for command, flags in MONITOR_NEEDS.items() for flag in flags
            if not any(re.search(rf"{flag}\b", t) and t.startswith((f"{command} needs", " needs")) for t in texts)] \
        + [f"{command} (not counted)" for command in MONITOR_NEEDS if command not in counted]


def monitor_shape(ns) -> str | None:
    want = monitor_positionals().get(ns.command)
    if want != len(ns.args):
        return f"{ns.command} takes {want} positional arguments, the line has {len(ns.args)}"
    for flag in MONITOR_NEEDS.get(ns.command, ()):
        if not str(getattr(ns, flag[2:].replace("-", "_")) or "").strip():
            return f"{ns.command} needs {flag}"
    if ns.command in ("drop-spool", "reanchor") and not POSITION.fullmatch(ns.to):
        return f"{ns.command} needs --to GEN:OFFSET, not {ns.to}"
    return None


def shape(name: str, module, ns) -> str | None:
    """None when the tool's own rules take the parsed arguments, else why
    not."""
    try:
        if name == "host-setup" and ns.cmd == "install-ship":
            module.ship_conf(ns)
        if name == "monitorhost" and ns.cmd == "install":
            module.check_url(ns.notify_url)
            for gateway, _, _ in ns.ship_key or ():
                if not module.H.GATEWAY_NAME.fullmatch(gateway):
                    return f"--ship-key {gateway} is not a gateway name"
    except module.Refused as e:
        return str(e)
    return monitor_shape(ns) if name == "sigsum-monitor" else None


def blocks(text: str) -> list:
    """(line, info string, [(line, text)...]) per fenced block, an indented
    one included."""
    out, cur = [], None
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("```"):
            if cur is None:
                cur = (n, s[3:].strip(), [])
            else:
                out.append(cur)
                cur = None
        elif cur is not None and s:
            cur[2].append((n, s))
    return out


def doc_commands(name: str, text: str, pinned: int) -> tuple:
    """(the lines of `text`'s command blocks, why its other blocks are not
    the `pinned` ones or None)."""
    lines, other, unknown = [], 0, []
    for n, info, body in blocks(text):
        if info in NOT_COMMANDS or (not info and body[:1] and body[0][1] == "[Unit]"):
            other += 1
        elif not info:
            lines += body
        else:
            unknown.append(f"{name}:{n} opens ```{info}")
    if unknown:
        return lines, f"{', '.join(unknown)}: a block is commands (bare), a unit, or one of {', '.join(NOT_COMMANDS)}"
    if other != pinned:
        return lines, f"{name} has {other} fenced blocks that are not commands, {pinned} are pinned"
    return lines, None


def spans(text: str) -> list:
    """(line, span) per inline code span outside the fenced blocks, its
    whitespace (a wrapped line) made single spaces."""
    kept, fenced = [], False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            fenced = not fenced
            kept.append("")
        else:
            kept.append("" if fenced else line)
    plain = "\n".join(kept)
    return [(plain.count("\n", 0, m.start()) + 1, " ".join(m[2].split()))
            for m in SPAN.finditer(plain) if "\n\n" not in m[2]]


class Reached(Exception):
    def __init__(self, parser):
        self.parser = parser


def parser_of(module, argv: list):
    """The parser `module.main(argv)` is about to parse with, or None."""
    real = argparse.ArgumentParser.parse_args

    def stop(self, args=None, namespace=None):
        raise Reached(self)

    argparse.ArgumentParser.parse_args = stop
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            module.main(argv)
    except Reached as r:
        return r.parser
    except SystemExit:
        return None
    finally:
        argparse.ArgumentParser.parse_args = real
    return None


def options(parser) -> set:
    return {s for a in parser._actions for s in a.option_strings}


def subcommands(parser):
    """{name: its subparser, or None for a flat tool's command word}; None
    when the tool takes no command word."""
    for a in parser._actions:
        if isinstance(a, argparse._SubParsersAction):
            return dict(a.choices)
        if not a.option_strings and a.choices:
            return dict.fromkeys(a.choices)
    return None


def inline_problem(w: World, span: str) -> str | None:
    """None when the span's subcommand and flags are its tool's, else why
    not."""
    words = span.split()
    parser = parser_of(w.module(INLINE[words[0]]), words[1:2])
    if parser is None:
        return f"{words[0]}'s parser never ran"
    known, subs = options(parser), subcommands(parser)
    first = words[1] if re.fullmatch(r"[a-z][a-z0-9-]*", words[1]) else None
    if subs is not None and first is not None:
        if first not in subs:
            return f"{words[0]} has no subcommand {first}"
        known |= options(subs[first]) if subs.get(first) else set()
    elif subs is not None:
        known |= {s for p in subs.values() if p for s in options(p)}
    for word in words[1:]:
        m = FLAG.fullmatch(word.strip("[]().,;:'\""))
        if m and m[1] not in known:
            return f"{' '.join(words[:2] if first else words[:1])} takes no {m[1]}"
    return None


def inline_cases(w: World, name: str, text: str) -> list:
    out, seen = [], set()
    for n, span in spans(text):
        words = span.split()
        if len(words) > 1 and words[0] in INLINE and span not in seen:
            seen.add(span)
            why = inline_problem(w, span)
            out.append((f"allow: {name} names `{span}`", why is None, f"line {n}: {why}"))
    return out


def m11_fill(line: str) -> str:
    return line.replace("<gen>:<offset>", "3:4096").replace("<keys>", "<KEYDIR>")


def operations_cases(w: World) -> list:
    out = []
    for name, pinned in OPERATIONS.items():
        text = (ROOT / "docs/operations" / name).read_text()
        lines, why = doc_commands(name, text, pinned)
        out.append((f"blocks: {name}'s fenced blocks are commands or the pinned others", why is None, why))
        for n, line in lines:
            why = w.check(m11_fill(line))
            out.append((f"allow: {name} {line}", why is None, f"line {n}: {why}"))
        out += inline_cases(w, name, text)
    drift = monitor_drift()
    out.append(("drift: sigsum-monitor's refusals name every flag this check requires", drift == [], ", ".join(drift)))

    ship = ("host-setup install-ship --gateway gw1 --island <i> --island-port <n> --hop-user kozane-hop "
            "--inbox-user kozane-inbox --inbox-port {port} --island-host-key <k> --island-fingerprint <f> "
            "--monitor-host-key <k> --monitor-fingerprint <f> --expect-commit X")
    install = "monitorhost install --uid-base <n> --notify-url {url} --notify-token <t>{key}"
    denials = {
        "an upgrade without the release-pub sums": (
            "host-setup upgrade <h> --package <NODEDIR>/pkg --expect-commit X", "upgrade needs --expect-release-pub-sha256"),
        "write-slot with a slot argument": (
            "host-setup write-slot <f> --slot B --status <s> --fleet <f> --keys-pub <k> --expect-commit X",
            "unrecognized arguments: --slot"),
        "install-ship with a port that is none": (ship.format(port="70000"), "is not a port"),
        "monitorhost install with a plain http URL": (
            install.format(url="http://<service>/<path>", key=" --ship-key gw1 <k> <f>"), "must be https"),
        "monitorhost install without a shipping key": (
            install.format(url="https://<service>/<path>", key=""), "--ship-key"),
        "drop-spool without a reason": (
            "tools/sigsum-monitor drop-spool --state <d> gw1 --to 3:4096", "drop-spool needs --reason"),
        "reanchor at a position that is none": (
            "tools/sigsum-monitor reanchor --state <d> gw1 --to <offset> --reason <r>", "needs --to GEN:OFFSET"),
        "clear with two keys": (
            "tools/sigsum-monitor clear --state <d> <key> <key> --reason <r>", "clear takes 1 positional"),
        "retire-package without the status export": ("tools/nodehost retire-package <NODEDIR>", "--status"),
        "rebuild verify without the rebuilder's key": (
            "tools/rebuild verify --attestation <a> --sig <s>", "--pub"),
    }
    for name, (line, needle) in denials.items():
        why = w.check(m11_fill(line))
        out.append((f"deny: {name}", why is not None and needle in why, why))
    # Each is paired with the documents' own lines, which the same checks allow.

    good = "```\nhost-setup reseed-gen --expect-commit X\n```\n\n```text\nkey=value\n```\n"
    structure = {
        "a fenced block opened as bash": (good + "\n```bash\nmake upgrade\n```\n", 1, "opens ```bash"),
        "one more block that is not commands": (good + "\n```sh\nmake upgrade\n```\n", 1, "2 fenced blocks that are not"),
    }
    for name, (text, pinned, needle) in structure.items():
        _, why = doc_commands("doc.md", text, pinned)
        out.append((f"deny: {name}", why is not None and needle in why, why))

    inline = {
        "a subcommand the tool lacks": ("Run `host-setup rollback` then.", "has no subcommand rollback"),
        "a flag the subcommand lacks": ("`host-setup write-slot FILE --slot B`", "takes no --slot"),
        "a command a flat tool lacks": ("`tools/sigsum-monitor drop-captures --state <dir>`", "has no subcommand drop-captures"),
        "a flag in a span wrapped over two lines": ("as `host-setup upgrade <h>\n  --skip-pin` does", "takes no --skip-pin"),
        "a flag inside a double-backtick span": ("``nodehost retire-package `x` --force``", "takes no --force"),
    }
    for name, (text, needle) in inline.items():
        got = inline_cases(w, "doc.md", text)
        why = got[0][2] if len(got) == 1 and not got[0][1] else f"{len(got)} spans read, none refused"
        out.append((f"deny: inline: {name}", needle in why, why))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="deploy-doc-") as d:
        w = World(pathlib.Path(d))
        results = cases(w) + operations_cases(w)
    bad = 0
    for name, ok, why in results:
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {why}"))
    print(f"DEPLOY-DOC-CASES {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
