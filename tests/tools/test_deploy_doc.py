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

The one ```sh block is D18's signed-source check (M11 plan D18): it is run
as written, its four inputs and the allowed-signers path filled in,
against a throwaway repository with throwaway signing keys and a `docker`
stub; `make -C docker verified` and tools/keyhost-docker's D18 path run
under the same stub.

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
import shutil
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
# What D18's `make verified` hands to keyhost-docker: an image ID and the
# verified tag object's id.
IMAGE = "sha256:" + "5e" * 32
D18_ENV = {"KOZANE_IMAGE": IMAGE, "KOZANE_TAG_OID": "7a" * 20}
SIGNERS = "/etc/kozane/allowed_signers"
PRINCIPAL = "github.com@jpng.jp"
TAG_LIST = "docs/kozane-release-tags-pre-m11.txt"


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Parsed(Exception):
    def __init__(self, ns):
        self.ns = ns


# A tool parses with one of these; parse_intermixed_args never calls
# parse_args, so each is stopped on its own (sigsum-monitor, C8 leg 8).
PARSE_CALLS = ("parse_args", "parse_intermixed_args")


def stopped(stop):
    """Every PARSE_CALLS method of ArgumentParser replaced by stop(real),
    and a function putting the real ones back."""
    real = {m: getattr(argparse.ArgumentParser, m) for m in PARSE_CALLS}
    for m in PARSE_CALLS:
        setattr(argparse.ArgumentParser, m, stop(real[m]))
    return lambda: [setattr(argparse.ArgumentParser, m, f) for m, f in real.items()]


def parse(module, argv: list) -> tuple:
    """(namespace, None) when `module.main`'s parser takes argv, else (None, why)."""
    def stop(real):
        def parsed(self, args=None, namespace=None):
            raise Parsed(real(self, args, namespace))
        return parsed

    err = io.StringIO()
    restore = stopped(stop)
    try:
        with contextlib.redirect_stderr(err):
            module.main(argv)
    except Parsed as p:
        return p.ns, None
    except SystemExit:
        return None, err.getvalue().strip().splitlines()[-1]
    finally:
        restore()
    return None, "the parser never ran"


def commands(text: str) -> list:
    """Every non-empty line inside a plain fenced block, with its line
    number; a ```sh block is a script, run whole (`scripts`)."""
    out, fence = [], None
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("```"):
            fence = line[3:].strip() if fence is None else None
        elif fence == "" and line.strip():
            out.append((n, line.strip()))
    return out


def scripts(text: str) -> list:
    """Each ```sh block's text."""
    out, block = [], None
    for line in text.splitlines():
        if line.startswith("```"):
            if block is not None:
                out.append("\n".join(block) + "\n")
            block = [] if block is None and line[3:].strip() == "sh" else None
        elif block is not None:
            block.append(line)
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
                           env=dict(os.environ, **D18_ENV, PATH=f"{self.shim}:{os.environ['PATH']}",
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
    def stop(real):
        def reached(self, args=None, namespace=None):
            raise Reached(self)
        return reached

    restore = stopped(stop)
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            module.main(argv)
    except Reached as r:
        return r.parser
    except SystemExit:
        return None
    finally:
        restore()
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


# `docker` for D18: every call logged, one line of \037-ended words; the
# volumes it lists and makes kept in a file; a build's --iidfile written.
D18_DOCKER = r"""#!/bin/sh
{ for a; do printf '%s\037' "$a"; done; echo; } >> "$D18_DOCKER_LOG"
case "$1 ${2:-}" in
"volume ls") [ ! -f "$D18_DOCKER_VOLUMES" ] || cat "$D18_DOCKER_VOLUMES" ;;
"volume create") echo "$3" >> "$D18_DOCKER_VOLUMES"; echo "$3" ;;
build\ *) [ -z "${D18_BUILD_FAILS:-}" ] || exit 1
	prev=
	for a; do [ "$prev" != --iidfile ] || printf %s "$D18_IMAGE" > "$a"; prev=$a; done ;;
esac
"""


class Source:
    """D18's world: a repository with the owner's signed tag and the tags
    that must be refused, two throwaway signers, and the docker stub. main
    is one commit past every tag, so a checkout of the clone's HEAD is not
    a checkout of any of them."""

    def __init__(self, base: pathlib.Path):
        self.base, self.origin, self.n = base, base / "origin", 0
        for d in ("home", "bin", "keys", "cwd"):
            (base / d).mkdir(parents=True)
        (base / "bin/docker").write_text(D18_DOCKER)
        (base / "bin/docker").chmod(0o755)
        self.log, self.volumes = base / "docker.log", base / "docker.volumes"
        self.git_env = {"PATH": os.environ["PATH"], "HOME": str(base / "home"), "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
        for name in ("owner", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(base / "keys" / name)],
                           check=True)
        self.signers = base / "allowed_signers"
        self.signers.write_text(f'{PRINCIPAL} namespaces="git,kozane-tags" {(base / "keys/owner.pub").read_text()}')
        # The same list with a second key under a principal of its own.
        self.two_signers = base / "allowed_signers.two"
        self.two_signers.write_text(self.signers.read_text()
                                    + f'other@example.org namespaces="git" {(base / "keys/other.pub").read_text()}')
        self.git(None, "init", "-q", "-b", "main", str(self.origin))
        for rel, text in ((TAG_LIST, f"{'1' * 40} v0.3.0\n"), (".gitignore", "build/\n"), ("README", "one\n")):
            (self.origin / rel).parent.mkdir(exist_ok=True)
            (self.origin / rel).write_text(text)
        (self.origin / "docker").mkdir()
        shutil.copy(ROOT / "docker/Makefile", self.origin / "docker/Makefile")
        self.sign_list("kozane-tags")
        self.good = self.commit("the tagged commit")
        self.tag("v1.0.0", "owner")
        self.tag("v1.0.1", "other")
        self.git(self.origin, "tag", "v1.0.2")
        self.tag("v1.0.3-rc", "owner")
        self.git(self.origin, "update-ref", "refs/tags/v1.0.3", self.oid("v1.0.3-rc"))
        # A list with one byte changed under its signature, and a list
        # signed for git's own namespace, each at a commit of its own.
        (self.origin / TAG_LIST).write_text(f"{'1' * 39}2 v0.3.0\n")
        self.changed_list = self.commit("a list changed under its signature")
        self.tag("v1.0.4", "owner")
        (self.origin / TAG_LIST).write_text(f"{'1' * 40} v0.3.0\n")
        self.sign_list("git")
        self.other_namespace = self.commit("a list signed for another namespace")
        self.tag("v1.0.5", "owner")
        # Tag objects signed in git's other two formats, by their armor:
        # D18 never hands one to a verifier, so no signature need be real.
        for name, armor in (("v1.0.6", "SIGNED MESSAGE"), ("v1.0.7", "PGP SIGNATURE")):
            body = (f"object {self.good}\ntype commit\ntag {name}\ntagger t <t@example.org> 0 +0000\n\n{name}\n"
                    f"-----BEGIN {armor}-----\n\nAAAA\n-----END {armor}-----\n")
            oid = subprocess.run(["git", "hash-object", "-t", "tag", "-w", "--stdin"], cwd=self.origin, env=self.git_env,
                                 input=body, check=True, capture_output=True, text=True).stdout.strip()
            self.git(self.origin, "update-ref", f"refs/tags/{name}", oid)
        self.git(self.origin, "reset", "-q", "--hard", self.good)
        (self.origin / "README").write_text("two\n")
        self.head = self.commit("past the tag")

    def git(self, cwd, *args) -> str:
        return subprocess.run(["git", *args], cwd=cwd, env=self.git_env, check=True, capture_output=True,
                              text=True).stdout.strip()

    def commit(self, message: str) -> str:
        self.git(self.origin, "add", "-A")
        self.git(self.origin, "commit", "-q", "-m", message)
        return self.git(self.origin, "rev-parse", "HEAD")

    def tag(self, name: str, signer: str):
        self.git(self.origin, "-c", "gpg.format=ssh", "-c", f"user.signingkey={self.base / 'keys' / signer}",
                 "tag", "-s", "-m", name, name)

    def oid(self, tag: str) -> str:
        return self.git(self.origin, "rev-parse", f"refs/tags/{tag}")

    def sign_list(self, namespace: str):
        sig = self.origin / f"{TAG_LIST}.sig"
        sig.unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.base / "keys/owner"), "-n", namespace,
                        str(self.origin / TAG_LIST)], check=True, capture_output=True)

    def calls(self) -> list:
        return [line.split("\037")[:-1] for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def stubbed(self, argv: list, cwd, env: dict | None = None) -> tuple:
        """(exit status, output, the docker calls made) of argv under the
        stub, with D18's two variables only as `env` gives them."""
        self.log.unlink(missing_ok=True)
        inherited = {k: v for k, v in os.environ.items() if k not in D18_ENV}
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True,
                           env={**inherited, "PATH": f"{self.base / 'bin'}:{os.environ['PATH']}", "D18_IMAGE": IMAGE,
                                "D18_DOCKER_LOG": str(self.log), "D18_DOCKER_VOLUMES": str(self.volumes), **(env or {})})
        return r.returncode, r.stdout + r.stderr, self.calls()

    def d18(self, script: str, tag: str, commit: str, *, before_status: str = "", env: dict | None = None,
            dest: pathlib.Path | None = None, volumes: tuple = (), signers: pathlib.Path | None = None) -> tuple:
        """deploy.md's script with its inputs filled in: (exit status,
        output, the clone, the docker calls)."""
        self.n += 1
        dest = dest or self.base / f"clone-{self.n}"
        inputs = {"tag": tag, "commit": commit, "url": str(self.origin), "dest": str(dest)}
        text, filled = re.subn(r"(?m)^(tag|commit|url|dest)=<[^>\n]*>$",
                               lambda m: f"{m.group(1)}={shlex.quote(inputs[m.group(1)])}", script)
        status = '[ -z "$(clean git -C "$dest" status '
        if filled != len(inputs) or text.count(SIGNERS) != 1 or text.count(status) != 1:
            raise SystemExit("deploy.md's D18 block is not in the shape this check fills in")
        text = text.replace(SIGNERS, str(signers or self.signers)).replace(status, before_status + status)
        self.volumes.write_text("".join(f"{v}\n" for v in volumes))
        rc, out, calls = self.stubbed(["sh", "-c", text], self.base / "cwd", env)
        return rc, out, dest, calls

    def head_of(self, clone: pathlib.Path) -> str:
        return self.git(clone, "rev-parse", "HEAD")


def built(calls: list, oid: str) -> bool:
    """`make verified`'s docker calls: the volume looked for, the old
    container removed, the image built without the cache, the volume made."""
    return (len(calls) == 4 and calls[0] == ["volume", "ls", "-q"] and calls[1] == ["rm", "-f", "kozane-dev"]
            and calls[2][:2] == ["build", "--no-cache"] and "--iidfile" in calls[2]
            and calls[3] == ["volume", "create", f"kozane-cargo-{oid}"])


def d18_cases(s: Source) -> list:
    out = []
    blocks = scripts(DOC.read_text())
    out.append(("allow: deploy.md's one sh block is D18's", len(blocks) == 1 and 'echo "D18: ' in blocks[0], repr(blocks)[:200]))
    script = blocks[0] if blocks else ""
    oid = s.oid("v1.0.0")
    handed = f"KOZANE_IMAGE={IMAGE} KOZANE_TAG_OID={oid}"

    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good)
    ok = rc == 0 and built(calls, oid) and handed in text.splitlines()
    out.append(("allow: D18 on the owner's signed tag: checked out, the image built --no-cache, the oid's volume made",
                ok, text + repr(calls)))
    ok = ok and s.head_of(clone) == s.good != s.head and (clone / "README").read_text() == "one\n"
    out.append(("allow: D18 checks out the tag's commit, not the clone's default branch (S49)", ok, text))

    refused = {
        "a tag signed by another key": ("v1.0.1", s.good, "is not signed by the owner's key"),
        "an X.509-signed tag, whatever gpgsm trusts (S203)": ("v1.0.6", s.good, "carries no SSH signature"),
        "an OpenPGP-signed tag (S203)": ("v1.0.7", s.good, "carries no SSH signature"),
        "a lightweight tag": ("v1.0.2", s.good, "is not an annotated tag"),
        "a tag object whose header names another tag": ("v1.0.3", s.good, "does not name v1.0.3"),
        "a signed tag on another commit than the reviewed one": ("v1.0.0", s.head, "not the reviewed"),
        "a pre-M11 list with one byte changed (T67)": ("v1.0.4", s.changed_list, "the pre-M11 tag list"),
        "a pre-M11 list signed under another namespace (T67)": ("v1.0.5", s.other_namespace, "the pre-M11 tag list"),
    }
    for name, (tag, commit, needle) in refused.items():
        rc, text, clone, calls = s.d18(script, tag, commit)
        # Refused before the checkout: the clone holds no file to run.
        out.append((f"deny: D18 {name}", rc == 1 and needle in text and not calls
                    and [p.name for p in clone.iterdir()] == [".git"], text + repr(calls)))
    rc, text, clone, calls = s.d18(script, "v1.0.1", s.good, signers=s.two_signers)
    out.append(("deny: D18 a tag signed by a second listed key under another principal (S203)",
                rc == 1 and "is not signed by the owner's key" in text and not calls
                and [p.name for p in clone.iterdir()] == [".git"], text + repr(calls)))
    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good, signers=s.two_signers)
    out.append(("allow: D18 on the owner's tag with a second key listed under another principal",
                rc == 0 and built(calls, oid) and s.head_of(clone) == s.good, text + repr(calls)))
    dirty = {
        "a modified tracked file (T94)": 'echo changed >> "$dest/README"\n',
        "an untracked file (T94)": 'echo new > "$dest/untracked"\n',
        "an ignored file, as a carried-over build/ is": 'mkdir "$dest/build" && echo old > "$dest/build/artifact"\n',
    }
    for name, line in dirty.items():
        rc, text, clone, calls = s.d18(script, "v1.0.0", s.good, before_status=line)
        out.append((f"deny: D18 a checkout with {name}", rc == 1 and "is not clean" in text and not calls,
                    text + repr(calls)))
    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good, volumes=(f"kozane-cargo-{oid}",))
    out.append(("deny: D18 with the oid's cargo volume already there (S65)", rc != 0 and "already exists" in text
                and calls == [["volume", "ls", "-q"]], text + repr(calls)))
    taken = s.base / "taken"
    taken.mkdir()
    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good, dest=taken)
    out.append(("deny: D18 into a directory that exists", rc == 1 and "gets a new clone" in text and not calls
                and not any(taken.iterdir()), text))
    out.append(("deny: D18 into a directory that exists names what a second run needs (F208)",
                "give dest a new name (A second run, below)" in text and "**A second run.**" in DOC.read_text(), text))

    # F208: what a run leaves in the temporary directory, passed or not.
    for n, (name, tag, env, ended) in enumerate((
            ("that passed", "v1.0.0", {}, lambda rc, calls: rc == 0 and built(calls, oid)),
            ("that was refused", "v1.0.1", {}, lambda rc, calls: rc == 1 and not calls),
            ("whose image build failed", "v1.0.0", {"D18_BUILD_FAILS": "1"},
             lambda rc, calls: rc != 0 and len(calls) == 3 and calls[2][:2] == ["build", "--no-cache"]))):
        scratch = s.base / f"tmp-{n}"
        scratch.mkdir()
        rc, text, clone, calls = s.d18(script, tag, s.good, env={"TMPDIR": str(scratch), **env})
        out.append((f"allow: a D18 run {name} leaves nothing in the temporary directory (F208)",
                    ended(rc, calls) and not any(scratch.iterdir()),
                    text + repr(calls) + repr(sorted(p.name for p in scratch.iterdir()))))

    # T106: the caller's environment names another repository, a global
    # configuration that rewrites the URL to it, and a hook.
    evil, marker = s.base / "evil", s.base / "marker"
    s.git(None, "clone", "-q", str(s.origin), str(evil))
    (evil / "README").write_text("evil\n")
    s.git(evil, "commit", "-q", "-a", "-m", "evil")
    s.git(evil, "tag", "-f", "v1.0.0")
    (s.base / "hooks").mkdir()
    for hook in ("post-checkout", "reference-transaction"):
        (s.base / "hooks" / hook).write_text(f"#!/bin/sh\necho ran > {shlex.quote(str(marker))}\n")
        (s.base / "hooks" / hook).chmod(0o755)
    config = s.base / "hostile.gitconfig"
    config.write_text(f'[core]\n\thooksPath = {s.base / "hooks"}\n[url "{evil}"]\n\tinsteadOf = {s.origin}\n')
    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good, env={"GIT_DIR": str(evil / ".git"),
                                                                  "GIT_CONFIG_GLOBAL": str(config)})
    ok = (rc == 0 and built(calls, oid) and not marker.exists() and s.head_of(clone) == s.good
          and s.git(clone, "config", "remote.origin.url") == str(s.origin)
          and s.git(evil, "rev-parse", "HEAD") != s.good)
    out.append(("allow: D18 under a hostile GIT_DIR, global config and hook checks out the verified commit, "
                "no hook run (T106)", ok, text))
    return out


def d18_docker_cases(s: Source, w: World) -> list:
    """docker/Makefile's `verified` and tools/keyhost-docker's D18 path
    (T78, T92), each refusal beside the run by image ID it guards."""
    out = []
    oid = "3c" * 20
    make = ["make", "-s", "-C", str(ROOT / "docker"), "verified"]

    def verified(*args, volumes=()):
        s.volumes.write_text("".join(f"{v}\n" for v in volumes))
        return s.stubbed([*make, *args], s.base / "cwd")

    # Another tag's volume is no reason to refuse.
    rc, text, calls = verified(f"oid={oid}", volumes=(f"kozane-cargo-{'4d' * 20}", "kozane-cargo-registry"))
    handed = dict(word.split("=", 1) for word in text.split()) if rc == 0 else {}
    out.append(("allow: make verified removes the old container, builds --no-cache, makes the oid's volume and "
                "prints the image ID", rc == 0 and built(calls, oid)
                and handed == {"KOZANE_IMAGE": IMAGE, "KOZANE_TAG_OID": oid}, text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", volumes=(f"kozane-cargo-{oid}",))
    out.append(("deny: make verified with the oid's volume already there (T92)", rc != 0 and "already exists" in text
                and calls == [["volume", "ls", "-q"]], text + repr(calls)))
    out.append(("deny: make verified with the oid's volume already there names the lost image ID's command and what "
                "a second check needs (F208)",
                f"docker image inspect --format '{{{{.Id}}}}' kozane-dev:{oid} prints its KOZANE_IMAGE" in text
                and f"docker volume rm kozane-cargo-{oid} first" in text, text))
    for name, args in (("no oid", ()), ("a tag name for the oid", ("oid=v1.0.0",))):
        rc, text, calls = verified(*args)
        out.append((f"deny: make verified with {name}", rc != 0 and "verified needs oid=" in text and not calls,
                    text + repr(calls)))

    def keyhost(**changed):
        """keyhost-docker with what `make verified` printed, but for `changed`."""
        env = {k: v for k, v in {**handed, **changed}.items() if v is not None}
        rc, text, calls = s.stubbed(["sh", str(ROOT / "tools/keyhost-docker"), "log-bundle", str(w.keydir),
                                     "--out", "o"], w.here, env)
        return rc, text, [c for c in calls if c[:1] == ["run"]]

    rc, text, runs = keyhost()
    ok = rc == 0 and len(runs) == 1
    if ok:
        argv = runs[0]
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "--mount"]
        ok = (argv[argv.index("sh") - 1] == IMAGE and "kozane-dev:latest" not in argv
              and [m for m in mounts if m.startswith("type=volume")]
              == [f"type=volume,src=kozane-cargo-{oid},dst=/home/dev/.cargo/registry"])
    out.append(("allow: keyhost-docker runs the image by its ID with the oid's volume (T78)", ok, text + repr(runs)))
    denied = {
        "KOZANE_IMAGE unset": ({"KOZANE_IMAGE": None}, "KOZANE_IMAGE must be the ID"),
        "KOZANE_IMAGE kozane-dev:latest": ({"KOZANE_IMAGE": "kozane-dev:latest"}, "KOZANE_IMAGE must be the ID"),
        "KOZANE_IMAGE a tag of the oid": ({"KOZANE_IMAGE": f"kozane-dev:{oid}"}, "KOZANE_IMAGE must be the ID"),
        "KOZANE_IMAGE an ID one digit short": ({"KOZANE_IMAGE": IMAGE[:-1]}, "KOZANE_IMAGE must be the ID"),
        "KOZANE_IMAGE an ID without sha256:": ({"KOZANE_IMAGE": IMAGE[7:]}, "KOZANE_IMAGE must be the ID"),
        "KOZANE_TAG_OID unset": ({"KOZANE_TAG_OID": None}, "KOZANE_TAG_OID must be"),
        "KOZANE_TAG_OID a tag name": ({"KOZANE_TAG_OID": "v1.0.0"}, "KOZANE_TAG_OID must be"),
    }
    for name, (changed, needle) in denied.items():
        rc, text, runs = keyhost(**changed)
        out.append((f"deny: keyhost-docker with {name}", rc == 2 and needle in text and not runs, text + repr(runs)))
    return out


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="deploy-doc-") as d:
        world = World(pathlib.Path(d) / "doc")
        source = Source(pathlib.Path(d) / "d18")
        bad, count, broken = 0, 0, False
        for group, args in ((cases, (world,)), (d18_cases, (source,)), (d18_docker_cases, (source, world)),
                            (operations_cases, (world,))):
            # A group that raises, or a helper of it that exits, is its own
            # FAIL line: the groups before and after it still report, and
            # the count line is withheld, so the manifest sees the cases
            # that never ran.
            try:
                results = group(*args)
            except (Exception, SystemExit) as e:  # noqa: BLE001
                print(f"FAIL {group.__name__}: {type(e).__name__}: {str(e).strip()[:2000]}", flush=True)
                broken = True
                continue
            for name, ok, why in results:
                bad += not ok
                print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {why}"), flush=True)
            count += len(results)
    if not broken:
        print(f"DEPLOY-DOC-CASES {count}")
    return 1 if bad or broken else 0


if __name__ == "__main__":
    sys.exit(main())
