"""docs/operations/deploy.md against the tools it names (M10 deploy code
review F7): every command in a fenced block is parsed by its tool's own
argparse, host-setup's arguments pass its `check_args`, and a docker
wrapper's line runs through the wrapper's guards under a `docker` stub.
A fenced line naming no known tool is refused, so a new step cannot slip
past unchecked.

Placeholders are filled in: `<NODEDIR>` and `<KEYDIR>` with directories,
`<n>` with a port, `<boot>` with a boot ID, `X` with a commit, `<its
sha256>` and `<digest it printed>` with a digest, any other `<...>` with a relative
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
EXTERNAL = {"kzc", "systemctl", "ssh", "ssh-keygen"}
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
# The monitor host's custodian account (deploy.md 12.6).
CUSTODIAN = "kozane-mon"


def load(name: str):
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(ROOT / "tools" / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def argv_main(main):
    """main(argv) for a tool whose main() parses sys.argv (selftest-split)."""
    def run(argv):
        saved = sys.argv
        sys.argv = [saved[0], *argv]
        try:
            return main()
        finally:
            sys.argv = saved
    return run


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
    number; a ```sh block is a script, run whole (`scripts`), and a plain
    block that starts with `[Unit]` a unit (check-pins P41; its
    ExecStart= lines are `unit_cases`')."""
    out, fence, block = [], None, []
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("```"):
            if fence == "" and not (block and block[0][1] == "[Unit]"):
                out += block
            fence, block = (line[3:].strip() if fence is None else None), []
        elif fence == "" and line.strip():
            block.append((n, line.strip()))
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
    line = re.sub(r"<boot>", "ab" * 16, line)
    line = re.sub(r"<(its sha256|digest it printed)>", "ab" * 32, line)
    line = re.sub(r"<[^>]* address>", "192.0.2.13", line)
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


# keyhost-docker's checkout guard reads its checkout's .git/config as a
# file, then asks git about the checkout (`-C <checkout>`) with a cleared
# environment. The checkout is one of the test's own beside the stub, as
# `git init` makes it (a self-test copy of the repository has no .git),
# holding keyhost-docker: the guard judges its .git for real. The stub
# answers a clean checkout at the tag; every other git call is the real
# one.
CHECKOUT_GIT = r"""#!/bin/sh
if [ "${1:-}" = -C ] && [ "${2:-}" = "__REPO__" ]; then
	case " $* " in
	*" rev-parse --verify -q HEAD "* | *"^{commit} "*) echo c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0 ;;
	*" cat-file -t "*) echo tag ;;
	*" read-tree HEAD "* | *" status "* | *" for-each-ref "*) ;;
	*" --absolute-git-dir "*) echo "__REPO__/.git" ;;
	*) echo "stub git: $*" >&2; exit 125 ;;
	esac
	exit
fi
exec __GIT__ "$@"
"""


def checkout_git(bin_dir: pathlib.Path) -> pathlib.Path:
    """The stub in bin_dir and the checkout it answers for, beside it."""
    repo = bin_dir.parent / "checkout"
    (repo / "tools").mkdir(parents=True)
    shutil.copy2(ROOT / "tools/keyhost-docker", repo / "tools/keyhost-docker")
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True,
                   env=dict({k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
                            HOME=str(bin_dir.parent), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"))
    (bin_dir / "git").write_text(CHECKOUT_GIT.replace("__REPO__", str(repo)).replace("__GIT__", shutil.which("git")))
    (bin_dir / "git").chmod(0o755)
    return repo


class World:
    def __init__(self, base: pathlib.Path):
        self.here, self.nodedir, self.keydir = base / "here", base / "node", base / "keys"
        for d in (self.here, self.nodedir, self.keydir / "public"):
            d.mkdir(parents=True)
        (self.keydir / "public/roster.sha256").write_text("ab" * 32 + "\n")
        # The submitter key init's --submitter-key kept outside KEYDIR, as
        # the config names it: the online commands' submit phase mounts it.
        submitter = base / "submitter"
        submitter.write_text("SYNTHETIC\n")
        pathlib.Path(f"{submitter}.pub").write_text("SYNTHETIC\n")
        (self.keydir / "sigsum-submit.toml").write_text(f'key = "{submitter}"\n')
        self.shim, self.log = base / "bin", base / "docker.argv"
        self.shim.mkdir()
        # `volume ls` lists the two volumes `make verified` made for D18_ENV's
        # oid, `image inspect` names D18_ENV's image as that oid's image's
        # Id and fails for any other subject (TA11-9); no kozane-st exists.
        # The last call's words in DOC_DOCKER_LOG; the last run of a tool
        # (/work/tools/...) also in DOC_DOCKER_LOG.tool.
        (self.shim / "docker").write_text('#!/bin/sh\nfor a; do printf "%s\\0" "$a"; done > "$DOC_DOCKER_LOG"\n'
                                          'case " $* " in *" /work/tools/"*) cp "$DOC_DOCKER_LOG" '
                                          '"$DOC_DOCKER_LOG.tool" ;; esac\n'
                                          'case "$1 ${2:-}" in\n'
                                          '"volume ls") printf "kozane-cargo-%s\\nkozane-tools-%s\\n" '
                                          '"$KOZANE_TAG_OID" "$KOZANE_TAG_OID" ;;\n'
                                          + IMAGE_INSPECT_SH.format(image="$KOZANE_IMAGE") + NO_WORKER_SH +
                                          '"run "*)\n' + CHECKED_SH + ';;\nesac\n')
        (self.shim / "docker").chmod(0o755)
        self.checkout = checkout_git(self.shim)
        self.modules = {}

    def module(self, name: str):
        if name not in self.modules:
            self.modules[name] = load(name)
            if name in ("selftest-split", "release.py", "provision"):
                self.modules[name].main = argv_main(self.modules[name].main)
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
        pathlib.Path(f"{self.log}.tool").unlink(missing_ok=True)
        r = subprocess.run(["sh", str((self.checkout if tool == "tools/keyhost-docker" else ROOT) / tool), *argv],
                           cwd=self.here, capture_output=True, text=True,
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
        # The monitor host's custodian runs as kozane-mon (M11 ops
        # automation plan C4); no other sudo form is a step.
        if words[:3] == ["sudo", "-u", CUSTODIAN] and len(words) > 3:
            words = words[3:]
        if words[0] in EXTERNAL:
            return None
        if words[0] not in TOOLS:
            return f"{words[0]} is no tool this check knows"
        name = TOOLS[words[0]]
        if words[0].endswith("-docker"):
            why = self.wrapper(words[0], words[1:])
            if why:
                return why
            # What the wrapper hands the tool, the flags it adds included
            # (keyhost-docker names release's launcher and record).
            handed = pathlib.Path(f"{self.log}.tool")
            argv = handed.read_bytes().split(b"\0")[:-1] if handed.exists() else []
            tool = f"/work/tools/{name}".encode()
            if tool in argv:
                words = [words[0], *(a.decode() for a in argv[argv.index(tool) + 1:])]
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
    # T11-10: its inline spans naming a tool name that tool's subcommands
    # and flags, as the operations documents' do; each deny one span of the
    # doc's own changed.
    text = DOC.read_text()
    out += inline_cases(w, "deploy.md", text)
    for name, old, new, needle in (
            ("a release.py subcommand it lacks", "`release.py launcher-record`", "`release.py launcher-records`",
             "release.py has no subcommand launcher-records"),
            ("a client-setup subcommand it lacks", "`client-setup build`", "`client-setup built`",
             "client-setup has no subcommand built")):
        got = [why for _, ok, why in inline_cases(w, "deploy.md", text.replace(old, new)) if not ok]
        out.append((f"deny: deploy.md inline: {name}", text.count(old) == 1 and len(got) == 1 and needle in got[0],
                    repr(got)))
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
#   tool has and only flags that subcommand takes. tools/provision's
#   steps are written inline: a span of it giving a flag its parser
#   requires is a command line, checked whole as a fenced one. `policy`
#   (Rust, no argparse) is held to the usage in tools/policy/src/main.rs's
#   header, read from the source; a usage that cannot be read fails each
#   span by name. A span led by `tools/<name>` that is no tool here fails.
#   Not checked: `make <target>` (the Makefile's targets, not a parser's),
#   `mksecrets` and `release` (Rust tools named by a subcommand only, or
#   their output), a bare `provision <step>` (host-setup's step, named
#   without it), and the gateway's console lines `policy logged`.
# - Past its parser, a tool's own rule decides (as host-setup's check_args
#   does): install-ship's ship_conf, monitorhost's check_url,
#   provision's check_pin and record_keys_file (record and nv need
#   --expect-pin unless --policy-bin; nv needs --record-keys with its
#   sha256, the tracked file naming no fleet), and sigsum-monitor's count
#   of positional arguments, read from its source.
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
              "tools/sigsum-submit": "sigsum-submit", "tools/provision": "provision"})
INLINE = {t: name for name in ("host-setup", "host-check", "sigsum-monitor", "monitorhost", "capture-ship", "nodehost",
                               "keyhost", "rebuild", "audit-verify", "sigsum-submit")
          for t in (name, f"tools/{name}")}
INLINE.update({"tools/keyhost-docker": "keyhost", "tools/nodehost-docker": "nodehost"})
# T11-10: the tools deploy.md's spans name beside those.
INLINE.update({t: name for name in ("client-setup", "release.py") for t in (name, f"tools/{name}")})
# FT13-3: the provisioning steps and the policy tool the runbook names.
INLINE.update({"tools/provision": "provision", "policy": "policy", "tools/policy": "policy"})
WHOLE = ("provision",)
POLICY = ROOT / "tools/policy/src/main.rs"
# The gateway's console lines, not the tool.
CONSOLE = ("policy logged",)
MONITOR = ROOT / "tools/sigsum-monitor"
MONITOR_NEEDS = {
    "init": ("--release-keys", "--ack-signers", "--record-keys", "--roster-sha256"),
    "enrol": ("--pub",),
    "clear": ("--reason",),
    "drop-spool": ("--to", "--reason"),
    "reanchor": ("--to", "--reason"),
    "enrol-rebuilder": ("--pub", "--pub-fingerprint", "--submitter", "--submitter-fingerprint"),
    "backfill-acks": ("--reason",),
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
        if name == "provision" and hasattr(ns, "expect_pin"):
            if ns.expect_pin is None:
                module.check_pin(ns, None, None)
            if hasattr(ns, "record_keys") and (ns.record_keys is None) != (ns.record_keys_sha256 is None):
                module.record_keys_file(ns, None)
            if hasattr(ns, "record_keys") and ns.record_keys is None:
                return "provision nv needs --record-keys and --record-keys-sha256: the tracked record keys name no fleet"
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


def policy_usage(source: str) -> dict:
    """{command: its flags} from the `policy ...` usage lines of
    tools/policy/src/main.rs's header; `ledger`'s commands as `ledger
    <command>`, a flag-only command (`--genesis-pin`) as itself."""
    usage = {}
    for line in source.splitlines():
        words = line.split()
        if words[:2] != ["//!", "policy"] or len(words) < 3:
            continue
        command = " ".join(words[2:4]) if words[2] == "ledger" else words[2]
        flags = {m[1] for m in (FLAG.fullmatch(x.strip("[]().,;:'\"")) for x in words[3:]) if m}
        usage.setdefault(command, set()).update(flags)
    return usage


def policy_unparsed(source: str, rust: str) -> list:
    """The flags of policy's usage (a flag-only command's own included)
    that no `"--flag"` literal in its non-test source takes (T14-10)."""
    usage = policy_usage(source)
    flags = set().union(*usage.values(), (c for c in usage if c.startswith("--")))
    return sorted(f for f in flags if f'"{f}"' not in rust)


def policy_problem(words: list, source: str) -> str | None:
    """None when the span's command and flags are in policy's usage, else
    why not."""
    usage = policy_usage(source)
    if not usage:
        return f"{words[0]}: no usage could be read from {POLICY.relative_to(ROOT)}"
    command = " ".join(words[1:3]) if words[1] == "ledger" and len(words) > 2 else words[1]
    if command not in usage and not (command == "ledger" and any(c.startswith("ledger ") for c in usage)):
        return f"policy has no subcommand {command}"
    known = set().union(*(f for c, f in usage.items() if c == command or c.startswith(f"{command} ")))
    for word in words[1:]:
        m = FLAG.fullmatch(word.strip("[]().,;:'\""))
        if m and m[1] != command and m[1] not in known:
            return f"policy {command} takes no {m[1]}"
    return None


def inline_problem(w: World, span: str) -> str | None:
    """None when the span's subcommand and flags are its tool's, else why
    not."""
    words = span.split()
    if INLINE[words[0]] == "policy":
        return policy_problem(words, POLICY.read_text())
    parser = parser_of(w.module(INLINE[words[0]]), words[1:2])
    if parser is None:
        return f"{words[0]}'s parser never ran"
    required = {s for a in parser._actions if a.required for s in a.option_strings}
    if INLINE[words[0]] in WHOLE and any(word in required for word in words):
        return w.check(m11_fill(span))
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
        if len(words) > 1 and (words[0] in INLINE or words[0].startswith("tools/")) and span not in seen \
                and not span.startswith(CONSOLE):
            seen.add(span)
            why = inline_problem(w, span) if words[0] in INLINE else f"{words[0]} is no tool this check knows"
            out.append((f"allow: {name} names `{span}`", why is None, f"line {n}: {why}"))
    return out


def m11_fill(line: str) -> str:
    return line.replace("<gen>:<offset>", "3:4096").replace("<keys>", "<KEYDIR>")


def ack_block(text: str) -> str | None:
    """The runbook's one ```sh block signing a release's ack, as sh reads
    it, or None."""
    found = ["\n".join(line for _, line in body) for _, info, body in blocks(text) if info == "sh"]
    found = [b for b in found if f"-n {load('sigsum-monitor').ACK_NAMESPACE}" in b]
    return found[0] if len(found) == 1 else None


def acked(script: str) -> tuple:
    """(signed, verified, output): `script` run in a release directory with
    `<ack key>` a fresh key's path, its ack.sig checked as `sigsum-monitor
    ack` checks it: ssh-keygen -Y verify under the ack namespace over the
    checksum sigsum-monitor's release_entry takes (T11-9)."""
    with tempfile.TemporaryDirectory(prefix="ack-") as d:
        d = pathlib.Path(d)
        rel = d / "release"
        rel.mkdir()
        manifest, sig = f"SYNTHETIC manifest\ncommit={COMMIT}\n".encode(), bytes(range(256))
        (rel / "manifest").write_bytes(manifest)
        (rel / "manifest.sig").write_bytes(sig)
        monitor = load("sigsum-monitor")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "owner", "-f", str(d / "ack")], check=True)
        # The allowed-signers line as keyhost init writes it (`owner <pub>`,
        # no namespaces= option); the namespace is sigsum-monitor ack's own.
        (d / "ack.allowed-signers").write_text(f"owner {(d / 'ack.pub').read_text().strip()}\n")
        r = subprocess.run(["sh", "-c", script.replace("<ack key>", str(d / "ack"))], cwd=rel, capture_output=True)
        if r.returncode or not (rel / "ack.sig").is_file():
            return False, False, (r.stdout + r.stderr).decode(errors="replace")
        data, _ = monitor.release_entry(rel, 0)
        v = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(d / "ack.allowed-signers"), "-I",
                            monitor.ack_principal(d), "-n", monitor.ACK_NAMESPACE, "-s", str(rel / "ack.sig")],
                           input=data, capture_output=True)
        return True, v.returncode == 0, (r.stdout + r.stderr + v.stdout + v.stderr).decode(errors="replace")


def ack_cases() -> list:
    """T11-9: the runbook's ack block run as written, and with its domain's
    NUL dropped, which signs another digest."""
    name = "allow: peer-policy-runbook.md's ack block signs what sigsum-monitor ack verifies"
    script = ack_block((ROOT / "docs/operations/peer-policy-runbook.md").read_text())
    if script is None:
        return [(name, False, "not one ```sh block signing under sigsum-monitor's ACK_NAMESPACE")]
    signed, verified, text = acked(script)
    out = [(name, signed and verified, text)]
    dropped = script.replace("kozane-release-v1\\0", "kozane-release-v1")
    signed, verified, text = acked(dropped)
    out.append(("deny: the ack block without the domain's NUL signs a digest that does not verify",
                dropped != script and signed and not verified, text))
    return out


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
    out += ack_cases()

    ship = ("host-setup install-ship --gateway gw1 --island <island address> --island-port <n> --hop-user kozane-hop "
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
    out += provision_policy_cases(w)
    return out


def provision_policy_cases(w: World) -> list:
    """FT13-3: each deny one span of the runbook's own changed; the
    runbook as it is passes (operations_cases)."""
    out = []
    text = (ROOT / "docs/operations/peer-policy-runbook.md").read_text()
    record = "--node <name> --expect-pin <roster.sha256> --out <name>.record`"
    keys = "--slot-a slot-a.bin --record-keys <file> --record-keys-sha256 <its sha256> --expect-pin <roster.sha256>`"
    for name, old, new, needle in (
            ("--record-keys on provision record", record,
             "--node <name> --expect-pin <roster.sha256> --record-keys <file> --out <name>.record`",
             "unrecognized arguments: --record-keys"),
            ("provision record without --expect-pin", record, "--node <name> --out <name>.record`",
             "needs --expect-pin"),
            ("provision nv without --expect-pin", keys,
             "--slot-a slot-a.bin --record-keys <file> --record-keys-sha256 <its sha256>`", "needs --expect-pin"),
            ("provision nv without --record-keys", keys, "--slot-a slot-a.bin --expect-pin <roster.sha256>`",
             "nv needs --record-keys and --record-keys-sha256"),
            ("provision nv with --record-keys alone", keys,
             "--slot-a slot-a.bin --record-keys <file> --expect-pin <roster.sha256>`", "come together"),
            ("a policy flag its usage lacks", "`policy diff --ledger <replica> --draft draft.bin`",
             "`policy diff --ledger <replica> --drafts draft.bin`", "policy diff takes no --drafts"),
            ("a policy subcommand its usage lacks", "`policy roster-digest roster.toml`",
             "`policy roster-digests roster.toml`", "policy has no subcommand roster-digests"),
            ("a policy ledger subcommand its usage lacks", "`policy ledger init --dir",
             "`policy ledger create --dir", "policy has no subcommand ledger create"),
            ("a tools/ command no tool here names", "`tools/provision nv --delete-keys`",
             "`tools/provisions nv --delete-keys`", "tools/provisions is no tool this check knows")):
        got = [why for _, ok, why in inline_cases(w, "peer-policy-runbook.md", text.replace(old, new)) if not ok]
        out.append((f"deny: peer-policy-runbook.md inline: {name}", text.count(old) == 1 and len(got) == 1
                    and needle in got[0], repr(got)))
    why = policy_problem(["policy", "verify"], "")
    out.append(("deny: a policy span when policy's usage cannot be read", why is not None
                and "no usage could be read from tools/policy/src/main.rs" in why, why))
    # The runbook is held to the usage comment; the comment to the parser.
    source = POLICY.read_text()
    rust = "".join(f.read_text() for f in sorted(POLICY.parent.glob("*.rs")) if f.name != "tests.rs")
    unparsed = policy_unparsed(source, rust)
    out.append(("allow: every flag in policy's usage is one its source parses", bool(policy_usage(source))
                and unparsed == [], repr(unparsed)))
    unparsed = policy_unparsed(source + "//!   policy diff --ledger <dir> --never-parsed\n", rust)
    out.append(("deny: a flag in policy's usage that its source does not parse", unparsed == ["--never-parsed"],
                repr(unparsed)))
    return out


# ------------------------------------------------------ review finding T10-9
#
# selftest-workers.md against the two tools a run names. Every indented
# line or inline span that runs tools/selftest-split is held to its parser
# (a line parsed whole, a span's subcommand and flags as INLINE's are).
# From "## A run" on, every ssh to `<worker>` is a request to the worker's
# forced command and goes to the real tools/selftest-worker: a request it
# takes gets as far as docker, here a stub that marks the call and fails.
# `C` is the commit.

WORKERS_DOC = ROOT / "docs/operations/selftest-workers.md"
SPLIT = ("selftest-split", "tools/selftest-split")
INLINE.update(dict.fromkeys(SPLIT, "selftest-split"))
SESSION = "## A run"


def worker_request(w: World, request: str) -> str | None:
    """None when tools/selftest-worker takes `request`, else what it said."""
    base = w.shim.parent / "worker"
    for d in ("bin", "dir/git", "dir/clone"):
        (base / d).mkdir(parents=True, exist_ok=True)
    (base / "dir/git/HEAD").touch()
    (base / "bin/docker").write_text('#!/bin/sh\n: > "$DOC_WORKER_DOCKER"\nexit 1\n')
    (base / "bin/docker").chmod(0o755)
    ran = base / "docker-ran"
    ran.unlink(missing_ok=True)
    r = subprocess.run(["sh", str(ROOT / "tools/selftest-worker")], capture_output=True, text=True,
                       stdin=subprocess.DEVNULL,
                       env=dict(os.environ, PATH=f"{base / 'bin'}:{os.environ['PATH']}", SSH_ORIGINAL_COMMAND=request,
                                KOZANE_SELFTEST_DIR=str(base / "dir"), DOC_WORKER_DOCKER=str(ran)))
    if (base / "dir/lock").is_dir():
        (base / "dir/lock").rmdir()
    return None if ran.exists() else (r.stdout + r.stderr).strip() or f"exited {r.returncode}"


def request_of(words: list) -> str | None:
    """The request an ssh command's words send to `<worker>`, `C` made the
    commit; None for no ssh to `<worker>`."""
    if words[:1] != ["ssh"] or "ph-worker" not in words:
        return None
    sent = words[words.index("ph-worker") + 1:]
    sent = sent[:sent.index("<")] if "<" in sent else sent
    return " ".join(COMMIT if word == "C" else word for word in " ".join(sent).split())


def workers_doc_cases(w: World, text: str) -> list:
    out, runs, requests = [], 0, 0
    session = text.find(f"\n{SESSION}")
    session_line = text.count("\n", 0, session) + 2 if session >= 0 else None
    for n, line in enumerate(text.splitlines(), 1):
        asks = session_line is not None and n >= session_line and "<worker>" in line
        if not line.startswith("    ") or not ("selftest-split" in line or asks):
            continue
        for words in fill(line, w.nodedir, w.keydir):
            split = [i for i, word in enumerate(words) if word in SPLIT]
            request = request_of(words) if asks else None
            if split:
                runs += 1
                _, why = parse(w.module("selftest-split"), words[split[0] + 1:])
                out.append((f"allow: selftest-workers.md {line.strip()}", why is None, f"line {n}: {why}"))
            elif "selftest-split" in " ".join(words):
                out.append((f"allow: selftest-workers.md {line.strip()}", False, f"line {n}: names selftest-split, runs none"))
            if request is not None:
                requests += 1
                why = worker_request(w, request)
                out.append((f"allow: selftest-workers.md asks a worker `{request}`", why is None, f"line {n}: {why}"))
    for n, span in spans(text):
        if session_line is not None and n >= session_line and "<worker>" in span:
            request = request_of(fill(span, w.nodedir, w.keydir)[-1])
            if request is not None:
                requests += 1
                why = worker_request(w, request)
                out.append((f"allow: selftest-workers.md asks a worker `{request}`", why is None, f"line {n}: {why}"))
    out += inline_cases(w, "selftest-workers.md", text)
    out.append(("reads: selftest-workers.md runs selftest-split and asks a worker", runs > 0 and requests > 0,
                f"{runs} selftest-split lines, {requests} requests"))
    return out


def workers_cases(w: World) -> list:
    text = WORKERS_DOC.read_text()
    out = workers_doc_cases(w, text)
    denials = {
        "a selftest-split subcommand it lacks": (
            "selftest-split pack build/st-C/inputs.tar", "selftest-split bundle build/st-C/inputs.tar", "invalid choice"),
        "a selftest-split flag it lacks": (
            "selftest-split merge build/", "selftest-split merge --all build/", "unrecognized arguments: --all"),
        "a line naming selftest-split that runs none": (
            "tools/selftest-split merge", "tools/selftest-split.py merge", "runs none"),
        "an inline selftest-split flag it lacks":("--instance 1,...,8", "--only 1,...,8", "takes no --only"),
        "a worker verb it lacks": ('"status C"', '"state C"', "unknown request"),
        "a worker start with instances past its count": (
            '"start C rest 12 9,10,11,12"', '"start C rest 8 9,10,11,12"', "instances must be numbers 1-8"),
        "a worker log without its count": ('"log C rest 9 12"', '"log C rest 9"', "usage: log"),
        "an inline worker verb it lacks": ("<worker> stop`", "<worker> halt`", "unknown request"),
        "no session section to read requests from": (SESSION, "## Run", "0 requests"),
    }
    for name, (old, new, needle) in denials.items():
        if text.count(old) != 1:
            out.append((f"deny: selftest-workers.md with {name}", False, f"{old!r} is not once in the doc"))
            continue
        failed = [(case, why) for case, ok, why in workers_doc_cases(w, text.replace(old, new)) if not ok]
        out.append((f"deny: selftest-workers.md with {name}", len(failed) == 1 and needle in str(failed[0][1]),
                    repr(failed)))
    return out


# ------------------------------------------- M11 ops automation plan C4, C16
#
# deploy.md's step 14 and what C9 found (K3, K4), against the tools:
#
# - The drivers' command lines parse with their tools' own parsers, as
#   every other line does; a `sudo -u kozane-mon` prefix (the monitor
#   host's custodian) is dropped, any other sudo is no step.
# - Each unit's `ExecStart=` that runs a tool (`/usr/bin/python3 -I
#   <checkout>/tools/<tool> ...`) and each launchd job's `sh -c` command
#   (`python3 -I tools/<tool> ...`, `&&`-joined) is a command line too.
# - The allowed_signers line names the owner's principal and exactly the
#   namespaces the tools verify under: verify-tag's own `verify("<ns>"`
#   calls, hostspec's EVIDENCE_NAMESPACE and sigsum-monitor's
#   BUNDLE_NAMESPACE (K3: the first gateway host's lacked one).
# - Each driver config block is its tool's CONF_KEYS in order
#   (hostspec.parse_kv); keyhost-ops' and rebuild-ops' own read_conf take
#   it, placeholders filled with absolute paths and a fingerprint.
# - The hop's Match block holds every directive of the rehearsal's hop
#   block, as tools/monitorhost writes it, with its value (PermitOpen's
#   port being the inbox port), and a ForceCommand (K3).

import html  # noqa: E402

import hostspec  # noqa: E402

DRIVERS = ("verify-tag", "gateway-ops", "keyhost-ops", "rebuild-ops", "preflight")
TOOLS.update({f"tools/{name}": name for name in DRIVERS})
# The repin units' ExecStart= (A0 H3) name host-setup and monitorhost by
# their checkout path, as the units do.
TOOLS.update({"tools/host-setup": "host-setup", "tools/monitorhost": "monitorhost"})
INLINE.update({t: name for name in DRIVERS for t in (name, f"tools/{name}")})
SIGNERS_LINE = re.compile(r'^\s*(\S+) namespaces="([^"]*)" ', re.M)
CONFIGS = (("/etc/kozane/gateway-ops.conf", "gateway-ops"), ("~/.config/kozane/keyhost.conf", "keyhost-ops"),
           ("~/.config/kozane/rebuild.conf", "rebuild-ops"))
FINGERPRINT_FILL = "SHA256:" + "A" * 43
HOP_PORT = "<inbox port>"


def text_block_after(text: str, marker: str) -> str | None:
    """The body of the first ```text block after `marker`'s first place."""
    at = text.find(marker)
    start = text.find("\n```text\n", at) if at >= 0 else -1
    end = text.find("\n```\n", start + 1) if start >= 0 else -1
    return text[start + len("\n```text\n"):end + 1] if end >= 0 else None


def signer_namespaces() -> set:
    """What the tools verify the owner's signatures under."""
    source = (ROOT / "tools/verify-tag").read_text()
    return (set(re.findall(r'\bverify\("([a-z0-9-]+)"', source))
            | {load("sigsum-monitor").BUNDLE_NAMESPACE}
            | {re.search(r'^EVIDENCE_NAMESPACE = "([^"]+)"$', (ROOT / "tools/hostspec.py").read_text(), re.M)[1]})


def signers_problem(text: str) -> str | None:
    lines = SIGNERS_LINE.findall(text)
    if len(lines) != 1:
        return f"{len(lines)} allowed_signers lines with namespaces=, not one"
    principal, names = lines[0]
    want = signer_namespaces()
    if principal != PRINCIPAL:
        return f"the principal is {principal}, not {PRINCIPAL}"
    if set(names.split(",")) != want or len(names.split(",")) != len(want):
        return f"namespaces {names}, the tools verify under {','.join(sorted(want))}"
    return None


def config_problem(w: World, text: str, path: str, tool: str) -> str | None:
    body = text_block_after(text, f"`{path}`")
    if body is None:
        return f"no ```text block after `{path}`"
    filled = body.replace("<KEYDIR>", str(w.keydir)).replace("<NODEDIR>", str(w.nodedir))
    filled = re.sub(r"<[^>]*fingerprint>", FINGERPRINT_FILL, filled)
    filled = re.sub(r"<([^>]*)>", lambda m: "ph-" + re.sub(r"[^a-z0-9.]+", "-", m[1].lower()).strip("-"), filled)
    module = w.module(tool)
    try:
        hostspec.parse_kv(filled, module.CONF_KEYS)
    except ValueError as e:
        return f"{path}: {e}"
    if tool == "gateway-ops":
        return None
    conf = w.here / f"{tool}.conf"
    conf.write_text(filled)
    try:
        module.read_conf(conf)
    except module.Refused as e:
        return str(e)
    return None


def driver_commands(text: str) -> list:
    """(line, command) of each unit ExecStart= and launchd `sh -c` segment
    that runs a tool, as `tools/<tool> args`; a malformed one as
    (line, None, why)."""
    out = []
    for n, info, body in blocks(text):
        lines = [s for _, s in body]
        if not info and lines[:1] == ["[Unit]"]:
            for m, line in body:
                if line.startswith("ExecStart=") and "/tools/" in line:
                    words = shlex.split(line[len("ExecStart="):])
                    if words[:2] != ["/usr/bin/python3", "-I"] or "/tools/" not in words[2]:
                        out.append((m, None, f"{line}: not /usr/bin/python3 -I <checkout>/tools/<tool>"))
                    else:
                        out.append((m, " ".join(["tools/" + words[2].split("/tools/")[-1], *words[3:]]), None))
        elif info == "text" and "<key>ProgramArguments</key>" in lines:
            args = [html.unescape(re.fullmatch(r"<string>(.*)</string>", s)[1]) for s in lines
                    if re.fullmatch(r"<string>(.*)</string>", s)]
            script = args[args.index("-c") + 1] if "-c" in args[:-1] else ""
            for segment in (s.strip() for s in script.split("&&")):
                if segment.startswith("cd "):
                    continue
                words = segment.split()
                if words[:2] != ["python3", "-I"] or not words[2:3] or not words[2].startswith("tools/"):
                    out.append((n, None, f"{segment!r}: not python3 -I tools/<tool>"))
                else:
                    out.append((n, " ".join(words[2:]), None))
    return out


def driver_command_cases(w: World, name: str, text: str) -> list:
    out = []
    for n, line, why in driver_commands(text):
        if line is not None:
            why = w.check(line)
        out.append((f"allow: {name} runs {line}", why is None, f"line {n}: {why}"))
    return out


def hop_directives(lines: list) -> dict:
    """{directive: value} of a Match block's indented lines."""
    return {d: v for d, _, v in (s.strip().partition(" ") for s in lines)}


def twin_hop() -> dict:
    text = load("monitorhost").loopback_sshd_text("/top", 51822)
    block = text.split(f"Match User {load('monitorhost').REHEARSAL_HOP}\n", 1)[1].split("\nMatch ")[0]
    found = hop_directives([s for s in block.splitlines() if s.startswith("    ")])
    found.pop("AuthorizedKeysFile", None)
    found["PermitOpen"] = found["PermitOpen"].replace("51822", HOP_PORT)
    return found


def hop_problem(text: str) -> str | None:
    body = text_block_after(text, "Match` block")
    if body is None or not body.startswith("Match User kozane-hop\n"):
        return "no ```text block opening `Match User kozane-hop`"
    doc = hop_directives([s for s in body.splitlines()[1:] if s.strip()])
    twin = twin_hop()
    if "ForceCommand" not in doc:
        return "the hop's Match block has no ForceCommand"
    differ = [f"{d} {v} (the doc: {doc.get(d)})" for d, v in twin.items() if d != "ForceCommand" and doc.get(d) != v]
    return f"the rehearsal's hop has {', '.join(differ)}" if differ else None


DOC_TOP, DOC_COMMIT = "/opt/kozane/<tag>", "<commit>"


def units_problem(text: str) -> str | None:
    """Each unit repin moves and the owner writes (the gateway host's
    verify-tag, repin, retire and prepare; the monitor host's verify-tag
    and repin) is in deploy.md as one block of exactly its render for the
    checkout of 14.2: repin moves only that text (A0 H3)."""
    hs, mh = load("host-setup"), load("monitorhost")
    want = {f"the gateway host's {n}": r(DOC_TOP, DOC_COMMIT) for n, r in hs.repin_units().items()
            if n != hs.LINK_SHIP_SERVICE}
    want.update({"the monitor host's verify-tag unit": mh.verify_tag_unit(DOC_TOP),
                 "the monitor host's repin unit": mh.repin_unit(DOC_TOP)})
    missing = [name for name, unit in want.items() if f"\n```\n{unit}```\n" not in text]
    return f"no block of exactly {', '.join(missing)}" if missing else None


def drivers_cases(w: World) -> list:
    text = DOC.read_text()
    out = driver_command_cases(w, "deploy.md", text)
    out.append(("reads: deploy.md's units and launchd job run verify-tag, gateway-ops and keyhost-ops",
                {c.split()[0] for _, c, _ in driver_commands(text) if c}
                >= {"tools/verify-tag", "tools/gateway-ops", "tools/keyhost-ops"}, repr(driver_commands(text))))
    why = signers_problem(text)
    out.append(("allow: deploy.md's allowed_signers line names every namespace the tools verify under", why is None, why))
    for path, tool in CONFIGS:
        why = config_problem(w, text, path, tool)
        out.append((f"allow: deploy.md's {path} is what {tool} reads", why is None, why))
    why = hop_problem(text)
    out.append(("allow: deploy.md's hop Match block holds the rehearsal hop's directives", why is None, why))
    why = units_problem(text)
    out.append(("allow: deploy.md's driver units are the texts host-setup and monitorhost repin render", why is None, why))

    # Each deny one piece of the doc's own changed.
    edits = {
        "the allowed_signers line without kozane-evidence (K3)": (
            "git,kozane-tags,kozane-evidence,kozane-bundle", "git,kozane-tags,kozane-bundle",
            signers_problem, "the tools verify under"),
        "the allowed_signers line without kozane-bundle": (
            "git,kozane-tags,kozane-evidence,kozane-bundle", "git,kozane-tags,kozane-evidence",
            signers_problem, "the tools verify under"),
        "the allowed_signers line under another principal": (
            'github.com@jpng.jp namespaces="git,', 'owner@example.org namespaces="git,', signers_problem,
            "not github.com@jpng.jp"),
        "the hop Match block without AllowTcpForwarding local (K3)": (
            "    AllowTcpForwarding local\n", "", hop_problem, "AllowTcpForwarding local"),
        "the hop Match block without ForceCommand": (
            "    ForceCommand exit 1\n", "", hop_problem, "no ForceCommand"),
        "the gateway's retire unit not starting prepare": (
            "OnSuccess=kozane-gateway-prepare.service\n", "", units_problem, "kozane-gateway-retire.service"),
        "the monitor's repin unit reading no verified.env": (
            "EnvironmentFile=/opt/kozane/verified.env\nExecStart=/usr/bin/python3 -I /opt/kozane/<tag>/tools/monitorhost",
            "ExecStart=/usr/bin/python3 -I /opt/kozane/<tag>/tools/monitorhost", units_problem,
            "the monitor host's repin unit"),
        "keyhost.conf without status_key": (
            "gateway=gw1\nstatus_key=<status-key-fingerprint>\n", "gateway=gw1\n",
            lambda t: config_problem(w, t, "~/.config/kozane/keyhost.conf", "keyhost-ops"), "expected exactly"),
        "keyhost.conf with a relative work directory": (
            "work=/Users/<you>/kozane-ops\nverified", "work=kozane-ops\nverified",
            lambda t: config_problem(w, t, "~/.config/kozane/keyhost.conf", "keyhost-ops"), "not an absolute path"),
        "gateway-ops.conf with two keys swapped": (
            "xchg_host=127.0.0.1\nxchg_port=22\n", "xchg_port=22\nxchg_host=127.0.0.1\n",
            lambda t: config_problem(w, t, "/etc/kozane/gateway-ops.conf", "gateway-ops"), "expected key xchg_host"),
        "rebuild.conf with its work inside KEYDIR": (
            "work=/Users/<you>/kozane-rebuild", "work=<KEYDIR>/work",
            lambda t: config_problem(w, t, "~/.config/kozane/rebuild.conf", "rebuild-ops"), "lie apart"),
    }
    for name, (old, new, judge, needle) in edits.items():
        why = judge(text.replace(old, new, 1)) if old in text else f"{old!r} is not in deploy.md"
        out.append((f"deny: deploy.md with {name}", why is not None and needle in why, why))
    for name, (old, new, needle) in {
            "a unit's ExecStart with a verify-tag flag it lacks": (
                "tools/verify-tag --latest --build\n", "tools/verify-tag --newest --build\n",
                "unrecognized arguments"),
            "a unit's ExecStart not run by python3 -I": (
                "ExecStart=/usr/bin/python3 -I /opt/kozane/<tag>/tools/gateway-ops prepare",
                "ExecStart=/usr/bin/python3 /opt/kozane/<tag>/tools/gateway-ops prepare", "not /usr/bin/python3 -I"),
            "the launchd job with a keyhost-ops subcommand it lacks": (
                "python3 -I tools/keyhost-ops release</string>", "python3 -I tools/keyhost-ops releases</string>",
                "invalid choice")}.items():
        changed = text.replace(old, new, 1)
        got = [why for _, ok, why in driver_command_cases(w, "deploy.md", changed) if not ok]
        out.append((f"deny: deploy.md with {name}", old in text and len(got) == 1 and needle in str(got[0]), repr(got)))
    denials = {
        "sudo as another account than the custodian": (
            "sudo -u root tools/sigsum-monitor clear --state <d> <key> --reason <r>", "no tool this check knows"),
        "sudo without -u": ("sudo tools/sigsum-monitor clear --state <d> <key> --reason <r>",
                            "no tool this check knows"),
        "a custodian's command its tool refuses": (
            "sudo -u kozane-mon tools/sigsum-monitor backfill-acks --state <d>", "backfill-acks needs --reason"),
        "a gateway-ops command it lacks": ("tools/gateway-ops rollback", "invalid choice"),
        "keyhost-ops floor without --min-release": ("tools/keyhost-ops floor", "--min-release"),
        "verify-tag install with --latest": ("tools/verify-tag install --tag <tag> --latest", "not allowed with"),
        "preflight for a role it lacks": ("tools/preflight relay", "invalid choice"),
        "rebuild-ops with a flag it lacks": ("tools/rebuild-ops run --all", "unrecognized arguments"),
        "install-exchange without --peer": ("host-setup install-exchange --expect-commit X", "--peer"),
    }
    for name, (line, needle) in denials.items():
        why = w.check(line)
        out.append((f"deny: {name}", why is not None and needle in why, why))
    return out



# A `docker run` given `--phase check` leaves --out/checked, as keyhost's
# check phase does: keyhost-docker hands it to the later phases.
CHECKED_SH = ('w= o= phase= prev=\n'
              'for a; do case "$prev" in -w) w=$a ;; --out) o=$a ;; --phase) phase=$a ;; esac; prev=$a; done\n'
              'if [ "$phase" = check ]; then case "$o" in /*) ;; *) o=$w/$o ;; esac; '
              'mkdir -p "$o" && echo SYNTHETIC > "$o/checked"; fi\n')


# `docker image inspect` answered for the D18 oid's image alone: any other
# subject or format is no image (TA11-9).
IMAGE_INSPECT_SH = ('"image inspect") [ "$*" = "image inspect --format {{{{.Id}}}} kozane-dev:$KOZANE_TAG_OID" ] '
                    '|| {{ echo "Error: No such image" >&2; exit 1; }}; echo "{image}" ;;\n')
# No self-test worker's container on the key host: keyhost-docker refuses
# while kozane-st exists (S11-2).
NO_WORKER_SH = ('"container inspect") [ "$*" = "container inspect --format {{.Name}} kozane-st" ] || exit 1; '
                'echo "Error: No such container: kozane-st" >&2; exit 1 ;;\n')


BUILDKIT = re.search(r"^buildkit := (\S+)$", (ROOT / "docker/Makefile").read_text(), re.M).group(1)

# `docker` for D18: every call logged, \037-ended words ended by \036 (a
# word may hold a newline: keyhost-docker's scripts); the volumes it lists
# and makes kept in a file; `buildx create` fails when D18_BUILDER_LEFT
# is set (a builder of that name exists); the first D18_BOOT_FAILS starts
# of the builder fail; the build cache records `buildx du` lists are
# D18_CACHE_LEFT's; a build's --iidfile written, but for the first
# D18_BUILD_FAILS builds, which fail.
D18_DOCKER = r"""#!/bin/sh
{ for a; do printf '%s\037' "$a"; done; printf '\036'; } >> "$D18_DOCKER_LOG"
case "$1 ${2:-}" in
"volume ls") [ ! -f "$D18_DOCKER_VOLUMES" ] || cat "$D18_DOCKER_VOLUMES" ;;
"volume create") echo "$3" >> "$D18_DOCKER_VOLUMES"; echo "$3" ;;
""" + IMAGE_INSPECT_SH.format(image="$D18_IMAGE") + NO_WORKER_SH + r""""run "*)
""" + CHECKED_SH + r""";;
"buildx create") [ -z "${D18_BUILDER_LEFT:-}" ] || exit 1 ;;
"buildx inspect") n=$(cat "$D18_DOCKER_LOG.boots" 2>/dev/null || echo 0); echo $((n + 1)) > "$D18_DOCKER_LOG.boots"
	[ "$n" -ge "${D18_BOOT_FAILS:-0}" ] || exit 1 ;;
"buildx rm") ;;
"buildx du") [ -z "${D18_CACHE_LEFT:-}" ] || echo "$D18_CACHE_LEFT" ;;
"buildx build") n=$(cat "$D18_DOCKER_LOG.builds" 2>/dev/null || echo 0); echo $((n + 1)) > "$D18_DOCKER_LOG.builds"
	[ "$n" -ge "${D18_BUILD_FAILS:-0}" ] || exit 1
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
        self.checkout = checkout_git(base / "bin")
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
        return [c.split("\037")[:-1] for c in self.log.read_text().split("\036")[:-1]] if self.log.exists() else []

    def stubbed(self, argv: list, cwd, env: dict | None = None) -> tuple:
        """(exit status, output, the docker calls made) of argv under the
        stub, with D18's two variables only as `env` gives them."""
        self.log.unlink(missing_ok=True)
        for counter in ("builds", "boots"):
            pathlib.Path(f"{self.log}.{counter}").unlink(missing_ok=True)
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


def built(calls: list, oid: str, tries: int = 1) -> bool:
    """`make verified`'s docker calls: the volumes looked for, the old
    container removed, the run's own builder made, started and found
    empty, the image built on it in `tries` tries, the registry's and the
    tools' volumes made, the builder removed."""
    return (len(calls) == 8 + tries and calls[0] == ["volume", "ls", "-q"] and calls[1] == ["rm", "-f", "kozane-dev"]
            and calls[2:5] == started(oid) and builds(calls[5:5 + tries], oid)
            and calls[5 + tries] == ["volume", "create", f"kozane-cargo-{oid}"]
            and calls[6 + tries] == ["volume", "create", f"kozane-tools-{oid}"]
            and calls[7 + tries] == removed(oid))


def started(oid: str, boots: int = 1) -> list:
    """The run's builder made from the pinned BuildKit image, started in
    `boots` tries, its build cache listed."""
    b = f"kozane-d18-{oid}"
    return ([["buildx", "create", "--name", b, "--driver", "docker-container", "--driver-opt", f"image={BUILDKIT}"]]
            + [["buildx", "inspect", "--builder", b, "--bootstrap"]] * boots
            + [["buildx", "du", "--builder", b, "--format", "{{.ID}}"]])


def removed(oid: str) -> list:
    return ["buildx", "rm", f"kozane-d18-{oid}"]


def builds(calls: list, oid: str) -> bool:
    """Each call a buildx build of the image on the run's builder, loaded
    into the local image store, its ID to an --iidfile."""
    return all(c[:4] == ["buildx", "build", "--builder", f"kozane-d18-{oid}"] and "--load" in c and "--iidfile" in c
               for c in calls)


def d18_cases(s: Source) -> list:
    out = []
    blocks = scripts(DOC.read_text())
    out.append(("allow: deploy.md's one sh block is D18's", len(blocks) == 1 and 'echo "D18: ' in blocks[0], repr(blocks)[:200]))
    script = blocks[0] if blocks else ""
    oid = s.oid("v1.0.0")
    handed = f"KOZANE_IMAGE={IMAGE} KOZANE_TAG_OID={oid}"

    rc, text, clone, calls = s.d18(script, "v1.0.0", s.good)
    ok = rc == 0 and built(calls, oid) and handed in text.splitlines()
    out.append(("allow: D18 on the owner's signed tag: checked out, the image built on a new, empty builder of its own, "
                "the oid's volume made",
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
    out.append(("deny: a second D18 run's refusal names what it needs (F208)",
                "give dest a new name (A second run, below)" in text and "**A second run.**" in DOC.read_text(), text))

    # F208: what a run leaves in the temporary directory, passed or not.
    for n, (name, tag, env, ended) in enumerate((
            ("that passed", "v1.0.0", {}, lambda rc, calls: rc == 0 and built(calls, oid)),
            ("that was refused", "v1.0.1", {}, lambda rc, calls: rc == 1 and not calls),
            ("whose image build failed", "v1.0.0", {"D18_BUILD_FAILS": "10"},
             lambda rc, calls: rc != 0 and len(calls) == 16 and builds(calls[5:15], oid)
             and calls[15] == removed(oid)))):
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

    def verified(*args, volumes=(), env=None):
        s.volumes.write_text("".join(f"{v}\n" for v in volumes))
        return s.stubbed([*make, *args], s.base / "cwd", env)

    # Another tag's volume is no reason to refuse.
    rc, text, calls = verified(f"oid={oid}", volumes=(f"kozane-cargo-{'4d' * 20}", "kozane-cargo-registry"))
    handed = dict(word.split("=", 1) for word in text.split()) if rc == 0 else {}
    out.append(("allow: make verified removes the old container, builds on a new, empty builder of its own, removes it, "
                "makes the oid's volume and prints the image ID", rc == 0 and built(calls, oid)
                and handed == {"KOZANE_IMAGE": IMAGE, "KOZANE_TAG_OID": oid}, text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", env={"D18_BUILD_FAILS": "9"})
    out.append(("allow: make verified builds again after a failed build, ten tries in all, on one builder",
                rc == 0 and built(calls, oid, tries=10) and "try 10 of 10 goes on from this run's layers" in text
                and f"KOZANE_IMAGE={IMAGE} KOZANE_TAG_OID={oid}" in text, text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", env={"D18_BUILD_FAILS": "10"})
    out.append(("deny: make verified whose build failed ten times makes no volume and prints no image ID",
                rc != 0 and len(calls) == 16 and builds(calls[5:15], oid) and calls[15] == removed(oid)
                and "failed 10 times; no volume made" in text and "KOZANE_IMAGE=" not in text, text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", env={"D18_CACHE_LEFT": "nbwazld6plw3383wqsmp4zusy"})
    out.append(("deny: make verified whose new builder holds a build cache record builds nothing and removes it "
                "(RM11-10)", rc != 0 and calls[2:] == [*started(oid), removed(oid)]
                and "holds build cache records" in text, text + repr(calls)))
    # The owner's review of the buildx du fix: DOCKER_BUILDKIT=0 sends
    # `docker build` and `docker builder prune` to the legacy builder.
    rc, text, calls = verified(f"oid={oid}", env={"DOCKER_BUILDKIT": "0"})
    out.append(("allow: make verified under DOCKER_BUILDKIT=0 makes, lists and builds through buildx, all on the "
                "run's own builder, the image loaded", rc == 0 and built(calls, oid), text + repr(calls)))
    # gx10 at b22c119: the docker driver's prune leaves the records images hold.
    out.append(("allow: make verified's BuildKit image is pinned by its digest",
                re.fullmatch(r"moby/buildkit:v[0-9.]+@sha256:[0-9a-f]{64}", BUILDKIT) is not None, BUILDKIT))
    rc, text, calls = verified(f"oid={oid}", env={"D18_BUILDER_LEFT": "1"})
    out.append(("deny: make verified with a builder of the run's name left builds nothing and names its removal",
                rc != 0 and calls[2:] == started(oid)[:1] and f"docker buildx rm kozane-d18-{oid}" in text,
                text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", env={"D18_BOOT_FAILS": "9"})
    out.append(("allow: make verified starts its builder again after a failed start, ten tries in all",
                rc == 0 and calls[2:14] == started(oid, boots=10) and "try 10 of 10" in text
                and f"KOZANE_IMAGE={IMAGE} KOZANE_TAG_OID={oid}" in text, text + repr(calls)))
    rc, text, calls = verified(f"oid={oid}", env={"D18_BOOT_FAILS": "10"})
    out.append(("deny: make verified whose builder did not start ten times builds nothing and removes it",
                rc != 0 and calls[2:] == [*started(oid, boots=10)[:11], removed(oid)]
                and "did not start 10 times; no volume made" in text, text + repr(calls)))
    for kind, name in (("cargo", "deny: make verified with the oid's cargo volume already there (T92)"),
                       ("tools", "deny: make verified with the oid's tools volume already there (T92)")):
        rc, text, calls = verified(f"oid={oid}", volumes=(f"kozane-{kind}-{oid}",))
        out.append((name, rc != 0 and "already exists" in text and calls == [["volume", "ls", "-q"]], text + repr(calls)))
    out.append(("deny: make verified with the oid's volume already there names the lost image ID's command and what "
                "a second check needs (F208)",
                f"docker image inspect --format '{{{{.Id}}}}' kozane-dev:{oid} prints its KOZANE_IMAGE" in text
                and f"docker volume rm kozane-cargo-{oid} kozane-tools-{oid} first" in text, text))
    for name, args in (("no oid", ()), ("a tag name for the oid", ("oid=v1.0.0",))):
        rc, text, calls = verified(*args)
        out.append((f"deny: make verified with {name}", rc != 0 and "verified needs oid=" in text and not calls,
                    text + repr(calls)))

    def keyhost(**changed):
        """keyhost-docker with what `make verified` printed, but for `changed`."""
        env = {k: v for k, v in {**handed, **changed}.items() if v is not None}
        s.volumes.write_text(f"kozane-cargo-{oid}\nkozane-tools-{oid}\n")
        rc, text, calls = s.stubbed(["sh", str(s.checkout / "tools/keyhost-docker"), "log-bundle", str(w.keydir),
                                     "--out", "o"], w.here, env)
        return rc, text, [c for c in calls if c[:1] == ["run"] and "--user" not in c]

    rc, text, runs = keyhost()
    volumes = [[argv[i + 1] for i, a in enumerate(argv) if a == "--mount" and argv[i + 1].startswith("type=volume")]
               for argv in runs]
    # fetch, build, then log-bundle's check, submit and finish phases.
    ok = (rc == 0 and len(runs) == 5 and all(IMAGE in argv and "kozane-dev:latest" not in argv for argv in runs)
          and volumes == [[f"type=volume,src=kozane-cargo-{oid},dst=/home/dev/.cargo/registry"],
                          [f"type=volume,src=kozane-cargo-{oid},dst=/home/dev/.cargo/registry",
                           f"type=volume,src=kozane-tools-{oid},dst=/work/build"],
                          *[[f"type=volume,src=kozane-tools-{oid},dst=/work/build,readonly"]] * 3])
    out.append(("allow: keyhost-docker runs the image by its ID with the oid's volumes (T78)", ok, text + repr(runs)))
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
                            (operations_cases, (world,)), (workers_cases, (world,)),
                            (drivers_cases, (world,))):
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
