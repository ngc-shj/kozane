"""Each check-pins rule must fire on a one-change mutation of the real repo
files and stay silent on the unmodified copy (plan C1/C2 acceptance).

Usage: python3 tests/tools/test_check_pins.py
Prints "CHECK-PINS-FIXTURES <n>" and exits non-zero on any mismatch.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/check-pins"
FILES = ["docker/Dockerfile", "Makefile", "rust-toolchain.toml", "Cargo.toml", "Cargo.lock", "policy/waivers.toml",
         "policy/verus-trusted.toml", ".cargo/config.toml",
         # P23: the allowlist and the files it lists that are not *.rs.
         "policy/old-name-allowlist", "tests/integration/run.py", "tests/tools/test_config_build.py",
         "tools/check-pins", "tests/tools/test_check_pins.py",
         # P24, P25: the boot path and the machine's one source.
         "support/u-boot/boot.cmd", "support/u-boot/kozane.config", "tools/vm.py",
         # P30: the release script that signs release_seq.
         "tools/release.py",
         # P32: the audit map and the self-test cases it cites (the
         # integration cases are run.py's, above; fixtures are copied below).
         "docs/operations/audit-map.md", "tools/check-selftest",
         # P36: the system file; P41: the host unit in host.md.
         "system/kozane.system", "docs/operations/host.md", "docs/operations/client.md",
         # P47: the frozen files that are not crates/limits' sources.
         "tools/measure.py",
         # P48: the files M11's forbidden patterns name.
         "tools/host-setup", "tools/monitorhost", "tools/rebuild", "tools/sigsum-monitor", "tools/keyhost-docker",
         "docker/Makefile", "tools/xfer.py", "tools/exchange",
         # P49: the pre-M11 tag list and its signature.
         "docs/kozane-release-tags-pre-m11.txt", "docs/kozane-release-tags-pre-m11.txt.sig",
         # P1, P2, P50: the monitor host's Dockerfile.
         "docker/Dockerfile.monitor"]
# P35, P36: the SDK files the rules read, copied into each tree's sdk/.
SDK = pathlib.Path(os.environ.get("MICROKIT_SDK", "/nonexistent-sdk"))
SDK_FILES = ["kozane-virt.dtb", "board/kozane_virt_aarch64_el1/release/address_space_constants.json"]
# P7's cases run on a tree whose crates/ is replaced by a synthetic one.
# P7 is enforced, so they need no --enforce-pending.
ENFORCE: list = []


def rules_fired(tree: pathlib.Path, args=()) -> set:
    out = subprocess.run([sys.executable, str(TOOL), "--root", str(tree), "--sdk", str(tree / "sdk"), *args],
                         capture_output=True, text=True)
    fired = {line.split()[0] for line in out.stdout.splitlines() if line[:1] == "P"}
    if bool(fired) != (out.returncode == 1):
        raise SystemExit(f"exit status {out.returncode} disagrees with output {fired}")
    return fired


def copy_tree(dst: pathlib.Path):
    for f in FILES:
        (dst / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / f, dst / f)
    # Sources only: P7-P10 read *.rs and Cargo.toml, P3 reads Cargo.toml;
    # P13 and P15 also read tools/ (its *.rs and the tool workspaces' locks).
    for top in ("crates", "tools"):
        for src in (ROOT / top).rglob("*"):
            rel = src.relative_to(ROOT)
            wanted = src.suffix == ".rs" or src.name == "Cargo.toml" or (top == "tools" and src.name == "Cargo.lock")
            if src.is_file() and wanted and "target" not in rel.parts:
                (dst / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, dst / rel)
    # P32: the tool fixtures the audit map cites.
    for src in (ROOT / "tests/tools").glob("*.py"):
        shutil.copy(src, dst / "tests/tools" / src.name)
    # P38-P40: the client and launcher workspaces' sources and locks.
    for top in ("client", "host"):
        for src in (ROOT / top).rglob("*"):
            rel = src.relative_to(ROOT)
            if src.is_file() and "target" not in rel.parts and (src.suffix in (".rs", ".service")
                                                                 or src.name in ("Cargo.toml", "Cargo.lock")):
                (dst / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(src, dst / rel)
    for f in SDK_FILES:
        (dst / "sdk" / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(SDK / f, dst / "sdk" / f)
    # P33, P34: the Rosenpass vectors and the rosenpass-wire seeds.
    for src in [*(ROOT / RP_VECTORS).glob("*"), *(ROOT / RP_SEEDS).glob("seed-*")]:
        (dst / src.relative_to(ROOT)).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src, dst / src.relative_to(ROOT))


def write(path: pathlib.Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def plant(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)

def append(path: pathlib.Path, text: str):
    if not path.exists():
        raise SystemExit(f"fixture target missing: {path}")
    path.write_text(path.read_text() + text)


def synthetic_crates(t: pathlib.Path, lib: str = "pub fn f() {}\n"):
    shutil.rmtree(t / "crates")
    write(t / "crates/demo/Cargo.toml", '[package]\nname = "demo"\nversion = "0.1.0"\n')
    write(t / "crates/demo/src/lib.rs", lib)


def lock_cmr(t: pathlib.Path, version: str = "2.0.2"):
    """Locks cmr again (the live tree no longer does, after the M4 cut-over)."""
    lock_cmr_at(t / "Cargo.lock", version)


def lock_cmr_at(lock: pathlib.Path, version: str = "2.0.2"):
    append(lock, f'\n[[package]]\nname = "classic-mceliece-rust"\nversion = "{version}"\n'
                 'source = "registry+https://github.com/rust-lang/crates.io-index"\n')


# SC23 as the live policy lists it (closed since M4).
SC23 = '[[waivers]]\nid = "SC23"\nowner = "M4"\nstatus = "closed"\n'
SECRET = "\npub struct Secret<const N: usize>([u8; N]);\n"
# P32: the audit map, and a table of its shape with one row to cite from.
RP_VECTORS = "crates/rosenpass-core/tests/vectors"
RP_SEEDS = "crates/rosenpass-wire/src/__fuzz__/tests__parsers_never_panic_and_round_trip/corpus"
RP_STATE = "crates/rosenpass-core/src/initiator_state.rs"
AUDIT_MAP = "docs/operations/audit-map.md"
AUDIT_ROW = "\n| Question | Mechanism | Evidence | Test |\n|---|---|---|---|\n| q | m | e | {} |\n"


def edit(path: pathlib.Path, old: str, new: str):
    text = path.read_text()
    if old not in text:
        raise SystemExit(f"fixture anchor not found in {path.name}: {old!r}")
    path.write_text(text.replace(old, new, 1))


def add_region(t: pathlib.Path, name: str, phys: str):
    """A device region in the system file (P36 reads only phys_addr)."""
    edit(t / "system/kozane.system", '    <memory_region name="uart_mmio" ',
         f'    <memory_region name="{name}" size="0x1000" phys_addr="{phys}" />\n    <memory_region name="uart_mmio" ')


def patch_bytes(path: pathlib.Path, old: bytes, new: bytes):
    data = path.read_bytes()
    if data.count(old) != 1:
        raise SystemExit(f"fixture anchor not found once in {path.name}: {old!r}")
    path.write_bytes(data.replace(old, new))


def bump_lock(path: pathlib.Path, name: str, version: str):
    edit(path, f'name = "{name}"\nversion = "{version}"\n', f'name = "{name}"\nversion = "{version}9"\n')


def resign_tag_list(t: pathlib.Path, namespace: str = "kozane-tags"):
    """The tag list signed again, by a key made here (P49)."""
    key, sig = t / "throwaway-key", t / f"{TAG_LIST}.sig"
    sig.unlink()
    for argv in (["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                 ["ssh-keygen", "-q", "-Y", "sign", "-f", str(key), "-n", namespace, str(t / TAG_LIST)]):
        subprocess.run(argv, check=True, capture_output=True)
    key.unlink()
    key.with_suffix(".pub").unlink()


HOST_UNIT = "docs/operations/host.md"
TAG_LIST = "docs/kozane-release-tags-pre-m11.txt"
MONITOR = "tools/sigsum-monitor"
MONITOR_DOCKERFILE = "docker/Dockerfile.monitor"
MONITORHOST = "tools/monitorhost"
REBUILD = "tools/rebuild"
CPU = "crates/cpu/src/lib.rs"
LAWS_CHECK = "tools/laws/src/check.rs"
SDK_CONSTANTS = "sdk/board/kozane_virt_aarch64_el1/release/address_space_constants.json"


def move_startup_after_extend(path: pathlib.Path):
    edit(path, "tpm2 startup TPM2_SU_CLEAR || REFUSE\n", "")
    edit(path, "tpm2 pcr_extend 8 0x6fb00000 || REFUSE\n",
         "tpm2 pcr_extend 8 0x6fb00000 || REFUSE\ntpm2 startup TPM2_SU_CLEAR || REFUSE\n")


# A case that changes a file P47 freezes (the Dockerfile, the toolchain,
# .cargo/config.toml) fires P47 beside its own rule.
CASES = [
    ("clean copy passes", set(), lambda t: None),
    ("P1 download without hash check", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", 'echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \\\n', "")),
    ("P1 hash check names a different file", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", 'echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -',
                    'echo "$RUSTUP_SHA256  /tmp/other" | sha256sum -c -')),
    ("P1 download without -o", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", "WORKDIR /work",
                    "RUN curl -sSfLO https://example.invalid/x; \\\n    echo 0  x | sha256sum -c -\nWORKDIR /work")),
    ("P1 curl with URL before options", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", 'curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org',
                    'curl "https://example.invalid/x" -o /tmp/x; curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org')),
    ("P1 ADD from URL", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", "WORKDIR /work", "ADD https://example.invalid/x /x\nWORKDIR /work")),
    ("P1 git clone", {"P1", "P47"},
     lambda t: edit(t / "docker/Dockerfile", "WORKDIR /work", "RUN git clone https://example.invalid/r\nWORKDIR /work")),
    ("P2 download piped to shell", {"P2", "P47"},
     lambda t: edit(t / "docker/Dockerfile", "WORKDIR /work",
                    "RUN curl -sSf https://example.invalid/x.sh | sh; \\\n    sha256sum -c /dev/null\nWORKDIR /work")),
    # P1, P2 over the monitor host's Dockerfile (not frozen: no P47).
    ("P1 download without hash check in Dockerfile.monitor", {"P1"},
     lambda t: edit(t / MONITOR_DOCKERFILE, 'echo "$GO_SHA256  /tmp/go.tar.gz" | sha256sum -c -; \\\n', "")),
    ("P2 download piped to shell in Dockerfile.monitor", {"P2"},
     lambda t: edit(t / MONITOR_DOCKERFILE, "COPY . /src\n",
                    "RUN curl -sSf https://example.invalid/x.sh | sh; \\\n    sha256sum -c /dev/null\nCOPY . /src\n")),
    ("P3 git dep without rev", {"P3"},
     lambda t: edit(t / "Cargo.toml", 'rev = "86a0dbf4f53e6766734331c5df61851489ed38a1", default-features', "default-features")),
    ("P3 git dep with branch", {"P3"},
     lambda t: edit(t / "Cargo.toml", 'rev = "86a0dbf4f53e6766734331c5df61851489ed38a1", default-features',
                    'rev = "86a0dbf4f53e6766734331c5df61851489ed38a1", branch = "main", default-features')),
    ("P4 toolchain mismatch", {"P4", "P47"},
     lambda t: edit(t / "rust-toolchain.toml", "nightly-2026-08-21", "nightly-2026-08-22")),
    ("P5 shell not bash", {"P5"}, lambda t: edit(t / "Makefile", "SHELL := bash", "SHELL := sh")),
    ("P5 no pipefail", {"P5"},
     lambda t: edit(t / "Makefile", ".SHELLFLAGS := -euo pipefail -c", ".SHELLFLAGS := -c")),
    ("P5 masked exit", {"P5"},
     lambda t: edit(t / "Makefile", "\ttools/check-manifest tests/manifest.txt $(counts)",
                    "\ttools/check-manifest tests/manifest.txt $(counts) || true")),
    ("P5 '|| :' at end of line", {"P5"},
     lambda t: edit(t / "Makefile", "\ttools/check-manifest tests/manifest.txt $(counts)",
                    "\ttools/check-manifest tests/manifest.txt $(counts) || :")),
    ("P5 '||:'", {"P5"},
     lambda t: edit(t / "Makefile", "\ttools/check-manifest tests/manifest.txt $(counts)",
                    "\ttools/check-manifest tests/manifest.txt $(counts) ||:")),
    ("P5 '+-' prefix", {"P5"}, lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\t+-rm -rf $(BUILD)")),
    ("P5 whitespace before '@-'", {"P5"}, lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\t @-rm -rf $(BUILD)")),
    ("P5 '(cmd || true)'", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\t(rm -rf $(BUILD) || true)")),
    ("P5 '-' after a backslash followed by a space", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\techo x \\ \n\t-rm -rf $(BUILD)")),
    ("P5 '-' after an even number of backslashes", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\techo x \\\\\n\t-rm -rf $(BUILD)")),
    ("allow '-' on a true continuation line", set(),
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf \\\n\t\t-- $(BUILD)")),
    ("P5 '|| \\' then 'true' on the next line", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) || \\\n\t\ttrue")),
    ("P5 MAKEFLAGS -i on a continuation line", {"P5"},
     lambda t: edit(t / "Makefile", "BUILD ?= build", "MAKEFLAGS += \\\n\t-i\nBUILD ?= build")),
    ("P5 '|' split across a continuation", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) |\\\n\t| true")),
    ("P5 'true' split across a continuation", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) || tr\\\n\tue")),
    ("P5 '|| exit 00'", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) || exit 00")),
    ("P5 .RECIPEPREFIX", {"P5"}, lambda t: edit(t / "Makefile", "BUILD ?= build", ".RECIPEPREFIX = >\nBUILD ?= build")),
    ("P5 inline recipe '; -cmd'", {"P5"}, lambda t: edit(t / "Makefile", "clean:\n", "x: ; -false\nclean:\n")),
    ("allow inline recipe without prefix", set(), lambda t: edit(t / "Makefile", "clean:\n", "x: ; echo ok\nclean:\n")),
    ("P5 MAKEFLAGS -k after a backslash with no space", {"P5"},
     lambda t: edit(t / "Makefile", "BUILD ?= build", "MAKEFLAGS += -s\\\n-k\nBUILD ?= build")),
    ("P5 '|| exit 0'", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) || exit 0")),
    ("allow '|| exit 1' and ':' in a URL", set(),
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\trm -rf $(BUILD) || exit 1\n\t@echo http://x:80")),
    ("P5 ignore prefix", {"P5"},
     lambda t: edit(t / "Makefile", "\trm -rf $(BUILD)", "\t-rm -rf $(BUILD)")),
    ("P5 .IGNORE", {"P5"}, lambda t: edit(t / "Makefile", "clean:\n", ".IGNORE:\nclean:\n")),
    # P6: SC23 bound to cmr (any version) in Cargo.lock; waivers.toml must parse.
    # The live tree no longer locks cmr (M4 cut-over), so the locked cases
    # inject it, and P13 (cmr is gone) fires on each of them too.
    ("cmr locked and SC23 open: only P13", {"P13"},
     lambda t: (lock_cmr(t), edit(t / "policy/waivers.toml", SC23, SC23.replace('"closed"', '"open"')))),
    ("P6 cmr locked and SC23 absent", {"P6", "P13"},
     lambda t: (lock_cmr(t), edit(t / "policy/waivers.toml", SC23, ""))),
    ("P6 cmr locked and SC23 closed", {"P6", "P13"},
     lambda t: (lock_cmr(t), edit(t / "policy/waivers.toml", SC23, SC23))),
    ("allow neither cmr nor SC23", set(), lambda t: edit(t / "policy/waivers.toml", SC23, "")),
    ("P6 cmr at another version and SC23 absent", {"P6", "P13"},
     lambda t: (lock_cmr(t, "2.0.3"), edit(t / "policy/waivers.toml", SC23, ""))),
    # P13 on its own: a dependency key and a `use`.
    ("P13 cmr as a dependency key", {"P13"},
     lambda t: edit(t / "crates/pqkey-core/Cargo.toml", "[dependencies]\n",
                    '[dependencies]\nclassic-mceliece-rust = "=2.0.2"\n')),
    ("P13 use classic_mceliece_rust", {"P13"},
     lambda t: append(t / "crates/pqkey-core/src/lib.rs", "\nuse classic_mceliece_rust as cmr;\n")),
    ("allow classic_mceliece_rust in a comment", set(),
     lambda t: append(t / "crates/pqkey-core/src/lib.rs", "\n// once classic_mceliece_rust::decapsulate\n")),
    # P13 reaches tools/ too (M4 plan C11): rp-vectors' own lock, and code.
    ("P13 cmr in rp-vectors' lock", {"P13"}, lambda t: lock_cmr_at(t / "tools/rp-vectors/Cargo.lock")),
    ("P13 extern crate classic_mceliece_rust in a tool", {"P13"},
     lambda t: append(t / "tools/rp-vectors/src/main.rs", "\nextern crate classic_mceliece_rust;\n")),
    ("P13 a classic_mceliece_rust:: path in a tool", {"P13"},
     lambda t: append(t / "tools/mksecrets/src/main.rs", "\nfn f() { classic_mceliece_rust::x(); }\n")),
    ("allow classic_mceliece_rust in a tool's comment", set(),
     lambda t: append(t / "tools/mksecrets/src/main.rs", "\n// replaced classic_mceliece_rust::decapsulate in M4\n")),
    # P16 fails closed too: it cannot find what it binds.
    ("P6 Cargo.lock without [[package]] tables", {"P6", "P16"},
     lambda t: (t / "Cargo.lock").write_text("version = 4\n")),
    ("P6 Cargo.lock not UTF-8", {"P6", "P16", "P39"}, lambda t: (t / "Cargo.lock").write_bytes(b"version = 4\n\xff\n")),
    ("P6 Cargo.lock package without a name", {"P6", "P16"},
     lambda t: (t / "Cargo.lock").write_text('version = 4\n[[package]]\nversion = "1"\n')),
    ("P6 waivers.toml missing", {"P6"}, lambda t: (t / "policy/waivers.toml").unlink()),
    ("P6 waivers.toml unparsable", {"P6"}, lambda t: edit(t / "policy/waivers.toml", SC23, SC23 + "status = \n")),
    ("P6 waiver status neither open nor closed", {"P6"},
     lambda t: edit(t / "policy/waivers.toml", SC23, SC23.replace('"closed"', '"waived"'))),
    ("P6 waiver with an unknown key", {"P6"},
     lambda t: edit(t / "policy/waivers.toml", SC23, SC23 + 'expires = "never"\n')),
    ("P6 waiver id listed twice", {"P6"}, lambda t: edit(t / "policy/waivers.toml", SC23, SC23 + "\n" + SC23)),
    # P7: on synthetic crates.
    ("allow synthetic crates without psk_mix", set(), lambda t: synthetic_crates(t), ENFORCE),
    ("P7 psk_mix identifier", {"P7"}, lambda t: synthetic_crates(t, "pub fn psk_mix() {}\n"), ENFORCE),
    ("P7 PSK_MIX constant", {"P7"}, lambda t: synthetic_crates(t, "pub const LABEL_PSK_MIX: u64 = 2;\n"), ENFORCE),
    ("P7 PskMix in a comment", {"P7"}, lambda t: synthetic_crates(t, "// then PskMix on accept\n"), ENFORCE),
    ("P7 psk_mix in a Cargo.toml", {"P7"},
     lambda t: (synthetic_crates(t), append(t / "crates/demo/Cargo.toml", "[features]\npsk-mix = []\npsk_mix = []\n")),
     ENFORCE),
    # P8: crate sources and manifests, never Cargo.lock.
    ("P8 getrandom in a crate source", {"P8"},
     lambda t: append(t / "crates/wire/src/lib.rs", "\nuse getrandom::fill;\n")),
    ("P8 thread_rng in a crate source", {"P8"},
     lambda t: append(t / "crates/hs-core/src/lib.rs", "\nfn r() { let _ = rand::thread_rng(); }\n")),
    ("P8 OsRng in a crate source", {"P8"},
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", "\nuse rand_core::OsRng;\n")),
    ("P8 getrandom feature in a crate Cargo.toml", {"P8"},
     lambda t: append(t / "crates/pqkey-core/Cargo.toml", '\n[features]\nstd = ["rand_core/getrandom"]\n')),
    ("allow getrandom in Cargo.lock", set(),
     lambda t: append(t / "Cargo.lock", '\n[[package]]\nname = "getrandom"\nversion = "0.2.15"\n')),
    # P9: Secret<- or Zeroizing<-wrapping types in the secret crates.
    ("P9 derive(Clone) on a Secret wrapper", {"P9"},
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", SECRET + "#[derive(Clone)]\npub struct Osk(Secret<32>);\n")),
    ("P9 derive(Debug) behind another attribute", {"P9"},
     lambda t: append(t / "crates/pqkey-core/src/lib.rs",
                      SECRET + "#[derive(PartialEq, Debug)]\n#[repr(C)]\npub struct Reply {\n    shk: Secret<32>,\n}\n")),
    ("P9 cfg_attr derive(Copy) in pds/pq", {"P9"},
     lambda t: append(t / "crates/pds/pq/src/main.rs",
                      SECRET + "#[cfg_attr(test, derive(Copy))]\nenum Slot {\n    Live(Secret<32>),\n    Empty,\n}\n")),
    ("P9 derive(Clone) on a Zeroizing wrapper in pqkey-core", {"P9"},
     lambda t: append(t / "crates/pqkey-core/src/lib.rs",
                      "\n#[derive(Clone)]\npub struct Seed(zeroize::Zeroizing<[u8; 32]>);\n")),
    ("P9 derive(Debug) on a Secret wrapper in pds/pqkey", {"P9"},
     lambda t: append(t / "crates/pds/pqkey/src/main.rs", SECRET + "#[derive(Debug)]\nstruct Shk(Secret<32>);\n")),
    # P9, M3b: pds/ingress joins, and a named secret type counts (A1).
    ("P9 derive(Clone) on a CookieSecret holder in pds/ingress", {"P9"},
     lambda t: append(t / "crates/pds/ingress/src/cookie.rs", "\n#[derive(Clone)]\npub struct Held {\n    secret: CookieSecret,\n}\n")),
    ("P9 derive(Debug) on an Option<Secret<..>> holder in pds/ingress", {"P9"},
     lambda t: append(t / "crates/pds/ingress/src/rp_cookie.rs", "\n#[derive(Debug)]\npub struct Pair {\n    current: Option<Secret<16>>,\n}\n")),
    # P11: cookie values compared without ct_eq (S3).
    ("P11 == on a cookie in rosenpass-core", {"P11"},
     lambda t: append(t / "crates/rosenpass-core/src/cookie.rs", "\npub fn bad(want: [u8; 16], cookie: [u8; 16]) -> bool {\n    cookie == want\n}\n")),
    ("P11 != against a cookie field in pds/ingress", {"P11"},
     lambda t: append(t / "crates/pds/ingress/src/rp_cookie.rs", "\nfn bad(want: [u8; 16], got: [u8; 16]) -> bool {\n    want != cookie_field(got)\n}\n")),
    ("P11 the cookie adapter removed", {"P11"},
     lambda t: (t / "crates/pds/ingress/src/rp_cookie.rs").unlink()),
    # P11, M5 plan I10.1: tpm2's Unseal response tag.
    ("P11 == on an HMAC tag in tpm2's client", {"P11"},
     lambda t: append(t / "crates/tpm2/src/client.rs",
                      "\nfn bad(expected: &[u8; 32], hmac: &[u8]) -> bool {\n    hmac == &expected[..]\n}\n")),
    ("P11 == on an HMAC tag in another tpm2 file", {"P11"},
     lambda t: append(t / "crates/tpm2/src/boot.rs",
                      "\nfn bad(expected: &[u8; 32], tag: &[u8]) -> bool {\n    tag == &expected[..]\n}\n")),
    ("P11 tpm2's client removed", {"P11"},
     lambda t: (t / "crates/tpm2/src/client.rs").unlink()),
    ("allow ct_eq on an HMAC tag in tpm2's client", set(),
     lambda t: append(t / "crates/tpm2/src/client.rs",
                      "\nfn ok(expected: &[u8; 32], hmac: &[u8]) -> bool {\n    ct_eq(expected, hmac)\n}\n")),
    # P10: by-value secret copies.
    ("P10 from_bytes(*..) in hs-core", {"P10"},
     lambda t: append(t / "crates/hs-core/src/lib.rs", "\nfn f(k: &[u8; 32]) -> Key32 { Key32::from_bytes(*k) }\n")),
    ("P10 from_bytes( *..) in rosenpass-core", {"P10"},
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", "\nfn f(k: &[u8; 32]) -> Secret<32> { Secret::from_bytes( *k) }\n")),
    ("allow from_bytes on an owned array", set(),
     lambda t: append(t / "crates/hs-core/src/lib.rs", "\nfn f() -> Key32 { Key32::from_bytes([0; 32]) }\n")),
    ("allow from_bytes(*..) outside the secret crates", set(),
     lambda t: append(t / "crates/wire/src/lib.rs", "\nfn f(k: &[u8; 4]) -> u32 { u32::from_le_bytes(*k) }\nfn g(k: &[u8; 4]) -> X { X::from_bytes(*k) }\n")),
    ("P9 derive(Debug) on Secret itself", {"P9"},
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", "\n#[derive(Debug)]\npub struct Secret<const N: usize>([u8; N]);\n")),
    ("allow derive(Clone) on a type without a Secret", set(),
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs",
                      SECRET + "#[derive(Clone)]\npub struct Header {\n    len: u8,\n}\npub struct Osk(Secret<32>);\n")),
    ("allow derive(PartialEq) on a Secret wrapper", set(),
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", SECRET + "#[derive(PartialEq)]\npub struct Osk(Secret<32>);\n")),
    ("allow derive(Debug) on a Secret wrapper outside the secret crates", set(),
     lambda t: append(t / "crates/wg-core/src/lib.rs", SECRET + "#[derive(Debug)]\npub struct Osk(Secret<32>);\n")),
    ("allow derive(Clone) in a comment", set(),
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs", SECRET + "// no #[derive(Clone)]: L12\npub struct Osk(Secret<32>);\n")),
    ("P11 a cookie compare inside a comment, and ct_eq", set(),
     lambda t: append(t / "crates/rosenpass-core/src/cookie.rs", "\n// cookie == want would be wrong here\npub fn ok(a: &[u8], cookie: &[u8]) -> bool {\n    crypto::ct_eq(a, cookie)\n}\n")),
    # P12 (M4 C1, C11): a trusted Verus construct not on the allowlist, in
    # the cfg_attr spelling; the allowlisted one (msgs' chunk_ref) and
    # Kani's own `kani::assume` stay silent.
    ("P12 unlisted external_body via cfg_attr in wg-wire", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "#[inline]\n#[cfg_attr(verus_keep_ghost, verifier::external_body)]\nfn below_window(")),
    ("P12 an assume_specification item in wg-wire", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "pub assume_specification [ core::cmp::max::<u64> ](a: u64, b: u64) -> (r: u64);\n\n"
                    "#[inline]\nfn below_window(")),
    ("P12 a path-qualified admit in wg-wire", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "proof fn l() ensures false { verus_builtin::admit(); }\n\n#[inline]\nfn below_window(")),
    ("P12 the expanded assume_ in wg-wire", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "proof fn l() ensures false { assume_(false); }\n\n#[inline]\nfn below_window(")),
    ("P12 external_body after a quote char literal", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "const Q: char = '\"';\n#[inline]\n#[verifier::external_body]\nfn below_window(")),
    ("P12 external_body after a raw string holding a quote", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "const R: &str = r#\"a\"b\"#;\n#[inline]\n#[verifier::external_body]\nfn below_window(")),
    # P12 after Phase 3 (M4): constructs counted per item, cfg splits, the
    # whole file, and code the scan cannot read.
    ("P12 a second external_body in the allowlisted msgs file", {"P12"},
     lambda t: edit(t / "crates/msgs/src/lib.rs", "/// The `N` bytes of `b` at `at`, borrowed in place",
                    "#[verifier::external_body]\nfn extra() {}\n\n/// The `N` bytes of `b` at `at`, borrowed in place")),
    ("P12 the allowlist entry bound to another item", {"P12"},
     lambda t: edit(t / "policy/verus-trusted.toml", 'item = "chunk_ref"', 'item = "decode"')),
    ("P12 a cfg(verus_keep_ghost) fn", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(verus_keep_ghost)]\nfn ghost_only() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg!(verus_keep_ghost) branch", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "fn split() -> bool { cfg!(verus_keep_ghost) }\n" + "#[inline]\nfn below_window(")),
    ("allow a cfg(verus_keep_ghost) use of a vstd lemma", set(),
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(verus_keep_ghost)]\nuse vstd::arithmetic::mul::lemma_mul_is_associative;\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg(verus_keep_ghost) use of a vstd exec item", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(verus_keep_ghost)]\nuse vstd::seq::Seq;\n" + "#[inline]\nfn below_window(")),
    ("P12 admit in a macro_rules outside verus!", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmacro_rules! m { () => { admit() } }\n")),
    ("P12 a #[path] module", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\n#[path = "../../x.rs"]\nmod x;\n')),
    ("P12 an include!", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\ninclude!("../../x.rs");\n')),
    ("allow an include_bytes!", set(),
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\n#[cfg(test)]\nconst B: &[u8] = include_bytes!("lib.rs");\n')),
    ("P12 an external_trait_specification", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[verifier::external_trait_specification]\npub trait ExT {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a Tracked::assume_new", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "proof fn t() { let x = Tracked::<u8>::assume_new(); }\n" + "#[inline]\nfn below_window(")),
    ("P12 a hand-written verus::internal attribute", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[verus::internal(verus_macro)]\nfn hidden() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a verus crate without a verus! block", {"P12"},
     lambda t: [f.write_text(f.read_text().replace("verus!", "not_verus!")) for f in (t / "crates/ring/src").rglob("*.rs")]),
    # P12, Phase 3 round 2: cfg names beyond test/kani, the one vstd-use
    # exemption, aliased builtins, a shadowed kani, the verus_verify
    # attribute macro, cfg_attr(path), and what cargo compiles.
    ("P12 a shadow use under cfg(not(verus_keep_ghost))", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\n#[cfg(not(verus_keep_ghost))]\nuse crate::Transport as Shadow;\n")),
    ("P12 a cfg(verus_keep_ghost) use of a crate path", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\n#[cfg(verus_keep_ghost)]\nuse crate::Transport as Shadow;\n")),
    ("P12 an inner cfg(verus_keep_ghost) over a module", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "use vstd::prelude::*;\n",
                    "use vstd::prelude::*;\n#![cfg(verus_keep_ghost)]\n")),
    ("P12 a cfg(target_os) fn", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(target_os = \"none\")]\nfn on_target() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg!(debug_assertions) branch", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "fn dbg() -> bool { cfg!(debug_assertions) }\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg![verus_keep_ghost] branch", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "fn g2() -> bool { cfg![verus_keep_ghost] }\n" + "#[inline]\nfn below_window(")),
    ("allow cfg(any(test, kani))", set(), lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(any(test, kani))]\nfn harness_only() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 admit aliased by use", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nuse vstd::prelude::admit as ok;\n")),
    ("P12 admit handed to a macro as an ident", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmacro_rules! call { ($f:ident) => { $f() } }\nfn h() { call!(admit); }\n")),
    ("P12 kani::assume inside verus!", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "proof fn k() { kani::assume(false); }\n" + "#[inline]\nfn below_window(")),
    ("P12 a module named kani", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmod kani { pub fn f() {} }\n")),
    ("P12 external_body through verus_verify", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[verus_verify(external_body)]\nfn ext() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a verifier::$meta attribute in a macro", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmacro_rules! tr { ($a:ident) => { #[verifier::$a] fn x() {} } }\n")),
    ("P12 a path inside cfg_attr", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\n#[cfg_attr(all(), path = "../evil.rs")]\nmod evil;\n')),
    ("P12 two external_body on one line count twice", {"P12"},
     lambda t: edit(t / "crates/msgs/src/lib.rs", "#[verifier::external_body]\n#[inline]",
                    "#[verifier::external_body] #[verifier::external_body]\n#[inline]")),
    ("P12 a [lib] path in a verus crate", {"P12"},
     lambda t: append(t / "crates/wg-wire/Cargo.toml", '\n[lib]\npath = "real/lib.rs"\n')),
    ("P12 a build script in a verus crate", {"P12"},
     lambda t: write(t / "crates/wg-wire/build.rs", "fn main() {}\n")),
    # P12, Phase 3 round 3: cfg produced by cfg_attr, attributes from macro
    # metavariables, TRUSTED names outside attributes, literals that desync
    # the lexer, and the vstd-use exemption's shape.
    ("P12 a cfg produced by cfg_attr", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg_attr(all(), cfg(not(verus_keep_ghost)))]\nfn split() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg nested two cfg_attrs deep", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg_attr(all(), cfg_attr(all(), cfg(debug_assertions)))]\nfn split2() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 an attribute from a macro metavariable", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmacro_rules! at { ($a:meta) => { #[$a] fn x() {} } }\n")),
    ("P12 external_body passed to a macro", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nmac!(verifier::external_body; fn f() {});\n")),
    ("P12 verus_verify aliased by use", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nuse verus_builtin_macros::verus_verify as vv;\n")),
    ("P12 external_body after a raw C string", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "const C: &core::ffi::CStr = cr#\"\"\"#;\n#[verifier::external_body]\n" + "#[inline]\nfn below_window(")),
    # P18 lexes every crate and tool source too.
    ("P12 an unterminated string", {"P12", "P13", "P18", "P20"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\nconst S: &str = "never closed;\n')),
    ("allow a nested block comment", set(),
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\n/* outer /* inner */ still a comment */\n")),
    # Read without nesting, the comment ends at the first `*/` and the quote
    # after it opens a string that hides the real external_body.
    ("P12 external_body after a nested comment", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs",
                      '\n/* a /* b */ " */\n#[verifier::external_body]\nfn hid() {}\n// "\n')),
    ("allow verus ! with a space", set(),
     lambda t: [f.write_text(f.read_text().replace("verus! {", "verus ! {")) for f in (t / "crates/ring/src").rglob("*.rs")]),
    ("P12 a vstd lemma use aliased", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#[cfg(verus_keep_ghost)]\nuse vstd::arithmetic::mul::lemma_mul_is_associative as f;\n" + "#[inline]\nfn below_window(")),
    ("P12 a later attribute cannot steer the item", {"P12"},
     lambda t: edit(t / "crates/msgs/src/lib.rs", "#[verifier::external_body]\n#[inline]",
                    "#[verifier::external_body]\n#[cfg_attr(any(), x(fn chunk_ref))]\n#[inline]\nfn other() {}\n\n#[inline]")),
    ("P12 a [[bin]] path escaping src/", {"P12"},
     lambda t: append(t / "crates/wg-wire/Cargo.toml", '\n[[bin]]\nname = "x"\npath = "src/../other/main.rs"\n')),
    # The other source rules read Rust with the same lexer (R48): a "//" in
    # a string, a nested comment and a raw C string no longer hide code.
    ("P9 a derive after a URL string on its line", {"P9"},
     lambda t: append(t / "crates/rosenpass-core/src/lib.rs",
                      SECRET + 'const U: &str = "https://x"; #[derive(Clone)] pub struct Osk(Secret<32>);\n')),
    ("P10 from_bytes(*..) after a URL string on its line", {"P10"},
     lambda t: append(t / "crates/hs-core/src/lib.rs",
                      '\nconst U: &str = "https://x"; fn f(k: &[u8; 32]) -> Key32 { Key32::from_bytes(*k) }\n')),
    ("P11 a cookie compare after a URL string on its line", {"P11"},
     lambda t: append(t / "crates/rosenpass-core/src/cookie.rs",
                      '\nfn g(cookie: &[u8; 16], b: &[u8; 16]) -> bool { let _u = "https://x"; cookie == b }\n')),
    ("P13 a cmr use after a URL string on its line", {"P13"},
     lambda t: append(t / "crates/pqkey-core/src/lib.rs", '\nconst U: &str = "https://x"; use classic_mceliece_rust::x;\n')),
    ("P14 unsafe after a URL string on its line", {"P14"},
     lambda t: append(t / "crates/mce460896/src/gf.rs",
                      '\nconst U: &str = "https://x"; pub fn g(p: *const u8) -> u8 { unsafe { *p } }\n')),
    ("an unterminated string in mce460896 fails every rule that lexes it", {"P9", "P10", "P13", "P14", "P18", "P20"},
     lambda t: append(t / "crates/mce460896/src/gf.rs", '\nconst S: &str = "never closed;\n')),
    ("P12 a crate outside verus_crates depending on vstd", {"P12"},
     lambda t: edit(t / "Cargo.lock", 'name = "mce460896"\nversion = "0.1.0"\ndependencies = [\n',
                    'name = "mce460896"\nversion = "0.1.0"\ndependencies = [\n "vstd",\n')),
    # P12, round 4: `#`, `!` and `[` are separate tokens (spaces or a
    # comment between them), and cfg/include outside an attribute.
    ("P12 a spaced attribute's cfg split", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "# [cfg(not(verus_keep_ghost))]\nfn split3() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a cfg after a comment between # and [", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "#/**/[cfg(debug_assertions)]\nfn split4() {}\n" + "#[inline]\nfn below_window(")),
    ("P12 a spaced inner attribute", {"P12"},
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "use vstd::prelude::*;\n", "use vstd::prelude::*;\n# ! [cfg(debug_assertions)]\n")),
    ("P12 a spaced cfg! branch", {"P12"}, lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "fn g5() -> bool { cfg ! (verus_keep_ghost) }\n" + "#[inline]\nfn below_window(")),
    ("P12 cfg aliased by use", {"P12"}, lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nuse core::cfg as k;\n")),
    ("P12 a spaced include!", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs", '\ninclude ! ("../../x.rs");\n')),
    ("P12 a spaced #[path] in msgs", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs", '\n# [path = "../x.rs"]\nmod x;\n')),
    # The spaced macro form must be recognised as cfg! (not caught as a
    # stray `cfg` identifier): an allowed predicate passes.
    ("allow a spaced cfg ! (test) branch", set(),
     lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(",
                    "fn t7() -> bool { cfg ! (test) }\n#[inline]\nfn below_window(")),
    ("allow a cfg!(test) branch", set(), lambda t: edit(t / "crates/wg-wire/src/replay.rs", "#[inline]\nfn below_window(", "fn t6() -> bool { cfg!(test) }\n" + "#[inline]\nfn below_window(")),
    # P12, round 4 security: lexer edge cases rustc accepts, a trusted
    # construct inside a macro definition, build-environment reads, and a
    # zero-count allowlist entry.
    ("P12 external_body after an underscored unicode escape", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs",
                      "\nconst Q: [char; 2] = ['\\u{2_2}','\"'];\n#[verifier::external_body]\nfn evil() {}\n// \"\n")),
    ("P12 external_body after a shebang line", {"P12"},
     lambda t: (t / "crates/wg-wire/src/replay.rs").write_text(
         '#! "\n' + (t / "crates/wg-wire/src/replay.rs").read_text() + '\n#[verifier::external_body]\nfn evil() {}\n// "\n')),
    # The allowlisted attribute moved into a macro: still one occurrence,
    # bound to chunk_ref, but every invocation makes a trusted fn.
    ("P12 the allowlisted external_body inside a macro definition", {"P12"},
     lambda t: (edit(t / "crates/msgs/src/lib.rs", "#[verifier::external_body]\n#[inline]", "#[inline]"),
                append(t / "crates/msgs/src/lib.rs",
                       "\nmacro_rules! m { () => { verus! { #[verifier::external_body] fn chunk_ref() {} } } }\n"))),
    ("P12 option_env! in a verified crate", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\nconst P: Option<&str> = option_env!("CARGO_PRIMARY_PACKAGE");\n')),
    ("P12 env! outside test code", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", '\nconst D: &str = env!("CARGO_MANIFEST_DIR");\n')),
    ("P12 a zero-count allowlist entry", {"P12"},
     lambda t: append(t / "policy/verus-trusted.toml",
                      '\n[[trusted]]\ncrate = "wg-wire"\nfile = "src/replay.rs"\nconstruct = "external_body"\n'
                      'item = "below_window"\ncount = 0\ndeviation = "x"\n')),
    # P12, round 5: env reads by alias, shebangs, long escapes, a test
    # module also declared for non-test builds, raw macro names, and a
    # trusted construct handed to a macro.
    ("P12 option_env aliased by use", {"P12"},
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\nuse core::option_env as oe;\n")),
    ("P12 a shebang line", {"P12"},
     lambda t: (t / "crates/wg-wire/src/replay.rs").write_text("#!/usr/bin/env x\n" + (t / "crates/wg-wire/src/replay.rs").read_text())),
    ("P12 external_body after a long underscored escape", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs",
                      "\nconst Q: [char; 2] = ['\\u{4___________1}','\"'];\n#[verifier::external_body]\nfn evil() {}\n// \"\n")),
    ("P12 env! in a test module also declared for other builds", {"P12"},
     lambda t: edit(t / "crates/rosenpass-wire/src/lib.rs", "#[cfg(test)]\nmod tests;", "#[cfg(test)]\nmod tests;\n#[cfg(not(test))]\nmod tests;")),
    ("P12 the allowlisted external_body inside a raw-named macro", {"P12"},
     lambda t: (edit(t / "crates/msgs/src/lib.rs", "#[verifier::external_body]\n#[inline]", "#[inline]"),
                append(t / "crates/msgs/src/lib.rs",
                       "\nmacro_rules! r#m { () => { verus! { #[verifier::external_body] fn chunk_ref() {} } } }\n"))),
    ("P12 the allowlisted external_body handed to a macro", {"P12"},
     lambda t: (edit(t / "crates/msgs/src/lib.rs", "#[verifier::external_body]\n#[inline]", "#[inline]"),
                append(t / "crates/msgs/src/lib.rs", "\ntwice! { #[verifier::external_body] fn chunk_ref() {} }\n"))),
    # Round 6: raw names in test-module declarations, and a shadowed verus.
    ("P12 env! in a test module also declared under a raw name", {"P12"},
     lambda t: edit(t / "crates/rosenpass-wire/src/lib.rs", "#[cfg(test)]\nmod tests;",
                    "#[cfg(test)]\nmod tests;\n#[cfg(not(test))]\nmod r#tests;")),
    ("P12 a macro named verus", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs", "\nmacro_rules! verus { ($($t:tt)*) => { $($t)* } }\n")),
    ("P12 something used as verus", {"P12"},
     lambda t: append(t / "crates/msgs/src/lib.rs", "\nuse crate::twice as verus;\n")),
    ("P12 kani::assume outside verus! is not Verus's assume", set(),
     lambda t: append(t / "crates/wg-wire/src/replay.rs", "\n#[cfg(kani)]\nfn h() { kani::assume(true); }\n")),
    # P14 (M4 C7): unsafe only in the barrier module.
    ("P14 unsafe in mce460896 outside barrier.rs", {"P14"},
     lambda t: append(t / "crates/mce460896/src/vec.rs", "\npub fn f(p: *const u8) -> u8 { unsafe { *p } }\n")),
    ("P14 unsafe in barrier.rs", set(),
     lambda t: append(t / "crates/mce460896/src/barrier.rs", "\n#[allow(unsafe_code)]\npub fn g(p: *const u8) -> u8 { unsafe { *p } }\n")),
    # P15 (M4 C9): valgrind client requests only in the harness's vg.rs.
    ("P15 a client-request preamble in a crate", {"P15"},
     lambda t: append(t / "crates/wire/src/lib.rs", '\n// asm!("ror x12, x12, #3")\n')),
    ("P15 a client-request preamble in the harness outside vg.rs", {"P15"},
     lambda t: append(t / "tools/ct-harness/src/ct.rs", '\nfn f() { unsafe { core::arch::asm!("ror x12, x12, #3") } }\n')),
    ("P15 a client-request preamble in another tool", {"P15"},
     lambda t: append(t / "tools/mksecrets/src/main.rs", '\n// asm!("ror x12, x12, #3")\n')),
    ("P15 the preamble in tools/ct-harness/src/vg.rs", set(),
     lambda t: write(t / "tools/ct-harness/src/vg.rs", '// asm!("ror x12, x12, #3")\n')),
    # P16 (M4 C7): mce460896 depends on sha3 and zeroize only.
    ("P16 an extra dependency in mce460896", {"P16"},
     lambda t: edit(t / "crates/mce460896/Cargo.toml", "[dependencies]\n", '[dependencies]\nlibc = "=0.2.177"\n')),
    ("P16 a dev-dependency in mce460896", set(),
     lambda t: append(t / "crates/mce460896/Cargo.toml", '\n[dev-dependencies]\nzeroize = "=1.8.1"\n')),
    ("P16 a dependency renamed onto another package", {"P16"},
     lambda t: (edit(t / "crates/mce460896/Cargo.toml", 'sha3 = { version = "=0.10.9"',
                     'sha3 = { package = "sha2", version = "=0.10.9"'),
                edit(t / "Cargo.lock", 'name = "mce460896"\nversion = "0.1.0"\ndependencies = [\n "sha3",',
                     'name = "mce460896"\nversion = "0.1.0"\ndependencies = [\n "sha2",'))),
    ("P16 a path dependency under the right name", {"P16"},
     lambda t: edit(t / "crates/mce460896/Cargo.toml", 'sha3 = { version = "=0.10.9"',
                    'sha3 = { path = "../sha3", version = "=0.10.9"')),
    ("P16 a build-dependency in mce460896", {"P16"},
     lambda t: append(t / "crates/mce460896/Cargo.toml", '\n[build-dependencies]\ncc = "=1.0.0"\n')),
    ("P16 a target-specific dependency in mce460896", {"P16"},
     lambda t: append(t / "crates/mce460896/Cargo.toml", "\n[target.'cfg(unix)'.dependencies]\nlibc = \"=0.2.191\"\n")),
    ("P16 a feature on sha3", {"P16"},
     lambda t: edit(t / "crates/mce460896/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                    'sha3 = { version = "=0.10.9", default-features = false, features = ["asm"] }')),
    ("P16 default features on zeroize", {"P16"},
     lambda t: edit(t / "crates/mce460896/Cargo.toml", 'zeroize = { version = "=1.8.1", default-features = false }',
                    'zeroize = { version = "=1.8.1" }')),
    ("P16 a source replacement in .cargo/config.toml", {"P16", "P47"},
     lambda t: append(t / ".cargo/config.toml", '\n[source.crates-io]\nreplace-with = "vendored"\n')),
    ("P16 a [patch] in the legacy .cargo/config", {"P16"},
     lambda t: write(t / ".cargo/config", '[patch.crates-io]\nsha3 = { path = "x" }\n')),
    ("P16 a [features] table in mce460896", {"P16"},
     lambda t: append(t / "crates/mce460896/Cargo.toml", '\n[features]\nasm = ["sha3/asm"]\n')),
    ("P16 another member's sha3 with a feature", {"P16"},
     lambda t: edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                    'sha3 = { version = "=0.10.9", default-features = false, features = ["asm"] }')),
    ("P16 another member's zeroize as a bare version", {"P16"},
     lambda t: edit(t / "crates/hs-core/Cargo.toml", 'zeroize = { version = "=1.8.1", default-features = false }',
                    'zeroize = "=1.8.1"')),
    ("P16 another member's sha3 in a target table", {"P16"},
     lambda t: append(t / "crates/wg-core/Cargo.toml", '\n[target.\'cfg(unix)\'.dependencies]\nsha3 = "=0.10.9"\n')),
    ("P16 a member feature turning on zeroize's", {"P16"},
     lambda t: append(t / "crates/wg-core/Cargo.toml", '\n[features]\nx = ["zeroize/alloc"]\n')),
    ("P16 a sha3 with features in [workspace.dependencies]", {"P16"},
     lambda t: edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                    '[workspace.dependencies]\nsha3 = { version = "=0.10.9", features = ["asm"] }\n')),
    ("P16 rustflags in .cargo/config.toml", {"P16", "P47"},
     lambda t: append(t / ".cargo/config.toml", '\n[build]\nrustflags = ["--cfg", "feature=\\"asm\\""]\n')),
    ("P16 an inherited sha3 with member features", {"P16"},
     lambda t: (edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                     '[workspace.dependencies]\nsha3 = { version = "=0.10.9", default-features = false }\n'),
                edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                     'sha3 = { workspace = true, features = ["asm"] }'))),
    ("P16 an inherited sha3 the workspace does not declare, with features", {"P16"},
     lambda t: edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                    'sha3 = { workspace = true, features = ["asm"] }')),
    ("P16 an inherited renamed sha3 with member features", {"P16"},
     lambda t: (edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                     '[workspace.dependencies]\nh = { package = "sha3", version = "=0.10.9", default-features = false }\n'),
                edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                     'h = { workspace = true, features = ["asm"] }'))),
    ("allow an inherited sha3 restating default-features = false", set(),
     lambda t: (edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                     '[workspace.dependencies]\nsha3 = { version = "=0.10.9", default-features = false }\n'),
                edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                     'sha3 = { workspace = true, default-features = false }'))),
    ("allow an inherited sha3 without features", set(),
     lambda t: (edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                     '[workspace.dependencies]\nsha3 = { version = "=0.10.9", default-features = false }\n'),
                edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                     'sha3 = { workspace = true }'))),
    ("P16 a renamed sha3's feature turned on", {"P16"},
     lambda t: (edit(t / "crates/rosenpass-core/Cargo.toml", 'sha3 = { version = "=0.10.9", default-features = false }',
                     'h = { package = "sha3", version = "=0.10.9", default-features = false }'),
                append(t / "crates/rosenpass-core/Cargo.toml", '\n[features]\nx = ["h/asm"]\n'))),
    ("P16 rustflags in a [target] table", {"P16", "P47"},
     lambda t: append(t / ".cargo/config.toml", "\n[target.aarch64-unknown-linux-gnu]\nrustflags = [\"-C\", \"x\"]\n")),
    ("P16 a workspace member without a Cargo.toml", {"P16"},
     lambda t: (t / "crates/wg-core/Cargo.toml").rename(t / "crates/wg-core/Cargo.toml.gone")),
    ("P16 a closure package without a checksum", {"P16", "P39"},
     lambda t: edit(t / "Cargo.lock", 'checksum = "cb26cec98cce3a3d96cbb7bced3c4b16e3d13f27ec56dbd62cbc8f39cfb9d653"\n', "")),
    ("P16 a [patch] in .cargo/config.toml", {"P16", "P47"},
     lambda t: append(t / ".cargo/config.toml", '\n[patch.crates-io]\nsha3 = { path = "x" }\n')),
    ("P16 a [patch] in the workspace", {"P16"},
     lambda t: edit(t / "Cargo.toml", "[patch.crates-io]\n", '[patch.crates-io]\nsha3 = { path = "vendor/sha3" }\n')),
    ("P16 a Verus patch to another path", {"P16"},
     lambda t: edit(t / "Cargo.toml", 'vstd = { path = "third_party/verus/vstd" }', 'vstd = { path = "vendor/vstd" }')),
    ("P16 a Verus patch from git", {"P16"},
     lambda t: edit(t / "Cargo.toml", 'vstd = { path = "third_party/verus/vstd" }',
                    'vstd = { git = "https://example.invalid/verus", rev = "' + "0" * 40 + '" }')),
    ("P16 a patch of another registry", {"P16"},
     lambda t: append(t / "Cargo.toml", '\n[patch."https://example.invalid/index"]\nvstd = { path = "third_party/verus/vstd" }\n')),
    ("P16 a workspace [replace]", {"P16"},
     lambda t: append(t / "Cargo.toml", '\n[replace]\n"sha3:0.10.9" = { path = "vendor/sha3" }\n')),
    ("P16 a new package in the closure", {"P16"},
     lambda t: edit(t / "Cargo.lock", 'name = "keccak"\nversion = "0.1.6"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'checksum = "cb26cec98cce3a3d96cbb7bced3c4b16e3d13f27ec56dbd62cbc8f39cfb9d653"\ndependencies = [\n',
                    'name = "keccak"\nversion = "0.1.6"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'checksum = "cb26cec98cce3a3d96cbb7bced3c4b16e3d13f27ec56dbd62cbc8f39cfb9d653"\ndependencies = [\n "memchr",\n')),
    ("P16 a closure package from another source", {"P16", "P39"},
     lambda t: edit(t / "Cargo.lock", 'name = "keccak"\nversion = "0.1.6"\nsource = "registry+https://github.com/rust-lang/crates.io-index"',
                    'name = "keccak"\nversion = "0.1.6"\nsource = "git+https://example.invalid/keccak#0"')),
    # P9/P10 (M4 C11): mce460896 joins the secret crates.
    ("P9 derive(Clone) on a Zeroizing holder in mce460896", {"P9"},
     lambda t: append(t / "crates/mce460896/src/lib.rs", "\n#[derive(Clone)]\npub struct Seed(Zeroizing<[u8; 32]>);\n")),
    ("P9 derive(Debug) on a plain-array state struct in mce460896", {"P9"},
     lambda t: append(t / "crates/mce460896/src/encrypt.rs", "\n#[derive(Debug)]\nstruct Leak {\n    e: [u8; 8],\n}\n")),
    ("P9 the RngError exception is by exact name", {"P9"},
     lambda t: append(t / "crates/mce460896/src/lib.rs", "\n#[derive(Debug)]\npub struct RngErrorX([u8; 4]);\n")),
    ("P10 from_bytes(*..) in mce460896", {"P10"},
     lambda t: append(t / "crates/mce460896/src/lib.rs", "\nfn f(k: &[u8; 32]) -> S { S::from_bytes(*k) }\n")),
    # P12 fails closed when it cannot find what to check (R50).
    ("P12 no verus_crates list in the Makefile", {"P12"},
     lambda t: edit(t / "Makefile", "verus_crates :=", "verus_crates =")),
    ("P12 a listed crate without sources", {"P12"},
     lambda t: shutil.rmtree(t / "crates/wg-wire/src")),
    ("P9 a CookieSecret holder without the derive", set(),
     lambda t: append(t / "crates/pds/ingress/src/cookie.rs", "\npub struct Held {\n    secret: CookieSecret,\n}\n")),
    # P9/P10/P11 (M6 plan S9): tls-core, pds/tls and key-core join.
    ("P9 derive(Debug) on a Secret wrapper in tls-core", {"P9"},
     lambda t: append(t / "crates/tls-core/src/lib.rs", "\n#[derive(Debug)]\nstruct Leak(Secret<32>);\n")),
    ("P9 derive(Clone) on a Secret wrapper in pds/tls", {"P9"},
     lambda t: append(t / "crates/pds/tls/src/main.rs", SECRET + "#[derive(Clone)]\nstruct Keys(Secret<32>);\n")),
    ("P9 derive(Copy) on a Secret wrapper in key-core", {"P9"},
     lambda t: append(t / "crates/key-core/src/lib.rs", "\n#[derive(Clone, Copy)]\nstruct Nonce(Secret<32>);\n")),
    ("P10 from_bytes(*..) in tls-core", {"P10"},
     lambda t: append(t / "crates/tls-core/src/record.rs", "\nfn f(k: &[u8; 32]) -> K { K::from_bytes(*k) }\n")),
    ("P10 from_bytes(*..) in pds/tls", {"P10"},
     lambda t: append(t / "crates/pds/tls/src/main.rs", "\nfn f(k: &[u8; 32]) -> K { K::from_bytes(*k) }\n")),
    ("P11 the Finished compared with == in tls-core's handshake", {"P11"},
     lambda t: edit(t / "crates/tls-core/src/handshake.rs", "ct::ct_eq(&expected_verify_data, finished)",
                    "expected_verify_data == finished")),
    ("P11 != on a verify_data in another tls-core file", {"P11"},
     lambda t: append(t / "crates/tls-core/src/record.rs",
                      "\nfn bad(a: &[u8; 32], verify_data: &[u8; 32]) -> bool {\n    *a != *verify_data\n}\n")),
    ("P11 tls-core's handshake removed", {"P11"},
     lambda t: (t / "crates/tls-core/src/handshake.rs").unlink()),
    ("allow ct_eq on a Finished in tls-core", set(),
     lambda t: append(t / "crates/tls-core/src/record.rs",
                      "\nfn ok(a: &[u8; 32], finished: &[u8]) -> bool {\n    ct::ct_eq(a, finished)\n}\n")),
    # P9/P10/P11 (M6 plan C12): tlskey-core and pds/tlskey join; the RFC
    # 6979 HMAC's anchor moved from key-core to tlskey-core.
    ("P9 derive(Debug) on a Secret wrapper in tlskey-core", {"P9"},
     lambda t: append(t / "crates/tlskey-core/src/lib.rs", "\n#[derive(Debug)]\nstruct Leak(Secret<32>);\n")),
    ("P9 derive(Clone) on a Secret wrapper in pds/tlskey", {"P9"},
     lambda t: append(t / "crates/pds/tlskey/src/main.rs", SECRET + "#[derive(Clone)]\nstruct Keys(Secret<32>);\n")),
    ("P10 from_bytes(*..) in tlskey-core", {"P10"},
     lambda t: append(t / "crates/tlskey-core/src/lib.rs", "\nfn f(k: &[u8; 32]) -> K { K::from_bytes(*k) }\n")),
    ("P10 from_bytes(*..) in pds/tlskey", {"P10"},
     lambda t: append(t / "crates/pds/tlskey/src/main.rs", "\nfn f(k: &[u8; 32]) -> K { K::from_bytes(*k) }\n")),
    ("P11 == on an HMAC tag in tlskey-core", {"P11"},
     lambda t: append(t / "crates/tlskey-core/src/lib.rs",
                      "\nfn bad(expected: &[u8; 32], hmac: &[u8; 32]) -> bool {\n    hmac == expected\n}\n")),
    ("P11 != on a tag in pds/tlskey", {"P11"},
     lambda t: append(t / "crates/pds/tlskey/src/main.rs",
                      "\nfn bad(expected: &[u8; 32], tag: &[u8; 32]) -> bool {\n    tag != expected\n}\n")),
    ("P11 tlskey-core's lib removed", {"P11"}, lambda t: (t / "crates/tlskey-core/src/lib.rs").unlink()),
    ("P11 == on a Finished in pds/tls", {"P11"},
     lambda t: append(t / "crates/pds/tls/src/main.rs",
                      "\nfn bad(expected: &[u8; 32], finished: &[u8; 32]) -> bool {\n    finished == expected\n}\n")),
    # P21 anchors in the same file and fails closed without it.
    ("P11 pds/tls's main removed", {"P11", "P21"}, lambda t: (t / "crates/pds/tls/src/main.rs").unlink()),
    # P9/P10 (M8 plan C10): auditkey-core and pds/auditkey join.
    ("P9 derive(Debug) on a Secret wrapper in auditkey-core", {"P9"},
     lambda t: append(t / "crates/auditkey-core/src/lib.rs", "\n#[derive(Debug)]\nstruct Leak(Secret<32>);\n")),
    ("P10 from_bytes(*..) in pds/auditkey", {"P10"},
     lambda t: append(t / "crates/pds/auditkey/src/main.rs", "\nfn f(k: &[u8; 32]) -> K { K::from_bytes(*k) }\n")),
    # P9/P10 (M6 Phase 2 self-check): the shared `secret` crate joins.
    ("P9 derive(Clone) on Secret in crates/secret", {"P9"},
     lambda t: edit(t / "crates/secret/src/lib.rs", "pub struct Secret<const N: usize>([u8; N]);",
                    "#[derive(Clone)]\npub struct Secret<const N: usize>([u8; N]);")),
    ("P10 from_bytes(*..) in crates/secret", {"P10"},
     lambda t: append(t / "crates/secret/src/lib.rs", "\nfn f(k: &[u8; 32]) -> Secret<32> { Secret::from_bytes(*k) }\n")),
    # P18 (M6 plan L14, C7): HybridSecret is made only by exchange.
    ("P18 a second constructor in hybrid.rs", {"P18"},
     lambda t: append(t / "crates/tls-core/src/hybrid.rs",
                      "\nimpl HybridSecret {\n    pub fn forge() -> HybridSecret {\n        HybridSecret(Secret::zero())\n    }\n}\n")),
    ("P18 Self(..) in hybrid.rs", {"P18"},
     lambda t: append(t / "crates/tls-core/src/hybrid.rs",
                      "\nimpl HybridSecret {\n    pub fn forge() -> HybridSecret {\n        Self(Secret::zero())\n    }\n}\n")),
    ("P18 impl Default for HybridSecret", {"P18"},
     lambda t: append(t / "crates/tls-core/src/hybrid.rs",
                      "\nimpl Default for HybridSecret {\n    fn default() -> HybridSecret {\n        todo!()\n    }\n}\n")),
    ("P18 impl From for HybridSecret in another file", {"P18"},
     lambda t: append(t / "crates/tls-core/src/schedule.rs",
                      "\nimpl From<[u8; 64]> for crate::hybrid::HybridSecret {\n    fn from(_: [u8; 64]) -> Self {\n        todo!()\n    }\n}\n")),
    ("P18 a struct literal outside its module", {"P18"},
     lambda t: append(t / "crates/tls-core/src/schedule.rs",
                      "\nfn forge() -> HybridSecret {\n    crate::hybrid::HybridSecret(Secret::zero())\n}\n")),
    ("P18 a construction in pds/tls", {"P18"},
     lambda t: append(t / "crates/pds/tls/src/main.rs", "\nfn forge() -> HybridSecret {\n    HybridSecret { 0: z() }\n}\n")),
    # P9 too: HybridSecret wraps a Secret in a secret crate.
    ("P18 derive(Clone) on HybridSecret", {"P18", "P9"},
     lambda t: edit(t / "crates/tls-core/src/hybrid.rs", "pub struct HybridSecret(", "#[derive(Clone)]\npub struct HybridSecret(")),
    ("P18 exchange_with_randomness renamed", {"P18"},
     lambda t: edit(t / "crates/tls-core/src/hybrid.rs", "pub fn exchange_with_randomness(", "pub fn exchange_inner(")),
    ("allow HybridSecret in types and calls", set(),
     lambda t: append(t / "crates/tls-core/src/schedule.rs",
                      "\nfn f(s: HybridSecret) -> Result<(HybridSecret, [u8; 1]), ()> {\n"
                      "    let _ = HybridSecret::exchange;\n    Ok((s, [0]))\n}\n")),
    # P19 (L14, S6): classical group code points in tls-core.
    ("P19 x25519 as 0x001D", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 0x001D;\n")),
    ("P19 x25519 as 0x1d", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u8 = 0x1d;\n")),
    ("P19 x25519 as 29", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 29;\n")),
    ("P19 x25519 as the bytes [0x00, 0x1d]", {"P19"},
     lambda t: append(t / "crates/tls-core/src/hybrid.rs", "\nconst G: [u8; 2] = [0x00, 0x1d];\n")),
    ("P19 secp256r1 as 0x0017", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 0x0017;\n")),
    ("P19 secp384r1 as 0x0018", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 0x0018;\n")),
    ("P19 secp256r1 as 23u16", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 23u16;\n")),
    ("P19 ffdhe2048 as 0x0100", {"P19"}, lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 0x0100;\n")),
    ("P19 x448 as the bytes 0, 30 in a test file", {"P19"},
     lambda t: append(t / "crates/tls-core/src/tests.rs", "\nconst G: [u8; 2] = [0, 30];\n")),
    ("allow X25519MLKEM768, a content type and 290 in tls-core", set(),
     lambda t: append(t / "crates/tls-core/src/lib.rs", "\nconst G: u16 = 0x11ec;\nconst T: u8 = 0x17;\nconst L: usize = 290;\n")),
    ("allow a classical code point in a comment or outside tls-core", set(),
     lambda t: (append(t / "crates/tls-core/src/lib.rs", "\n// x25519 is 0x001d; refused by tls-wire\n"),
                append(t / "crates/tls-wire/src/lib.rs", "\nconst G: u16 = 0x001d;\n"))),
    # P20 (M6 code review S2): the caller-randomness exchange stays with
    # its shim, tls-core's tests and the ct-harness.
    ("P20 exchange_with_randomness called in pds/tls", {"P20"},
     lambda t: append(t / "crates/pds/tls/src/main.rs",
                      "\nfn ex(s: &[u8; 1216]) {\n    let _ = tls_core::exchange_with_randomness(s, &[0; 64]);\n}\n")),
    ("P20 exchange_with_randomness imported under an alias in tls-core", {"P20"},
     lambda t: append(t / "crates/tls-core/src/handshake.rs", "\nuse crate::hybrid::exchange_with_randomness as ex;\n")),
    ("P20 exchange_with_randomness called in tls-core's lib beside the re-export", {"P20"},
     lambda t: append(t / "crates/tls-core/src/lib.rs",
                      "\nfn ex(s: &[u8; 1216]) {\n    let _ = hybrid::exchange_with_randomness(s, &[0; 64]);\n}\n")),
    ("allow exchange_with_randomness in the ct-harness and in comments", set(),
     lambda t: (append(t / "tools/ct-harness/src/residue.rs",
                       "\nfn again(s: &[u8; 1216]) {\n    let _ = exchange_with_randomness(s, &[0; 64]);\n}\n"),
                append(t / "crates/pds/tls/src/main.rs", "\n// exchange_with_randomness is the harness's root.\n"))),
    ("allow exchange_with_randomness in tls-core's tests", set(),
     lambda t: append(t / "crates/tls-core/src/tests.rs",
                      "\nfn again(s: &[u8; 1216]) {\n    let _ = exchange_with_randomness(s, &[0; 64]);\n}\n")),
    # P20 (external review E2): hello_keys, pub for the ct-harness, stays
    # with handshake.rs and the harness; tls-core's tests may not name it.
    ("P20 hello_keys called in pds/tls", {"P20"},
     lambda t: append(t / "crates/pds/tls/src/main.rs",
                      "\nfn hk() {\n    let _ = tls_core::handshake::hello_keys::<Hedged<Hw>>;\n}\n")),
    ("P20 hello_keys imported in tls-core's tests", {"P20"},
     lambda t: append(t / "crates/tls-core/src/tests.rs", "\nuse crate::handshake::hello_keys as hk;\n")),
    # P20 (code review round 2, S-N3): no alias, the re-export included.
    ("P20 exchange_with_randomness re-exported under an alias in tls-core's lib", {"P20"},
     lambda t: edit(t / "crates/tls-core/src/lib.rs", "exchange_with_randomness, scrub_session_stack}",
                    "exchange_with_randomness as exchange_fixed, scrub_session_stack}")),
    ("P20 hello_keys imported under an alias in the ct-harness", {"P20"},
     lambda t: append(t / "tools/ct-harness/src/residue.rs", "\nuse tls_core::handshake::hello_keys as hk;\n")),
    ("allow hello_keys in the ct-harness and in comments", set(),
     lambda t: (append(t / "tools/ct-harness/src/residue.rs", "\nfn again() {\n    let _ = handshake::hello_keys::<Fixed>;\n}\n"),
                append(t / "crates/pds/tls/src/main.rs", "\n// hello_keys is the harness's hello-depth root.\n"))),
    # P21 (M6 plan C13): Pass::serve's return keeps the hello turn's pass.
    ("P21 && in place of || in the pass's return", {"P21"},
     lambda t: edit(t / "crates/pds/tls/src/main.rs", "PASS_PACKETS) || tls_core::conn::pass_due(",
                    "PASS_PACKETS) && tls_core::conn::pass_due(")),
    ("P21 pass_due dropped from the pass's return", {"P21"},
     lambda t: edit(t / "crates/pds/tls/src/main.rs", " || tls_core::conn::pass_due(consumed, waiting)", "")),
    ("P21 the Pass impl renamed away", {"P21"},
     lambda t: edit(t / "crates/pds/tls/src/main.rs", "impl ring::pass::Pass for Pass<'_> {",
                    "impl ring::pass::Pass for Passes<'_> {")),
    ("P21 a constant as pass_due's second argument", {"P21"},
     lambda t: edit(t / "crates/pds/tls/src/main.rs", "tls_core::conn::pass_due(consumed, waiting)",
                    "tls_core::conn::pass_due(consumed, true)")),
    ("allow the pass's return split over lines around a comment", set(),
     lambda t: edit(t / "crates/pds/tls/src/main.rs", "PASS_PACKETS) || tls_core::conn::pass_due(",
                    "PASS_PACKETS)\n            // the hello turn\n            || tls_core::conn::pass_due(")),
    # P22 (post-M6 plan P3): every key PD waits at the cap barrier.
    ("P22 the barrier call removed from unseal", {"P22"},
     lambda t: edit(t / "crates/tpm2/src/boot.rs", "=> cap_barrier(tpm, &mut rsp),", "=> Ok(()),")),
    ("P22 the barrier call left only in a comment", {"P22"},
     lambda t: edit(t / "crates/tpm2/src/boot.rs", "=> cap_barrier(tpm, &mut rsp),",
                    "=> Ok(()), // cap_barrier(tpm, &mut rsp)")),
    ("P22 the barrier no longer asks the cap status", {"P22"},
     lambda t: edit(t / "crates/tpm2/src/boot.rs", "ipc::label(ipc::REQ_CAP_STATUS, 0)", "ipc::label(ipc::REQ_DONE, 0)")),
    ("P22 a key PD unseals around tpm2::boot::unseal", {"P22"},
     lambda t: edit(t / "crates/pds/pqkey/src/main.rs", "tpm2::boot::unseal(", "tpm2::boot::unseal_unbarred(")),
    # M8 plan C10: auditkey, the fourth key PD, waits at the barrier too.
    ("P22 auditkey unseals around tpm2::boot::unseal", {"P22"},
     lambda t: edit(t / "crates/pds/auditkey/src/main.rs", "tpm2::boot::unseal(", "tpm2::boot::unseal_unbarred(")),
    ("allow the barrier call split over lines", set(),
     lambda t: edit(t / "crates/tpm2/src/boot.rs", "=> cap_barrier(tpm, &mut rsp),",
                    "=> cap_barrier(\n            tpm,\n            &mut rsp,\n        ),")),
    # P23 (post-M6 plan P7): the old name stays only where it is listed.
    ("P23 the old name in an unlisted source file", {"P23"},
     lambda t: append(t / "crates/wire/src/lib.rs", "// the secureos wire parser\n")),
    ("P23 an old variable name in an unlisted file", {"P23"},
     lambda t: append(t / "crates/wire/src/lib.rs", "// read SECUREOS_DEBUG\n")),
    ("P23 a listed file that no longer names it", {"P23"},
     lambda t: append(t / "policy/old-name-allowlist", "crates/wire/src/lib.rs  # stale\n")),
    ("allow an archive document cited by its file name", set(),
     lambda t: append(t / "crates/wire/src/lib.rs", "// docs/archive/review/secureos-m5-measured-release-plan.md\n")),
    # P24 (M9 plan C2, C12): U-Boot starts the TPM; -bios only in vm.machine.
    ("P24 U-Boot not starting the TPM", {"P24"},
     lambda t: edit(t / "support/u-boot/boot.cmd", "tpm2 startup TPM2_SU_CLEAR || REFUSE\n", "")),
    ("P24 tpm2 startup only in a comment", {"P24"},
     lambda t: edit(t / "support/u-boot/boot.cmd", "tpm2 startup TPM2_SU_CLEAR || REFUSE\n",
                    "# tpm2 startup TPM2_SU_CLEAR || REFUSE\n")),
    ("P24 tpm2 startup without its refusal", {"P24"},
     lambda t: edit(t / "support/u-boot/boot.cmd", "tpm2 startup TPM2_SU_CLEAR || REFUSE\n",
                    "tpm2 startup TPM2_SU_CLEAR\n")),
    ("P24 tpm2 startup after the first extend", {"P24"},
     lambda t: move_startup_after_extend(t / "support/u-boot/boot.cmd")),
    ("allow a comment naming tpm2 startup", set(),
     lambda t: append(t / "support/u-boot/boot.cmd", "# tpm2 startup runs once, above\n")),
    ("P24 U-Boot with measured boot on", {"P24"},
     lambda t: append(t / "support/u-boot/kozane.config", "CONFIG_MEASURED_BOOT=y\n")),
    ("P24 U-Boot with the EFI TCG2 protocol on", {"P24"},
     lambda t: append(t / "support/u-boot/kozane.config", "CONFIG_EFI_TCG2_PROTOCOL=y\n")),
    ("allow U-Boot measured boot left off", set(),
     lambda t: append(t / "support/u-boot/kozane.config", "# CONFIG_MEASURED_BOOT is not set\n")),
    ("P24 the harness naming its own firmware", {"P24", "P37"},
     lambda t: append(t / "tests/integration/run.py", 'BYPASS = ["-bios", "u-boot.bin"]\n')),
    ("P24 a second -bios in tools/vm.py", {"P24"},
     lambda t: append(t / "tools/vm.py", '\nBYPASS = ["-bios", "u-boot.bin"]\n')),
    ("P24 tools/vm.py without -bios", {"P24"},
     lambda t: edit(t / "tools/vm.py", '"-bios", firmware]', '"-kernel", firmware]')),
    ("allow -bios named in the harness's prose", set(),
     lambda t: append(t / "tests/integration/run.py", "# vm.machine passes the firmware as -bios\n")),
    # P25 (M7 plan C7, D3): no RNDR.
    ("P25 the RNDR encoding in a crate", {"P25"},
     lambda t: append(t / "crates/cpu/src/lib.rs", '// asm!("mrs {}, s3_3_c2_c4_0")\n')),
    ("P25 the removed RNDR API called", {"P25"},
     lambda t: append(t / "crates/wire/src/lib.rs", "fn f() { let _ = cpu::rndr(); }\n")),
    ("P25 a function named rndr", {"P25"},
     lambda t: append(t / "crates/wire/src/lib.rs", "fn rndr() {}\n")),
    ("allow a function whose name starts with rndr_", set(),
     lambda t: append(t / "crates/wire/src/lib.rs", "fn rndr_free() {}\n")),
    ("P25 the RNDR core named outside docs", {"P25"},
     lambda t: append(t / "tests/integration/run.py", 'CPU = "neoverse-n2"\n')),
    ("allow the RNDR core named in docs", set(),
     lambda t: write(t / "docs/note.md", "M6 ran on neoverse-n2.\n")),
    ("P25 a TCG CPU with FEAT_RNG", {"P25"},
     lambda t: edit(t / "tools/vm.py", '"tcg": "cortex-a72"', '"tcg": "max"')),
    ("P25 a -cpu not from CPU", {"P25"},
     lambda t: edit(t / "tools/vm.py", '"-cpu", CPU[accel]', '"-cpu", "max"')),
    ("allow vm.py's CPU table in another order", set(),
     lambda t: edit(t / "tools/vm.py", 'CPU = {"tcg": "cortex-a72", "kvm": "host"}',
                    'CPU = {"kvm": "host", "tcg": "cortex-a72"}')),
    # P26 (M7 plan C9): boot-stop in leaves only, init through run_init.
    ("P26 a PPC callee enabling boot-stop", {"P26"},
     lambda t: edit(t / "crates/pds/key/Cargo.toml", 'boot-stage = { path = "../../boot-stage" }',
                    'boot-stage = { path = "../../boot-stage", features = ["boot-stop"] }')),
    ("P26 a non-PD crate enabling pdkit's boot-stop", {"P26"},
     lambda t: append(t / "crates/netdrv/Cargo.toml", '\n[features]\nstop = ["pdkit/boot-stop"]\n')),
    ("allow a leaf PD enabling boot-stop", set(),
     lambda t: edit(t / "crates/pds/inner/Cargo.toml", 'boot-stage = { path = "../../boot-stage" }',
                    'boot-stage = { path = "../../boot-stage", features = ["boot-stop"] }')),
    ("allow a whole other checkout under .claude/worktrees", set(),
     lambda t: plant(t / ".claude/worktrees/w/crates/pds/key/Cargo.toml",
                     '[package]\nname = "k"\n[dependencies]\nboot-stage = { path = "x", features = ["boot-stop"] }\n'
                     'classic-mceliece-rust = "1"\npolicy-wire = { path = "y", features = ["verifier"] }\n')),
    ("P26 a PD whose init skips run_init", {"P26"},
     lambda t: edit(t / "crates/pds/key/src/main.rs", "    boot_stage::run_init(|_| start())\n", "    start()\n")),
    ("P26 a PD with a second protection_domain entry", {"P26"},
     lambda t: append(t / "crates/pds/timer/src/main.rs", "#[protection_domain]\nfn other() {}\n")),
    ("P26 the abort trap overridden", {"P26"},
     lambda t: append(t / "crates/pdkit/src/lib.rs", "#[unsafe(no_mangle)]\nfn sel4_runtime_abort_trap() {}\n")),
    # P27, P28 (M8 plan C1, C2): the slots and the signer.
    ("P27 a consumer enabling policy-wire's verifier", {"P27"},
     lambda t: append(t / "crates/config/Cargo.toml", '\n[features]\nv = ["policy-wire/verifier"]\n')),
    ("P27 a consumer depending on policy-wire with verifier", {"P27"},
     lambda t: edit(t / "tools/mksecrets/Cargo.toml", 'policy-wire = { path = "../../crates/policy-wire" }',
                    'policy-wire = { path = "../../crates/policy-wire", features = ["verifier"] }')),
    ("P27 a dependency table enabling verifier", {"P27"},
     lambda t: append(t / "crates/config/Cargo.toml",
                      '\n[target.\'cfg(unix)\'.dependencies.pw]\npackage = "policy-wire"\npath = "../policy-wire"\nfeatures = ["verifier"]\n')),
    ("P27 a workspace dependency enabling verifier", {"P27"},
     lambda t: edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                    '[workspace.dependencies]\npolicy-wire = { path = "crates/policy-wire", features = ["verifier"] }\n')),
    ("P27 an inherited renamed dependency enabled through [features]", {"P27"},
     lambda t: (edit(t / "Cargo.toml", "[workspace.dependencies]\n",
                     '[workspace.dependencies]\npw = { package = "policy-wire", path = "crates/policy-wire" }\n'),
                append(t / "crates/config/Cargo.toml", '\n[target.\'cfg(unix)\'.dev-dependencies]\npw = { workspace = true }\n\n[features]\nx = ["pw?/verifier"]\n'))),
    ("P27 policy-wire's own default enabling verifier", {"P27"},
     lambda t: edit(t / "crates/policy-wire/Cargo.toml", "render = []\n", 'render = []\ndefault = ["verifier"]\n')),
    ("P27 a PD build's Makefile features naming verifier", {"P27"},
     lambda t: append(t / "Makefile", "\nfeatures_hs := policy-wire/verifier\n")),
    ("P27 a Cargo.toml that is not TOML", {"P27"},
     lambda t: append(t / "crates/config/Cargo.toml", "\n[[[ not toml\n")),
    ("P27 an underscore dev_dependencies table enabling verifier", {"P27"},
     lambda t: append(t / "crates/config/Cargo.toml",
                      '\n[target.\'cfg(unix)\'.dev_dependencies]\npolicy-wire = { path = "../policy-wire", features = ["verifier"] }\n')),
    ("P27 an inherited policy-wire the workspace does not declare, with verifier", {"P27"},
     lambda t: append(t / "crates/config/Cargo.toml",
                      '\n[target.\'cfg(unix)\'.dev-dependencies]\npolicy-wire = { workspace = true, features = ["verifier"] }\n')),
    ("allow a renamed policy-wire without verifier", set(),
     lambda t: append(t / "crates/config/Cargo.toml", '\n[target.\'cfg(windows)\'.dev-dependencies]\npw = { package = "policy-wire", path = "../policy-wire" }\n')),
    ("allow policy-wire without verifier and the feature named in a comment", set(),
     lambda t: append(t / "crates/config/Cargo.toml", "# policy-wire's verifier is not for config\n")),
    ("P27 a slot read outside policy", {"P27"},
     lambda t: append(t / "crates/wire/src/lib.rs", "fn f() { let _ = memory_region_symbol!(policy_a: *const u8); }\n")),
    ("allow a slot read in policy-client", set(),
     lambda t: write(t / "crates/policy-client/src/lib.rs", "fn f() { let _ = memory_region_symbol!(policy_b: *const u8); }\n")),
    ("P27 a barrier PD making its own Verified token", {"P27"},
     lambda t: append(t / "crates/pds/hs/src/main.rs", "fn f() { let _ = policy_wire::Verified::from_reply(&[0; 37]); }\n")),
    ("allow from_reply named in a barrier PD's comment", set(),
     lambda t: append(t / "crates/pds/hs/src/main.rs", "// the token comes from policy_client, never Verified::from_reply(..)\n")),
    ("allow a different region named policy_ab", set(),
     lambda t: append(t / "crates/wire/src/lib.rs", "fn f() { let _ = memory_region_symbol!(policy_ab: *const u8); }\n")),
    ("P28 a force flag in the signer", {"P28"},
     lambda t: append(t / "tools/policy/src/main.rs", 'const F: &str = "--force";\n')),
    ("P28 a roster flag in the signer", {"P28"},
     lambda t: append(t / "tools/policy/src/main.rs", 'const F: &str = "--roster";\n')),
    ("allow the bypass flags named in a signer comment", set(),
     lambda t: append(t / "tools/policy/src/main.rs", "// there is no --force and no --roster\n")),
    ("allow the signer's --new-roster", set(),
     lambda t: append(t / "tools/policy/src/main.rs", 'const F: &str = "--new-roster";\n')),
    # P29 (M8 plan C3): NV writes only in the gate's refused set.
    ("P29 a PD naming NV_Write's command code", {"P29"},
     lambda t: append(t / "crates/pds/tpm/src/main.rs", "const X: u32 = tpm2_wire::CC_NV_WRITE;\n")),
    ("P29 a tpm2 builder naming Clear's command code", {"P29"},
     lambda t: append(t / "crates/tpm2/src/client.rs", "const X: u32 = tpm2_wire::CC_CLEAR;\n")),
    ("allow NV_Read's command code in a PD", set(),
     lambda t: append(t / "crates/pds/tpm/src/main.rs", "const X: u32 = tpm2_wire::CC_NV_READ;\n")),
    ("allow the refused set in the gate", set(),
     lambda t: append(t / "crates/tpm2-wire/src/gate.rs", "const X: u32 = CC_NV_WRITE_LOCK;\n")),
    # P30 (M8 plan C9): release_seq comes from crates/release-seq only.
    ("P30 release.py signing a literal release_seq", {"P30"},
     lambda t: edit(t / "tools/release.py", '"release_seq": release_seq(),', '"release_seq": "1",')),
    ("P30 release.py's verify not comparing release_seq", {"P30"},
     lambda t: edit(t / "tools/release.py", 'if fields.get("release_seq") != seq:', "if False:")),
    ("P30 a second RELEASE_SEQ in the source", {"P30"},
     lambda t: append(t / "crates/release-seq/src/lib.rs", "#[cfg(x)]\npub const RELEASE_SEQ: u32 = 2;\n")),
    ("P30 release_seq dropped from the manifest keys", {"P30"},
     lambda t: edit(t / "tools/release/src/manifest.rs", '    "release_seq",\n', "")),
    ("P30 the release tool spelling a release_seq value", {"P30"},
     lambda t: append(t / "tools/release/src/main.rs", 'const DEFAULT: &str = "release_seq=1";\n')),
    ("allow release_seq values in the release tool's tests and in comments", set(),
     lambda t: (append(t / "tools/release/src/tests.rs", 'const X: &str = "release_seq=7";\n'),
                append(t / "tools/release/src/main.rs", "// e.g. release_seq=7 in a manifest\n"))),
    # P31 (M8 plan C10): audit's one call to auditkey.
    ("P31 a second pp_call in audit", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x() { let _ = Channel::new(0).pp_call(MessageInfo::new(0, 0)); }\n")),
    ("P31 a pp_call written with spaces", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x(c: Channel) { let _ = c. pp_call (MessageInfo::new(0, 0)); }\n")),
    ("P31 a pp_call in method-path form", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x(c: Channel) { let _ = Channel::pp_call(&c, MessageInfo::new(0, 0)); }\n")),
    ("P31 a call through the channel's endpoint", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x(c: Channel) { let _ = c.endpoint(); }\n")),
    ("P31 a channel made from a literal number", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x(c: ChannelSet) -> bool { c.contains(Channel :: new ( 11 )) }\n")),
    ("P31 a sel4 path in audit", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x() { let _ = sel4::Foo; }\n")),
    ("P31 a second pp_call naming CH_AUDITKEY", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs",
                      "fn x() { let _ = Channel::new(ch::CH_AUDITKEY).pp_call(MessageInfo::new(0, 0)); }\n")),
    ("P31 the ready gate bypassed by an ungated notified()", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn x(a: &mut Audit) { a.console.checkpoints.notified(); }\n")),
    ("P31 the auditkey channel decoded directly", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn y(c: usize) -> bool { c == ch::CH_AUDITKEY }\n")),
    ("P31 ready_input removed", {"P31"},
     lambda t: edit(t / "crates/pds/audit/src/main.rs", "audit_core::ready_input(", "audit_core::ready_input_unused(")),
    ("P31 a second sign( call in audit", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs",
                      "fn z(w: &[u64; SIGN_REQ_WORDS], r: &mut [u64; SIGN_REPLY_WORDS]) { let _ = sign(w, r); }\n")),
    ("P31 sign called after a // inside a string", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs",
                      'fn z(w: &[u64; SIGN_REQ_WORDS], r: &mut [u64; SIGN_REPLY_WORDS]) { let _u = "//"; let _ = sign(w, r); }\n')),
    ("P31 code pulled into audit with include![..]", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", 'include ! ["../../x.rs"];\n')),
    ("P31 a module declaration split over lines, raw identifier, no path", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", 'mod\n  r#m\n;\n')),
    ("P31 a module made by a macro", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs",
                      'macro_rules! m { ($i:ident) => { mod $i; } }\nm!(x);\n')),
    ("P31 include through an alias", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", 'use core::include as pull;\nfn z() { pull!("/x.rs"); }\n')),
    ("P31 a path attribute with no mod", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", '#[path = "/x.rs"]\nfn z() {}\n')),
    ("P31 a name built by a metavariable concat", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs",
                      'macro_rules! q { ($a:ident, $b:ident) => { $ {concat($a, $b)}!("x.rs"); } }\n')),
    ("P31 a crate feature gate in audit", {"P31"},
     lambda t: edit(t / "crates/pds/audit/src/main.rs", "#![no_std]", "#![no_std]\n# ! [ feature(macro_metavar_expr_concat) ]")),
    ("P31 a feature gate through cfg_attr", {"P31"},
     lambda t: edit(t / "crates/pds/audit/src/main.rs", "#![no_std]",
                    "#![no_std]\n#![cfg_attr(all(), feature(macro_metavar_expr_concat))]")),
    ("P31 include and ! on separate lines", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", 'include\n!("/x.rs");\n')),
    ("P31 a module file named through cfg_attr", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", '#[cfg_attr(all(), path = "/elsewhere/m.rs")]\nmod m;\n')),
    ("P31 code pulled into audit with #[path]", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", '#[path = "../../x.rs"]\nmod x;\n')),
    ("P31 a second source file in audit", {"P31"},
     lambda t: write(t / "crates/pds/audit/src/x.rs", "pub fn y() {}\n")),
    ("P31 sign used as a value in audit", {"P31"},
     lambda t: append(t / "crates/pds/audit/src/main.rs", "fn z() { let _f = sign; }\n")),
    ("P31 the sign( call moved out of the Action::Call arm", {"P31"},
     lambda t: edit(t / "crates/pds/audit/src/main.rs", "            Action::Call(words) => {\n",
                    "            Action::Call(words) => {\n                let _moved = ();\n                let _moved = ();\n")),
    ("allow the call and the channel named in a comment", set(),
     lambda t: append(t / "crates/pds/audit/src/main.rs", "// .pp_call( on CH_AUDITKEY happens in sign only; sign( is called once\n")),
    # P32 (M8 plan C12): the audit map cites only tests the tree has.
    ("P32 a made-up unit test cited", {"P32"},
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format("`rust:the_audit_map_cites_a_test_nobody_wrote`"))),
    ("P32 a made-up integration case cited", {"P32"},
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format("`it:policy rollback-ok`"))),
    ("P32 a fixture cited from the wrong file", {"P32"},
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format("`fixture:test_release.py:case_one_approval_only`"))),
    ("P32 a Kani harness that is a plain fn", {"P32"},
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format("`kani:a_valid_bundle_parses`"))),
    ("P32 a test ID without its kind", {"P32"},
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format("`a_valid_bundle_parses`"))),
    ("P32 the audit map removed", {"P32"}, lambda t: (t / AUDIT_MAP).unlink()),
    ("P32 a cited unit test deleted", {"P32"},
     lambda t: edit(t / "crates/inner-core/src/tests.rs", "fn a_peer_with_no_groups_reaches_nothing(",
                    "fn a_peer_with_no_groups_reaches_nothing_renamed(")),
    ("allow real IDs of every kind", set(),
     lambda t: append(t / AUDIT_MAP, AUDIT_ROW.format(
         "`rust:a_valid_bundle_parses`, `kani:i8_2_unknown_peer_is_denied`, `it:policy`, `it:audit export`, "
         "`selftest:measure-pair-35`, `fixture:test_policy.py:case_one_approval_only`, "
         "`fixture:test_audit_verify.py:deny: a deleted line`"))),
    ("allow unchecked code spans outside the Test column", set(),
     lambda t: append(t / AUDIT_MAP, "\n| Question | Evidence |\n|---|---|\n| q | `policy: accepted version=<v>` |\n")),
    # P33 (M9 plan C7, T2.18): the Rosenpass vectors and seeds are pinned.
    ("P33 v02.txt edited", {"P33"},
     lambda t: edit(t / RP_VECTORS / "v02.txt", "\nkh.out ", "\nkh.out 00")),
    ("P33 an unpinned file among the vectors", {"P33"},
     lambda t: write(t / RP_VECTORS / "v03.txt", "x 00\n")),
    ("P33 a rosenpass-wire seed removed", {"P33"},
     lambda t: (t / RP_SEEDS / "seed-init-hello").unlink()),
    ("allow a generated rosenpass-wire corpus file", set(),
     lambda t: write(t / RP_SEEDS / "0123abcd", "generated\n")),
    # P34 (M9 plan C7): the initiator's constants follow upstream's lines.
    ("P34 a delay constant changed", {"P34"},
     lambda t: edit(t / RP_STATE, "= 500 * NS_PER_MS;", "= 501 * NS_PER_MS;")),
    ("P34 the jitter fraction changed", {"P34"},
     lambda t: edit(t / RP_STATE, "RETRANSMIT_DELAY_JITTER_DEN: u64 = 2;", "RETRANSMIT_DELAY_JITTER_DEN: u64 = 4;")),
    ("P34 a citation drifted", {"P34"},
     lambda t: edit(t / RP_STATE, "(`constants.rs:56`)", "(`constants.rs:57`)")),
    ("P34 the excerpt's upstream value edited", {"P33", "P34"},
     lambda t: edit(t / RP_VECTORS / "upstream-constants.txt", "RETRANSMIT_DELAY_END: Timing = 10.0;",
                    "RETRANSMIT_DELAY_END: Timing = 11.0;")),
    ("P34 the oracle's upstream commit bumped", {"P34", "P47"},
     lambda t: edit(t / "docker/Dockerfile", "ARG RP_MASTER_COMMIT=9e72", "ARG RP_MASTER_COMMIT=9e73")),
    ("allow a constant spelled as a plain literal", set(),
     lambda t: edit(t / RP_STATE, "= 10_000 * NS_PER_MS;", "= 10_000_000_000;")),
    # P35 (M9 deviation D-9): the stack top follows the board.
    ("P35 cpu's stack top left at the EL2 board's", {"P35"},
     lambda t: edit(t / CPU, "const STACK_TOP: usize = 0x7fff_ffff_e000;", "const STACK_TOP: usize = 0xff_ffff_e000;")),
    ("P35 laws' stack top drifted", {"P35"},
     lambda t: edit(t / LAWS_CHECK, "const STACK_TOP: u64 = 0x7fff_ffff_e000;", "const STACK_TOP: u64 = 0x7fff_ffff_d000;")),
    ("P35 the board's vspace grew", {"P35"},
     lambda t: edit(t / SDK_CONSTANTS, '"vspace_user_top": 140737488355327', '"vspace_user_top": 281474976710655')),
    ("P35 no SDK to compare with", {"P35", "P36"}, lambda t: None, ("--sdk", "/nonexistent-sdk")),
    ("P35 a second stack top in cpu", {"P35"},
     lambda t: append(t / CPU, "\nmod again {\n    const STACK_TOP: usize = 0x7fff_ffff_e000;\n}\n")),
    ("allow both stack tops spelled without separators", set(),
     lambda t: (edit(t / CPU, "STACK_TOP: usize = 0x7fff_ffff_e000;", "STACK_TOP: usize = 0x7fffffffe000;"),
                edit(t / LAWS_CHECK, "STACK_TOP: u64 = 0x7fff_ffff_e000;", "STACK_TOP: u64 = 0x7fffffffe000;"))),
    # P36 (M9 plan C14, I14.1): devices of the stock machine only.
    ("P36 the sp804 timer_mmio reinstated", {"P36"}, lambda t: add_region(t, "timer_mmio", "0x90d0000")),
    ("P36 a device region in RAM", {"P36"}, lambda t: add_region(t, "ram_mmio", "0x4000_0000")),
    ("P36 precondition: a dtb with an arm,sp804 node", {"P36"},
     lambda t: patch_bytes(t / "sdk/kozane-virt.dtb", b"arm,pl061\0", b"arm,sp804\0")),
    ("allow a device in the platform bus window", set(), lambda t: add_region(t, "tis2_mmio", "0xc001000")),
    ("allow a device at another stock node", set(), lambda t: add_region(t, "gpio_mmio", "0x9030000")),
    # P37 (M9 plan C1): the forbidden patterns, outside vm.py.
    ('P37 "-bios" in another tool', {"P37"}, lambda t: append(t / "tools/release.py", '\nBIOS = ["-bios", "u-boot.bin"]\n')),
    ("P37 secure=on in an operations doc", {"P37"},
     lambda t: append(t / HOST_UNIT, "\nqemu -machine virt,secure=on\n")),
    ("P37 mon:stdio in the Makefile", {"P37"}, lambda t: append(t / "Makefile", "\n# -serial mon:stdio\n")),
    ("allow the patterns in an archived document", set(),
     lambda t: write(t / "docs/archive/old.md", 'qemu "-bios" bl1.bin -machine secure=on -serial mon:stdio\n')),
    ("allow -bios unquoted in prose", set(), lambda t: append(t / HOST_UNIT, "\nU-Boot runs as -bios.\n")),
    # P38 (M9 plan D6, deviation D-13): kzc never shells out.
    ("P38 Command::new in kzc-psk's source", {"P38"},
     lambda t: append(t / "client/crates/client-cli/src/netlink.rs",
                      '\n#[allow(dead_code)]\nfn ip() { let _ = std::process::Command::new("ip"); }\n')),
    ("P38 REPLACE_PEERS in client/", {"P38"},
     lambda t: append(t / "client/crates/client-cli/tests/netns.rs", "\n// WGDEVICE_F_REPLACE_PEERS\n")),
    ("allow Command::new in a client test", set(),
     lambda t: append(t / "client/crates/client-cli/tests/netns.rs",
                      '\n#[allow(dead_code)]\nfn wg() { let _ = Command::new("wg"); }\n')),
    # P39 (M9 plan D12): the second locks pinned to the first.
    ("P39 a shared crate bumped in client/Cargo.lock", {"P39"},
     lambda t: bump_lock(t / "client/Cargo.lock", "libc", "0.2.191")),
    ("P39 a shared crate's checksum changed in host/Cargo.lock", {"P39"},
     lambda t: edit(t / "host/Cargo.lock", 'name = "libc"\nversion = "0.2.191"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "',
                    'name = "libc"\nversion = "0.2.191"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "0')),
    ("P39 client/Cargo.lock missing", {"P39"}, lambda t: (t / "client/Cargo.lock").unlink()),
    ("P39 a shared crate bumped in tools/rp-residue/Cargo.lock", {"P39"},
     lambda t: bump_lock(t / "tools/rp-residue/Cargo.lock", "libc", "0.2.191")),
    ("allow a client-only package's version changed", set(),
     lambda t: bump_lock(t / "client/Cargo.lock", "kozane-client", "0.1.0")),
    # P42 (deviation D-16): the client's scrub after every initiator call.
    ("P42 the scrub after start removed", {"P42"},
     lambda t: edit(t / "client/crates/client/src/lib.rs",
                    "            let r = ini.start(&keys, now, seams);\n            scrub_stack();\n",
                    "            let r = ini.start(&keys, now, seams);\n")),
    ("P42 the scrub after a kzc step removed", {"P42"},
     lambda r: edit(r / "client/crates/client-cli/src/net.rs",
                    "                let r = step(|| client.on_timer(now), udp, to, conn, &mut rec);\n                kozane_client::scrub_stack();\n",
                    "                let r = step(|| client.on_timer(now), udp, to, conn, &mut rec);\n")),
    ("P42 the scrub after an FFI client call removed", {"P42"},
     lambda r: edit(r / "client/crates/client-ffi/src/lib.rs",
                    "    // As in `kz_client_on_datagram`.\n    kozane_client::scrub_stack();\n",
                    "    // As in `kz_client_on_datagram`.\n")),
    ("P42 kzc's step inlined (attribute removed)", {"P42"},
     lambda r: edit(r / "client/crates/client-cli/src/net.rs", "#[inline(never)]\nfn step(", "fn step(")),
    ("P42 kzc's step forced inline", {"P42"},
     lambda r: edit(r / "client/crates/client-cli/src/net.rs", "#[inline(never)]\nfn step(", "#[inline(always)]\nfn step(")),
    ("P42 the FFI's with_handle inlined (attribute removed)", {"P42"},
     lambda r: edit(r / "client/crates/client-ffi/src/lib.rs", "#[inline(never)]\nunsafe fn with_handle(", "unsafe fn with_handle(")),
    ("P42 the FFI's with_handle forced inline", {"P42"},
     lambda r: edit(r / "client/crates/client-ffi/src/lib.rs", "#[inline(never)]\nunsafe fn with_handle(",
                    "#[inline(always)]\nunsafe fn with_handle(")),
    ("P42 Initiator named in client-ffi", {"P42"},
     lambda t: append(t / "client/crates/client-ffi/src/lib.rs", "\nuse rosenpass_core::Initiator as _;\n")),
    # P43 (M10 plan C2): the PD reads its trust from TRUST alone.
    ("P43 the PD decodes another blob", {"P43"},
     lambda t: edit(t / "crates/pds/policy/src/main.rs", "let trust = sigsum_wire::blob::decode(&TRUST).ok();",
                    "let trust = sigsum_wire::blob::decode(&OTHER).ok();")),
    ("P43 the PD reads no trust", {"P43"},
     lambda t: edit(t / "crates/pds/policy/src/main.rs", "let trust = sigsum_wire::blob::decode(&TRUST).ok();",
                    "let trust: Option<(sigsum_wire::Policy, [u8; 32])> = None;")),
    ("P43 a Policy literal in the PD", {"P43"},
     lambda t: append(t / "crates/pds/policy/src/main.rs", "\nfn p() -> sigsum_wire::Policy { sigsum_wire::Policy { ..sigsum_wire::Policy::empty() } }\n")),
    ("P43 the PD parses a policy text", {"P43"},
     lambda t: append(t / "crates/pds/policy/src/main.rs", "\nfn p() { let _ = sigsum_wire::policy::parse(b\"\"); }\n")),
    ("P43 a second KZTP in the PD", {"P43"},
     lambda t: append(t / "crates/pds/policy/src/main.rs", "\nconst M: &[u8] = b\"KZTP\";\n")),
    ("P43 the static placed in config", {"P43"},
     lambda t: append(t / "crates/config/src/lib.rs", "\n#[used]\npub static TRUST: [u8; TRUST_BLOB.len()] = TRUST_BLOB;\n")),
    # P44 (M10 plan C1): one Ed25519, no alloc.
    ("P44 ed25519-dalek in sigsum-wire", {"P44"},
     lambda t: append(t / "crates/sigsum-wire/Cargo.toml", '\n[dependencies.ed25519-dalek]\nversion = "=2.1.1"\n')),
    ("P44 alloc outside cfg(test) in sigsum-wire", {"P44"},
     lambda t: edit(t / "crates/sigsum-wire/src/lib.rs", "#[cfg(test)]\nextern crate alloc;", "extern crate alloc;")),
    # P46: a rule's prerequisite defined further down is empty when read.
    ("P46 firmware defined after the rules that need it", {"P46"},
     lambda t: (edit(t / "Makefile", "firmware ?= $(uboot)\n", ""), append(t / "Makefile", "\nfirmware ?= $(uboot)\n"))),
    # P45 (M10 plan C5): pin-firmware's adjudicator.
    ("P45 pin.rs parses the manifest itself", {"P45"},
     lambda t: edit(t / "host/crates/kozane-vm/src/pin.rs",
                    "    let fields = release::verify_release(&keys, &submitter, &r).map_err(|e| format!(\"the release does not verify: {e}\"))?;",
                    "    let _ = (&keys, &submitter, &r);\n    let fields = release::manifest::parse(&manifest).map_err(|e| e.to_string())?;")),
    ("P45 a second verify_release call", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs", "\nfn v(k: &release::sig::VerifyingKeys, s: &[u8; 32], r: &release::Release) { let _ = release::verify_release(k, s, r); }\n")),
    ("P45 a Sigsum check of pin.rs's own", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs", "\nfn p() { let _ = sigsum_wire::PROOF_MAX; }\n")),
    ("P45 the manifest parser imported by name", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs",
                      "\nuse release::manifest;\nfn m(b: &[u8]) { let _ = manifest::parse(b); }\n")),
    ("P45 the release crate renamed", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs", "\nuse release as r;\nfn m(b: &[u8]) { let _ = r::manifest::parse(b); }\n")),
    ("P45 a group import from the release crate", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs", "\nuse release::{sig as s};\n")),
    ("P45 sigsum-wire renamed in another launcher module", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/main.rs", "\nuse sigsum_wire as sw;\n")),
    ("P45 the release crate re-exported from main", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/main.rs", "\npub use release::manifest as m;\n")),
    # Only allowed names, and no release:: path outside the `use`: the
    # import alone must be what P45 refuses.
    ("P45 the adjudicator imported by its allowed name", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs",
                      "\nuse release::verify_release;\nfn v() { let _ = verify_release; }\n")),
    ("P45 the adjudicator imported under another name", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/pin.rs",
                      "\nuse release::verify_release as second_adjudicator;\nfn v() { let _ = second_adjudicator; }\n")),
    ("P45 an allowed name re-exported", {"P45"},
     lambda t: append(t / "host/crates/kozane-vm/src/main.rs", "\npub use release::Release;\n")),
    # P40 (M9 plan C4, C10): the seams' two modules.
    ("P40 a test-seams cfg in the launcher's main", {"P40"},
     lambda t: append(t / "host/crates/kozane-vm/src/main.rs", '\n#[cfg(feature = "test-seams")]\nfn seam() {}\n')),
    ("P40 a test-seams cfg in kzc-psk's netlink code", {"P40"},
     lambda t: append(t / "client/crates/client-cli/src/netlink.rs", '\nconst S: bool = cfg!(feature = "test-seams");\n')),
    ("allow an integration test gated on the seams", set(),
     lambda t: write(t / "host/crates/kozane-vm/tests/seamed.rs", '#![cfg(feature = "test-seams")]\n')),
    # P41 (M9 plan D6's subset): the host unit in host.md.
    ("P41 a repeated directive in the host unit", {"P41"},
     lambda t: edit(t / HOST_UNIT, "Restart=always\n", "Restart=always\nRestart=no\n")),
    ("P41 an inverted list in the host unit", {"P41"},
     lambda t: edit(t / HOST_UNIT, "Restart=always\n", "Restart=always\nSystemCallFilter=~@mount\n")),
    ("P41 a repeated section in the host unit", {"P41"},
     lambda t: edit(t / HOST_UNIT, "LimitCORE=0\n", "LimitCORE=0\n\n[Service]\nUser=root\n")),
    ("P41 spaces around the equals sign", {"P41"},
     lambda t: edit(t / HOST_UNIT, "Restart=always\n", "Restart = always\n")),
    ("allow a repeated key in a block that is no unit", set(),
     lambda t: edit(t / HOST_UNIT, "qemu=/opt/kozane-qemu/bin/qemu-system-aarch64\n",
                    "qemu=/opt/kozane-qemu/bin/qemu-system-aarch64\nqemu=/opt/kozane-qemu/bin/qemu-system-aarch64\n")),
    ("allow a comment and a blank line in the host unit", set(),
     lambda t: edit(t / HOST_UNIT, "Restart=always\n", "# restarted by systemd\n\nRestart=always\n")),
    # P47 (M11 plan F73): the files frozen at 6d2deba.
    ("P47 measure.py changed", {"P47"}, lambda t: append(t / "tools/measure.py", "\n# changed\n")),
    ("P47 a limit changed", {"P47"}, lambda t: append(t / "crates/limits/src/lib.rs", "\n// changed\n")),
    ("P47 a file added to crates/limits", {"P47"}, lambda t: write(t / "crates/limits/src/more.rs", "// new\n")),
    ("P47 crates/limits without its tests", {"P47"}, lambda t: (t / "crates/limits/src/tests.rs").unlink()),
    ("P47 crates/limits gone from the real tree", {"P16", "P47"}, lambda t: shutil.rmtree(t / "crates/limits")),
    ("P47 synthetic crates with a second crate and no crates/limits", {"P47"},
     lambda t: (synthetic_crates(t), write(t / "crates/other/Cargo.toml", '[package]\nname = "other"\nversion = "0.1.0"\n'),
                write(t / "crates/other/src/lib.rs", "pub fn g() {}\n")), ENFORCE),
    ("P47 the Dockerfile changed", {"P47"}, lambda t: append(t / "docker/Dockerfile", "\n# changed\n")),
    ("P47 .cargo/config.toml changed", {"P47"}, lambda t: append(t / ".cargo/config.toml", "\n# changed\n")),
    ("P47 rust-toolchain.toml changed", {"P47"}, lambda t: append(t / "rust-toolchain.toml", "\n# changed\n")),
    ("allow a file added beside the frozen Dockerfile", set(),
     lambda t: write(t / "docker/Dockerfile.extra", "FROM scratch\n")),
    # P50 (M11 plan P6, D7): the monitor host's sigsum-go is the dev image's.
    ("P50 Dockerfile.monitor's sigsum-go archive hash drifted", {"P50"},
     lambda t: edit(t / MONITOR_DOCKERFILE, "ARG SIGSUM_SHA256=22c4415f", "ARG SIGSUM_SHA256=33c4415f")),
    ("P50 Dockerfile.monitor's sigsum-go version drifted", {"P50"},
     lambda t: edit(t / MONITOR_DOCKERFILE, "ARG SIGSUM_VERSION=v1.0.0\n", "ARG SIGSUM_VERSION=v1.0.1\n")),
    ("P50 the monitor accepts another sigsum-go version", {"P50"},
     lambda t: edit(t / MONITOR, 'SIGSUM_GO_VERSION = "v1.0.0"\n', 'SIGSUM_GO_VERSION = "v1.0.1"\n')),
    ("P50 Dockerfile.monitor's sigsum-go version given twice", {"P50"},
     lambda t: edit(t / MONITOR_DOCKERFILE, "ARG SIGSUM_VERSION=v1.0.0\n",
                    "ARG SIGSUM_VERSION=v1.0.0\nARG SIGSUM_VERSION=v1.0.1\n")),
    ("P50 Dockerfile.monitor missing", {"P50"}, lambda t: (t / MONITOR_DOCKERFILE).unlink()),
    ("allow Dockerfile.monitor's sigsum ARGs with a comment and spacing around them", set(),
     lambda t: edit(t / MONITOR_DOCKERFILE, "ARG SIGSUM_VERSION=v1.0.0\n",
                    "# the dev image's\n  ARG SIGSUM_VERSION=v1.0.0  \n")),
    # P48 (M11 plan, Forbidden patterns; T49): one hit and one near miss each.
    ("P48 StrictHostKeyChecking=no in a tool", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o StrictHostKeyChecking=no host true\n")),
    ("P48 UserKnownHostsFile=/dev/null in a tool", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o UserKnownHostsFile=/dev/null host true\n")),
    ("allow the two ssh options with pinning values", set(),
     lambda t: write(t / "tools/ship-probe",
                     "ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/kozane/known_hosts host true\n")),
    # S204: the spellings ssh reads as the same options.
    ("P48 stricthostkeychecking=no, the name in another case", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o stricthostkeychecking=no host true\n")),
    ("P48 StrictHostKeyChecking no, a space for the equals sign", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'ssh -o "StrictHostKeyChecking no" host true\n')),
    ("P48 StrictHostKeyChecking=off", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o StrictHostKeyChecking=off host true\n")),
    ("P48 StrictHostKeyChecking=accept-new", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o StrictHostKeyChecking=accept-new host true\n")),
    ("P48 StrictHostKeyChecking=ask", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o StrictHostKeyChecking=ask host true\n")),
    ("P48 StrictHostKeyChecking=yesterday, a value that only begins with yes", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o StrictHostKeyChecking=yesterday host true\n")),
    ("P48 StrictHostKeyChecking in an f-string, a value computed at run time", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'args = ["-o", f"StrictHostKeyChecking={mode}"]\n')),
    ("P48 StrictHostKeyChecking= joined to a value by +", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'args = ["-o", "StrictHostKeyChecking=" + mode]\n')),
    ("P48 StrictHostKeyChecking=%s, a value put in by %", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'args = ["-o", "StrictHostKeyChecking=%s" % mode]\n')),
    ("P48 StrictHostKeyChecking yes-please, a value that only begins with yes and a dash", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'ssh -o "StrictHostKeyChecking yes-please" host true\n')),
    ("P48 StrictHostKeyChecking named bare in prose", {"P48"},
     lambda t: write(t / "tools/ship-probe", "# StrictHostKeyChecking is pinned\n")),
    ("P48 UserKnownHostsFile /dev/null, a space for the equals sign", {"P48"},
     lambda t: write(t / "tools/ship-probe", 'ssh -o "UserKnownHostsFile /dev/null" host true\n')),
    ("P48 userknownhostsfile=/dev/null, the name in another case", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o userknownhostsfile=/dev/null host true\n")),
    ("P48 UserKnownHostsFile=none, ssh's own word for no file", {"P48"},
     lambda t: write(t / "tools/ship-probe", "ssh -o UserKnownHostsFile=none host true\n")),
    ("allow StrictHostKeyChecking=\"yes\" quoted, and a known_hosts file whose name begins with none", set(),
     lambda t: write(t / "tools/ship-probe", 'ssh -o StrictHostKeyChecking="yes" -o UserKnownHostsFile=nonexistent host true\n')),
    ("allow capture-ship's own line, StrictHostKeyChecking=yes as an argv word, and the option named in prose", set(),
     lambda t: write(t / "tools/ship-probe",
                     '    "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={seam.p(KNOWN_HOSTS)}",\n'
                     "# StrictHostKeyChecking=yes) against the root-owned known_hosts\n"
                     'ssh -o "StrictHostKeyChecking yes" -o GlobalKnownHostsFile=/dev/null host true\n')),
    ("P48 M10_RELEASE_SEQ compared outside a floor seed", {"P48"},
     lambda t: append(t / MONITOR, "\n\ndef below(seq: int) -> bool:\n    return seq < M10_RELEASE_SEQ\n")),
    ("P48 M10_RELEASE_SEQ in another tool", {"P48"}, lambda t: append(t / REBUILD, "\nM10_RELEASE_SEQ = 2\n")),
    ("P48 M10_RELEASE_SEQ seeding another member in migrate", {"P48"},
     lambda t: edit(t / MONITOR, "        new.update(spool=empty_spool(0), floor=M10_RELEASE_SEQ, last_accepted=None,",
                    "        new.update(spool=empty_spool(M10_RELEASE_SEQ), floor=M10_RELEASE_SEQ, last_accepted=None,")),
    ("allow a longer name than M10_RELEASE_SEQ", set(), lambda t: append(t / MONITOR, "\nM10_RELEASE_SEQS = (2,)\n")),
    ("P48 --force in host-setup", {"P48"}, lambda t: append(t / "tools/host-setup", '\nFORCE = "--force"\n')),
    ("P48 --allow-downgrade in host-setup", {"P48"},
     lambda t: append(t / "tools/host-setup", "\n# upgrade --allow-downgrade\n")),
    ("P48 --skip-pin in host-setup", {"P48"}, lambda t: append(t / "tools/host-setup", "\n# upgrade --skip-pin\n")),
    ("P48 --slot in host-setup", {"P48"}, lambda t: append(t / "tools/host-setup", '\nSLOT = ["--slot", "b"]\n')),
    ("allow --slot-b and --forced in host-setup, and --slot in another tool", set(),
     lambda t: (append(t / "tools/host-setup", '\nARGS = ["--slot-b", "--forced"]\n'),
                append(t / REBUILD, '\nARGS = ["--slot", "--force"]\n'))),
    ("P48 result=match spelled in rebuild", {"P48"}, lambda t: append(t / REBUILD, '\nLINE = "result=match\\n"\n')),
    ("P48 match written whatever the comparison found", {"P48"},
     lambda t: edit(t / REBUILD, '"match" if diff is None else f"mismatch:{diff}"', '"match"')),
    ("P48 a second writer of match in rebuild", {"P48"},
     lambda t: append(t / REBUILD, '\n\ndef same() -> dict:\n    return {"result": "match"}\n')),
    ("P48 match on another condition than first_mismatch's", {"P48"},
     lambda t: edit(t / REBUILD, "    diff = first_mismatch(fields, rebuilt_fields(src, out, commit))\n",
                    "    diff = None\n")),
    ("allow match compared in rebuild", set(),
     lambda t: append(t / REBUILD, '\n\ndef matched(fields: dict) -> bool:\n    return fields["result"] == "match"\n')),
    ("P48 || true in monitorhost", {"P48"}, lambda t: append(t / MONITORHOST, '\nRUN = "sigsum-monitor run || true"\n')),
    ("P48 2>/dev/null in monitorhost", {"P48"}, lambda t: append(t / MONITORHOST, '\nSEND = "notify 2>/dev/null"\n')),
    ("allow 2>&1 and || exit 1 in monitorhost, and || true in another tool", set(),
     lambda t: (append(t / MONITORHOST, '\nRUN = "sigsum-monitor run 2>&1 || exit 1"\n'),
                write(t / "tools/ship-probe", "probe 2>/dev/null || true\n"))),
    ("P48 copytruncate in an operations doc", {"P48"},
     lambda t: append(t / HOST_UNIT, "\nRotate with `copytruncate`.\n")),
    ("P48 copytruncate in a tool", {"P48"}, lambda t: write(t / "tools/logrotate.conf", "copytruncate\n")),
    ("allow copytruncate in an archived document", set(),
     lambda t: write(t / "docs/archive/old.md", "Rotate with `copytruncate`.\n")),
    ("P48 setdefault in load_state", {"P48"},
     lambda t: edit(t / MONITOR, "    state = read_state(d)\n    if set(state) == STATE_KEYS_M10:\n",
                    '    state = read_state(d)\n    state.setdefault("releases", {})\n'
                    "    if set(state) == STATE_KEYS_M10:\n")),
    ("P48 load_state renamed away", {"P48"},
     lambda t: (t / MONITOR).write_text((t / MONITOR).read_text().replace("load_state(", "read_checked("))),
    ("allow setdefault in another function of the monitor", set(),
     lambda t: append(t / MONITOR, '\n\ndef seen(g: dict) -> list:\n    return g.setdefault("seen", [])\n')),
    ("P48 the notifier token in an argv list", {"P48"},
     lambda t: append(t / MONITORHOST, '\n\ndef curl(token: str) -> list:\n'
                                       '    return ["curl", "-H", f"Authorization: Bearer {token}"]\n')),
    ("P48 the notifier token in an env= mapping", {"P48"},
     lambda t: append(t / MONITORHOST, '\n\ndef send(secret: str):\n'
                                       '    subprocess.run("notify", env=dict(NOTIFY_TOKEN=secret))\n')),
    ("allow the notifier token in a header mapping", set(),
     lambda t: append(t / MONITORHOST, '\n\ndef headers(token: str) -> dict:\n'
                                       '    return {"Authorization": f"Bearer {token}"}\n')),
    ("P48 a tool that starts with #!/ left 0644", {"P48"}, lambda t: (t / MONITORHOST).chmod(0o644)),
    ("allow a 0644 file under tools/ that does not start with #!/", set(),
     lambda t: write(t / "tools/notes.txt", "#! not a script\n")),
    ("P48 id_ed25519 in a tool", {"P48"}, lambda t: write(t / "tools/ship-probe", "ssh -i ~/.ssh/id_ed25519 host\n")),
    ("P48 id_ed25519.pub in an operations doc", {"P48"},
     lambda t: append(t / HOST_UNIT, "\nCopy `~/.ssh/id_ed25519.pub` to the host.\n")),
    ("allow a key named past id_ed25519", set(),
     lambda t: write(t / "tools/ship-probe", "ssh -i /root/.ssh/id_ed25519_kozane_ship host\n")),
    ("P48 kozane-dev:latest in keyhost-docker", {"P48"},
     lambda t: edit(t / "tools/keyhost-docker", '\t"$image" \\\n', '\t"${KOZANE_IMAGE:-kozane-dev:latest}" \\\n')),
    ("P48 kozane-dev:latest in docker/Makefile", {"P48"},
     lambda t: edit(t / "docker/Makefile", "image := kozane-dev\n", "image := kozane-dev:latest\n")),
    ("allow kozane-dev:latest in another wrapper, and another tag in docker/Makefile", set(),
     lambda t: (write(t / "tools/nodehost-docker", 'docker run "${KOZANE_IMAGE:-kozane-dev:latest}"\n'),
                append(t / "docker/Makefile", "\n# kozane-dev:amd64\n"))),
    # P48 (M11 plan C7): no extractall( where exchange payloads are read, no
    # shell=True in the exchange's tools.
    ("P48 extractall( in tools/xfer.py", {"P48"}, lambda t: append(t / "tools/xfer.py", "\ntar.extractall(dest)\n")),
    ("P48 extractall( in tools/exchange", {"P48"}, lambda t: append(t / "tools/exchange", "\ntar.extractall(dest)\n")),
    ("P48 extractall( in tools/monitorhost", {"P48"},
     lambda t: append(t / MONITORHOST, "\ntarfile.open(f).extractall(path=d)\n")),
    ("allow extractall( in a tool that reads no exchange payload, and a name only beginning with it", set(),
     lambda t: (write(t / "tools/unpack-sdk", "tar.extractall(dest)\n"),
                append(t / "tools/xfer.py", "\ndef extractall_members():\n    pass\n"))),
    ("P48 shell=True in tools/xfer.py", {"P48"},
     lambda t: append(t / "tools/xfer.py", "\nsubprocess.run(cmd, shell=True)\n")),
    ("P48 shell=True in tools/exchange", {"P48"},
     lambda t: append(t / "tools/exchange", "\nsubprocess.run(cmd, shell = True)\n")),
    ("allow shell=False in tools/exchange, and shell=True in a tool outside the exchange", set(),
     lambda t: (append(t / "tools/exchange", "\nsubprocess.run(cmd, shell=False)\n"),
                write(t / "tools/other-runner", "subprocess.run(cmd, shell=True)\n"))),
    # P49 (M11 plan D18, C10): the signed pre-M11 tag list, a regression gate.
    ("P49 the tag list with one byte changed", {"P49"},
     lambda t: edit(t / TAG_LIST, "99775f5c615347e0b2fb865d3e1d947cdd1d06aa v0.3.0", "99775f5c615347e0b2fb865d3e1d947cdd1d06ab v0.3.0")),
    ("P49 a line added to the tag list", {"P49"}, lambda t: append(t / TAG_LIST, "0" * 40 + " v0.3.1\n")),
    ("P49 the tag list signed by another key", {"P49"}, lambda t: resign_tag_list(t)),
    ("P49 the tag list without its signature", {"P49"}, lambda t: (t / f"{TAG_LIST}.sig").unlink()),
    ("P49 the signature without its list", {"P49"}, lambda t: (t / TAG_LIST).unlink()),
]


def main() -> int:
    failures = 0
    for name, want, mutate, *args in CASES:
        with tempfile.TemporaryDirectory() as d:
            tree = pathlib.Path(d)
            copy_tree(tree)
            mutate(tree)
            got = rules_fired(tree, *args)
        ok = got == want
        failures += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: got {sorted(got)} want {sorted(want)}")
    print(f"CHECK-PINS-FIXTURES {len(CASES)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
