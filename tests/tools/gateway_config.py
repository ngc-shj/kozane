"""The committed config/gateway.toml with its file paths made absolute, for
fixtures that use it from another directory (test_config_build.py,
test_policy.py and, through it, test_provision.py). Every path the file
names relative to config/ is rewritten here, in one place: a path left
relative stops the copied config from building."""

import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def relocated() -> str:
    return (ROOT / "config/gateway.toml").read_text() \
        .replace('rp_pub_path = "keys/', f'rp_pub_path = "{ROOT}/config/keys/') \
        .replace('tls_cert = "keys/', f'tls_cert = "{ROOT}/config/keys/') \
        .replace('policy = "../crates/', f'policy = "{ROOT}/crates/') \
        .replace('submitter = "sigsum-submitter', f'submitter = "{ROOT}/config/sigsum-submitter')
