//! The policy tool's one test seam (M10 plan C4): which trust policy it
//! compiles in. A shipped build carries Sigsum's production policy; a
//! `test-seams` build (`make policy-seams`, never shipped) the test log's.
//! check-pins P40 keeps every `test-seams` cfg of the tool in this file.

/// `--build-info`'s line: which trust policy this build compiled in.
pub const SEAMS: bool = cfg!(feature = "test-seams");

#[cfg(not(feature = "test-seams"))]
pub const POLICY_TEXT: &[u8] = include_bytes!("../../../crates/sigsum-wire/policy/sigsum-generic-2025-1.policy");
#[cfg(feature = "test-seams")]
pub const POLICY_TEXT: &[u8] = include_bytes!("../../../crates/sigsum-wire/policy/test.policy");

/// sigsum-go's verifier and its version record (M10 plan C4, D8, probe
/// P2): the dev image's fixed paths. A `test-seams` build reads
/// `KOZANE_SIGSUM_VERIFY` and `KOZANE_SIGSUM_SOURCE` first, so the
/// fixtures can put a stub in its place; a shipped build never does.
pub fn sigsum_verify_paths() -> (std::path::PathBuf, std::path::PathBuf) {
    let fixed = ("/opt/sigsum/bin/sigsum-verify", "/opt/sigsum/SOURCE");
    #[cfg(feature = "test-seams")]
    let fixed = (
        std::env::var("KOZANE_SIGSUM_VERIFY").unwrap_or_else(|_| fixed.0.into()),
        std::env::var("KOZANE_SIGSUM_SOURCE").unwrap_or_else(|_| fixed.1.into()),
    );
    (fixed.0.into(), fixed.1.into())
}
