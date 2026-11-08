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
