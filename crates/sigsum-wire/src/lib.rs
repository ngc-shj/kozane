//! Sigsum proof verification for Kozane (M10 plan C1, D1, D7): a no_std,
//! allocation-free verifier on the `policy` PD's own libcrux pins.
//! [`verify`] accepts a Sigsum proof v2 only when its submitter key, log,
//! tree head, witness quorum and inclusion all check out under the given
//! [`Policy`], and accepts no proof sigsum-go v1.0.0 refuses (D8, probe P1).
//!
//! The signed messages are sigsum-go's:
//! - leaf: `"sigsum.org/v1/tree-leaf" ‖ 0x00 ‖ SHA-256(message)`;
//! - tree head: `"sigsum.org/v1/tree/<hex SHA-256(log key)>\n<size>\n<base64 root>\n"`,
//!   the origin from the policy's log key, never from the proof;
//! - cosignature: `"cosignature/v1\ntime <t>\n" ‖ <tree head text>`;
//! - the Merkle leaf: `checksum ‖ leaf signature ‖ key hash` (128 bytes),
//!   hashed as `H(0x00 ‖ leaf)`, interior nodes `H(0x01 ‖ l ‖ r)`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

#[cfg(test)]
extern crate alloc;

pub mod blob;
pub mod merkle;
pub mod policy;
pub mod proof;
#[cfg(any(test, feature = "render"))]
pub mod ssh;
mod text;

pub use policy::{Policy, PolicyError};
pub use proof::Proof;
pub use text::DECIMAL_MAX;

use libcrux_sha2::{Digest, Sha256};

/// At most this many cosignature lines: a log returns some beyond the
/// policy's witnesses, which sigsum-go skips and so does [`verify`]. A
/// proof with more is refused (the one place `sigsum-wire` is stricter on
/// a proof sigsum-go would accept, D8).
pub const COSIG_MAX: usize = 16;

/// sigsum-go's `proofSizeLimit`: at most 63 `node_hash` lines.
pub const MAX_NODES: usize = 63;

/// The largest grammatical proof: every line at its widest (19-digit
/// decimals), [`COSIG_MAX`] cosignatures and [`MAX_NODES`] nodes.
pub const L_MAX: usize = 10 // version=2
    + 69 // log=
    + 199 // leaf=
    + 1
    + 25 // size=
    + 75 // root_hash=
    + 139 // signature=
    + COSIG_MAX * 226 // cosignature=
    + 1
    + 31 // leaf_index=
    + MAX_NODES * 75; // node_hash=

/// [`L_MAX`] rounded up to a multiple of 256: the trailer's bound (M10
/// plan C1, C3).
pub const PROOF_MAX: usize = L_MAX.div_ceil(256) * 256;

const _: () = assert!(L_MAX == 8891 && PROOF_MAX == 8960);

/// Why a proof was refused, one variant per check (M10 plan C1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// More than [`PROOF_MAX`] bytes (step 1, before parsing).
    TooLong,
    /// Not Sigsum proof v2 as [`Proof::parse`] reads it (step 2).
    Malformed,
    DuplicateCosignature,
    TooManyCosignatures,
    TooManyNodes,
    /// `size=0`.
    EmptyTree,
    /// The proof's log is not one of the policy's (step 3).
    UnknownLog,
    /// The submitter key is not canonical or of small order (D-1).
    BadSubmitterKey,
    /// The leaf names another submitter (step 4).
    SubmitterMismatch,
    LeafSignature,
    /// The log's signature over the tree head (step 5).
    TreeHeadSignature,
    /// Too few valid policy-witness cosignatures (step 6).
    Quorum,
    /// `leaf_index >= size` (step 7).
    IndexOutOfRange,
    /// A path shorter or longer than the index and size require.
    PathLength,
    /// The path leads to another root.
    RootMismatch,
}

/// What the PD reports for an accepted proof (M10 plan C3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// The log's index in the policy's log list.
    pub log: u8,
    pub size: u64,
    pub root: [u8; 32],
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        // At most a slot's signed prefix (under BUNDLE_MAX, 4.5 MiB), far
        // below libcrux's u32 limit.
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finish(&mut out);
    out
}

/// The Sigsum message for a bundle (M10 plan D2): `SHA-256("kozane-bundle-v2"
/// ‖ 0x00 ‖ signed)`, `signed` being the slot up to the end of
/// `sig_mldsa65` (`policy_wire::Unverified::signed`).
pub fn bundle_message(signed: &[u8]) -> [u8; 32] {
    sha256(&[b"kozane-bundle-v2\0", signed])
}

/// The Sigsum message for a release (M10 plan D2): `SHA-256("kozane-release-v1"
/// ‖ 0x00 ‖ manifest ‖ manifest.sig)`. The two domain strings keep a bundle's
/// message from ever equalling a release's.
pub fn release_message(manifest: &[u8], signature: &[u8]) -> [u8; 32] {
    sha256(&[b"kozane-release-v1\0", manifest, signature])
}

/// The Sigsum message for a rebuild attestation (M11 plan D16):
/// `SHA-256("kozane-rebuild-v1" ‖ 0x00 ‖ attestation ‖ signature)`, the
/// signature being its raw 64 bytes. A third domain string, so no
/// attestation's message equals a bundle's or a release's.
pub fn rebuild_message(attestation: &[u8], signature: &[u8]) -> [u8; 32] {
    sha256(&[b"kozane-rebuild-v1\0", attestation, signature])
}

/// The encodings of the eight small-order points of edwards25519, plus the
/// two non-canonical sign-bit forms of y = ±1 (x = 0).
const SMALL_ORDER: [[u8; 32]; 10] = [
    hex32(b"0100000000000000000000000000000000000000000000000000000000000000"),
    hex32(b"0100000000000000000000000000000000000000000000000000000000000080"),
    hex32(b"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex32(b"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex32(b"0000000000000000000000000000000000000000000000000000000000000000"),
    hex32(b"0000000000000000000000000000000000000000000000000000000000000080"),
    hex32(b"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    hex32(b"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    hex32(b"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex32(b"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
];

#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
const fn hex32(s: &[u8; 64]) -> [u8; 32] {
    const fn n(c: u8) -> u8 {
        if c <= b'9' { c - b'0' } else { c - b'a' + 10 }
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = n(s[2 * i]) * 16 + n(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// Whether `key` is a canonically encoded Ed25519 point of large order:
/// y < p, and not one of [`SMALL_ORDER`]. sigsum-go v1.0.0 requires the
/// same of every key and every signature's R (deviations D-1, D-4); a point
/// off the curve is left to libcrux's decompression, which refuses it.
pub fn key_is_sound(key: &[u8; 32]) -> bool {
    // y < p = 2^255 - 19, read little-endian with the sign bit cleared:
    // y >= p only when bytes 1..31 are all 0xff (0x7f for the top byte)
    // and byte 0 >= 0xed.
    let mut top = *key;
    if let Some(last) = top.last_mut() {
        *last &= 0x7f;
    }
    let high_all_ones = top.get(1..31).is_some_and(|m| m.iter().all(|&b| b == 0xff)) && top.last() == Some(&0x7f);
    let y_ge_p = high_all_ones && top.first().is_some_and(|&b| b >= 0xed);
    !y_ge_p && !SMALL_ORDER.contains(key)
}

/// A fixed buffer the signed messages are assembled in, without
/// allocation; every write is bounds-checked.
struct Buf<const N: usize> {
    b: [u8; N],
    n: usize,
}

impl<const N: usize> Buf<N> {
    const fn new() -> Self {
        Self { b: [0; N], n: 0 }
    }

    fn put(&mut self, s: &[u8]) -> Option<&mut Self> {
        let end = self.n.checked_add(s.len())?;
        self.b.get_mut(self.n..end)?.copy_from_slice(s);
        self.n = end;
        Some(self)
    }

    fn hex(&mut self, s: &[u8]) -> Option<&mut Self> {
        const D: &[u8; 16] = b"0123456789abcdef";
        for &x in s {
            self.put(&[*D.get(usize::from(x >> 4))?, *D.get(usize::from(x & 15))?])?;
        }
        Some(self)
    }

    fn dec(&mut self, v: u64) -> Option<&mut Self> {
        let mut d = [0u8; 20];
        let len = text::write_decimal(v, &mut d);
        self.put(d.get(..len)?)
    }

    fn bytes(&self) -> &[u8] {
        self.b.get(..self.n).unwrap_or(&[])
    }
}

/// The tree head text the log signs and the witnesses cosign: at most
/// 19 + 64 + 1 + 19 + 1 + 44 + 1 = 149 bytes.
fn checkpoint(keyhash: &[u8; 32], size: u64, root: &[u8; 32]) -> Option<Buf<160>> {
    let mut b = Buf::new();
    b.put(b"sigsum.org/v1/tree/")?.hex(keyhash)?.put(b"\n")?.dec(size)?.put(b"\n")?;
    b.put(&text::base64_32(root))?.put(b"\n")?;
    Some(b)
}

/// sigsum-go's `PublicKey.Verify` (`pkg/crypto/ed25519.go`): the key and
/// the signature's R must each be a canonical point of large order before
/// the curve check (deviation D-4).
fn ed25519(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let sound_r = sig.first_chunk::<32>().is_some_and(key_is_sound);
    key_is_sound(key) && sound_r && libcrux_ed25519::verify(msg, key, sig).is_ok()
}

/// Verifies `proof` for the 32-byte `message` (M10 plan D2) under
/// `submitter` and `policy`, running every check of M10 plan C1 in order.
pub fn verify(proof: &[u8], message: &[u8; 32], submitter: &[u8; 32], policy: &Policy) -> Result<Accepted, Reject> {
    // Steps 1 and 2.
    let p = Proof::parse(proof)?;
    // Step 3.
    let (log_index, log_key) = policy
        .logs()
        .iter()
        .enumerate()
        .find(|(_, k)| sha256(&[*k]) == p.log)
        .ok_or(Reject::UnknownLog)?;
    let log_index = u8::try_from(log_index).map_err(|_| Reject::UnknownLog)?;
    // Step 4.
    if !key_is_sound(submitter) {
        return Err(Reject::BadSubmitterKey);
    }
    if p.leaf_keyhash != sha256(&[submitter]) {
        return Err(Reject::SubmitterMismatch);
    }
    let checksum = sha256(&[message]);
    let mut leaf_msg = Buf::<56>::new();
    leaf_msg.put(b"sigsum.org/v1/tree-leaf\0").and_then(|b| b.put(&checksum)).ok_or(Reject::Malformed)?;
    if !ed25519(submitter, leaf_msg.bytes(), &p.leaf_sig) {
        return Err(Reject::LeafSignature);
    }
    // Step 5.
    let cp = checkpoint(&p.log, p.size, &p.root).ok_or(Reject::Malformed)?;
    if !ed25519(log_key, cp.bytes(), &p.tree_sig) {
        return Err(Reject::TreeHeadSignature);
    }
    // Step 6: unknown witnesses are skipped, a policy witness's bad
    // signature is not counted, then the quorum.
    let mut ok = [false; policy::MAX_WITNESSES];
    for c in p.cosignatures() {
        let Some(w) = policy.witnesses().iter().position(|k| sha256(&[k]) == c.keyhash) else { continue };
        let mut msg = Buf::<224>::new();
        msg.put(b"cosignature/v1\ntime ")
            .and_then(|b| b.dec(c.time))
            .and_then(|b| b.put(b"\n"))
            .and_then(|b| b.put(cp.bytes()))
            .ok_or(Reject::Malformed)?;
        let key = policy.witnesses().get(w).ok_or(Reject::Malformed)?;
        if ed25519(key, msg.bytes(), &c.sig)
            && let Some(slot) = ok.get_mut(w)
        {
            *slot = true;
        }
    }
    if !policy.satisfied(&ok) {
        return Err(Reject::Quorum);
    }
    // Step 7.
    if p.leaf_index >= p.size {
        return Err(Reject::IndexOutOfRange);
    }
    let leaf_hash = sha256(&[&[0u8], &checksum, &p.leaf_sig, &p.leaf_keyhash]);
    let root = merkle::root_from_path(leaf_hash, p.leaf_index, p.size, p.nodes(), |l, r| sha256(&[&[1u8], l, r]))
        .ok_or(Reject::PathLength)?;
    if root != p.root {
        return Err(Reject::RootMismatch);
    }
    Ok(Accepted { log: log_index, size: p.size, root: p.root })
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
