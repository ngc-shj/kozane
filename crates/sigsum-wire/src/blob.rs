//! The trust blob (M10 plan C2): a policy and the submitter key in one
//! fixed-layout encoding, which `crates/config` renders into the `policy`
//! PD's `TRUST` static and `release check-image` compares byte for byte.
//!
//! ```text
//! "KZTP" ‖ version 1 ‖ n_logs ‖ logs [32]… ‖ n_witnesses ‖ witnesses [32]…
//!   ‖ n_groups ‖ (threshold ‖ n_members ‖ member…)… ‖ quorum ‖ submitter [32]
//! ```
//!
//! A member or the quorum is one byte: `0x00..=0x7f` a witness index,
//! `0x80 | i` group `i`; the quorum `0xff` is `none`. [`decode`] requires
//! the magic at offset 0 and an exact length, and applies [`crate::policy`]'s
//! rules: members name witnesses or earlier groups, each at most once,
//! `1 <= threshold <= n_members`, every key sound (D-1).

use crate::key_is_sound;
use crate::policy::{Group, MAX_GROUPS, MAX_LOGS, MAX_MEMBERS, MAX_WITNESSES, Node, Policy, Quorum};

pub const MAGIC: &[u8; 4] = b"KZTP";
/// [`decode`] compares the magic as one integer, so the `policy` PD's
/// rodata holds no second contiguous `KZTP` beside `TRUST` (C2: the image
/// check requires the magic exactly once).
const MAGIC_WORD: u32 = u32::from_be_bytes(*MAGIC);
pub const VERSION: u8 = 1;
const QUORUM_NONE: u8 = 0xff;
const GROUP_BIT: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobError {
    BadMagic,
    BadVersion,
    Truncated,
    TrailingBytes,
    TooMany,
    BadKey,
    BadMember,
    MemberReused,
    BadThreshold,
    BadQuorum,
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BlobError> {
        if self.rest.len() < n {
            return Err(BlobError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, BlobError> {
        self.take(1)?.first().copied().ok_or(BlobError::Truncated)
    }

    fn key(&mut self) -> Result<[u8; 32], BlobError> {
        let k: [u8; 32] = self.take(32)?.try_into().map_err(|_| BlobError::Truncated)?;
        if key_is_sound(&k) { Ok(k) } else { Err(BlobError::BadKey) }
    }
}

fn node(b: u8, n_witnesses: u8, groups_so_far: u8) -> Result<Node, BlobError> {
    if b & GROUP_BIT != 0 {
        let g = b & !GROUP_BIT;
        if g < groups_so_far { Ok(Node::Group(g)) } else { Err(BlobError::BadMember) }
    } else if b < n_witnesses {
        Ok(Node::Witness(b))
    } else {
        Err(BlobError::BadMember)
    }
}

/// The policy and submitter key a trust blob holds.
pub fn decode(blob: &[u8]) -> Result<(Policy, [u8; 32]), BlobError> {
    let mut r = Reader { rest: blob };
    let magic: [u8; 4] = r.take(4).ok().and_then(|m| m.try_into().ok()).ok_or(BlobError::BadMagic)?;
    if u32::from_be_bytes(magic) != MAGIC_WORD {
        return Err(BlobError::BadMagic);
    }
    if r.byte()? != VERSION {
        return Err(BlobError::BadVersion);
    }
    let mut p = Policy::empty();
    p.n_logs = r.byte()?;
    if usize::from(p.n_logs) > MAX_LOGS {
        return Err(BlobError::TooMany);
    }
    for i in 0..usize::from(p.n_logs) {
        let k = r.key()?;
        *p.logs.get_mut(i).ok_or(BlobError::TooMany)? = k;
    }
    p.n_witnesses = r.byte()?;
    if usize::from(p.n_witnesses) > MAX_WITNESSES {
        return Err(BlobError::TooMany);
    }
    for i in 0..usize::from(p.n_witnesses) {
        let k = r.key()?;
        *p.witnesses.get_mut(i).ok_or(BlobError::TooMany)? = k;
    }
    let n_groups = r.byte()?;
    if usize::from(n_groups) > MAX_GROUPS {
        return Err(BlobError::TooMany);
    }
    let mut used_w = [false; MAX_WITNESSES];
    let mut used_g = [false; MAX_GROUPS];
    for gi in 0..n_groups {
        let threshold = r.byte()?;
        let len = r.byte()?;
        if usize::from(len) > MAX_MEMBERS {
            return Err(BlobError::TooMany);
        }
        if threshold < 1 || threshold > len {
            return Err(BlobError::BadThreshold);
        }
        let mut g = Group { threshold, members: [Node::Witness(0); MAX_MEMBERS], len };
        for slot in g.members.iter_mut().take(usize::from(len)) {
            let m = node(r.byte()?, p.n_witnesses, gi)?;
            let used = match m {
                Node::Witness(i) => used_w.get_mut(usize::from(i)),
                Node::Group(i) => used_g.get_mut(usize::from(i)),
            }
            .ok_or(BlobError::BadMember)?;
            if *used {
                return Err(BlobError::MemberReused);
            }
            *used = true;
            *slot = m;
        }
        *p.groups.get_mut(usize::from(gi)).ok_or(BlobError::TooMany)? = g;
    }
    p.n_groups = n_groups;
    let q = r.byte()?;
    p.quorum = if q == QUORUM_NONE {
        Quorum::None
    } else {
        Quorum::Node(node(q, p.n_witnesses, n_groups).map_err(|_| BlobError::BadQuorum)?)
    };
    let submitter = r.key()?;
    if !r.rest.is_empty() {
        return Err(BlobError::TrailingBytes);
    }
    Ok((p, submitter))
}

#[cfg(any(test, feature = "render"))]
fn member_byte(n: Node) -> u8 {
    match n {
        Node::Witness(i) => i,
        Node::Group(i) => GROUP_BIT | i,
    }
}

/// Writes the blob for `policy` and `submitter` into `out`, returning its
/// length, or `None` when `out` is too small.
#[cfg(any(test, feature = "render"))]
pub fn encode(policy: &Policy, submitter: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    let mut put = |b: &[u8]| -> Option<()> {
        let end = n.checked_add(b.len())?;
        out.get_mut(n..end)?.copy_from_slice(b);
        n = end;
        Some(())
    };
    put(MAGIC)?;
    put(&[VERSION, policy.n_logs])?;
    for k in policy.logs() {
        put(k)?;
    }
    put(&[policy.n_witnesses])?;
    for k in policy.witnesses() {
        put(k)?;
    }
    put(&[policy.n_groups])?;
    for g in policy.groups() {
        put(&[g.threshold, g.len])?;
        for m in g.members() {
            put(&[member_byte(*m)])?;
        }
    }
    put(&[match policy.quorum {
        Quorum::None => QUORUM_NONE,
        Quorum::Node(m) => member_byte(m),
    }])?;
    put(submitter)?;
    Some(n)
}
