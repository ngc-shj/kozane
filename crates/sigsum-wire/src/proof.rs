//! Sigsum proof v2 text (M10 plan D1), parsed strictly (C1 step 2):
//!
//! ```text
//! version=2
//! log=<hex32>
//! leaf=<hex32> <hex64>
//!
//! size=<dec>
//! root_hash=<hex32>
//! signature=<hex64>
//! cosignature=<hex32> <dec> <hex64>     (0..=COSIG_MAX, distinct key hashes)
//!
//! leaf_index=<dec>                       (only when size > 1)
//! node_hash=<hex32>                      (1..=MAX_NODES, to the end)
//! ```
//!
//! A size-1 proof ends after its cosignatures. Every line ends in LF and
//! nothing follows the last one.

use crate::text::{Lines, decimal, hex, value};
use crate::{COSIG_MAX, MAX_NODES, Reject};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cosignature {
    pub keyhash: [u8; 32],
    pub time: u64,
    pub sig: [u8; 64],
}

const NO_COSIG: Cosignature = Cosignature { keyhash: [0; 32], time: 0, sig: [0; 64] };

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub log: [u8; 32],
    pub leaf_keyhash: [u8; 32],
    pub leaf_sig: [u8; 64],
    pub size: u64,
    pub root: [u8; 32],
    pub tree_sig: [u8; 64],
    pub(crate) cosigs: [Cosignature; COSIG_MAX],
    pub(crate) n_cosigs: usize,
    pub leaf_index: u64,
    pub(crate) nodes: [[u8; 32]; MAX_NODES],
    pub(crate) n_nodes: usize,
}

fn values<const N: usize>(v: &[u8]) -> Result<[&[u8]; N], Reject> {
    let mut out: [&[u8]; N] = [&[]; N];
    let mut parts = v.split(|&b| b == b' ');
    for o in out.iter_mut() {
        *o = parts.next().ok_or(Reject::Malformed)?;
    }
    if parts.next().is_some() {
        return Err(Reject::Malformed);
    }
    Ok(out)
}

fn line<'a>(lines: &mut Lines<'a>) -> Result<Option<&'a [u8]>, Reject> {
    lines.next_line().map_err(|()| Reject::Malformed)
}

fn need<'a>(lines: &mut Lines<'a>) -> Result<&'a [u8], Reject> {
    line(lines)?.ok_or(Reject::Malformed)
}

fn field<'a>(lines: &mut Lines<'a>, key: &[u8]) -> Result<&'a [u8], Reject> {
    value(need(lines)?, key).ok_or(Reject::Malformed)
}

impl Proof {
    pub fn cosignatures(&self) -> &[Cosignature] {
        self.cosigs.get(..self.n_cosigs).unwrap_or(&[])
    }

    pub fn nodes(&self) -> &[[u8; 32]] {
        self.nodes.get(..self.n_nodes).unwrap_or(&[])
    }

    pub fn parse(text: &[u8]) -> Result<Self, Reject> {
        if text.len() > crate::PROOF_MAX {
            return Err(Reject::TooLong);
        }
        let mut lines = Lines::new(text);
        if field(&mut lines, b"version")? != b"2" {
            return Err(Reject::Malformed);
        }
        let log = hex(field(&mut lines, b"log")?).ok_or(Reject::Malformed)?;
        let [kh, sig] = values::<2>(field(&mut lines, b"leaf")?)?;
        let leaf_keyhash = hex(kh).ok_or(Reject::Malformed)?;
        let leaf_sig = hex(sig).ok_or(Reject::Malformed)?;
        if !need(&mut lines)?.is_empty() {
            return Err(Reject::Malformed);
        }
        let size = decimal(field(&mut lines, b"size")?).ok_or(Reject::Malformed)?;
        let root = hex(field(&mut lines, b"root_hash")?).ok_or(Reject::Malformed)?;
        let tree_sig = hex(field(&mut lines, b"signature")?).ok_or(Reject::Malformed)?;
        let mut p = Self {
            log,
            leaf_keyhash,
            leaf_sig,
            size,
            root,
            tree_sig,
            cosigs: [NO_COSIG; COSIG_MAX],
            n_cosigs: 0,
            leaf_index: 0,
            nodes: [[0; 32]; MAX_NODES],
            n_nodes: 0,
        };
        // Cosignatures, up to an empty line (more follows) or the end.
        let empty_line = loop {
            let Some(l) = line(&mut lines)? else { break false };
            if l.is_empty() {
                break true;
            }
            let [kh, time, sig] = values::<3>(value(l, b"cosignature").ok_or(Reject::Malformed)?)?;
            let c = Cosignature {
                keyhash: hex(kh).ok_or(Reject::Malformed)?,
                time: decimal(time).ok_or(Reject::Malformed)?,
                sig: hex(sig).ok_or(Reject::Malformed)?,
            };
            if p.cosignatures().iter().any(|o| o.keyhash == c.keyhash) {
                return Err(Reject::DuplicateCosignature);
            }
            *p.cosigs.get_mut(p.n_cosigs).ok_or(Reject::TooManyCosignatures)? = c;
            p.n_cosigs = p.n_cosigs.checked_add(1).ok_or(Reject::TooManyCosignatures)?;
        };
        match size {
            0 => return Err(Reject::EmptyTree),
            1 => {
                if empty_line {
                    return Err(Reject::Malformed);
                }
                return Ok(p);
            }
            _ if !empty_line => return Err(Reject::Malformed),
            _ => {}
        }
        p.leaf_index = decimal(field(&mut lines, b"leaf_index")?).ok_or(Reject::Malformed)?;
        while let Some(l) = line(&mut lines)? {
            let h = hex(value(l, b"node_hash").ok_or(Reject::Malformed)?).ok_or(Reject::Malformed)?;
            *p.nodes.get_mut(p.n_nodes).ok_or(Reject::TooManyNodes)? = h;
            p.n_nodes = p.n_nodes.checked_add(1).ok_or(Reject::TooManyNodes)?;
        }
        if p.n_nodes == 0 || !lines.at_end() {
            return Err(Reject::Malformed);
        }
        Ok(p)
    }
}

#[cfg(any(test, feature = "render"))]
mod render {
    use super::Proof;
    use crate::policy::Policy;
    use crate::text::write_decimal;

    struct Out<'a> {
        buf: &'a mut [u8],
        len: usize,
    }

    impl Out<'_> {
        fn put(&mut self, b: &[u8]) -> Option<()> {
            let end = self.len.checked_add(b.len())?;
            self.buf.get_mut(self.len..end)?.copy_from_slice(b);
            self.len = end;
            Some(())
        }

        fn hex(&mut self, b: &[u8]) -> Option<()> {
            const D: &[u8; 16] = b"0123456789abcdef";
            for &x in b {
                self.put(&[*D.get(usize::from(x >> 4))?, *D.get(usize::from(x & 15))?])?;
            }
            Some(())
        }

        fn dec(&mut self, v: u64) -> Option<()> {
            let mut d = [0u8; 20];
            let n = write_decimal(v, &mut d);
            self.put(d.get(..n)?)
        }
    }

    impl Proof {
        /// Writes the proof's text into `out`, returning its length; `None`
        /// when `out` is too small. `render(parse(p)) == p` for every
        /// canonical `p`.
        pub fn render(&self, out: &mut [u8]) -> Option<usize> {
            let mut o = Out { buf: out, len: 0 };
            o.put(b"version=2\nlog=")?;
            o.hex(&self.log)?;
            o.put(b"\nleaf=")?;
            o.hex(&self.leaf_keyhash)?;
            o.put(b" ")?;
            o.hex(&self.leaf_sig)?;
            o.put(b"\n\nsize=")?;
            o.dec(self.size)?;
            o.put(b"\nroot_hash=")?;
            o.hex(&self.root)?;
            o.put(b"\nsignature=")?;
            o.hex(&self.tree_sig)?;
            o.put(b"\n")?;
            for c in self.cosignatures() {
                o.put(b"cosignature=")?;
                o.hex(&c.keyhash)?;
                o.put(b" ")?;
                o.dec(c.time)?;
                o.put(b" ")?;
                o.hex(&c.sig)?;
                o.put(b"\n")?;
            }
            if self.size > 1 {
                o.put(b"\nleaf_index=")?;
                o.dec(self.leaf_index)?;
                o.put(b"\n")?;
                for n in self.nodes() {
                    o.put(b"node_hash=")?;
                    o.hex(n)?;
                    o.put(b"\n")?;
                }
            }
            Some(o.len)
        }

        /// The proof with only `policy`'s witnesses' cosignatures, in policy
        /// order: what `policy log-attach` stores (M10 plan C4).
        pub fn canonical(&self, policy: &Policy) -> Proof {
            let mut p = self.clone();
            p.cosigs = [super::NO_COSIG; crate::COSIG_MAX];
            p.n_cosigs = 0;
            for w in policy.witnesses() {
                let kh = crate::sha256(&[w]);
                if let Some(c) = self.cosignatures().iter().find(|c| c.keyhash == kh)
                    && let Some(slot) = p.cosigs.get_mut(p.n_cosigs)
                {
                    *slot = *c;
                    p.n_cosigs = p.n_cosigs.wrapping_add(1);
                }
            }
            p
        }
    }
}
