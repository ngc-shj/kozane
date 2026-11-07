//! A Sigsum trust policy (M10 plan C2): logs, witnesses, k-of-n groups and
//! a quorum, with sigsum-go v1.0.0's semantics (`pkg/policy`). [`parse`]
//! reads Sigsum's policy text; the PD gets its `Policy` from the trust blob
//! (`crate::blob`). Stricter than sigsum-go only on input it would also
//! accept with another spelling: keys are lowercase hex, thresholds plain
//! decimals, and every key must be sound (`key_is_sound`, deviation D-1).

use crate::key_is_sound;
use crate::text::{decimal, hex};

pub const MAX_LOGS: usize = 8;
pub const MAX_WITNESSES: usize = 16;
pub const MAX_GROUPS: usize = 16;
pub const MAX_MEMBERS: usize = 16;

/// A group member or the quorum: a witness or an earlier group, by index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    Witness(u8),
    Group(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub(crate) threshold: u8,
    pub(crate) members: [Node; MAX_MEMBERS],
    pub(crate) len: u8,
}

const EMPTY_GROUP: Group = Group { threshold: 0, members: [Node::Witness(0); MAX_MEMBERS], len: 0 };

/// `quorum none` requires no cosignature, as in sigsum-go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quorum {
    None,
    Node(Node),
}

/// Members reference only witnesses and earlier groups, each name at most
/// once in all groups; [`parse`] and `blob::decode` enforce it, so the
/// quorum evaluates bottom-up with no recursion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub(crate) logs: [[u8; 32]; MAX_LOGS],
    pub(crate) n_logs: u8,
    pub(crate) witnesses: [[u8; 32]; MAX_WITNESSES],
    pub(crate) n_witnesses: u8,
    pub(crate) groups: [Group; MAX_GROUPS],
    pub(crate) n_groups: u8,
    pub(crate) quorum: Quorum,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A control character, an unknown keyword or a wrong argument count.
    Syntax,
    /// Not 64 lowercase hex digits, or an unsound key (D-1).
    BadKey,
    Duplicate,
    UndefinedName,
    /// A name used as a member twice, or `none` used as a member.
    MemberReused,
    BadThreshold,
    TooMany,
    NoQuorum,
    QuorumTwice,
}

impl Policy {
    pub const fn empty() -> Self {
        Self {
            logs: [[0; 32]; MAX_LOGS],
            n_logs: 0,
            witnesses: [[0; 32]; MAX_WITNESSES],
            n_witnesses: 0,
            groups: [EMPTY_GROUP; MAX_GROUPS],
            n_groups: 0,
            quorum: Quorum::None,
        }
    }

    pub fn logs(&self) -> &[[u8; 32]] {
        self.logs.get(..usize::from(self.n_logs)).unwrap_or(&[])
    }

    pub fn witnesses(&self) -> &[[u8; 32]] {
        self.witnesses.get(..usize::from(self.n_witnesses)).unwrap_or(&[])
    }

    pub fn groups(&self) -> &[Group] {
        self.groups.get(..usize::from(self.n_groups)).unwrap_or(&[])
    }

    pub fn quorum(&self) -> Quorum {
        self.quorum
    }

    /// Whether the witnesses marked in `ok` (by index) satisfy the quorum.
    pub(crate) fn satisfied(&self, ok: &[bool; MAX_WITNESSES]) -> bool {
        let mut done = [false; MAX_GROUPS];
        for (i, g) in self.groups().iter().enumerate() {
            let members = g.members.get(..usize::from(g.len)).unwrap_or(&[]);
            let count = members.iter().filter(|m| node_ok(**m, ok, &done)).count();
            if let Some(d) = done.get_mut(i) {
                *d = count >= usize::from(g.threshold);
            }
        }
        match self.quorum {
            Quorum::None => true,
            Quorum::Node(n) => node_ok(n, ok, &done),
        }
    }
}

impl Group {
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    pub fn members(&self) -> &[Node] {
        self.members.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

fn node_ok(n: Node, ok: &[bool; MAX_WITNESSES], done: &[bool; MAX_GROUPS]) -> bool {
    match n {
        Node::Witness(i) => ok.get(usize::from(i)).copied().unwrap_or(false),
        Node::Group(i) => done.get(usize::from(i)).copied().unwrap_or(false),
    }
}

const MAX_NAMES: usize = MAX_WITNESSES + MAX_GROUPS + 1;

struct Names<'a> {
    names: [(&'a [u8], Option<Node>, bool); MAX_NAMES],
    len: usize,
}

impl<'a> Names<'a> {
    fn get(&self, name: &[u8]) -> Option<usize> {
        self.names.get(..self.len)?.iter().position(|(n, _, _)| *n == name)
    }

    fn add(&mut self, name: &'a [u8], node: Option<Node>) -> Result<(), PolicyError> {
        if self.get(name).is_some() {
            return Err(PolicyError::Duplicate);
        }
        let slot = self.names.get_mut(self.len).ok_or(PolicyError::TooMany)?;
        *slot = (name, node, false);
        self.len = self.len.checked_add(1).ok_or(PolicyError::TooMany)?;
        Ok(())
    }
}

fn key(s: &[u8]) -> Result<[u8; 32], PolicyError> {
    let k = hex::<32>(s).ok_or(PolicyError::BadKey)?;
    if key_is_sound(&k) { Ok(k) } else { Err(PolicyError::BadKey) }
}

/// Sigsum's policy text: `log <key> [<url>]`, `witness <name> <key>
/// [<url>]`, `group <name> <k|any|all> <member>...`, `quorum <name>`, `#`
/// comments, space or tab separated; sigsum-go's line rules (a trailing CR
/// is dropped, other control characters refused).
pub fn parse(text: &[u8]) -> Result<Policy, PolicyError> {
    let mut p = Policy::empty();
    let mut names = Names { names: [(&[][..], None, false); MAX_NAMES], len: 0 };
    names.add(b"none", None)?;
    let mut quorum_set = false;
    for raw in text.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.iter().any(|&c| c < 0x80 && c != b'\t' && !(0x20..0x7f).contains(&c)) {
            return Err(PolicyError::Syntax);
        }
        let mut fields = line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty());
        let Some(keyword) = fields.next() else { continue };
        if keyword.first() == Some(&b'#') {
            continue;
        }
        let mut args: [&[u8]; MAX_MEMBERS + 2] = [&[]; MAX_MEMBERS + 2];
        let mut n = 0usize;
        for f in fields {
            *args.get_mut(n).ok_or(PolicyError::TooMany)? = f;
            n = n.checked_add(1).ok_or(PolicyError::TooMany)?;
        }
        let args = args.get(..n).ok_or(PolicyError::Syntax)?;
        match keyword {
            b"log" => {
                let [k, ..] = args else { return Err(PolicyError::Syntax) };
                if n > 2 {
                    return Err(PolicyError::Syntax);
                }
                let k = key(k)?;
                if p.logs().contains(&k) {
                    return Err(PolicyError::Duplicate);
                }
                *p.logs.get_mut(usize::from(p.n_logs)).ok_or(PolicyError::TooMany)? = k;
                p.n_logs = p.n_logs.checked_add(1).ok_or(PolicyError::TooMany)?;
            }
            b"witness" => {
                let [name, k, ..] = args else { return Err(PolicyError::Syntax) };
                if n > 3 {
                    return Err(PolicyError::Syntax);
                }
                let k = key(k)?;
                if p.witnesses().contains(&k) {
                    return Err(PolicyError::Duplicate);
                }
                names.add(name, Some(Node::Witness(p.n_witnesses)))?;
                *p.witnesses.get_mut(usize::from(p.n_witnesses)).ok_or(PolicyError::TooMany)? = k;
                p.n_witnesses = p.n_witnesses.checked_add(1).ok_or(PolicyError::TooMany)?;
            }
            b"group" => {
                let [name, threshold, members @ ..] = args else { return Err(PolicyError::Syntax) };
                if members.is_empty() {
                    return Err(PolicyError::Syntax);
                }
                if names.get(name).is_some() {
                    return Err(PolicyError::Duplicate);
                }
                let count = u8::try_from(members.len()).map_err(|_| PolicyError::TooMany)?;
                let k = match *threshold {
                    b"any" => 1,
                    b"all" => count,
                    t => decimal(t).and_then(|v| u8::try_from(v).ok()).ok_or(PolicyError::BadThreshold)?,
                };
                if k < 1 || k > count {
                    return Err(PolicyError::BadThreshold);
                }
                if members.len() > MAX_MEMBERS {
                    return Err(PolicyError::TooMany);
                }
                let mut g = Group { threshold: k, ..EMPTY_GROUP };
                for (slot, m) in g.members.iter_mut().zip(members) {
                    let i = names.get(m).ok_or(PolicyError::UndefinedName)?;
                    let entry = names.names.get_mut(i).ok_or(PolicyError::UndefinedName)?;
                    if entry.2 {
                        return Err(PolicyError::MemberReused);
                    }
                    let Some(node) = entry.1 else { return Err(PolicyError::MemberReused) };
                    entry.2 = true;
                    *slot = node;
                }
                g.len = count;
                *p.groups.get_mut(usize::from(p.n_groups)).ok_or(PolicyError::TooMany)? = g;
                names.add(name, Some(Node::Group(p.n_groups)))?;
                p.n_groups = p.n_groups.checked_add(1).ok_or(PolicyError::TooMany)?;
            }
            b"quorum" => {
                let [name] = args else { return Err(PolicyError::Syntax) };
                if quorum_set {
                    return Err(PolicyError::QuorumTwice);
                }
                let i = names.get(name).ok_or(PolicyError::UndefinedName)?;
                let entry = names.names.get(i).ok_or(PolicyError::UndefinedName)?;
                p.quorum = entry.1.map_or(Quorum::None, Quorum::Node);
                quorum_set = true;
            }
            _ => return Err(PolicyError::Syntax),
        }
    }
    if !quorum_set {
        return Err(PolicyError::NoQuorum);
    }
    Ok(p)
}
