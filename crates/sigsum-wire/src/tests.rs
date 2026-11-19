#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

//! M10 plan C1/C2 acceptance: every refusal asserts its own `Reject` and is
//! paired with its accepted neighbour. Proofs are built here from a test
//! log, three test witnesses and a test submitter.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::blob::{self, BlobError};
use crate::policy::{self, PolicyError, Quorum};
use crate::proof::Cosignature;
use crate::{
    Accepted, COSIG_MAX, L_MAX, MAX_NODES, PROOF_MAX, Policy, Proof, Reject, bundle_message, checkpoint, key_is_sound, rebuild_message, release_message, sha256, verify,
};

struct Key {
    sk: [u8; 32],
    pk: [u8; 32],
}

fn key(seed: u8) -> Key {
    let sk = [seed; 32];
    let mut pk = [0u8; 32];
    libcrux_ed25519::secret_to_public(&mut pk, &sk);
    Key { sk, pk }
}

fn sign(k: &Key, msg: &[u8]) -> [u8; 64] {
    libcrux_ed25519::sign(msg, &k.sk).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[1u8], l, r])
}

/// RFC 9162 MTH over leaf hashes.
fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = leaves.len().next_power_of_two() / 2;
    node(&mth(&leaves[..k]), &mth(&leaves[k..]))
}

/// RFC 9162 PATH(m, D[n]).
fn path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if leaves.len() == 1 {
        return vec![];
    }
    let k = leaves.len().next_power_of_two() / 2;
    if m < k {
        let mut p = path(m, &leaves[..k]);
        p.push(mth(&leaves[k..]));
        p
    } else {
        let mut p = path(m - k, &leaves[k..]);
        p.push(mth(&leaves[..k]));
        p
    }
}

struct World {
    log: Key,
    wit: [Key; 3],
    sub: Key,
    policy: Policy,
}

fn world() -> World {
    let log = key(1);
    let wit = [key(2), key(3), key(4)];
    let sub = key(5);
    let text = format!(
        "# test policy\nlog {}\nwitness w0 {}\nwitness w1 {}\nwitness w2 {}\ngroup q 2 w0 w1 w2\nquorum q\n",
        hex(&log.pk),
        hex(&wit[0].pk),
        hex(&wit[1].pk),
        hex(&wit[2].pk)
    );
    let policy = policy::parse(text.as_bytes()).unwrap();
    World { log, wit, sub, policy }
}

fn msg(i: usize) -> [u8; 32] {
    sha256(&[b"message", &i.to_be_bytes()])
}

fn leaf_parts(w: &World, m: &[u8; 32]) -> ([u8; 32], [u8; 64], [u8; 32]) {
    let checksum = sha256(&[m]);
    let sig = sign(&w.sub, &[b"sigsum.org/v1/tree-leaf\0".as_slice(), &checksum].concat());
    (checksum, sig, sha256(&[&w.sub.pk]))
}

fn leaf_hash(w: &World, m: &[u8; 32]) -> [u8; 32] {
    let (c, s, k) = leaf_parts(w, m);
    sha256(&[&[0u8], &c, &s, &k])
}

fn cosign(w: &Key, cp: &[u8], time: u64) -> Cosignature {
    let mut msg = format!("cosignature/v1\ntime {time}\n").into_bytes();
    msg.extend_from_slice(cp);
    Cosignature { keyhash: sha256(&[&w.pk]), time, sig: sign(w, &msg) }
}

/// The proof for leaf `i` of a log holding `n` messages, cosigned by the
/// witnesses `cosigners`.
fn proof_for(w: &World, n: usize, i: usize, cosigners: &[usize]) -> Proof {
    let leaves: Vec<[u8; 32]> = (0..n).map(|j| leaf_hash(w, &msg(j))).collect();
    let root = mth(&leaves);
    let nodes = path(i, &leaves);
    signed(w, &msg(i), n as u64, i as u64, root, &nodes, cosigners)
}

fn signed(w: &World, m: &[u8; 32], size: u64, index: u64, root: [u8; 32], nodes: &[[u8; 32]], cosigners: &[usize]) -> Proof {
    let (_, leaf_sig, leaf_keyhash) = leaf_parts(w, m);
    let log_kh = sha256(&[&w.log.pk]);
    let cp = checkpoint(&log_kh, size, &root).unwrap();
    let mut p = Proof {
        log: log_kh,
        leaf_keyhash,
        leaf_sig,
        size,
        root,
        tree_sig: sign(&w.log, cp.bytes()),
        cosigs: [Cosignature { keyhash: [0; 32], time: 0, sig: [0; 64] }; COSIG_MAX],
        n_cosigs: 0,
        leaf_index: index,
        nodes: [[0; 32]; MAX_NODES],
        n_nodes: nodes.len(),
    };
    for (slot, &c) in p.cosigs.iter_mut().zip(cosigners) {
        *slot = cosign(&w.wit[c], cp.bytes(), 1_700_000_000);
    }
    p.n_cosigs = cosigners.len();
    p.nodes[..nodes.len()].copy_from_slice(nodes);
    p
}

fn text(p: &Proof) -> Vec<u8> {
    let mut out = vec![0u8; PROOF_MAX * 2];
    let n = p.render(&mut out).unwrap();
    out.truncate(n);
    out
}

fn check(w: &World, p: &Proof, i: usize) -> Result<Accepted, Reject> {
    verify(&text(p), &msg(i), &w.sub.pk, &w.policy)
}

fn replace(t: &[u8], from: &str, to: &str) -> Vec<u8> {
    let s = String::from_utf8(t.to_vec()).unwrap();
    assert!(s.contains(from), "fixture does not contain {from:?}");
    s.replacen(from, to, 1).into_bytes()
}

#[test]
fn accepts_every_leaf_of_trees_of_several_sizes() {
    let w = world();
    for n in [1usize, 2, 3, 5, 7, 8, 9] {
        for i in 0..n {
            let p = proof_for(&w, n, i, &[0, 1, 2]);
            let a = check(&w, &p, i).unwrap_or_else(|e| panic!("n={n} i={i}: {e:?}"));
            assert_eq!(a, Accepted { log: 0, size: n as u64, root: p.root });
        }
    }
}

#[test]
fn a_size_one_tree_has_no_inclusion_part_and_its_root_is_the_leaf() {
    let w = world();
    let p = proof_for(&w, 1, 0, &[0, 1]);
    assert_eq!(p.root, leaf_hash(&w, &msg(0)));
    assert!(!String::from_utf8(text(&p)).unwrap().contains("leaf_index"));
    assert!(check(&w, &p, 0).is_ok());
    // Signed and cosigned over another root, it fails only on inclusion.
    let mut root = p.root;
    root[0] ^= 1;
    let bad = signed(&w, &msg(0), 1, 0, root, &[], &[0, 1]);
    assert_eq!(check(&w, &bad, 0), Err(Reject::RootMismatch));
}

#[test]
fn refuses_a_proof_for_another_message() {
    let w = world();
    let p = proof_for(&w, 4, 1, &[0, 1, 2]);
    assert!(check(&w, &p, 1).is_ok());
    assert_eq!(check(&w, &p, 2), Err(Reject::LeafSignature));
}

#[test]
fn refuses_another_submitter_and_an_unsound_submitter_key() {
    let w = world();
    let p = proof_for(&w, 4, 1, &[0, 1, 2]);
    let t = text(&p);
    assert!(verify(&t, &msg(1), &w.sub.pk, &w.policy).is_ok());
    assert_eq!(verify(&t, &msg(1), &key(9).pk, &w.policy), Err(Reject::SubmitterMismatch));
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(verify(&t, &msg(1), &identity, &w.policy), Err(Reject::BadSubmitterKey));
}

#[test]
fn refuses_an_unknown_log_and_a_bad_tree_head_signature() {
    let w = world();
    let p = proof_for(&w, 4, 1, &[0, 1, 2]);
    assert!(check(&w, &p, 1).is_ok());
    let mut other = p.clone();
    other.log = sha256(&[&key(9).pk]);
    assert_eq!(check(&w, &other, 1), Err(Reject::UnknownLog));
    let mut forged = p.clone();
    forged.tree_sig[0] ^= 1;
    assert_eq!(check(&w, &forged, 1), Err(Reject::TreeHeadSignature));
}

#[test]
fn quorum_exactly_met_is_accepted_and_one_short_is_refused() {
    let w = world();
    assert!(check(&w, &proof_for(&w, 4, 1, &[0, 2]), 1).is_ok());
    assert_eq!(check(&w, &proof_for(&w, 4, 1, &[2]), 1), Err(Reject::Quorum));
    assert_eq!(check(&w, &proof_for(&w, 4, 1, &[]), 1), Err(Reject::Quorum));
}

#[test]
fn a_bad_known_cosignature_is_not_counted_and_does_not_abort() {
    let w = world();
    let mut p = proof_for(&w, 4, 1, &[0, 1, 2]);
    p.cosigs[2].sig[0] ^= 1;
    assert!(check(&w, &p, 1).is_ok(), "two good of three still meet the quorum");
    p.cosigs[1].sig[0] ^= 1;
    assert_eq!(check(&w, &p, 1), Err(Reject::Quorum));
}

#[test]
fn an_unknown_witness_is_skipped() {
    let w = world();
    let mut p = proof_for(&w, 4, 1, &[0, 1]);
    let cp = checkpoint(&p.log, p.size, &p.root).unwrap();
    p.cosigs[2] = cosign(&key(9), cp.bytes(), 1);
    p.n_cosigs = 3;
    assert!(check(&w, &p, 1).is_ok());
    // An unknown witness does not count toward the quorum.
    p.cosigs[1] = cosign(&key(10), cp.bytes(), 1);
    assert_eq!(check(&w, &p, 1), Err(Reject::Quorum));
}

#[test]
fn cosignatures_in_another_order_are_accepted() {
    let w = world();
    assert!(check(&w, &proof_for(&w, 4, 1, &[2, 0, 1]), 1).is_ok());
}

#[test]
fn a_duplicated_cosignature_is_refused_and_without_it_accepted() {
    let w = world();
    let mut p = proof_for(&w, 4, 1, &[0, 1]);
    assert!(check(&w, &p, 1).is_ok());
    p.cosigs[2] = p.cosigs[0];
    p.n_cosigs = 3;
    assert_eq!(check(&w, &p, 1), Err(Reject::DuplicateCosignature));
}

#[test]
fn cosig_max_lines_are_read_and_one_more_is_refused() {
    let w = world();
    let mut p = proof_for(&w, 4, 1, &[0, 1, 2]);
    let cp = checkpoint(&p.log, p.size, &p.root).unwrap();
    for i in 3..COSIG_MAX {
        p.cosigs[i] = cosign(&key(20 + i as u8), cp.bytes(), 1);
    }
    p.n_cosigs = COSIG_MAX;
    assert!(check(&w, &p, 1).is_ok());
    let extra = format!("cosignature={} 1 {}\n", hex(&[0xaa; 32]), hex(&[0; 64]));
    let s = String::from_utf8(text(&p)).unwrap();
    let at = s.find("\n\nleaf_index").unwrap() + 1;
    let t = format!("{}{extra}{}", &s[..at], &s[at..]);
    assert_eq!(verify(t.as_bytes(), &msg(1), &w.sub.pk, &w.policy), Err(Reject::TooManyCosignatures));
}

#[test]
fn leaf_index_at_size_minus_one_is_accepted_and_at_size_refused() {
    let w = world();
    let p = proof_for(&w, 5, 4, &[0, 1]);
    assert!(check(&w, &p, 4).is_ok());
    let mut q = p.clone();
    q.leaf_index = 5;
    assert_eq!(check(&w, &q, 4), Err(Reject::IndexOutOfRange));
}

#[test]
fn a_path_one_node_short_or_long_is_refused() {
    let w = world();
    let p = proof_for(&w, 8, 3, &[0, 1]);
    assert_eq!(p.n_nodes, 3);
    assert!(check(&w, &p, 3).is_ok());
    let mut short = p.clone();
    short.n_nodes = 2;
    assert_eq!(check(&w, &short, 3), Err(Reject::PathLength));
    let mut long = p.clone();
    long.nodes[3] = [7; 32];
    long.n_nodes = 4;
    assert_eq!(check(&w, &long, 3), Err(Reject::PathLength));
    let mut wrong = p.clone();
    wrong.nodes[1][0] ^= 1;
    assert_eq!(check(&w, &wrong, 3), Err(Reject::RootMismatch));
}

/// The widest grammatical proof: 19-digit size, index and times, every
/// cosignature line and 63 nodes, on a synthetic path.
fn widest(w: &World) -> Proof {
    let size = crate::DECIMAL_MAX;
    let index = 1u64 << 62;
    assert_eq!(crate::merkle::path_length(index, size), Some(MAX_NODES as u32));
    let nodes: Vec<[u8; 32]> = (0..MAX_NODES).map(|i| [i as u8; 32]).collect();
    let root = crate::merkle::root_from_path(leaf_hash(w, &msg(0)), index, size, &nodes, node).unwrap();
    let mut p = signed(w, &msg(0), size, index, root, &nodes, &[]);
    let cp = checkpoint(&p.log, size, &root).unwrap();
    let t = 1_000_000_000_000_000_000u64;
    for i in 0..COSIG_MAX {
        p.cosigs[i] = if i < 3 { cosign(&w.wit[i], cp.bytes(), t + i as u64) } else { cosign(&key(40 + i as u8), cp.bytes(), t) };
    }
    p.n_cosigs = COSIG_MAX;
    p
}

#[test]
fn the_widest_grammatical_proof_is_l_max_bytes_and_accepted() {
    let w = world();
    let p = widest(&w);
    let t = text(&p);
    assert_eq!(t.len(), L_MAX);
    const { assert!(L_MAX <= PROOF_MAX) };
    assert!(verify(&t, &msg(0), &w.sub.pk, &w.policy).is_ok());
}

#[test]
fn proof_max_plus_one_bytes_is_refused_before_parsing() {
    let w = world();
    assert_eq!(verify(&vec![b'x'; PROOF_MAX + 1], &msg(0), &w.sub.pk, &w.policy), Err(Reject::TooLong));
    assert_eq!(verify(&vec![b'x'; PROOF_MAX], &msg(0), &w.sub.pk, &w.policy), Err(Reject::Malformed));
}

#[test]
fn decimals_up_to_2_63_minus_1_are_read_and_2_63_refused() {
    let w = world();
    let t = text(&widest(&w));
    assert!(verify(&t, &msg(0), &w.sub.pk, &w.policy).is_ok());
    let t = replace(&t, "size=9223372036854775807", "size=9223372036854775808");
    assert_eq!(verify(&t, &msg(0), &w.sub.pk, &w.policy), Err(Reject::Malformed));
}

#[test]
fn sixty_four_nodes_are_refused() {
    let w = world();
    let t = text(&widest(&w));
    let extra = format!("node_hash={}\n", hex(&[9; 32]));
    let mut t64 = t.clone();
    t64.extend_from_slice(extra.as_bytes());
    // Over PROOF_MAX it would be TooLong; trim cosignatures to stay under.
    let s = String::from_utf8(t64).unwrap();
    let lines: Vec<&str> = s.lines().filter(|l| !l.starts_with("cosignature=") || l.contains(&hex(&sha256(&[&w.wit[0].pk])))).collect();
    let trimmed = lines.join("\n") + "\n";
    assert!(trimmed.len() <= PROOF_MAX);
    assert_eq!(verify(trimmed.as_bytes(), &msg(0), &w.sub.pk, &w.policy), Err(Reject::TooManyNodes));
}

#[test]
fn grammar_variants_are_malformed() {
    let w = world();
    let p = proof_for(&w, 4, 1, &[0, 1, 2]);
    let t = text(&p);
    assert!(verify(&t, &msg(1), &w.sub.pk, &w.policy).is_ok());
    let s = String::from_utf8(t.clone()).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("leading zero", replace(&t, "size=4", "size=04")),
        ("uppercase hex", s.replacen(&hex(&p.root), &hex(&p.root).to_uppercase(), 1).into_bytes()),
        ("CRLF", s.replacen("version=2\n", "version=2\r\n", 1).into_bytes()),
        ("trailing bytes", [t.as_slice(), b"x\n"].concat()),
        ("unterminated", t[..t.len() - 1].to_vec()),
        ("unknown key", replace(&t, "root_hash=", "root_hesh=")),
        ("version 1", replace(&t, "version=2", "version=1")),
        ("double space", replace(&t, "leaf=", "leaf= ")),
        ("no empty line", s.replacen("\n\nleaf_index", "\nleaf_index", 1).into_bytes()),
        ("empty path", s.as_bytes()[..s.find("node_hash").unwrap()].to_vec()),
        ("plus sign", replace(&t, "size=4", "size=+4")),
    ];
    for (name, bad) in cases {
        let r = verify(&bad, &msg(1), &w.sub.pk, &w.policy);
        assert!(matches!(r, Err(Reject::Malformed)), "{name}: {r:?}");
    }
    assert_eq!(verify(&replace(&t, "size=4", "size=0"), &msg(1), &w.sub.pk, &w.policy), Err(Reject::EmptyTree));
}

#[test]
fn render_round_trips_parse() {
    let w = world();
    for p in [proof_for(&w, 1, 0, &[0]), proof_for(&w, 9, 6, &[1, 2]), widest(&w)] {
        let t = text(&p);
        assert_eq!(Proof::parse(&t).unwrap(), p);
        assert_eq!(text(&Proof::parse(&t).unwrap()), t);
    }
}

#[test]
fn canonical_keeps_only_policy_witnesses_in_policy_order() {
    let w = world();
    let mut p = proof_for(&w, 4, 1, &[2, 0]);
    let cp = checkpoint(&p.log, p.size, &p.root).unwrap();
    p.cosigs[2] = cosign(&key(9), cp.bytes(), 1);
    p.n_cosigs = 3;
    let c = p.canonical(&w.policy);
    let khs: Vec<[u8; 32]> = c.cosignatures().iter().map(|c| c.keyhash).collect();
    assert_eq!(khs, vec![sha256(&[&w.wit[0].pk]), sha256(&[&w.wit[2].pk])]);
    assert!(check(&w, &c, 1).is_ok());
}

// The production policy and the P3 fixture.

const PRODUCTION: &[u8] = include_bytes!("../policy/sigsum-generic-2025-1.policy");
const P3_PROOF: &[u8] = include_bytes!("../fixtures/p3-age.proof");

fn h32(s: &str) -> [u8; 32] {
    crate::text::hex(s.as_bytes()).unwrap()
}

#[test]
fn the_production_policy_parses_as_two_logs_three_witnesses_two_of_three() {
    let p = policy::parse(PRODUCTION).unwrap();
    assert_eq!(p.logs().len(), 2);
    assert_eq!(p.witnesses().len(), 3);
    assert_eq!(p.groups().len(), 1);
    assert_eq!(p.groups()[0].threshold(), 2);
    assert_eq!(p.quorum(), Quorum::Node(policy::Node::Group(0)));
}

#[test]
fn p3_public_proof_is_accepted_under_the_production_policy_and_refused_for_another_message() {
    let p = policy::parse(PRODUCTION).unwrap();
    let message = h32("6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4");
    let submitter = h32("0cf658ce42c8f2ea88d8e4ec22e5e2ba035f02a1434404c572de6ee919119152");
    let a = verify(P3_PROOF, &message, &submitter, &p).unwrap();
    assert_eq!((a.log, a.size), (1, 4041), "ginkgo, the policy's second log");
    let mut flipped = message;
    flipped[0] ^= 1;
    assert_eq!(verify(P3_PROOF, &flipped, &submitter, &p), Err(Reject::LeafSignature));
}

#[test]
fn p3_with_cosignatures_cut_below_quorum_is_refused() {
    let p = policy::parse(PRODUCTION).unwrap();
    let message = h32("6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4");
    let submitter = h32("0cf658ce42c8f2ea88d8e4ec22e5e2ba035f02a1434404c572de6ee919119152");
    let s = core::str::from_utf8(P3_PROOF).unwrap();
    let keep_one: String = {
        let mut seen = 0;
        s.lines()
            .filter(|l| {
                if l.starts_with("cosignature=") {
                    seen += 1;
                    seen == 1
                } else {
                    true
                }
            })
            .map(|l| format!("{l}\n"))
            .collect()
    };
    assert_eq!(verify(keep_one.as_bytes(), &message, &submitter, &p), Err(Reject::Quorum));
}

// The owner's first bundle and release (M10 plan OWN): the proofs as
// logged on the production log, under the production policy.

const OWN_BUNDLE_PROOF: &[u8] = include_bytes!("../../../tests/fixtures/own/bundle/v0.proof");
const OWN_BUNDLE_MESSAGE: &[u8] = include_bytes!("../../../tests/fixtures/own/bundle/v0.message");
const OWN_BUNDLE_SUBMITTER: &[u8] = include_bytes!("../../../tests/fixtures/own/bundle/keys-pub/sigsum-submitter.pub");
const OWN_RELEASE_PROOF: &[u8] = include_bytes!("../../../tests/fixtures/own/release/release.proof");
// The copy `release-attach` stored: canonical, so its bytes differ.
const OWN_RELEASE_ATTACHED: &[u8] = include_bytes!("../../../tests/fixtures/own/release/release/manifest.sigsum-proof");
const OWN_MANIFEST: &[u8] = include_bytes!("../../../tests/fixtures/own/release/release/manifest");
const OWN_MANIFEST_SIG: &[u8] = include_bytes!("../../../tests/fixtures/own/release/release/manifest.sig");
const OWN_RELEASE_SUBMITTER: &[u8] = include_bytes!("../../../tests/fixtures/own/release/release-pub/sigsum-submitter.pub");

/// (name, proof, message, submitter).
type OwnProof = (&'static str, &'static [u8], [u8; 32], [u8; 32]);

fn own_proofs() -> [OwnProof; 3] {
    let bundle = h32(core::str::from_utf8(OWN_BUNDLE_MESSAGE).unwrap().trim_end_matches('\n'));
    let release = release_message(OWN_MANIFEST, OWN_MANIFEST_SIG);
    let bundle_sub = crate::ssh::parse_openssh_ed25519(OWN_BUNDLE_SUBMITTER).unwrap();
    let release_sub = crate::ssh::parse_openssh_ed25519(OWN_RELEASE_SUBMITTER).unwrap();
    [
        ("bundle", OWN_BUNDLE_PROOF, bundle, bundle_sub),
        ("release", OWN_RELEASE_PROOF, release, release_sub),
        ("release attached", OWN_RELEASE_ATTACHED, release, release_sub),
    ]
}

#[test]
fn own_proofs_are_accepted_under_the_production_policy() {
    let p = policy::parse(PRODUCTION).unwrap();
    for (name, proof, message, submitter) in own_proofs() {
        assert!(verify(proof, &message, &submitter, &p).is_ok(), "{name}");
    }
}

/// The first hex digit of the leaf signature (its R) changed: C1's leaf
/// check, not the Merkle path, refuses it.
#[test]
fn own_proofs_with_a_leaf_signature_byte_flipped_are_refused() {
    let p = policy::parse(PRODUCTION).unwrap();
    for (name, proof, message, submitter) in own_proofs() {
        let mut bad = proof.to_vec();
        let at = core::str::from_utf8(proof).unwrap().find("\nleaf=").unwrap() + "\nleaf=".len() + 65;
        bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(verify(&bad, &message, &submitter, &p), Err(Reject::LeafSignature), "{name}");
    }
}

#[test]
fn own_proofs_with_cosignatures_cut_below_quorum_are_refused() {
    let p = policy::parse(PRODUCTION).unwrap();
    for (name, proof, message, submitter) in own_proofs() {
        let mut seen = 0;
        let keep_one: String = core::str::from_utf8(proof)
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("cosignature=") || {
                seen += 1;
                seen == 1
            })
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(verify(keep_one.as_bytes(), &message, &submitter, &p), Err(Reject::Quorum), "{name}");
    }
}

#[test]
fn policy_text_refusals() {
    let w = world();
    let k = hex(&w.wit[0].pk);
    let k2 = hex(&w.wit[1].pk);
    let cases: Vec<(String, PolicyError)> = vec![
        (format!("frobnicate {k}\nquorum none\n"), PolicyError::Syntax),
        (format!("witness a {k}\nwitness a {k2}\nquorum a\n"), PolicyError::Duplicate),
        (format!("witness a {k}\nquorum nosuch\n"), PolicyError::UndefinedName),
        (format!("witness a {k}\ngroup g 1 a\ngroup h 1 a\nquorum h\n"), PolicyError::MemberReused),
        (format!("witness a {k}\ngroup g 2 a\nquorum g\n"), PolicyError::BadThreshold),
        (format!("witness a {k}\n"), PolicyError::NoQuorum),
        (format!("witness a {k}\nquorum a\nquorum a\n"), PolicyError::QuorumTwice),
        (format!("witness a {}\nquorum a\n", k.to_uppercase()), PolicyError::BadKey),
        (format!("witness a {}\nquorum a\n", hex(&{
            let mut id = [0u8; 32];
            id[0] = 1;
            id
        })), PolicyError::BadKey),
        (format!("witness a {k}\x01\nquorum a\n"), PolicyError::Syntax),
    ];
    for (text, want) in cases {
        assert_eq!(policy::parse(text.as_bytes()), Err(want), "{text}");
    }
    assert!(policy::parse(format!("witness a {k}\r\nquorum a\n").as_bytes()).is_ok(), "a CR before LF is dropped");
    assert!(policy::parse(b"quorum none\n").is_ok());
}

#[test]
fn blob_round_trips_and_decode_refuses_damage() {
    let p = policy::parse(PRODUCTION).unwrap();
    let sub = key(5).pk;
    let mut buf = [0u8; 1024];
    let n = blob::encode(&p, &sub, &mut buf).unwrap();
    let b = &buf[..n];
    assert_eq!(blob::decode(b), Ok((p, sub)));
    assert_eq!(blob::decode(&b[1..]), Err(BlobError::BadMagic));
    assert_eq!(blob::decode(&b[..n - 1]), Err(BlobError::Truncated));
    assert_eq!(blob::decode(&[b, &[0]].concat()), Err(BlobError::TrailingBytes));
    let mut v = b.to_vec();
    v[4] = 2;
    assert_eq!(blob::decode(&v), Err(BlobError::BadVersion));
    let mut zero_sub = b.to_vec();
    zero_sub[n - 32..].copy_from_slice(&[0; 32]);
    assert_eq!(blob::decode(&zero_sub), Err(BlobError::BadKey));
}

#[test]
fn key_soundness_refuses_small_order_and_non_canonical_keys() {
    for k in crate::SMALL_ORDER {
        assert!(!key_is_sound(&k), "{}", hex(&k));
    }
    let mut y_is_p = [0xffu8; 32];
    y_is_p[0] = 0xed;
    y_is_p[31] = 0x7f;
    assert!(!key_is_sound(&y_is_p));
    let mut y_is_p_minus_one = y_is_p;
    y_is_p_minus_one[0] = 0xec;
    assert!(!key_is_sound(&y_is_p_minus_one), "-1 is small order");
    for s in 1..=5 {
        assert!(key_is_sound(&key(s).pk));
    }
}

#[test]
fn fuzz_parse_never_panics_and_round_trips() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(p) = Proof::parse(input) {
            assert_eq!(text(&p), input);
        }
    });
}

/// A valid signature whose R is the identity (nonce 0): Go's
/// `crypto/ed25519` and libcrux accept it (probe P1), sigsum-go refuses it
/// (its R check), so `verify` must too (deviation D-4).
#[test]
fn a_leaf_signature_whose_r_is_small_order_is_refused() {
    let w = world();
    let p = proof_for(&w, 1, 0, &[0, 1]);
    assert!(check(&w, &p, 0).is_ok());
    let mut bad = p.clone();
    bad.leaf_sig[..32].copy_from_slice(&crate::SMALL_ORDER[0]);
    assert_eq!(check(&w, &bad, 0), Err(Reject::LeafSignature));
}

/// D2's messages, known answers computed apart (Python's hashlib): the
/// domain strings with their NUL, then the bytes; a bundle's and a
/// release's message over the same bytes differ.
#[test]
fn the_d2_messages_match_their_known_answers() {
    assert_eq!(hex(&bundle_message(b"abc")), "3f5eea94338c1e9bdb86e57ef36731b725dd5a5634f79c2cc35881ad0787b944");
    assert_eq!(hex(&release_message(b"manifest", b"sig")), "182625789ceb121207f0462df9122976613192dd66ce7dfad689a79d5529fd0b");
    assert_eq!(hex(&release_message(b"abc", b"")), "0a8123d572006184d06830788576257d74d4d0d4ef8b013c192381b29f971b24");
    assert_ne!(bundle_message(b"abc"), release_message(b"abc", b""));
}

/// M11 plan D16's message, known answers computed apart (Python's hashlib).
#[test]
fn the_rebuild_message_matches_its_known_answers() {
    assert_eq!(hex(&rebuild_message(b"manifest", b"sig")), "57379172df374c89e4b7330444d5c98cf89e783b31dc1dd2a9710ceb364b6a4b");
    assert_eq!(hex(&rebuild_message(b"abc", b"")), "13f02aadc01d91e5b322822a3c15e5a2954a6a2da6a324d081b8fac7c3a245fb");
}

/// M11 plan C7's law: the three domains give three messages for the same
/// bytes, however they are split between the two parts.
#[test]
fn the_three_domains_give_distinct_messages_for_the_same_bytes() {
    let bytes: &[u8] = b"kozane-rebuild-v1\nmanifest_sha256=00\n";
    for at in 0..=bytes.len() {
        let (x, y) = bytes.split_at(at);
        let (b, r, a) = (bundle_message(bytes), release_message(x, y), rebuild_message(x, y));
        assert!(b != r && r != a && b != a, "split at {at}");
    }
}

/// The submitter key file: P3's published age key parses to its bytes; a
/// comment is allowed; another type, a missing newline, a second line,
/// padding or a stray character are refused.
#[test]
fn an_openssh_ed25519_line_parses_to_its_key_and_nothing_else_does() {
    use crate::ssh::parse_openssh_ed25519 as parse;
    let b64 = "AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS";
    let key = parse(format!("ssh-ed25519 {b64}\n").as_bytes()).unwrap();
    assert_eq!(hex(&key), "0cf658ce42c8f2ea88d8e4ec22e5e2ba035f02a1434404c572de6ee919119152");
    assert_eq!(parse(format!("ssh-ed25519 {b64} age@release\n").as_bytes()), Some(key));
    for bad in [
        format!("ssh-ed25519 {b64}"),
        format!("ssh-ed25519 {b64}\n\n"),
        format!("ssh-rsa {b64}\n"),
        format!("ssh-ed25519 {b64} \n"),
        format!("ssh-ed25519 {b64}=\n"),
        format!("ssh-ed25519 {}\n", &b64[..67]),
        format!("ssh-ed25519 {}*\n", &b64[..67]),
        format!("ssh-ed25519 {b64}\r\n"),
        // The text says ssh-ed25519, the wire key names another type.
        String::from("ssh-ed25519 AAAAC3NzaC1lZDI1NTE4AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS\n"),
    ] {
        assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
    }
}
