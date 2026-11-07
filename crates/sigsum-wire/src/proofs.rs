//! Kani harnesses (M10 plan C1): the inclusion index arithmetic. Run with
//! `cargo kani -p sigsum-wire`, one job at a time on a host.

use super::*;

/// A node hash that costs the solver nothing: the arithmetic under test
/// does not depend on its value.
fn stub(l: &[u8; 32], _r: &[u8; 32]) -> [u8; 32] {
    *l
}

#[kani::proof]
fn path_length_is_defined_exactly_below_size_and_at_most_63() {
    let index: u64 = kani::any();
    let size: u64 = kani::any();
    kani::assume(size <= DECIMAL_MAX);
    match merkle::path_length(index, size) {
        None => assert!(index >= size),
        Some(l) => {
            assert!(index < size);
            assert!(l as usize <= MAX_NODES);
            kani::cover!(l as usize == MAX_NODES);
        }
    }
}

#[kani::proof]
#[kani::unwind(65)]
fn root_from_path_consumes_exactly_the_required_nodes() {
    let index: u64 = kani::any();
    let size: u64 = kani::any();
    kani::assume(index < size && size <= DECIMAL_MAX);
    let len: usize = kani::any();
    kani::assume(len <= MAX_NODES);
    let nodes = [[0u8; 32]; MAX_NODES];
    let want = merkle::path_length(index, size).map(|l| l as usize);
    let r = merkle::root_from_path([1; 32], index, size, &nodes[..len], stub);
    // A path of the required length is walked to the end; any other
    // length is refused, never read past or left over.
    assert!(r.is_some() == (want == Some(len)));
    kani::cover!(r.is_some());
}
