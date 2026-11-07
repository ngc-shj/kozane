//! RFC 9162 inclusion, as sigsum-go v1.0.0 computes it (`pkg/merkle`). The
//! node hash is a parameter, so the index arithmetic is checked by Kani
//! without SHA-256.

/// The inclusion path length for `index` in a tree of `size` leaves, or
/// `None` when `index >= size`: sigsum-go's `pathLength`.
pub fn path_length(index: u64, size: u64) -> Option<u32> {
    if index >= size {
        return None;
    }
    // index < size, so size >= 1.
    let last = size.checked_sub(1)?;
    let k = u64::BITS.checked_sub((index ^ last).leading_zeros())?;
    k.checked_add(index.checked_shr(k).unwrap_or(0).count_ones())
}

/// The root reached from `leaf` at `index` along `path`, which must hold
/// exactly [`path_length`] nodes; `None` otherwise.
pub fn root_from_path(
    leaf: [u8; 32],
    index: u64,
    size: u64,
    path: &[[u8; 32]],
    node: impl Fn(&[u8; 32], &[u8; 32]) -> [u8; 32],
) -> Option<[u8; 32]> {
    let want = usize::try_from(path_length(index, size)?).ok()?;
    if path.len() != want {
        return None;
    }
    let mut nodes = path.iter();
    let mut r = leaf;
    let mut fn_ = index;
    let mut sn = size.checked_sub(1)?;
    while sn > 0 {
        if fn_ & 1 == 1 {
            r = node(nodes.next()?, &r);
        } else if fn_ < sn {
            r = node(&r, nodes.next()?);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    // The length check above makes every node consumed.
    nodes.next().is_none().then_some(r)
}
