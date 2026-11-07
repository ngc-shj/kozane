//! The line grammar shared by proofs and policy text: LF-terminated lines,
//! lowercase hex of an exact length, and decimals as sigsum-go reads them
//! (no sign, no leading zero, at most `2^63 − 1`).

/// LF-terminated lines of a byte string. A final line without its LF is an
/// error, as in sigsum-go's line reader; a CR stays part of the line.
pub(crate) struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    pub(crate) fn new(text: &'a [u8]) -> Self {
        Self { rest: text }
    }

    /// `Ok(None)` at the end, `Err` on an unterminated final line.
    pub(crate) fn next_line(&mut self) -> Result<Option<&'a [u8]>, ()> {
        if self.rest.is_empty() {
            return Ok(None);
        }
        let Some(nl) = self.rest.iter().position(|&b| b == b'\n') else {
            return Err(());
        };
        let (line, rest) = self.rest.split_at(nl);
        self.rest = rest.get(1..).ok_or(())?;
        Ok(Some(line))
    }

    pub(crate) fn at_end(&self) -> bool {
        self.rest.is_empty()
    }
}

/// The value of `key=value`, if the line's key is exactly `key`.
pub(crate) fn value<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let rest = line.strip_prefix(key)?;
    rest.strip_prefix(b"=")
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// Lowercase hex of exactly `N` bytes.
pub(crate) fn hex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    for (o, [hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *o = nibble(*hi)?.checked_mul(16)?.checked_add(nibble(*lo)?)?;
    }
    Some(out)
}

/// The largest decimal sigsum-go reads (`strconv.ParseUint(s, 10, 63)`).
pub const DECIMAL_MAX: u64 = (1 << 63) - 1;

/// A decimal: digits only, no leading zero unless it is `0`, at most
/// [`DECIMAL_MAX`].
pub(crate) fn decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.first() == Some(&b'0')) {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(c.checked_sub(b'0')?))?;
    }
    (v <= DECIMAL_MAX).then_some(v)
}

/// Writes `v` in decimal into `out`, returning the length; `out` holds 20.
#[cfg_attr(not(any(test, feature = "render")), allow(dead_code))]
pub(crate) fn write_decimal(mut v: u64, out: &mut [u8; 20]) -> usize {
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    loop {
        // v % 10 < 10 and n < 20: neither can overflow.
        if let Some(d) = digits.get_mut(n) {
            *d = b'0'.wrapping_add((v % 10) as u8);
        }
        n = n.wrapping_add(1);
        v /= 10;
        if v == 0 || n == 20 {
            break;
        }
    }
    for (o, d) in out.iter_mut().zip(digits.iter().take(n).rev()) {
        *o = *d;
    }
    n
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding of 32 bytes: 44 characters.
pub(crate) fn base64_32(input: &[u8; 32]) -> [u8; 44] {
    let mut out = [b'='; 44];
    let mut o = out.iter_mut();
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        let take = chunk.len().wrapping_add(1);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            let Some(slot) = o.next() else { break };
            if i < take {
                *slot = B64.get(((n >> shift) & 63) as usize).copied().unwrap_or(b'=');
            }
        }
    }
    out
}
