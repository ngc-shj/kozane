//! The submitter key file (M10 plan C2, C4, D4): an OpenSSH Ed25519 public
//! key, as `sigsum-key` writes it: `ssh-ed25519 <base64 of the wire key>`,
//! an optional comment, and a newline. Host side only: the PD takes its
//! key from the trust blob.

const PREFIX: &[u8] = b"ssh-ed25519 ";
/// `string "ssh-ed25519" ‖ string key[32]`, length-prefixed big-endian.
const WIRE_HEAD: &[u8; 19] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
/// The wire key's 51 bytes in base64: 17 groups, no padding.
const B64_LEN: usize = 68;

fn sextet(c: u8) -> Option<u32> {
    let v = match c {
        b'A'..=b'Z' => c.wrapping_sub(b'A'),
        b'a'..=b'z' => c.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => c.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(v))
}

/// The 32-byte key in an OpenSSH `ssh-ed25519` public key line; `None`
/// for anything else (another key type, a bad encoding, no final
/// newline, a second line). Says nothing about the key's soundness.
pub fn parse_openssh_ed25519(text: &[u8]) -> Option<[u8; 32]> {
    let line = text.strip_suffix(b"\n")?;
    if line.contains(&b'\n') || line.contains(&b'\r') {
        return None;
    }
    let rest = line.strip_prefix(PREFIX)?;
    let b64 = rest.get(..B64_LEN)?;
    match rest.get(B64_LEN..)? {
        [] => {}
        [b' ', comment @ ..] if !comment.is_empty() => {}
        _ => return None,
    }
    let mut wire = [0u8; 51];
    for (out, quad) in wire.as_chunks_mut::<3>().0.iter_mut().zip(b64.as_chunks::<4>().0) {
        let mut n = 0u32;
        for c in quad {
            n = (n << 6) | sextet(*c)?;
        }
        out.copy_from_slice(n.to_be_bytes().get(1..)?);
    }
    let key = wire.strip_prefix(WIRE_HEAD.as_slice())?;
    key.try_into().ok()
}
