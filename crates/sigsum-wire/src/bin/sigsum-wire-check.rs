//! `sigsum-wire-check <policy file> <submitter key hex> <message hex> <proof file>`:
//! `sigsum_wire::verify`'s verdict on one case, for the differential oracle
//! (M10 plan C7, D8). Prints `accept log=<i> size=<n> root=<hex>` (exit 0)
//! or `refuse <Reject>` (exit 1); a policy the parser refuses is
//! `refuse BadPolicy(<error>)`. Bad usage or unreadable input exits 2.

use std::process::ExitCode;

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, i) in out.iter_mut().zip((0..64).step_by(2)) {
        *o = u8::from_str_radix(s.get(i..i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [policy, submitter, message, proof] = args.as_slice() else {
        eprintln!("usage: sigsum-wire-check <policy file> <submitter key hex> <message hex> <proof file>");
        return ExitCode::from(2);
    };
    let (Some(submitter), Some(message)) = (hex32(submitter), hex32(message)) else {
        eprintln!("sigsum-wire-check: the key and the message are 64 lowercase hex digits");
        return ExitCode::from(2);
    };
    let (policy, proof) = match (std::fs::read(policy), std::fs::read(proof)) {
        (Ok(p), Ok(q)) => (p, q),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("sigsum-wire-check: {e}");
            return ExitCode::from(2);
        }
    };
    let policy = match sigsum_wire::policy::parse(&policy) {
        Ok(p) => p,
        Err(e) => {
            println!("refuse BadPolicy({e:?})");
            return ExitCode::from(1);
        }
    };
    match sigsum_wire::verify(&proof, &message, &submitter, &policy) {
        Ok(a) => {
            let root: String = a.root.iter().map(|b| format!("{b:02x}")).collect();
            println!("accept log={} size={} root={root}", a.log, a.size);
            ExitCode::SUCCESS
        }
        Err(r) => {
            println!("refuse {r:?}");
            ExitCode::from(1)
        }
    }
}
