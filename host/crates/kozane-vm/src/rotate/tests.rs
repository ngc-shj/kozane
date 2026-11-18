//! C1's rotation cases (M11 plan): the production start, rotation and
//! request handler over a real directory and a real SOCK_SEQPACKET pair,
//! with the owner the test's own euid.

use super::*;
use crate::serial::{Split, Writer, split};
use std::os::unix::fs::PermissionsExt;

/// A log directory, removed on drop.
struct Logs(PathBuf);

impl Drop for Logs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn euid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

fn logs(name: &str) -> Logs {
    let d = std::env::temp_dir().join(format!("kozane-vm-rotate-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    Logs(d)
}

impl Logs {
    fn dir(&self) -> Dir {
        Dir::open(&self.0, euid()).unwrap()
    }
    fn put(&self, name: &str, data: &[u8]) {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.0.join(name)).ok()
    }
    fn has(&self, name: &str) -> bool {
        self.0.join(name).exists()
    }
    fn rm(&self, name: &str) {
        std::fs::remove_file(self.0.join(name)).unwrap();
    }
    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        v.sort();
        v
    }
    fn counter(&self) -> u64 {
        parse_counter(&self.get(COUNTER).unwrap()).unwrap().generation
    }
    /// A seeded host: counter 0 with the S81 witness, and `log` as the
    /// release-2 console.log when given.
    fn seeded(name: &str, log: Option<&[u8]>) -> Self {
        let l = logs(name);
        let present = if log.is_some() { "present" } else { "absent" };
        l.put(COUNTER, format!("gen=0\nconsole_log={present}\n").as_bytes());
        if let Some(b) = log {
            l.put(LOG, b);
        }
        l
    }
}

fn append(cur: &mut Current, b: &[u8]) {
    cur.file.write_all(b).unwrap();
}

/// A host one rotation in: generation 1 current, `fill` bytes past its header.
fn at_generation_1(name: &str, fill: usize) -> (Logs, Current) {
    let l = Logs::seeded(name, Some(b"release 2\n"));
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    append(&mut cur, &[b'a'; 63]);
    append(&mut cur, b"\n");
    assert!(rotate(&d, &mut cur, 64, 0).unwrap().is_some());
    assert_eq!(cur.generation, 1);
    let mut line = vec![b'b'; fill.saturating_sub(1)];
    line.push(b'\n');
    append(&mut cur, &line);
    (l, cur)
}

fn refused(d: &Dir) -> String {
    match start(d) {
        Ok(c) => panic!("start resumed generation {}", c.generation),
        Err(e) => e,
    }
}

// ---------------------------------------------------------------- formats

#[test]
fn the_counter_takes_a_plain_count_or_the_seed_with_its_witness() {
    assert_eq!(parse_counter(b"gen=7\n").unwrap(), Counter { generation: 7, seeded_with_log: None });
    assert_eq!(parse_counter(b"gen=0\nconsole_log=present\n").unwrap(), Counter { generation: 0, seeded_with_log: Some(true) });
    assert_eq!(parse_counter(b"gen=0\nconsole_log=absent\n").unwrap(), Counter { generation: 0, seeded_with_log: Some(false) });
}

#[test]
fn the_counter_refuses_every_other_shape() {
    for bad in [&b"gen=0\n"[..], b"gen=3\nconsole_log=present\n", b"gen=07\n", b"gen=7", b"gen=-1\n", b"gen=7\n\n", b"gen=\n", b"x=1\n"] {
        assert!(parse_counter(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn a_sidecar_round_trips_and_a_torn_one_does_not_parse() {
    let text = sidecar_text(5, &[0xab; 16]);
    assert_eq!(parse_sidecar(text.as_bytes()), Some((5, "ab".repeat(16))));
    assert_eq!(parse_sidecar(&text.as_bytes()[..text.len() - 3]), None);
}

// ---------------------------------------------------------------- the first start

#[test]
fn the_first_start_turns_the_headerless_log_into_generation_0() {
    let l = Logs::seeded("first", Some(b"release 2 line\n"));
    let cur = start(&l.dir()).unwrap();
    assert_eq!(cur.generation, 0);
    assert_eq!(l.get("console.side.0").unwrap(), sidecar_text(0, &[0; 16]).as_bytes());
    assert_eq!(l.get(LOG).unwrap(), b"release 2 line\n");
    assert_eq!(l.counter(), 0);
}

#[test]
fn a_fresh_host_without_console_log_gets_an_empty_generation_0_then_generation_1() {
    let l = Logs::seeded("fresh", None);
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    assert_eq!((cur.generation, l.get(LOG).unwrap()), (0, Vec::new()));
    assert_eq!(l.get("console.side.0").unwrap(), sidecar_text(0, &[0; 16]).as_bytes());
    append(&mut cur, b"x\n");
    assert!(rotate(&d, &mut cur, 2, 0).unwrap().is_some());
    assert_eq!((cur.generation, l.counter()), (1, 1));
    assert!(l.get(LOG).unwrap().starts_with(b"kozane-vm: generation gen=1 nonce="));
}

#[test]
fn a_crash_after_the_exclusive_create_before_sidecar_0_starts_as_generation_0() {
    // T120: the create left an empty console.log and no sidecar.
    let l = Logs::seeded("t120", None);
    l.put(LOG, b"");
    let cur = start(&l.dir()).unwrap();
    assert_eq!((cur.generation, l.get(LOG).unwrap()), (0, Vec::new()));
}

#[test]
fn a_crash_before_sidecar_0_is_renamed_leaves_a_temp_file_the_next_start_replaces() {
    let l = Logs::seeded("tmp0", Some(b"l\n"));
    l.put("console.side.0.tmp", b"gen=0\nno");
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 0);
    assert!(rotate(&d, &mut cur, 1, 0).unwrap().is_some());
    assert_eq!(cur.generation, 1);
}

#[test]
fn a_log_the_seed_saw_is_refused_when_it_is_gone_at_the_first_start() {
    // S81: the witness says console.log existed; its absence now is lost
    // lines, never an empty generation 0.
    let l = Logs::seeded("s81", Some(b"x\n"));
    l.rm(LOG);
    assert!(refused(&l.dir()).contains("existed when the counter was seeded"));
    assert!(!l.has(LOG) && !l.has("console.side.0"));
}

#[test]
fn counter_0_with_a_header_bearing_log_is_refused() {
    let l = Logs::seeded("hdr", Some(header_line(4, &[1; 16]).as_bytes()));
    assert!(refused(&l.dir()).contains("generation header"));
}

#[test]
fn counter_0_with_a_renamed_generation_is_refused() {
    let l = Logs::seeded("ren", Some(b"x\n"));
    l.put("console.log.3", b"y\n");
    assert!(refused(&l.dir()).contains("console.log.*"));
}

// ---------------------------------------------------------------- the refusal states

#[test]
fn a_missing_counter_is_refused() {
    let (l, _) = at_generation_1("nocounter", 4);
    l.rm(COUNTER);
    assert!(refused(&l.dir()).contains("missing"));
}

#[test]
fn a_corrupt_counter_is_refused() {
    let (l, _) = at_generation_1("corrupt", 4);
    l.put(COUNTER, b"gen=one\n");
    assert!(refused(&l.dir()).contains("corrupt"));
}

#[test]
fn a_counter_behind_the_highest_sidecar_is_refused() {
    let (l, _) = at_generation_1("behind", 4);
    l.put(COUNTER, b"gen=0\nconsole_log=present\n");
    assert!(refused(&l.dir()).contains("behind"));
}

#[test]
fn a_counter_more_than_one_ahead_is_refused() {
    let (l, _) = at_generation_1("ahead2", 4);
    l.put(COUNTER, b"gen=3\n");
    assert!(refused(&l.dir()).contains("more than one ahead"));
}

#[test]
fn a_counter_one_ahead_resumes() {
    let (l, _) = at_generation_1("ahead1", 4);
    l.put(COUNTER, b"gen=2\n");
    assert_eq!(start(&l.dir()).unwrap().generation, 1);
}

#[test]
fn a_renamed_generation_without_a_sidecar_is_refused() {
    let (l, _) = at_generation_1("noside", 4);
    l.rm("console.side.0");
    assert!(refused(&l.dir()).contains("console.log.0 has no sidecar"));
}

// ---------------------------------------------------------------- the crash table (T65)

// The crash hook is the test-seams build's (resolve.rs); the plain run
// skips these.
mod crash_table {
use super::*;

/// The state a crash after step `k` of the second rotation leaves
/// (generation 1 current, at the threshold).
fn crashed_after(name: &str, k: u32) -> (Logs, Dir) {
    let (l, mut cur) = at_generation_1(name, 64);
    let d = l.dir();
    resolve::set_crash_after(k);
    let r = rotate(&d, &mut cur, 64, 0);
    resolve::set_crash_after(0);
    assert!(r.unwrap_err().contains(&format!("after step {k}")));
    drop(cur);
    (l, d)
}

/// After a resume at `g`, the next rotation creates g + 1: no generation
/// skipped or reused (T76, F90).
fn next_rotation_makes(d: &Dir, l: &Logs, cur: &mut Current) {
    let g = cur.generation;
    append(cur, &[b'c'; 64]);
    append(cur, b"\n");
    assert!(rotate(d, cur, 64, 0).unwrap().is_some());
    assert_eq!((cur.generation, l.counter()), (g + 1, g + 1));
    assert!(l.has(&format!("console.log.{g}")) && l.has(&format!("console.side.{}", g + 1)));
}

#[test]
fn crash_after_the_counter_resumes_and_rewrites_the_same_count() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row1", 1);
    assert_eq!(l.counter(), 2);
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 1);
    next_rotation_makes(&d, &l, &mut cur);
}

#[test]
fn crash_after_the_rename_creates_the_counted_generation() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row2", 2);
    assert!(!l.has(LOG));
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 2);
    assert!(l.get(LOG).unwrap().starts_with(b"kozane-vm: generation gen=2 "));
    next_rotation_makes(&d, &l, &mut cur);
}

#[test]
fn crash_after_the_open_is_refused_as_a_generation_without_a_sidecar() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row3", 3);
    assert_eq!(l.get(LOG).unwrap(), b"");
    assert!(refused(&d).contains("a generation without a sidecar"));
}

#[test]
fn crash_after_the_header_is_refused_as_a_generation_without_a_sidecar() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row4", 4);
    assert!(l.get(LOG).unwrap().starts_with(b"kozane-vm: generation gen=2 "));
    assert!(refused(&d).contains("a generation without a sidecar"));
}

#[test]
fn crash_after_the_sidecar_resumes_the_new_generation() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row5", 5);
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 2);
    next_rotation_makes(&d, &l, &mut cur);
}

#[test]
fn data_in_a_generation_whose_sidecar_was_deleted_is_refused() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row6", 5);
    let mut cur = start(&d).unwrap();
    append(&mut cur, b"data\n");
    drop(cur);
    l.rm("console.side.2");
    assert!(refused(&d).contains("a generation without a sidecar"));
}

#[test]
fn a_torn_sidecar_counts_as_none() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row7", 5);
    l.put("console.side.2", b"gen=2\nnonce=12");
    assert!(refused(&d).contains("a generation without a sidecar"));
}

#[test]
fn an_absent_log_with_the_counter_at_the_highest_sidecar_is_refused() {
    if !resolve::SEAMS {
        return;
    }
    let (l, d) = crashed_after("row8", 5);
    l.rm(LOG);
    assert!(refused(&d).contains("missing, and the counter names generation 2"));
    // reseed-gen's repair: the counter one ahead, and the start creates it.
    l.put(COUNTER, b"gen=3\n");
    assert_eq!(start(&d).unwrap().generation, 3);
}

#[test]
fn a_positive_counter_with_no_sidecar_at_all_is_refused() {
    if !resolve::SEAMS {
        return;
    }
    // Row 9: console.log keeps a parseable header and data, so only the
    // no-sidecar refusal decides it (T115).
    let (l, d) = crashed_after("row9", 5);
    let mut f = std::fs::OpenOptions::new().append(true).open(l.0.join(LOG)).unwrap();
    f.write_all(b"audit: data seq=1\n").unwrap();
    for n in l.names().into_iter().filter(|n| n.starts_with(SIDE)) {
        l.rm(&n);
    }
    assert!(refused(&d).contains("no sidecar at all"));
}
}

// ---------------------------------------------------------------- the cut marker

#[test]
fn a_generation_ending_mid_line_is_closed_with_the_cut_marker_once() {
    let (l, mut cur) = at_generation_1("cut", 4);
    append(&mut cur, b"partial");
    drop(cur);
    start(&l.dir()).unwrap();
    let after = l.get(LOG).unwrap();
    assert!(after.ends_with(b"partial kozane-vm: cut\n"));
    start(&l.dir()).unwrap();
    assert_eq!(l.get(LOG).unwrap(), after);
}

#[test]
fn a_generation_ending_at_a_newline_gets_no_marker() {
    let (l, cur) = at_generation_1("nocut", 4);
    drop(cur);
    let before = l.get(LOG).unwrap();
    start(&l.dir()).unwrap();
    assert_eq!(l.get(LOG).unwrap(), before);
}

// ---------------------------------------------------------------- the launcher's checks

#[test]
fn a_request_below_the_threshold_rotates_nothing() {
    let (l, mut cur) = at_generation_1("below", 10);
    let before = l.names();
    assert!(rotate(&l.dir(), &mut cur, 1 << 20, 0).unwrap().is_none());
    assert_eq!((l.names(), cur.generation), (before, 1));
}

#[test]
fn below_the_free_space_floor_the_launcher_refuses() {
    let (l, mut cur) = at_generation_1("floor", 64);
    assert!(rotate(&l.dir(), &mut cur, 64, u64::MAX).unwrap().is_none());
    assert_eq!(cur.generation, 1);
}

/// The launcher's end served on a thread, as `supervise` would, until the
/// reader's end closes or a serve fails: the reader's end, and the
/// thread's count of good serves, how it ended and the generation.
fn serving(l: &Logs, cur: Current, at: u64) -> (OwnedFd, std::thread::JoinHandle<(usize, String, Current)>) {
    let (launcher, reader) = channel().unwrap();
    let d = l.dir();
    let h = std::thread::spawn(move || {
        let mut cur = cur;
        let mut n = 0;
        loop {
            match serve(&launcher, &d, &mut cur, at, 0) {
                Ok(true) => n += 1,
                Ok(false) => return (n, "closed".into(), cur),
                Err(e) => return (n, e, cur),
            }
        }
    });
    (reader, h)
}

#[test]
fn a_flood_of_requests_creates_exactly_one_generation() {
    // The threshold is above a header's length, as ROTATE_AT is.
    let (l, cur) = at_generation_1("flood", 200);
    let (reader, h) = serving(&l, cur, 200);
    let answers: Vec<bool> = (0..5).map(|_| request(&reader).unwrap().is_some()).collect();
    drop(reader);
    let (served, end, cur) = h.join().unwrap();
    assert_eq!((served, end.as_str()), (5, "closed"));
    assert_eq!(answers, [true, false, false, false, false]);
    assert_eq!((cur.generation, l.counter()), (2, 2));
}

#[test]
fn a_malformed_request_fails_the_reader() {
    let (l, cur) = at_generation_1("malformed", 64);
    let (reader, h) = serving(&l, cur, 64);
    // SAFETY: send of two bytes from a local.
    assert_eq!(unsafe { libc::send(reader.as_raw_fd(), b"rr".as_ptr().cast(), 2, 0) }, 2);
    // Closed before the join: a handler that took the request ends at EOF
    // instead of waiting for another.
    drop(reader);
    let (served, e, cur) = h.join().unwrap();
    assert_eq!(served, 0);
    assert!(e.contains("not the one request byte"), "{e}");
    assert_eq!(cur.generation, 1);
}

#[test]
fn a_request_carrying_a_control_message_fails_the_reader() {
    let (l, cur) = at_generation_1("cmsg", 64);
    let (reader, h) = serving(&l, cur, 64);
    let devnull = File::open("/dev/null").unwrap();
    send(&reader, REQUEST, Some(devnull.as_raw_fd())).unwrap();
    drop(reader);
    let (served, e, cur) = h.join().unwrap();
    assert_eq!(served, 0);
    assert!(e.contains("not the one request byte"), "{e}");
    assert_eq!(cur.generation, 1);
}

// ---------------------------------------------------------------- the reader over the real pair

#[test]
fn the_split_defers_without_a_newline_until_max_line_past_the_threshold() {
    use layout::capture::MAX_LINE;
    let at = 100;
    let chunk = [b'x'; 10];
    // T102: one byte short still defers; exactly at the limit it cuts.
    assert_eq!(split(at + MAX_LINE - 11, &chunk, at), Split { now: 10, rotate: false, cut: false });
    assert_eq!(split(at + MAX_LINE - 10, &chunk, at), Split { now: 10, rotate: true, cut: true });
}

#[test]
fn the_split_rotates_after_the_last_newline_past_the_threshold() {
    assert_eq!(split(95, b"abc\ndef\nghi", 100), Split { now: 8, rotate: true, cut: false });
    // The only newline lies before the threshold: the line runs on.
    assert_eq!(split(90, b"ab\ncdefghijk", 100), Split { now: 12, rotate: false, cut: false });
}


/// Every generation with its header line taken off, then console.log.
fn stream(l: &Logs) -> Vec<u8> {
    let mut gens: Vec<u64> = l.names().iter().filter_map(|n| n.strip_prefix("console.log.").and_then(decimal)).collect();
    gens.sort_unstable();
    let mut out = Vec::new();
    for b in gens.iter().map(|g| l.get(&format!("console.log.{g}")).unwrap()).chain([l.get(LOG).unwrap()]) {
        let body = if b.starts_with(HEADER.as_bytes()) { &b[b.iter().position(|&c| c == b'\n').unwrap() + 1..] } else { &b[..] };
        out.extend_from_slice(body);
    }
    out
}

#[test]
fn the_reader_and_launcher_keep_every_byte_across_rotations() {
    let l = Logs::seeded("stream", Some(b""));
    let cur = start(&l.dir()).unwrap();
    let log = cur.file.try_clone().unwrap();
    let (reader, h) = serving(&l, cur, 300);
    let mut w = Writer::new(log, 300);
    let input: Vec<u8> = (0..120).flat_map(|i| format!("audit: line {i:03} seq={i}\n").into_bytes()).collect();
    // Chunks that straddle the threshold mid-line.
    for chunk in input.chunks(37) {
        w.feed(chunk, &mut || request(&reader)).unwrap();
    }
    drop(reader);
    let (served, _, cur) = h.join().unwrap();
    assert!(served >= 3 && cur.generation >= 3, "{served} serves, generation {}", cur.generation);
    let got = stream(&l);
    assert!(!got.is_empty());
    assert_eq!(got, input);
    // No line is split across generations.
    for g in 0..cur.generation {
        let b = l.get(&format!("console.log.{g}")).unwrap();
        assert!(b.is_empty() || b.ends_with(b"\n"), "generation {g} ends mid-line");
        let side = parse_sidecar(&l.get(&format!("console.side.{g}")).unwrap()).unwrap();
        assert_eq!(side.0, g);
        if g > 0 {
            assert!(b.starts_with(format!("{HEADER}gen={g} nonce={}\n", side.1).as_bytes()));
        }
    }
}

#[test]
fn a_line_with_no_newline_is_cut_and_rotated_at_max_line() {
    use layout::capture::MAX_LINE;
    let l = Logs::seeded("cutrot", Some(b""));
    let cur = start(&l.dir()).unwrap();
    let log = cur.file.try_clone().unwrap();
    let (reader, h) = serving(&l, cur, 10);
    let mut w = Writer::new(log, 10);
    let long = vec![b'x'; usize::try_from(10 + MAX_LINE).unwrap()];
    for chunk in long.chunks(4096) {
        w.feed(chunk, &mut || request(&reader)).unwrap();
    }
    drop(reader);
    let (served, _, cur) = h.join().unwrap();
    assert_eq!((served, cur.generation), (1, 1));
    let g0 = l.get("console.log.0").unwrap();
    assert!(g0.ends_with(CUT_MARKER));
    assert_eq!(g0.len() as u64, 10 + MAX_LINE + CUT_MARKER.len() as u64);
    assert!(w.log().metadata().unwrap().len() > 0);
}

// ---------------------------------------------------------------- the threshold (T117)

#[test]
fn the_threshold_variable_is_read_by_the_seams_build_alone() {
    let got = rotate_at_from(|k| (k == "KOZANE_TEST_ROTATE_AT").then(|| "4096".into()));
    assert_eq!(got, if resolve::SEAMS { 4096 } else { ROTATE_AT });
}
