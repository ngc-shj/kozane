//! C1's rotation cases (M11 plan): the production start, rotation and
//! request handler over a real directory and a real SOCK_SEQPACKET pair,
//! with the owner the test's own euid.

use super::*;
use crate::serial::{FULL_MARK, Free, Split, Writer, pump, split};
use std::os::unix::fs::PermissionsExt;

/// tests/fixtures/generation: the bytes this crate writes, which the
/// Python readers' suites read too (tools/host-setup, tools/capture-ship,
/// tools/sigsum-monitor, tools/rehearse-deploy keep twins of the formats).
macro_rules! fixture {
    ($name:literal) => {
        &include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tests/fixtures/generation/", $name))[..]
    };
}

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
        l.put(COUNTER, if log.is_some() { fixture!("seed-present") } else { fixture!("seed-absent") });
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

#[test]
fn the_fixture_files_are_what_the_launcher_writes_and_reads() {
    let nonce: [u8; 16] = std::array::from_fn(|i| i as u8);
    assert_eq!(header_line(7, &nonce).as_bytes(), fixture!("header"));
    assert_eq!(sidecar_text(7, &nonce).as_bytes(), fixture!("sidecar"));
    assert_eq!(parse_sidecar(fixture!("sidecar")), Some((7, hex(&nonce))));
    assert!(has_header(fixture!("header")));
    // The counter as a rotation to generation 8 writes it, and host-setup's two seeds.
    assert_eq!(counter_text(8).as_bytes(), fixture!("counter"));
    assert_eq!(parse_counter(fixture!("counter")).unwrap(), Counter { generation: 8, seeded_with_log: None });
    assert_eq!(parse_counter(fixture!("seed-present")).unwrap(), Counter { generation: 0, seeded_with_log: Some(true) });
    assert_eq!(parse_counter(fixture!("seed-absent")).unwrap(), Counter { generation: 0, seeded_with_log: Some(false) });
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
    let e = refused(&l.dir());
    assert!(e.contains("generation header"));
    // S9: plain reseed-gen has no sidecar to work from here.
    assert!(e.contains("`host-setup reseed-gen --as-generation-0`") && !e.contains(RESEED), "{e}");
}

#[test]
fn a_log_that_begins_like_a_header_resumes_as_generation_0_once_sidecar_0_names_it() {
    // What `reseed-gen --as-generation-0` leaves: the guest's bytes are
    // content, and sidecar 0 says which generation holds them.
    let log = [header_line(4, &[1; 16]).as_bytes(), b"release 2 line\n"].concat();
    let l = Logs::seeded("hdr0", Some(&log));
    l.put("console.side.0", sidecar_text(0, &[0; 16]).as_bytes());
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    assert_eq!((cur.generation, l.get(LOG).unwrap()), (0, log.clone()));
    assert!(rotate(&d, &mut cur, 1, 0).unwrap().is_some());
    assert_eq!((cur.generation, l.get("console.log.0").unwrap()), (1, log));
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
// reports these as ignored.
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

resolve::seams_test! {
fn crash_after_the_counter_resumes_and_rewrites_the_same_count() {
    let (l, d) = crashed_after("row1", 1);
    assert_eq!(l.counter(), 2);
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 1);
    next_rotation_makes(&d, &l, &mut cur);
}
}

resolve::seams_test! {
fn crash_after_the_rename_creates_the_counted_generation() {
    let (l, d) = crashed_after("row2", 2);
    assert!(!l.has(LOG));
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 2);
    assert!(l.get(LOG).unwrap().starts_with(b"kozane-vm: generation gen=2 "));
    next_rotation_makes(&d, &l, &mut cur);
}
}

resolve::seams_test! {
fn crash_after_the_open_is_refused_as_a_generation_without_a_sidecar() {
    let (l, d) = crashed_after("row3", 3);
    assert_eq!(l.get(LOG).unwrap(), b"");
    assert!(refused(&d).contains("a generation without a sidecar"));
}
}

resolve::seams_test! {
fn crash_after_the_header_is_refused_as_a_generation_without_a_sidecar() {
    let (l, d) = crashed_after("row4", 4);
    assert!(l.get(LOG).unwrap().starts_with(b"kozane-vm: generation gen=2 "));
    assert!(refused(&d).contains("a generation without a sidecar"));
}
}

resolve::seams_test! {
fn crash_after_the_sidecar_resumes_the_new_generation() {
    let (l, d) = crashed_after("row5", 5);
    let mut cur = start(&d).unwrap();
    assert_eq!(cur.generation, 2);
    next_rotation_makes(&d, &l, &mut cur);
}
}

resolve::seams_test! {
fn data_in_a_generation_whose_sidecar_was_deleted_is_refused() {
    let (l, d) = crashed_after("row6", 5);
    let mut cur = start(&d).unwrap();
    append(&mut cur, b"data\n");
    drop(cur);
    l.rm("console.side.2");
    assert!(refused(&d).contains("a generation without a sidecar"));
}
}

resolve::seams_test! {
fn a_torn_sidecar_counts_as_none() {
    let (l, d) = crashed_after("row7", 5);
    l.put("console.side.2", b"gen=2\nnonce=12");
    assert!(refused(&d).contains("a generation without a sidecar"));
}
}

resolve::seams_test! {
fn an_absent_log_with_the_counter_at_the_highest_sidecar_is_refused() {
    let (l, d) = crashed_after("row8", 5);
    l.rm(LOG);
    assert!(refused(&d).contains("missing, and the counter names generation 2"));
    // reseed-gen's repair: the counter one ahead, and the start creates it.
    l.put(COUNTER, b"gen=3\n");
    assert_eq!(start(&d).unwrap().generation, 3);
}
}

resolve::seams_test! {
fn a_positive_counter_with_no_sidecar_at_all_is_refused() {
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

#[test]
fn one_byte_below_the_floor_is_refused_and_exactly_the_floor_rotates() {
    let (l, mut cur) = at_generation_1("flooreq", 64);
    let d = l.dir();
    d.free.set(Some(999));
    assert!(rotate(&d, &mut cur, 64, 1000).unwrap().is_none());
    assert_eq!(cur.generation, 1);
    d.free.set(Some(1000));
    assert!(rotate(&d, &mut cur, 64, 1000).unwrap().is_some());
    assert_eq!(cur.generation, 2);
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

#[test]
fn an_empty_datagram_from_a_live_reader_fails_the_reader() {
    let (l, cur) = at_generation_1("empty", 64);
    let (reader, h) = serving(&l, cur, 64);
    // SAFETY: send of no bytes.
    assert_eq!(unsafe { libc::send(reader.as_raw_fd(), b"".as_ptr().cast(), 0, 0) }, 0);
    // The reader's end stays open: nothing here is its exit.
    let (served, e, cur) = h.join().unwrap();
    assert_eq!(served, 0);
    assert!(e.contains("not the one request byte"), "{e}");
    assert_eq!(cur.generation, 1);
    drop(reader);
}

#[test]
fn a_reader_that_takes_no_answer_fails_instead_of_holding_the_launcher() {
    let (l, cur) = at_generation_1("noread", 4);
    let (launcher, reader) = channel().unwrap();
    let d = l.dir();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut cur = cur;
        let end = loop {
            match serve(&launcher, &d, &mut cur, 1 << 20, 0) {
                Ok(true) => {}
                Ok(false) => break "closed".to_string(),
                Err(e) => break e,
            }
        };
        let _ = tx.send(end);
    });
    // Requests and never a read, until the launcher's end closes.
    let asking = std::thread::spawn(move || {
        // SAFETY: send of one byte from a local.
        while unsafe { libc::send(reader.as_raw_fd(), [REQUEST].as_ptr().cast(), 1, libc::MSG_NOSIGNAL) } == 1 {}
    });
    // The wait is the failing side's alone: a launcher that blocks in its
    // answer never reports.
    let end = rx.recv_timeout(std::time::Duration::from_secs(60)).expect("the launcher waits on a reader that reads nothing");
    assert!(end.contains("not taking its answers"), "{end}");
    asking.join().unwrap();
}

// ---------------------------------------------------------------- the reader's answer check (T11-7)

/// request() over a real pair whose launcher end has already queued
/// `answer`: the reader's request then reads it.
fn answered(answer: impl FnOnce(&OwnedFd)) -> Result<Option<File>, String> {
    let (launcher, reader) = channel().unwrap();
    answer(&launcher);
    request(&reader)
}

fn ino(f: &File) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&f.metadata().unwrap())
}

#[test]
fn the_reader_takes_granted_with_its_fd() {
    let devnull = File::open("/dev/null").unwrap();
    let got = answered(|l| send(l, GRANTED, Some(devnull.as_raw_fd())).unwrap()).unwrap();
    assert_eq!(got.map(|f| ino(&f)), Some(ino(&devnull)));
}

#[test]
fn the_reader_takes_refused_without_an_fd() {
    assert!(answered(|l| send(l, REFUSED, None).unwrap()).unwrap().is_none());
}

#[test]
fn the_reader_refuses_refused_with_an_fd() {
    let devnull = File::open("/dev/null").unwrap();
    let e = answered(|l| send(l, REFUSED, Some(devnull.as_raw_fd())).unwrap()).unwrap_err();
    assert_eq!(e, "rotation answer 0x6e with an fd");
}

#[test]
fn the_reader_refuses_granted_without_an_fd() {
    let e = answered(|l| send(l, GRANTED, None).unwrap()).unwrap_err();
    assert_eq!(e, "rotation answer 0x79 without an fd");
}

#[test]
fn the_reader_refuses_an_unknown_answer_byte() {
    let devnull = File::open("/dev/null").unwrap();
    let e = answered(|l| send(l, REQUEST, Some(devnull.as_raw_fd())).unwrap()).unwrap_err();
    assert_eq!(e, "rotation answer 0x72 with an fd");
}

#[test]
fn the_reader_refuses_a_two_byte_answer() {
    let e = answered(|l| {
        // SAFETY: send of two bytes from a local.
        assert_eq!(unsafe { libc::send(l.as_raw_fd(), [GRANTED, GRANTED].as_ptr().cast(), 2, 0) }, 2);
    })
    .unwrap_err();
    assert!(e.starts_with("rotation answer: 2 bytes"), "{e}");
}

/// `byte` with every fd of `fds` in one SCM_RIGHTS message, as no
/// launcher sends it.
fn send_fds(sock: &OwnedFd, byte: u8, fds: &[RawFd]) {
    let mut b = [byte];
    let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: 1 };
    let size = std::mem::size_of_val(fds) as u32;
    // SAFETY: CMSG_SPACE of a small size.
    let space = unsafe { libc::CMSG_SPACE(size) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: msghdr is plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space;
    // SAFETY: `control` holds one cmsghdr with room for `fds`; sendmsg with
    // `msg`, whose buffers outlive the call.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size) as usize;
        for (i, fd) in fds.iter().enumerate() {
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>().add(i), *fd);
        }
        assert_eq!(libc::sendmsg(sock.as_raw_fd(), &msg, 0), 1);
    }
}

/// Granted with the write ends of `count` pipes in one message:
/// request()'s refusal, and for each pipe whether every write end is
/// closed once request() has returned (the test's own closed before it).
fn granted_with(count: usize) -> (String, Vec<bool>) {
    let pipes: Vec<[RawFd; 2]> = (0..count)
        .map(|_| {
            let mut p = [0 as RawFd; 2];
            // SAFETY: pipe2 into a local pair.
            assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) }, 0);
            p
        })
        .collect();
    let (launcher, reader) = channel().unwrap();
    send_fds(&launcher, GRANTED, &pipes.iter().map(|p| p[1]).collect::<Vec<_>>());
    // SAFETY: each write end was made above and is closed once, here.
    pipes.iter().for_each(|p| drop(unsafe { OwnedFd::from_raw_fd(p[1]) }));
    let e = request(&reader).unwrap_err();
    let shut = pipes
        .iter()
        .map(|p| {
            // SAFETY: each read end was made above and is owned once, here.
            let r = unsafe { OwnedFd::from_raw_fd(p[0]) };
            let mut b = [0u8; 1];
            // SAFETY: read into a local; EOF, not EAGAIN, when no write end
            // is left open.
            unsafe { libc::read(r.as_raw_fd(), b.as_mut_ptr().cast(), 1) == 0 }
        })
        .collect();
    (e, shut)
}

#[test]
fn the_reader_refuses_granted_with_two_fds_and_closes_both() {
    // Two fit in the space for one: no truncation, a message of another shape.
    assert_eq!(granted_with(2), ("rotation answer: not one fd".to_string(), vec![true, true]));
}

#[test]
fn the_reader_refuses_a_truncated_answer_and_closes_the_fds_it_was_given() {
    let (e, shut) = granted_with(3);
    assert_eq!(e, format!("rotation answer: 1 bytes, flags {:#x}", libc::MSG_CMSG_CLOEXEC | libc::MSG_CTRUNC));
    assert_eq!(shut, [true, true, true]);
}

#[test]
fn the_reader_refuses_an_answer_with_credentials_it_has_no_room_for() {
    // The one other control message a reader's end can be handed:
    // SO_PASSCRED's, larger than the space for one fd.
    let (launcher, reader) = channel().unwrap();
    let on: libc::c_int = 1;
    // SAFETY: setsockopt with a local int.
    let set = unsafe {
        libc::setsockopt(
            reader.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
    assert_eq!(set, 0);
    send(&launcher, REFUSED, None).unwrap();
    let e = request(&reader).unwrap_err();
    assert_eq!(e, format!("rotation answer: 1 bytes, flags {:#x}", libc::MSG_CMSG_CLOEXEC | libc::MSG_CTRUNC));
}

/// Serializes the tests that make this process's own pidfds, so that one
/// counts only those another left open.
static OWN_PIDFDS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A refusal sent to a reader that set SO_PASSPIDFD (Linux 6.5), an opt-in
/// request() never makes: its SCM_PIDFD fits in the space for one fd
/// beside no fd. request()'s answer, and how many pidfds of this process
/// are open once it has returned; None where the kernel lacks the option.
fn refused_with_a_pidfd() -> Option<(Result<Option<File>, String>, usize)> {
    const SO_PASSPIDFD: libc::c_int = 76;
    let _one = OWN_PIDFDS.lock().unwrap_or_else(|e| e.into_inner());
    let (launcher, reader) = channel().unwrap();
    let on: libc::c_int = 1;
    // SAFETY: setsockopt with a local int.
    let set = unsafe {
        libc::setsockopt(
            reader.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PASSPIDFD,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as u32,
        )
    };
    if set != 0 {
        assert_eq!(errno().raw_os_error(), Some(libc::ENOPROTOOPT));
        return None;
    }
    send(&launcher, REFUSED, None).unwrap();
    let answer = request(&reader);
    // A pidfd's fdinfo names its process; the sender is this one.
    let own = format!("Pid:\t{}\n", std::process::id());
    let open = std::fs::read_dir("/proc/self/fdinfo")
        .unwrap()
        .filter_map(|e| std::fs::read_to_string(e.unwrap().path()).ok())
        .filter(|info| info.contains(&own))
        .count();
    Some((answer, open))
}

#[test]
fn the_reader_refuses_a_refusal_that_carries_a_control_message_of_another_kind() {
    // Only SCM_PIDFD reaches the `other` clause (T13-5). Where the kernel
    // lacks it the test says so by name and judges nothing.
    let Some((answer, _)) = refused_with_a_pidfd() else {
        eprintln!("skipped the_reader_refuses_a_refusal_that_carries_a_control_message_of_another_kind: no SO_PASSPIDFD");
        return;
    };
    assert_eq!(answer.unwrap_err(), "rotation answer: not one fd");
}

#[test]
fn the_reader_closes_the_pidfd_of_an_answer_it_refuses() {
    // F14-4: the pidfd the kernel installed is the reader's to close. The
    // answer is refused for it (T15-5): none arrived would pass vacuously.
    let Some((answer, open)) = refused_with_a_pidfd() else {
        eprintln!("skipped the_reader_closes_the_pidfd_of_an_answer_it_refuses: no SO_PASSPIDFD");
        return;
    };
    assert_eq!((answer.unwrap_err(), open), ("rotation answer: not one fd".to_string(), 0));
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

// ---------------------------------------------------------------- below the floor (F22, review 1 F2)

/// A filesystem of `capacity` bytes that holds the current generation and
/// nothing else. The cases of a refusal give the reader a floor of 0, so
/// only the refusal caps.
fn free_in(capacity: u64) -> Free {
    Box::new(move |f| Ok(capacity.saturating_sub(f.metadata().map_err(|e| e.to_string())?.len())))
}

/// Console lines, every tenth a heartbeat: the bytes and the heartbeats.
fn console(lines: usize) -> (Vec<u8>, usize) {
    let line = |i: usize| if i.is_multiple_of(10) { format!("audit: Heartbeat ticks={i}\r\n") } else { format!("audit: line {i:04} seq={i}\n") };
    ((0..lines).flat_map(|i| line(i).into_bytes()).collect(), lines.div_ceil(10))
}

#[test]
fn a_refused_rotation_caps_the_generation_short_of_the_free_space_and_marks_the_drop() {
    const CAPACITY: u64 = 20_000;
    let l = Logs::seeded("capped", Some(b""));
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    d.free.set(Some(0));
    let (input, heartbeats) = console(2000);
    assert!(input.len() as u64 > 2 * CAPACITY);
    let mut beats = Vec::new();
    let mut w = Writer::with_free(cur.file.try_clone().unwrap(), 300, 0, free_in(CAPACITY));
    pump(&mut &input[..], &mut w, &mut beats, &mut || rotate(&d, &mut cur, 300, 1)).unwrap();
    let log = l.get(LOG).unwrap();
    // Half of what was free at the refusal stays free.
    assert!(log.len() as u64 <= CAPACITY * 3 / 4, "the generation took {} of {CAPACITY} bytes", log.len());
    assert!(log.ends_with(FULL_MARK), "no marker where the drop began");
    assert!(input.starts_with(&log[..log.len() - FULL_MARK.len()]));
    // Dropped lines still count: the VM is alive.
    assert_eq!(beats.len(), heartbeats);
    assert_eq!((cur.generation, l.has("console.log.0")), (0, false));

    // A restarted reader knows nothing of the cap: it takes half of what
    // is left, never the rest.
    let mut w = Writer::with_free(cur.file.try_clone().unwrap(), 300, 0, free_in(CAPACITY));
    pump(&mut &input[..], &mut w, &mut beats, &mut || rotate(&d, &mut cur, 300, 1)).unwrap();
    let again = l.get(LOG).unwrap();
    assert!(again.len() > log.len() && (again.len() as u64) < CAPACITY, "{} then {}", log.len(), again.len());
    assert!(again.ends_with(FULL_MARK));
    assert_eq!(beats.len(), 2 * heartbeats);
}

#[test]
fn a_granted_rotation_lifts_the_cap_and_the_next_generation_counts_the_dropped_bytes() {
    let l = Logs::seeded("lifted", Some(b""));
    let d = l.dir();
    let mut cur = start(&d).unwrap();
    d.free.set(Some(99));
    let (all, _) = console(900);
    let (input, again) = all.split_at(all.len() * 2 / 3);
    let (low, back) = input.split_at(input.len() / 2);
    let free = std::rc::Rc::new(std::cell::Cell::new(4000));
    let reader_free = free.clone();
    let mut w = Writer::with_free(cur.file.try_clone().unwrap(), 300, 0, Box::new(move |_| Ok(reader_free.get())));
    for chunk in low.chunks(37) {
        w.feed(chunk, &mut || rotate(&d, &mut cur, 300, 100)).unwrap();
    }
    assert!(l.get(LOG).unwrap().ends_with(FULL_MARK) && cur.generation == 0);
    // Exactly the floor is room enough.
    d.free.set(Some(100));
    for chunk in back.chunks(37) {
        w.feed(chunk, &mut || rotate(&d, &mut cur, 300, 100)).unwrap();
    }
    assert!(cur.generation >= 3, "generation {}", cur.generation);
    assert!(l.get("console.log.1").unwrap()[header_line(1, &[0; 16]).len()..].starts_with(b"\nkozane-vm: "));

    // The stream is the console with one gap, marked where it begins and
    // counted where it ends; after it no byte is missing.
    let got = stream(&l);
    let at = got.windows(FULL_MARK.len()).position(|x| x == FULL_MARK).unwrap();
    let (kept, rest) = (&got[..at], &got[at + FULL_MARK.len()..]);
    let rest = rest.strip_prefix(b"\nkozane-vm: ").unwrap();
    let digits = rest.iter().position(|b| !b.is_ascii_digit()).unwrap();
    let dropped: usize = std::str::from_utf8(&rest[..digits]).unwrap().parse().unwrap();
    let rest = rest[digits..].strip_prefix(b" console bytes dropped while the log was full\n").unwrap();
    assert!(dropped > 0);
    assert_eq!((kept, rest), (&input[..at], &input[at + dropped..]));

    // The next refusal caps anew, from what is free then.
    d.free.set(Some(99));
    free.set(1000);
    let g = cur.generation;
    for chunk in again.chunks(37) {
        w.feed(chunk, &mut || rotate(&d, &mut cur, 300, 100)).unwrap();
    }
    let last = l.get(LOG).unwrap();
    assert!(cur.generation == g && last.ends_with(FULL_MARK) && last.len() < 1000, "{} bytes", last.len());
}

#[test]
fn below_the_floor_the_cap_holds_from_the_first_byte_without_a_refusal() {
    // Review 2: a filesystem smaller than the threshold, which no request
    // ever reaches.
    const CAPACITY: u64 = 20_000;
    let l = Logs::seeded("early", Some(b""));
    let cur = start(&l.dir()).unwrap();
    let (input, heartbeats) = console(2000);
    assert!(input.len() as u64 > 2 * CAPACITY);
    let mut beats = Vec::new();
    let mut w = Writer::with_free(cur.file.try_clone().unwrap(), u64::MAX, CAPACITY + 1, free_in(CAPACITY));
    pump(&mut &input[..], &mut w, &mut beats, &mut || Ok(None)).unwrap();
    let log = l.get(LOG).unwrap();
    assert!(log.len() as u64 <= CAPACITY / 2, "the generation took {} of {CAPACITY} bytes", log.len());
    assert!(log.ends_with(FULL_MARK), "no marker where the drop began");
    assert!(input.starts_with(&log[..log.len() - FULL_MARK.len()]));
    assert_eq!(beats.len(), heartbeats);
}

#[test]
fn exactly_the_floor_free_caps_nothing_and_one_byte_less_caps() {
    let (input, _) = console(200);
    for (name, free, whole) in [("flooreq-w", 1000, true), ("floorlt-w", 999, false)] {
        let l = Logs::seeded(name, Some(b""));
        let cur = start(&l.dir()).unwrap();
        let mut w = Writer::with_free(cur.file.try_clone().unwrap(), u64::MAX, 1000, Box::new(move |_| Ok(free)));
        pump(&mut &input[..], &mut w, &mut Vec::new(), &mut || Ok(None)).unwrap();
        let log = l.get(LOG).unwrap();
        assert_eq!(log == input, whole, "{free} free: {} of {} bytes", log.len(), input.len());
        assert!(whole || log.ends_with(FULL_MARK));
    }
}

#[test]
fn below_the_threshold_the_cap_lifts_in_place_once_the_floor_is_free() {
    let l = Logs::seeded("early-lift", Some(b""));
    let cur = start(&l.dir()).unwrap();
    let (input, _) = console(600);
    let (low, back) = input.split_at(input.len() / 2);
    let free = std::rc::Rc::new(std::cell::Cell::new(999));
    let reader_free = free.clone();
    let mut w = Writer::with_free(cur.file.try_clone().unwrap(), u64::MAX, 1000, Box::new(move |_| Ok(reader_free.get())));
    for chunk in low.chunks(37) {
        w.feed(chunk, &mut || Ok(None)).unwrap();
    }
    assert!(l.get(LOG).unwrap().ends_with(FULL_MARK));
    free.set(1000);
    for chunk in back.chunks(37) {
        w.feed(chunk, &mut || Ok(None)).unwrap();
    }
    // The gap is counted in the same generation, and then nothing is lost.
    let got = l.get(LOG).unwrap();
    let at = got.windows(FULL_MARK.len()).position(|x| x == FULL_MARK).unwrap();
    let rest = got[at + FULL_MARK.len()..].strip_prefix(b"\nkozane-vm: ").unwrap();
    let digits = rest.iter().position(|b| !b.is_ascii_digit()).unwrap();
    let dropped: usize = std::str::from_utf8(&rest[..digits]).unwrap().parse().unwrap();
    let rest = rest[digits..].strip_prefix(b" console bytes dropped while the log was full\n").unwrap();
    assert_eq!((&got[..at], rest), (&input[..at], &input[at + dropped..]));
}

#[test]
fn the_readers_own_cap_lifts_before_a_chunk_past_it_once_the_floor_is_free() {
    // Review 3 F304: space back before the stale cap is reached, then a
    // chunk that crosses it. With one byte under the floor it is dropped.
    let (input, _) = console(200);
    let (first, past) = input.split_at(40);
    assert!(past.len() > 4096);
    for (name, back, whole) in [("ownlift-eq", 10_000, true), ("ownlift-lt", 9_999, false)] {
        let l = Logs::seeded(name, Some(b""));
        let cur = start(&l.dir()).unwrap();
        let free = std::rc::Rc::new(std::cell::Cell::new(8192));
        let reader_free = free.clone();
        let mut w = Writer::with_free(cur.file.try_clone().unwrap(), u64::MAX, 10_000, Box::new(move |_| Ok(reader_free.get())));
        // The cap: the generation's size then, plus 4 KiB.
        w.feed(first, &mut || Ok(None)).unwrap();
        free.set(back);
        w.feed(past, &mut || Ok(None)).unwrap();
        let log = l.get(LOG).unwrap();
        assert_eq!(log == input, whole, "{back} free: {} of {} bytes", log.len(), input.len());
        assert_eq!(log.ends_with(FULL_MARK), !whole);
    }
}

// ---------------------------------------------------------------- the threshold (T117)

#[test]
fn the_threshold_variable_is_read_by_the_seams_build_alone() {
    let got = rotate_at_from(|k| (k == "KOZANE_TEST_ROTATE_AT").then(|| "4096".into()));
    assert_eq!(got, if resolve::SEAMS { 4096 } else { ROTATE_AT });
}
