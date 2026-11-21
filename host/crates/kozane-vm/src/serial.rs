//! The serial reader (M9 plan C4, C3): an unprivileged child, as
//! `kozane-qemu`, on QEMU's console pipe. It copies every byte to the
//! console log (fd 3, root's, mode 0600: console access is root-only, so
//! nothing goes to the journal), and writes one byte to the launcher (fd 4)
//! per `audit` heartbeat line. Root never parses guest output.
//!
//! Once the current generation reaches the rotation threshold, the reader
//! asks the launcher for the next one over fd 5 (M11 plan D3, rotate.rs),
//! at a line boundary: it writes up to its last newline, asks, and writes
//! the rest into the new generation. With no newline it waits up to
//! `capture::MAX_LINE` past the threshold, then cuts the line with `CUT_MARKER`.
//!
//! The guest chooses how much it prints, so a generation is capped. Free
//! space below the launcher's floor (`rotate::FREE_FLOOR`), whether the
//! reader's own `fstatvfs` sees it before a write or the launcher refuses a
//! rotation for it, sets the cap: the generation's size then, plus half of
//! what is free, so the cap is reached before the filesystem is full
//! (`LOG_MAX` bounds it in any case). The reader asks again at every line
//! after a refusal, and a granted rotation lifts the cap; below the
//! threshold, where the launcher never rotates, the cap lifts in place once
//! the floor is free again. Past the cap the
//! reader drops console bytes, never heartbeats, and says so in the log:
//! one line when it starts dropping, and one with the count at the head of
//! the next generation. `audit`'s own seq and chain numbers show which
//! records the gap took.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use layout::capture::{self, CUT_MARKER, READ_BUF};

use crate::rotate;

pub const LOG_FD: i32 = 3;
pub const HEARTBEAT_FD: i32 = 4;
pub const ROTATE_FD: i32 = 5;

/// A console line longer than this is passed through but never counted.
const MAX_LINE: usize = 4096;

/// The most a generation holds whatever the filesystem has free, markers
/// included.
pub const LOG_MAX: u64 = 1 << 30;
/// Room kept below the cap for the two marker lines.
const MARK_ROOM: u64 = 256;
pub(crate) const FULL_MARK: &[u8] = b"\nkozane-vm: console log full; dropping console output until it is rotated\n";

/// `audit`'s heartbeat line (C3), as `audit` prints it:
/// `audit: Heartbeat ticks=<n>`, then the console's line ending.
pub fn is_heartbeat(line: &[u8]) -> bool {
    line.starts_with(b"audit: Heartbeat ticks=")
}

/// Splits the console stream into lines and counts the heartbeats.
#[derive(Default)]
pub struct Lines {
    buf: Vec<u8>,
    overflow: bool,
}

impl Lines {
    /// The heartbeat lines `chunk` completes.
    pub fn feed(&mut self, chunk: &[u8]) -> usize {
        let mut beats = 0;
        for &b in chunk {
            if b == b'\n' {
                if !self.overflow && is_heartbeat(&self.buf) {
                    beats += 1;
                }
                self.buf.clear();
                self.overflow = false;
            } else if self.buf.len() < MAX_LINE {
                self.buf.push(b);
            } else {
                self.overflow = true;
            }
        }
        beats
    }
}

/// Caps the log: what to append for each chunk, given the log's length.
#[derive(Default)]
pub struct Cap {
    dropped: u64,
    /// The generation is full: it takes nothing more, however small, so it
    /// ends at the one marker.
    full: bool,
}

impl Cap {
    /// Whether the generation takes no more.
    pub fn dropping(&self) -> bool {
        self.full
    }

    /// The next chunk goes to a new generation.
    pub fn rotated(&mut self) {
        self.full = false;
    }

    /// The bytes to append for `chunk` to a log `len` bytes long that may
    /// hold `max`: the chunk (after the count of what was dropped before
    /// it, if anything was), the marker that dropping started, or nothing.
    pub fn admit(&mut self, len: u64, max: u64, chunk: &[u8]) -> Vec<u8> {
        if self.full {
            self.dropped = self.dropped.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.dropped != 0 {
            out.extend_from_slice(format!("\nkozane-vm: {} console bytes dropped while the log was full\n", self.dropped).as_bytes());
        }
        out.extend_from_slice(chunk);
        let size = u64::try_from(out.len()).unwrap_or(u64::MAX);
        if len.saturating_add(size) <= max.saturating_sub(MARK_ROOM) {
            self.dropped = 0;
            return out;
        }
        let first = self.dropped == 0;
        self.full = true;
        self.dropped = self.dropped.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        let mark = u64::try_from(FULL_MARK.len()).unwrap_or(u64::MAX);
        if first && len.saturating_add(mark) <= max { FULL_MARK.to_vec() } else { Vec::new() }
    }
}

/// Where the reader splits one chunk for a generation `len` bytes long
/// that rotates at `at` (D3, F54, F64): the first `now` bytes go to the
/// current generation, then (if `rotate`) the cut marker when `cut`, the
/// request, and the rest into the next generation.
#[derive(Debug, PartialEq, Eq)]
pub struct Split {
    pub now: usize,
    pub rotate: bool,
    pub cut: bool,
}

pub fn split(len: u64, chunk: &[u8], at: u64) -> Split {
    let size = |n: usize| len.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    if let Some(i) = chunk.iter().rposition(|&b| b == b'\n')
        && size(i + 1) >= at
    {
        return Split { now: i + 1, rotate: true, cut: false };
    }
    let rotate = size(chunk.len()) >= at.saturating_add(capture::MAX_LINE);
    Split { now: chunk.len(), rotate, cut: rotate }
}

/// The current generation and what the reader knows about rotating it.
pub struct Writer {
    log: File,
    /// The threshold the launcher rotates at.
    base: u64,
    /// The size at which the next request is made: `base` in a fresh
    /// generation, the size it has after a refusal (every later line asks
    /// again).
    at: u64,
    /// The size this generation stops at, from the first write that finds
    /// less than `floor` free or its first refused rotation, until a granted
    /// one.
    limit: Option<u64>,
    /// The limit is the reader's own, from a write: below the threshold no
    /// rotation lifts it, so free space back at the floor does, measured at
    /// the next write.
    own: bool,
    /// The bytes free where the log is.
    free: Free,
    floor: u64,
    cap: Cap,
}

pub(crate) type Free = Box<dyn Fn(&File) -> Result<u64, String>>;

impl Writer {
    pub fn new(log: File, base: u64) -> Self {
        Self::with_free(log, base, rotate::FREE_FLOOR, Box::new(|f| rotate::free_space(f.as_raw_fd(), "console log")))
    }

    pub(crate) fn with_free(log: File, base: u64, floor: u64, free: Free) -> Self {
        Self { log, base, at: base, limit: None, own: false, free, floor, cap: Cap::default() }
    }

    fn len(&self) -> Result<u64, String> {
        // The length from fstat, not a count: the generation is the
        // launcher's file, and the reader's writes are only part of it.
        Ok(self.log.metadata().map_err(|e| format!("console log: {e}"))?.len())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        let len = self.len()?;
        // A filesystem smaller than the threshold is full before any
        // refusal: the floor holds from the generation's first byte. A cap
        // of the reader's own is measured again at every write, so it lifts
        // before a chunk that the space back would hold is dropped: one
        // fstatvfs a write, as uncapped, and none under a refusal's cap.
        if self.limit.is_none() || self.own {
            let free = (self.free)(&self.log)?;
            if free < self.floor {
                if self.limit.is_none() {
                    self.limit = Some(len.saturating_add(free / 2));
                    self.own = true;
                }
            } else if self.own {
                self.own = false;
                self.limit = None;
                self.cap.rotated();
            }
        }
        let max = self.limit.map_or(LOG_MAX, |l| l.min(LOG_MAX));
        self.log.write_all(&self.cap.admit(len, max, bytes)).map_err(|e| format!("console log: {e}"))
    }

    fn granted(&mut self, next: File) {
        self.log = next;
        self.at = self.base;
        self.own = false;
        self.limit = None;
        self.cap.rotated();
    }

    /// The cap follows the first refusal: half of what is free now stays
    /// free, whatever a restarted reader finds, so the launcher can still
    /// close the generation and the next start is not refused for space.
    fn refused(&mut self) -> Result<(), String> {
        let len = self.len()?;
        self.at = len;
        if self.limit.is_none() {
            self.limit = Some(len.saturating_add((self.free)(&self.log)? / 2));
        }
        Ok(())
    }

    /// One chunk, with `ask` the launcher's answer to a request: the next
    /// generation, or None when it refused.
    pub fn feed(&mut self, chunk: &[u8], ask: &mut dyn FnMut() -> Result<Option<File>, String>) -> Result<(), String> {
        if self.cap.dropping() {
            // The generation ends at the full marker, a line boundary, and
            // grows no more: each chunk asks, and nothing is split or cut.
            // A cap of the reader's own lifts in `append`.
            if let Some(next) = ask()? {
                self.granted(next);
            }
            return self.append(chunk);
        }
        let s = split(self.len()?, chunk, self.at);
        let (now, rest) = chunk.split_at(s.now);
        self.append(now)?;
        if s.rotate {
            if s.cut && !self.cap.dropping() {
                self.log.write_all(CUT_MARKER).map_err(|e| format!("console log: {e}"))?;
            }
            match ask()? {
                Some(next) => self.granted(next),
                None => self.refused()?,
            }
        }
        self.append(rest)
    }

    #[cfg(test)]
    pub fn log(&self) -> &File {
        &self.log
    }
}

fn inherited(fd: i32) -> Result<File, String> {
    // SAFETY: F_GETFD only asks whether `fd` is open.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return Err(format!("fd {fd} is not open (serial-reader runs only under the launcher)"));
    }
    // SAFETY: `fd` is open, and this process takes it over once.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// `rotate_at` is the launcher's threshold: `layout`'s `ROTATE_AT`, or in
/// the test-seams build the one it was started with.
pub fn reader_main(rotate_at: u64) -> Result<(), String> {
    let mut writer = Writer::new(inherited(LOG_FD)?, rotate_at);
    let mut heartbeat = inherited(HEARTBEAT_FD)?;
    let sock = OwnedFd::from(inherited(ROTATE_FD)?);
    pump(&mut std::io::stdin().lock(), &mut writer, &mut heartbeat, &mut || rotate::request(&sock))
}

/// The console to its end: every chunk to the log, as far as the cap lets
/// it, and one byte to the launcher per heartbeat line, dropped or not.
pub fn pump(
    console: &mut dyn Read,
    writer: &mut Writer,
    heartbeat: &mut dyn Write,
    ask: &mut dyn FnMut() -> Result<Option<File>, String>,
) -> Result<(), String> {
    let mut lines = Lines::default();
    let mut buf = [0u8; READ_BUF];
    loop {
        let n = match console.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("console: {e}")),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        writer.feed(chunk, ask)?;
        for _ in 0..lines.feed(chunk) {
            heartbeat.write_all(b"h").map_err(|e| format!("heartbeat pipe: {e}"))?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chunk_below_the_cap_is_appended_as_it_is() {
        assert_eq!(Cap::default().admit(0, LOG_MAX, b"pq: ready\n"), b"pq: ready\n");
    }

    #[test]
    fn at_the_cap_the_first_chunk_becomes_the_full_marker_and_later_ones_nothing() {
        let mut c = Cap::default();
        let near = LOG_MAX - MARK_ROOM - 2;
        assert_eq!(c.admit(near, LOG_MAX, b"abc"), FULL_MARK);
        assert_eq!(c.admit(near + FULL_MARK.len() as u64, LOG_MAX, b"defg"), b"");
    }

    #[test]
    fn after_a_rotation_the_dropped_count_comes_before_the_next_chunk() {
        let mut c = Cap::default();
        let _ = c.admit(LOG_MAX, LOG_MAX, b"abc");
        let _ = c.admit(LOG_MAX, LOG_MAX, b"defg");
        c.rotated();
        assert_eq!(c.admit(0, LOG_MAX, b"x\n"), b"\nkozane-vm: 7 console bytes dropped while the log was full\nx\n");
        assert_eq!(c.admit(100, LOG_MAX, b"y\n"), b"y\n");
    }

    #[test]
    fn a_full_generation_takes_nothing_more_however_small() {
        let mut c = Cap::default();
        // A chunk too large for what is left, then one that would fit.
        assert_eq!(c.admit(0, 1000, &[b'x'; 2000]), FULL_MARK);
        assert_eq!(c.admit(FULL_MARK.len() as u64, 1000, b"d"), b"");
        c.rotated();
        assert_eq!(c.admit(0, LOG_MAX, b"e\n"), b"\nkozane-vm: 2001 console bytes dropped while the log was full\ne\n");
    }

    #[test]
    fn a_log_already_past_the_cap_gets_no_marker_beyond_it() {
        assert_eq!(Cap::default().admit(LOG_MAX, LOG_MAX, b"abc"), b"");
    }

    #[test]
    fn an_audit_heartbeat_line_counts_once() {
        let mut l = Lines::default();
        // The bytes `audit` writes, console line ending included.
        assert_eq!(l.feed(b"audit: Heartbeat ticks=60\r\r\n"), 1);
    }

    #[test]
    fn a_heartbeat_split_across_chunks_counts_when_its_line_ends() {
        let mut l = Lines::default();
        assert_eq!(l.feed(b"audit: Heart"), 0);
        assert_eq!(l.feed(b"beat ticks=60\r\n"), 1);
    }

    #[test]
    fn other_lines_do_not_count() {
        let mut l = Lines::default();
        let text = b"pq: ready\nHeartbeat\nnot audit: Heartbeat ticks=1\naudit: src=hs HandshakeOk total=1\naudit: src=x Heartbeat ticks=1\naudit: Heartbeats ticks=1\n";
        assert_eq!(l.feed(text), 0);
    }

    #[test]
    fn an_overlong_line_is_never_counted_and_the_next_one_is() {
        let mut l = Lines::default();
        let mut long = b"audit: Heartbeat ticks=".to_vec();
        long.resize(MAX_LINE + 10, b'x');
        long.push(b'\n');
        assert_eq!(l.feed(&long), 0);
        assert_eq!(l.feed(b"audit: Heartbeat ticks=120\r\n"), 1);
    }
}
