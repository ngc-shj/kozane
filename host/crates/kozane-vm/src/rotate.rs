//! Generations of the console log (M11 plan D3): the launcher, as root,
//! rotates the log the unprivileged serial reader writes, so no byte lands
//! in a renamed file and the shipper (tools/capture-ship) can delete a
//! generation once the monitor has it.
//!
//! In the log directory:
//!   console.log        the current generation, which the reader appends to
//!   console.log.<g>    generation g, renamed; its end is its size then
//!   console.side.<g>   g's sidecar, `gen=<g>\nnonce=<32 hex>\n`, which the
//!                      shipper reads (never the header)
//!   console.gen        the counter, `gen=<n>\n`; seeded by host-setup as
//!                      `gen=0\nconsole_log=present|absent\n` (S81)
//!
//! A generation from 1 on starts with its header line,
//! `kozane-vm: generation gen=<g> nonce=<32 hex>`. Generation 0 is the
//! headerless log of a release-2 launcher, with nonce 0.
//!
//! The reader asks with one byte over a SOCK_SEQPACKET pair and blocks; the
//! launcher answers `y` with the new generation's fd (SCM_RIGHTS) or `n`
//! with none. Everything else the reader sends fails the boot, and so does
//! a reader that does not take its answers.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use layout::capture::{CAPTURE_MAX, CUT_MARKER, ROTATE_AT};

use crate::files::{self, Mode};
use crate::resolve;

pub const LOG: &str = "console.log";
const COUNTER: &str = "console.gen";
const SIDE: &str = "console.side.";
/// The reader's one request, and the launcher's two answers.
pub const REQUEST: u8 = b'r';
pub const GRANTED: u8 = b'y';
pub const REFUSED: u8 = b'n';
/// The control message of a reader's SO_PASSPIDFD (Linux 6.5): one pidfd,
/// installed as SCM_RIGHTS' are; not in the libc crate.
const SCM_PIDFD: libc::c_int = 0x04;
/// Below this much free space in the log directory the launcher stops
/// rotating, and the reader caps the generation where it finds it or is
/// refused (serial.rs): a gap the monitor sees, never a full disk.
pub const FREE_FLOOR: u64 = 2 * CAPTURE_MAX;
const SMALL_MAX: u64 = 256;
const HEADER: &str = "kozane-vm: generation ";

/// The rotation threshold: `ROTATE_AT`, or in the test-seams build alone
/// KOZANE_TEST_ROTATE_AT (C1, C8 leg 4, T117; resolve.rs).
pub fn rotate_at() -> u64 {
    rotate_at_from(|k| std::env::var(k).ok())
}

fn rotate_at_from(var: impl Fn(&str) -> Option<String>) -> u64 {
    resolve::rotate_at_override(var, decimal).unwrap_or(ROTATE_AT)
}

/// C1 T65: in the test-seams build the rotation can stop after step `k`,
/// as a crash there would leave it (resolve.rs).
fn step_done(k: u32) -> Result<(), String> {
    if resolve::crash_after(k) {
        return Err(format!("test seam: stopped after step {k}"));
    }
    Ok(())
}

fn errno() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn cstr(name: &str) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(name).map_err(|_| format!("{name}: not a file name"))
}

/// The log directory, opened once and checked; every later open, rename
/// and fsync goes through its fd.
pub struct Dir {
    fd: OwnedFd,
    owner: u32,
    shown: PathBuf,
    /// The free space a test gives the directory.
    #[cfg(test)]
    free: std::cell::Cell<Option<u64>>,
}

/// The bytes an unprivileged writer may still use on `fd`'s filesystem.
pub fn free_space(fd: RawFd, shown: &str) -> Result<u64, String> {
    // SAFETY: statvfs is plain data that fstatvfs fills in.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a valid fd and a pointer to `s`.
    if unsafe { libc::fstatvfs(fd, &mut s) } == -1 {
        return Err(format!("statvfs {shown}: {}", errno()));
    }
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

impl Dir {
    pub fn open(path: &Path, owner: u32) -> Result<Self, String> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
        files::check_meta(path, &meta, owner, Mode::NotShared, true)?;
        Ok(Self {
            fd: f.into(),
            owner,
            shown: path.to_path_buf(),
            #[cfg(test)]
            free: std::cell::Cell::new(None),
        })
    }

    fn shown(&self, name: &str) -> String {
        self.shown.join(name).display().to_string()
    }

    fn openat(&self, name: &str, flags: libc::c_int) -> Result<Option<File>, String> {
        let c = cstr(name)?;
        // SAFETY: a valid C string relative to our directory fd.
        let fd = unsafe { libc::openat(self.fd.as_raw_fd(), c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
        if fd == -1 {
            let e = errno();
            return if e.kind() == std::io::ErrorKind::NotFound { Ok(None) } else { Err(format!("{}: {e}", self.shown(name))) };
        }
        // SAFETY: a new fd nothing else owns.
        Ok(Some(unsafe { File::from_raw_fd(fd) }))
    }

    /// `name` read whole, when it is a root-owned 0600 regular file of at
    /// most SMALL_MAX bytes; None when it is absent.
    fn read_small(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(mut f) = self.openat(name, libc::O_RDONLY | libc::O_NONBLOCK)? else { return Ok(None) };
        let meta = f.metadata().map_err(|e| format!("{}: {e}", self.shown(name)))?;
        files::check_meta(Path::new(&self.shown(name)), &meta, self.owner, Mode::Exact(0o600), false)?;
        Ok(Some(files::read_bounded(&mut f, SMALL_MAX, Path::new(&self.shown(name)))?))
    }

    /// `name` replaced whole: a temp file, fsync, rename, fsync of the
    /// directory. A torn write never shows under `name`.
    fn write_atomic(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let tmp = format!("{name}.tmp");
        let mut f = self
            .openat(&tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)?
            .ok_or_else(|| format!("{}: vanished", self.shown(&tmp)))?;
        let meta = f.metadata().map_err(|e| format!("{}: {e}", self.shown(&tmp)))?;
        files::check_meta(Path::new(&self.shown(&tmp)), &meta, self.owner, Mode::Exact(0o600), false)?;
        f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", self.shown(&tmp)))?;
        self.rename(&tmp, name, false)?;
        self.sync()
    }

    fn rename(&self, from: &str, to: &str, noreplace: bool) -> Result<(), String> {
        let (cf, ct) = (cstr(from)?, cstr(to)?);
        let flags = if noreplace { libc::RENAME_NOREPLACE } else { 0 };
        let d = self.fd.as_raw_fd();
        // SAFETY: two valid C strings relative to our directory fd.
        if unsafe { libc::renameat2(d, cf.as_ptr(), d, ct.as_ptr(), flags) } == -1 {
            return Err(format!("rename {} to {}: {}", self.shown(from), self.shown(to), errno()));
        }
        Ok(())
    }

    fn sync(&self) -> Result<(), String> {
        // SAFETY: fsync on our directory fd.
        if unsafe { libc::fsync(self.fd.as_raw_fd()) } == -1 {
            return Err(format!("fsync {}: {}", self.shown.display(), errno()));
        }
        Ok(())
    }

    fn free(&self) -> Result<u64, String> {
        #[cfg(test)]
        if let Some(free) = self.free.get() {
            return Ok(free);
        }
        free_space(self.fd.as_raw_fd(), &self.shown.display().to_string())
    }

    fn names(&self) -> Result<Vec<String>, String> {
        let shown = format!("/proc/self/fd/{}", self.fd.as_raw_fd());
        let mut out = Vec::new();
        for e in std::fs::read_dir(&shown).map_err(|e| format!("{}: {e}", self.shown.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", self.shown.display()))?;
            out.push(String::from_utf8_lossy(e.file_name().as_bytes()).into_owned());
        }
        Ok(out)
    }
}

/// A canonical decimal u64.
fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Counter {
    pub generation: u64,
    /// The seed's witness (S81): whether console.log existed when the
    /// counter was seeded. Only a seeded counter (generation 0) carries it.
    pub seeded_with_log: Option<bool>,
}

pub fn parse_counter(text: &[u8]) -> Result<Counter, String> {
    let text = std::str::from_utf8(text).map_err(|_| "not UTF-8".to_string())?;
    let Some(rest) = text.strip_prefix("gen=") else { return Err("no gen= line".into()) };
    let (num, tail) = rest.split_once('\n').ok_or("no newline")?;
    let generation = decimal(num).ok_or_else(|| format!("gen={num:?} is no canonical number"))?;
    let seeded_with_log = match tail {
        "" if generation > 0 => None,
        "console_log=present\n" if generation == 0 => Some(true),
        "console_log=absent\n" if generation == 0 => Some(false),
        _ => return Err("not `gen=<n>` (n > 0) or a seeded `gen=0` with console_log=".into()),
    };
    Ok(Counter { generation, seeded_with_log })
}

/// The counter once a rotation has made `generation` (never the seed).
fn counter_text(generation: u64) -> String {
    format!("gen={generation}\n")
}

pub fn sidecar_text(generation: u64, nonce: &[u8; 16]) -> String {
    format!("gen={generation}\nnonce={}\n", hex(nonce))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A sidecar's generation and nonce, when it is exactly `sidecar_text`'s shape.
fn parse_sidecar(text: &[u8]) -> Option<(u64, String)> {
    let text = std::str::from_utf8(text).ok()?;
    let (g, rest) = text.strip_prefix("gen=")?.split_once('\n')?;
    let nonce = rest.strip_prefix("nonce=")?.strip_suffix('\n')?;
    (nonce.len() == 32 && nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))).then_some(())?;
    Some((decimal(g)?, nonce.to_string()))
}

pub fn header_line(generation: u64, nonce: &[u8; 16]) -> String {
    format!("{HEADER}gen={generation} nonce={}\n", hex(nonce))
}

/// Whether `first` (a generation's opening bytes) starts with a header.
fn has_header(first: &[u8]) -> bool {
    first.starts_with(HEADER.as_bytes())
}

/// The current generation: the file the reader appends to, and its number.
pub struct Current {
    pub file: File,
    pub generation: u64,
}

/// What the directory holds, as the start reads it.
struct Listing {
    /// Generations with a well-formed sidecar naming their own number.
    sides: BTreeSet<u64>,
    /// Renamed generations (`console.log.<g>`).
    renamed: BTreeSet<u64>,
}

fn list(dir: &Dir) -> Result<Listing, String> {
    let mut sides = BTreeSet::new();
    let mut renamed = BTreeSet::new();
    for name in dir.names()? {
        if let Some(g) = name.strip_prefix(SIDE).and_then(decimal) {
            // A torn or unparsable sidecar counts as none (S71).
            if dir.read_small(&name)?.as_deref().and_then(parse_sidecar).is_some_and(|(sg, _)| sg == g) {
                sides.insert(g);
            }
        } else if let Some(g) = name.strip_prefix(LOG).and_then(|s| s.strip_prefix('.')).and_then(decimal) {
            renamed.insert(g);
        }
    }
    Ok(Listing { sides, renamed })
}

/// The current generation's file, opened for append and checked: root's,
/// 0600, a regular file.
fn open_log(dir: &Dir, flags: libc::c_int) -> Result<Option<File>, String> {
    let Some(f) = dir.openat(LOG, libc::O_RDWR | libc::O_APPEND | flags)? else { return Ok(None) };
    let meta = f.metadata().map_err(|e| format!("{}: {e}", dir.shown(LOG)))?;
    files::check_meta(Path::new(&dir.shown(LOG)), &meta, dir.owner, Mode::Exact(0o600), false)?;
    Ok(Some(f))
}

fn first_bytes(f: &File) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; HEADER.len()];
    let mut n = 0;
    while let Some(rest) = buf.get_mut(n..).filter(|r| !r.is_empty()) {
        match f.read_at(rest, n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(format!("{LOG}: {e}")),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

fn nonce() -> Result<[u8; 16], String> {
    let mut n = [0u8; 16];
    // SAFETY: getrandom fills at most `n.len()` bytes of `n`.
    let got = unsafe { libc::getrandom(n.as_mut_ptr().cast(), n.len(), 0) };
    if usize::try_from(got).ok() != Some(n.len()) {
        return Err(format!("getrandom: {}", errno()));
    }
    Ok(n)
}

/// D3 steps 3-5: generation `generation` created as console.log, its header
/// written and fsynced, its sidecar written, the directory fsynced.
fn create(dir: &Dir, generation: u64) -> Result<File, String> {
    let mut f = open_log(dir, libc::O_CREAT | libc::O_EXCL)?.ok_or_else(|| format!("{}: vanished", dir.shown(LOG)))?;
    step_done(3)?;
    let n = nonce()?;
    f.write_all(header_line(generation, &n).as_bytes()).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", dir.shown(LOG)))?;
    step_done(4)?;
    dir.write_atomic(&format!("{SIDE}{generation}"), sidecar_text(generation, &n).as_bytes())?;
    step_done(5)?;
    dir.sync()?;
    Ok(f)
}

/// A generation that ends mid-line is closed with the cut marker (F47).
fn close_cut(dir: &Dir, f: &mut File) -> Result<(), String> {
    let len = f.metadata().map_err(|e| format!("{}: {e}", dir.shown(LOG)))?.len();
    if len == 0 {
        return Ok(());
    }
    let mut last = [0u8; 1];
    std::os::unix::fs::FileExt::read_exact_at(&*f, &mut last, len - 1).map_err(|e| format!("{}: {e}", dir.shown(LOG)))?;
    if last != *b"\n" {
        f.write_all(CUT_MARKER).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", dir.shown(LOG)))?;
    }
    Ok(())
}

const RESEED: &str = "the owner's recovery is `host-setup reseed-gen` with kozane-vm stopped";
/// The first start's refusals: no sidecar exists yet, so plain
/// `reseed-gen` has nothing to rebuild from and the owner says what the
/// directory holds.
const AS_GENERATION_0: &str = "with kozane-vm stopped, `host-setup reseed-gen --as-generation-0` takes the log as it is now, even absent, for generation 0";

/// The current generation at a start (D3, C1's crash table), or why the
/// start is refused. Any refusal leaves the directory as it was.
pub fn start(dir: &Dir) -> Result<Current, String> {
    let counter = match dir.read_small(COUNTER)? {
        None => return Err(format!("{}: missing; {RESEED}", dir.shown(COUNTER))),
        Some(t) => parse_counter(&t).map_err(|e| format!("{}: corrupt ({e}); {RESEED}", dir.shown(COUNTER)))?,
    };
    let l = list(dir)?;
    let log = open_log(dir, 0)?;

    let Some(&high) = l.sides.last() else {
        if counter.generation != 0 {
            return Err(format!("counter at {} and no sidecar at all; restore the generations from the shipped copies", counter.generation));
        }
        return first_start(dir, &counter, &l, log);
    };
    if let Some(g) = l.renamed.iter().find(|g| !l.sides.contains(g)) {
        return Err(format!("{}.{g} has no sidecar; {RESEED}", dir.shown(LOG)));
    }
    if counter.generation < high {
        return Err(format!("counter {} is behind the highest sidecar {high}; {RESEED}", counter.generation));
    }
    if counter.generation > high + 1 {
        return Err(format!("counter {} is more than one ahead of the highest sidecar {high}; {RESEED}", counter.generation));
    }
    match log {
        Some(_) if l.renamed.contains(&high) => Err(format!("{}: a generation without a sidecar; {RESEED}", dir.shown(LOG))),
        Some(mut file) => {
            close_cut(dir, &mut file)?;
            Ok(Current { file, generation: high })
        }
        // F75: the rename was durable and the new file was not.
        None if counter.generation == high + 1 => Ok(Current { file: create(dir, counter.generation)?, generation: counter.generation }),
        None => Err(format!("{}: missing, and the counter names generation {high}; {RESEED}", dir.shown(LOG))),
    }
}

/// The first rotating start (F37, F88, F96, T114, S81): the seeded counter
/// and no sidecar. The headerless log becomes generation 0.
fn first_start(dir: &Dir, counter: &Counter, l: &Listing, log: Option<File>) -> Result<Current, String> {
    if !l.renamed.is_empty() {
        return Err(format!(
            "counter 0 and no sidecar, but {}.* exists; no tool repairs this: a renamed generation was put there by hand before the first rotating start, and the owner removes it",
            dir.shown(LOG)
        ));
    }
    let mut file = match log {
        Some(f) => {
            if has_header(&first_bytes(&f)?) {
                // The log's first bytes are the guest's (S9): they are
                // compared, never believed.
                return Err(format!(
                    "counter 0 and no sidecar, but {} has a generation header; if no rotating launcher ran here before, the guest printed it: {AS_GENERATION_0}",
                    dir.shown(LOG)
                ));
            }
            f
        }
        None if counter.seeded_with_log == Some(true) => {
            return Err(format!(
                "{}: missing, but it existed when the counter was seeded; the unshipped lines are gone (S81). {AS_GENERATION_0}",
                dir.shown(LOG)
            ));
        }
        None => open_log(dir, libc::O_CREAT | libc::O_EXCL)?.ok_or_else(|| format!("{}: vanished", dir.shown(LOG)))?,
    };
    dir.sync()?;
    dir.write_atomic(&format!("{SIDE}0"), sidecar_text(0, &[0; 16]).as_bytes())?;
    close_cut(dir, &mut file)?;
    Ok(Current { file, generation: 0 })
}

/// One rotation (D3's order, S47), when the current generation is at or
/// past `at` and the directory has `floor` bytes free; None when it is
/// refused, which leaves everything as it was.
pub fn rotate(dir: &Dir, cur: &mut Current, at: u64, floor: u64) -> Result<Option<File>, String> {
    let len = cur.file.metadata().map_err(|e| format!("{}: {e}", dir.shown(LOG)))?.len();
    if len < at || dir.free()? < floor {
        return Ok(None);
    }
    let next = cur.generation.checked_add(1).ok_or("generation counter overflow")?;
    dir.write_atomic(COUNTER, counter_text(next).as_bytes())?;
    step_done(1)?;
    dir.rename(LOG, &format!("{LOG}.{}", cur.generation), true)?;
    dir.sync()?;
    step_done(2)?;
    let file = create(dir, next)?;
    let reply = file.try_clone().map_err(|e| format!("{}: {e}", dir.shown(LOG)))?;
    *cur = Current { file, generation: next };
    Ok(Some(reply))
}

/// A SOCK_SEQPACKET pair, close-on-exec: (the launcher's end, the reader's).
pub fn channel() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: socketpair fills two fds.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } == -1 {
        return Err(format!("socketpair: {}", errno()));
    }
    // SAFETY: two new fds nothing else owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The launcher's side: reads one request, rotates if it may, answers.
/// Ok(false) when the reader's end has closed (it exited). An Err is a
/// reader failure: anything but the one plain request byte, an empty
/// datagram included, or an answer the reader has no room for.
pub fn serve(sock: &OwnedFd, dir: &Dir, cur: &mut Current, at: u64, floor: u64) -> Result<bool, String> {
    let mut buf = [0u8; 2];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: msghdr is plain data; no control buffer is given.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: recvmsg into `buf` through `msg`, which outlive the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n == -1 {
        return Err(format!("rotation request: {}", errno()));
    }
    if n == 0 && msg.msg_flags & libc::MSG_CTRUNC == 0 && hung_up(sock)? {
        return Ok(false);
    }
    if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 || n != 1 || buf[0] != REQUEST {
        return Err(format!("rotation request: {n} bytes, flags {:#x}; not the one request byte", msg.msg_flags));
    }
    match rotate(dir, cur, at, floor)? {
        Some(f) => send(sock, GRANTED, Some(f.as_raw_fd()))?,
        None => send(sock, REFUSED, None)?,
    }
    Ok(true)
}

/// Whether the other end is closed. A read of no bytes is also what an
/// empty datagram from a live reader gives, and that is no request.
fn hung_up(sock: &OwnedFd) -> Result<bool, String> {
    let mut p = libc::pollfd { fd: sock.as_raw_fd(), events: 0, revents: 0 };
    // SAFETY: one valid pollfd, no wait.
    if unsafe { libc::poll(&mut p, 1, 0) } == -1 {
        return Err(format!("rotation request: poll: {}", errno()));
    }
    Ok(p.revents & libc::POLLHUP != 0)
}

/// Never waits for the reader (S4): the pair's queue holds the one answer
/// a reader that asks and then reads is owed, and a full queue is a reader
/// that stopped reading.
fn send(sock: &OwnedFd, byte: u8, fd: Option<RawFd>) -> Result<(), String> {
    let mut b = [byte];
    let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: 1 };
    // SAFETY: CMSG_SPACE of a constant size.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: msghdr is plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(fd) = fd {
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space;
        // SAFETY: `control` holds one cmsghdr with room for one fd.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
        }
    }
    // SAFETY: sendmsg with `msg`, whose buffers outlive the call.
    if unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) } != 1 {
        let e = errno();
        if e.kind() == std::io::ErrorKind::WouldBlock {
            return Err("rotation answer: the reader is not taking its answers".into());
        }
        return Err(format!("rotation answer: {e}"));
    }
    Ok(())
}

/// The reader's side: one request, then the answer. Some(new generation)
/// when granted, None when refused; Err on anything else.
pub fn request(sock: &OwnedFd) -> Result<Option<File>, String> {
    // SAFETY: send of one byte from a local.
    if unsafe { libc::send(sock.as_raw_fd(), [REQUEST].as_ptr().cast(), 1, libc::MSG_NOSIGNAL) } != 1 {
        return Err(format!("rotation request: {}", errno()));
    }
    let mut b = [0u8; 2];
    let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
    // SAFETY: CMSG_SPACE of a constant size.
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: msghdr is plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space;
    // SAFETY: recvmsg into buffers that outlive the call.
    let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    // Every descriptor the kernel installed is owned here before anything
    // is judged, so an answer refused below closes them: two fit in the
    // space for one, and a truncated message keeps those that fit (TR12-4).
    // SCM_RIGHTS and SCM_PIDFD are the two control messages that install
    // one; any other kind carries none (F14-4).
    let (mut fds, mut other): (Vec<OwnedFd>, Vec<Option<OwnedFd>>) = (Vec::new(), Vec::new());
    if n >= 0 {
        // SAFETY: CMSG_FIRSTHDR and CMSG_NXTHDR walk the `msg` recvmsg
        // filled in; each header `c` points into `control`, and its data
        // holds as many fds as its length says.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                let count = ((*c).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize)
                    / std::mem::size_of::<RawFd>();
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let owned = (0..count).map(|i| OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    fds.extend(owned);
                } else if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == SCM_PIDFD {
                    other.push(owned.take(1).next());
                } else {
                    other.push(None);
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
    }
    if n != 1 || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err(format!("rotation answer: {n} bytes, flags {:#x}", msg.msg_flags));
    }
    if !other.is_empty() || fds.len() > 1 {
        return Err("rotation answer: not one fd".into());
    }
    let fd = fds.pop().map(File::from);
    match (b[0], fd) {
        (GRANTED, Some(f)) => Ok(Some(f)),
        (REFUSED, None) => Ok(None),
        (a, f) => Err(format!("rotation answer {a:#x} with{} an fd", if f.is_none() { "out" } else { "" })),
    }
}

#[cfg(test)]
mod tests;
