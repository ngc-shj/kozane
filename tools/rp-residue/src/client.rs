//! The whole client's entry points (M10 plan C9; M9 deviation D-29): the
//! C ABI's `kz_client_on_datagram` and `kzc`'s `net::on_datagram`, each
//! driven through an accepted RespHello from the in-tree responder with the
//! real KEMs. The responder, `Client::new` and the reads afterwards run on
//! the main thread; only the entry-point call runs on the scanned stack.
//! The C ABI's calls and the socketpair are this module's only `unsafe`.

#![allow(unsafe_code)]

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
use std::ptr;
use std::thread::JoinHandle;

use kozane_client::{Action, Client, Config, Keys};
use kozane_client_cli::{ipc, sys};
use kozane_client_ffi::{
    KZ_ACTION_INSTALL_PSK, KZ_ACTION_SEND, KZ_FAMILY_IPV4, KZ_MAX_DATAGRAM, KZ_NONE, KZ_OK, kz_client,
    kz_client_free, kz_client_new, kz_client_on_datagram, kz_client_on_timer, kz_client_take_action, kz_config,
    kz_keys, kz_sockaddr,
};
use rosenpass_core::{Conf, Kyber512, McEliece460896, Responder, SPK_LEN, Seams, Secret};
use rosenpass_wire::RESP_HELLO_LEN;
use secret_blob::pq;

use crate::{Draws, RealDecaps, fail, real_key, stream};

pub const NOW: u64 = 1_000_000_000;

/// The gateway and the client: real McEliece pairs, the client's secret in
/// `rp.sk`'s liboqs layout.
pub struct Pairs {
    gw_pub: &'static [u8; SPK_LEN],
    gw_sk: &'static [u8; pq::SK_LEN],
    rp_pub: &'static [u8; SPK_LEN],
    rp_sk: Box<[u8; pq::LIBOQS_SK_LEN]>,
}

impl Pairs {
    pub fn new() -> Self {
        let (gw_pub, gw_sk) = real_key("client-gateway");
        let (rp_pub, cmr) = real_key("client-rp");
        let mut rp_sk: Box<[u8; pq::LIBOQS_SK_LEN]> =
            vec![0u8; pq::LIBOQS_SK_LEN].into_boxed_slice().try_into().expect("rp.sk");
        pq::liboqs_sk_from_cmr(&mut rp_sk, cmr);
        Self { gw_pub, gw_sk, rp_pub, rp_sk }
    }

    fn config(&self, to: SocketAddr) -> Config {
        Config::new(to, self.gw_pub, [7; 32]).expect("config")
    }

    fn keys(&self) -> Box<Keys> {
        Keys::new(self.rp_pub, &self.rp_sk[..]).expect("keys")
    }
}

/// The in-tree responder as the gateway, with its own deterministic draws.
pub struct Gateway<'p> {
    r: Responder<'static>,
    pairs: &'p Pairs,
}

impl<'p> Gateway<'p> {
    pub fn new(pairs: &'p Pairs) -> Self {
        let mut r =
            Responder::new(pairs.gw_pub, &[pairs.rp_pub], &mut Draws::new(&stream("client-gw", 4096), None)).expect("responder");
        r.tick(NOW, &mut Draws::new(&stream("client-gw-biscuit", 64), None)).expect("biscuit key");
        Self { r, pairs }
    }

    pub fn respond(&mut self, ih: &[u8]) -> Box<[u8; RESP_HELLO_LEN]> {
        let mut rh = Box::new([0u8; RESP_HELLO_LEN]);
        let draws = stream("client-gw-hello", 1 << 18);
        let seams = &mut Seams {
            decaps: &mut RealDecaps(self.pairs.gw_sk),
            kyber: &mut Kyber512,
            mceliece: &mut McEliece460896,
            rng: &mut Draws::new(&draws, None),
        };
        if self.r.handle_init_hello(ih, NOW, seams, &mut rh) != Ok(0) {
            fail("client: the gateway refused the InitHello");
        }
        rh
    }

    /// The OSK the gateway installs for `ic`.
    pub fn osk(&mut self, ic: &[u8]) -> [u8; 32] {
        let Ok(Conf::Fresh(p)) = self.r.handle_init_conf(ic, NOW) else {
            fail("client: the gateway refused the InitConf");
        };
        *p.psk_install().osk.expose()
    }
}

// ---- the C ABI ----

/// One `kz_client` handle.
pub struct Ffi(*mut kz_client);

// SAFETY: the handle is used by one thread at a time: the scanned thread
// is joined before the main thread touches it again.
unsafe impl Send for Ffi {}
// SAFETY: as above; `&Ffi` crosses to the scanned thread only for the call.
unsafe impl Sync for Ffi {}

impl Ffi {
    /// A handle for `pairs`, its first `Scrub` taken, and the InitHello its
    /// first timer sends.
    pub fn new(pairs: &Pairs) -> (Self, Vec<u8>) {
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[192, 0, 2, 1]);
        let config = kz_config {
            rp_endpoint: kz_sockaddr { family: KZ_FAMILY_IPV4, addr, port: 9999 },
            gw_wg_pub: [7; 32],
            gw_rp_pub: pairs.gw_pub.as_ptr(),
            gw_rp_pub_len: SPK_LEN,
        };
        let keys = kz_keys {
            rp_pub: pairs.rp_pub.as_ptr(),
            rp_pub_len: SPK_LEN,
            rp_sk: pairs.rp_sk.as_ptr(),
            rp_sk_len: pairs.rp_sk.len(),
        };
        let mut h = ptr::null_mut();
        // SAFETY: both structs and the buffers they point to outlive the call.
        if unsafe { kz_client_new(&config, &keys, &mut h) } != KZ_OK {
            fail("client: kz_client_new refused");
        }
        let ffi = Self(h);
        ffi.drain();
        // SAFETY: a live handle.
        if unsafe { kz_client_on_timer(ffi.0, NOW) } != KZ_OK {
            fail("client: kz_client_on_timer refused");
        }
        match &ffi.drain()[..] {
            [(KZ_ACTION_SEND, ih)] => {
                let ih = ih.clone();
                (ffi, ih)
            }
            other => fail(&format!("client: the first timer gave {} actions, want one Send", other.len())),
        }
    }

    /// The entry point, as the C caller makes it.
    pub fn on_datagram(&self, msg: &[u8]) -> i32 {
        // SAFETY: a live handle; `msg` is outside it.
        unsafe { kz_client_on_datagram(self.0, NOW, msg.as_ptr(), msg.len()) }
    }

    /// Every queued action, in order.
    pub fn drain(&self) -> Vec<(i32, Vec<u8>)> {
        let mut out = Vec::new();
        loop {
            let mut buf = [0u8; KZ_MAX_DATAGRAM];
            let (mut kind, mut len) = (0, 0);
            // SAFETY: a live handle; `buf` and the outputs are outside it.
            match unsafe { kz_client_take_action(self.0, buf.as_mut_ptr(), buf.len(), &mut kind, &mut len) } {
                KZ_NONE => return out,
                KZ_OK => out.push((kind, buf[..len].to_vec())),
                code => fail(&format!("client: kz_client_take_action: {code}")),
            }
        }
    }

    /// The PSK and the InitConf an accepted RespHello queued.
    pub fn installed(&self) -> ([u8; 32], Vec<u8>) {
        match &self.drain()[..] {
            [(KZ_ACTION_INSTALL_PSK, psk), (KZ_ACTION_SEND, ic)] => (psk[..].try_into().expect("psk"), ic.clone()),
            other => fail(&format!(
                "client: kz_client_on_datagram queued {:?}, want InstallPsk then Send",
                other.iter().map(|(k, _)| *k).collect::<Vec<_>>()
            )),
        }
    }
}

impl Drop for Ffi {
    fn drop(&mut self) {
        // SAFETY: the handle `new` made, freed once.
        unsafe { kz_client_free(self.0) };
    }
}

// ---- the core client and kzc ----

/// A core client for `pairs` sending to `to`, its first timer's InitHello
/// taken (its first action, `Scrub`, is not performed: no `kzc-psk` yet).
pub fn core(pairs: &Pairs, to: SocketAddr) -> (Box<Client>, Vec<u8>) {
    let (client, _) = Client::new(pairs.config(to), pairs.keys()).expect("client");
    let mut client = Box::new(client);
    let acts = client.on_timer(NOW).expect("on_timer");
    match acts.iter().collect::<Vec<_>>()[..] {
        [Action::Send(d)] => {
            let ih = d.as_bytes().to_vec();
            (client, ih)
        }
        _ => fail("client: the first timer did not send one InitHello"),
    }
}

/// `kzc`'s end of the unit socket, and `kzc-psk`'s, answered by a thread
/// that is not scanned: it acks every record and returns each `Install`'s
/// PSK, until `kzc`'s end closes.
pub struct PskEnd {
    pub kzc: OwnedFd,
    thread: JoinHandle<Result<Vec<[u8; 32]>, String>>,
}

impl PskEnd {
    pub fn new() -> Self {
        let mut fds = [0; 2];
        // SAFETY: `fds` is valid for two ints.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) };
        if rc != 0 {
            fail(&format!("client: socketpair: {}", io::Error::last_os_error()));
        }
        // SAFETY: two new descriptors, each owned once.
        let (kzc, psk) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let thread = std::thread::spawn(move || {
            let mut installs = Vec::new();
            let mut buf = [0u8; ipc::RECORD_MAX];
            loop {
                let n = match sys::recv(psk.as_fd(), &mut buf) {
                    Ok(Some(0)) => return Ok(installs),
                    Ok(Some(n)) => n,
                    Ok(None) => continue,
                    Err(e) => return Err(format!("recv: {e}")),
                };
                let mut key = Secret::<32>::zero();
                match ipc::decode(&buf, n, &mut key) {
                    Some(ipc::Request::Install) => installs.push(*key.expose()),
                    Some(ipc::Request::Scrub) => {}
                    None => return Err(format!("a record kzc-psk refuses ({n} bytes)")),
                }
                sys::send(psk.as_fd(), &[ipc::OK]).map_err(|e| format!("send: {e}"))?;
            }
        });
        Self { kzc, thread }
    }

    /// Closes `kzc`'s end; the PSKs installed.
    pub fn finish(self) -> Vec<[u8; 32]> {
        drop(self.kzc);
        match self.thread.join().expect("kzc-psk thread") {
            Ok(installs) => installs,
            Err(e) => fail(&format!("client: kzc-psk end: {e}")),
        }
    }
}

/// The loopback socket `kzc` sends from, and the one standing for the
/// gateway's address, which receives the InitConf.
pub fn udp_pair() -> (UdpSocket, UdpSocket) {
    let bind = || UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| fail(&format!("client: udp bind: {e}")));
    (bind(), bind())
}

/// The datagram `gw` received.
pub fn received(gw: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    gw.set_nonblocking(true).expect("nonblocking");
    match gw.recv(&mut buf) {
        Ok(n) => buf[..n].to_vec(),
        Err(e) => fail(&format!("client: no InitConf reached the gateway's socket: {e}")),
    }
}
