//! wgtun — C ABI over sanstun (sans-IO WireGuard) for the Windows XP client.
//!
//! All OS services (heap, panic reporting) come from the host binary:
//! the linked executable must provide `wg_alloc`, `wg_free` and `wg_panic`.
//! The caller serializes access to one `wgt_iface` (every call takes &mut).
//!
//! Flow: `wgt_udp_recv` parses a datagram and parks the message under a token;
//! the host decides which tunnel accepts it (cryptokey routing) and calls
//! `wgt_accept` (or `wgt_reject` for unknown peers).

#![no_std]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::panic::PanicInfo;

use sanstun::{
    Committed, Event, Interface, PublicKey, PresharedKey, Received, ReceivedMessage, StaticSecret,
    Tunnel, TunnelConfig, TunnelId,
};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// host-provided services

extern "C" {
    /// Aligned allocation. Must never return null for size>0 (host policy).
    fn wg_alloc(size: usize, align: usize) -> *mut u8;
    fn wg_free(ptr: *mut u8, size: usize, align: usize);
    /// Report a Rust panic (file:line:message as UTF-8); must not return.
    fn wg_panic(msg: *const u8, len: usize) -> !;
}

struct WgAlloc;

unsafe impl GlobalAlloc for WgAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        wg_alloc(l.size(), l.align())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        wg_free(p, l.size(), l.align())
    }
}

#[global_allocator]
static ALLOC: WgAlloc = WgAlloc;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use alloc::string::ToString;
    let msg = info.to_string();
    unsafe { wg_panic(msg.as_ptr(), msg.len()) }
}

// ---------------------------------------------------------------------------
// helpers

fn ts(now_ms: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_millisecond(now_ms)
        .unwrap_or(if now_ms < 0 { jiff::Timestamp::MIN } else { jiff::Timestamp::MAX })
}

fn ts_ms(t: jiff::Timestamp) -> i64 {
    t.as_millisecond()
}

/// A heap buffer handed to C. Free with `wgt_buf_free`.
fn leak_vec(v: Vec<u8>) -> (*mut u8, i32) {
    let mut v = core::mem::ManuallyDrop::new(v);
    (v.as_mut_ptr(), v.len() as i32)
}

// ---------------------------------------------------------------------------
// C-visible structs (match wgtun.h)

#[repr(C)]
pub struct WgtRecv {
    /// 0 nothing/err, 1 handshake initiation, 2 handshake response,
    /// 3 cookie reply, 4 transport data, 5 cookie-reply datagram to send.
    pub kind: i32,
    /// Token for `wgt_accept`/`wgt_reject` (kinds 1-4).
    pub token: u64,
    /// Resolved local tunnel handle (kinds 2-4; 0 otherwise).
    pub tunnel: u32,
    /// Initiation: peer static public key.
    pub peer_key: [u8; 32],
    /// Kind 5: datagram to send back. Free with `wgt_buf_free`.
    pub data: *mut u8,
    pub data_len: i32,
}

#[repr(C)]
pub struct WgtOut {
    /// Generic: 0 nothing done, 1 datagram to send, 2 decrypted packet.
    /// poll_event: 0 none, 1 send initiation, 2 send keepalive, 3 established,
    /// 4 connection expired. Negative: error.
    pub kind: i32,
    pub data: *mut u8,
    pub data_len: i32,
}

// error codes (negative)
const E_INTERNAL: i32 = -1;
const E_NOT_FOUND: i32 = -2;
const E_BAD_ARG: i32 = -3;

fn err_code(e: sanstun::Error) -> i32 {
    use sanstun::Error::*;
    match e {
        DestinationBufferTooSmall { .. } => -10,
        UnexpectedPacket => -11,
        WrongIndex => -12,
        WrongKey => -13,
        ReplayedHandshakeInitiation => -14,
        InitiationPredatesTunnel => -15,
        InvalidMac => -16,
        InvalidAeadTag => -17,
        InvalidCounter => -18,
        DuplicateCounter => -19,
        InvalidPacket => -20,
        NoCurrentSession => -21,
        ConnectionExpired => -22,
        EmptyPlaintext => -23,
        LowOrderPoint => -24,
        RateLimited => -25,
    }
}

// ---------------------------------------------------------------------------
// state

struct Pending {
    msg: ReceivedMessage,
    /// Original datagram, needed to decrypt a TransportData.
    raw: Vec<u8>,
}

pub struct Iface {
    inner: Interface,
    tunnels: BTreeMap<u32, Tunnel>,
    by_id: Vec<(TunnelId, u32)>,
    pending: BTreeMap<u64, Pending>,
    next_tid: u32,
    next_token: u64,
}

fn tid_for(st: &Iface, id: TunnelId) -> u32 {
    st.by_id.iter().find(|(k, _)| *k == id).map(|(_, v)| *v).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// interface

/// `priv32` may be null: then the static key derives from `seed`.
/// Returns null on failure.
#[no_mangle]
pub extern "C" fn wgt_iface_new(
    seed32: *const u8,
    priv32: *const u8,
    now_ms: i64,
) -> *mut Iface {
    unsafe {
        if seed32.is_null() {
            return core::ptr::null_mut();
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(core::slice::from_raw_parts(seed32, 32));
        let mut iface = Interface::new(Zeroizing::new(seed), ts(now_ms));
        if !priv32.is_null() {
            let mut key = [0u8; 32];
            key.copy_from_slice(core::slice::from_raw_parts(priv32, 32));
            iface = iface.with_static_private(StaticSecret::from(Zeroizing::new(key)));
        }
        let boxed = alloc::boxed::Box::new(Iface {
            inner: iface,
            tunnels: BTreeMap::new(),
            by_id: Vec::new(),
            pending: BTreeMap::new(),
            next_tid: 1,
            next_token: 1,
        });
        alloc::boxed::Box::into_raw(boxed)
    }
}

#[no_mangle]
pub unsafe extern "C" fn wgt_iface_free(iface: *mut Iface) {
    if !iface.is_null() {
        drop(alloc::boxed::Box::from_raw(iface));
    }
}

/// Writes the interface static public key (32 bytes).
#[no_mangle]
pub unsafe extern "C" fn wgt_iface_public(iface: *mut Iface, out32: *mut u8) -> i32 {
    if iface.is_null() || out32.is_null() {
        return E_BAD_ARG;
    }
    let key = (*iface).inner.static_public().to_bytes();
    core::ptr::copy_nonoverlapping(key.as_ptr(), out32, 32);
    0
}

// ---------------------------------------------------------------------------
// tunnels

/// Creates a tunnel for a peer. `psk32` may be null. `keepalive_secs` = 0 disables
/// persistent keepalive. Returns tunnel handle (>0) or <=0 on error.
#[no_mangle]
pub unsafe extern "C" fn wgt_tunnel_new(
    iface: *mut Iface,
    peer_pub32: *const u8,
    psk32: *const u8,
    keepalive_secs: u32,
    now_ms: i64,
) -> i32 {
    if iface.is_null() || peer_pub32.is_null() {
        return E_BAD_ARG;
    }
    let st = &mut *iface;
    let mut pub_ = [0u8; 32];
    pub_.copy_from_slice(core::slice::from_raw_parts(peer_pub32, 32));
    let mut config = TunnelConfig::default()
        .with_persistent_keepalive(core::time::Duration::from_secs(keepalive_secs as u64));
    if !psk32.is_null() {
        let mut psk = [0u8; 32];
        psk.copy_from_slice(core::slice::from_raw_parts(psk32, 32));
        config = config.with_preshared_key(PresharedKey::from(Zeroizing::new(psk)));
    }
    match st.inner.new_tunnel(PublicKey::from(pub_), config, ts(now_ms)) {
        Ok(tunnel) => {
            let tid = st.next_tid;
            st.next_tid += 1;
            st.by_id.push((tunnel.id(), tid));
            st.tunnels.insert(tid, tunnel);
            tid as i32
        }
        Err(e) => err_code(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wgt_tunnel_drop(iface: *mut Iface, tid: u32) {
    if iface.is_null() {
        return;
    }
    let st = &mut *iface;
    if let Some(t) = st.tunnels.remove(&tid) {
        st.by_id.retain(|(k, _)| *k != t.id());
    }
}

/// 1 if the tunnel expired (or is missing) and should be dropped + recreated.
#[no_mangle]
pub unsafe extern "C" fn wgt_tunnel_expired(iface: *mut Iface, tid: u32) -> i32 {
    if iface.is_null() {
        return 0;
    }
    match (*iface).tunnels.get(&tid) {
        Some(t) => t.is_expired() as i32,
        None => 1,
    }
}

/// Milliseconds since the last established session, or -1 if never.
#[no_mangle]
pub unsafe extern "C" fn wgt_handshake_age_ms(iface: *mut Iface, tid: u32, now_ms: i64) -> i64 {
    if iface.is_null() {
        return -1;
    }
    match (*iface).tunnels.get(&tid) {
        Some(t) => t
            .time_since_last_handshake(ts(now_ms))
            .map(|d| d.as_millis().clamp(i64::MIN as i128, i64::MAX as i128) as i64)
            .unwrap_or(-1),
        None => -1,
    }
}

// ---------------------------------------------------------------------------
// handshake initiation (client side)

/// Start a handshake. out.kind: 0 nothing pending (already in progress), 1 datagram.
#[no_mangle]
pub unsafe extern "C" fn wgt_initiate(
    iface: *mut Iface,
    tid: u32,
    now_ms: i64,
    out: *mut WgtOut,
) -> i32 {
    if iface.is_null() || out.is_null() {
        return E_BAD_ARG;
    }
    let o = &mut *out;
    o.kind = 0;
    o.data = core::ptr::null_mut();
    o.data_len = 0;
    let Some(t) = (*iface).tunnels.get_mut(&tid) else {
        return E_NOT_FOUND;
    };
    if let Some(dg) = t.initiate_handshake(ts(now_ms)) {
        o.kind = 1;
        let (p, l) = leak_vec(dg.to_vec());
        o.data = p;
        o.data_len = l;
    }
    0
}

// ---------------------------------------------------------------------------
// inbound datagrams

/// Parse one inbound UDP datagram. Returns 0 and fills `out`, or an error code.
/// kind 5: send `data` back; caller owns it. kinds 1-4: call `wgt_accept`
/// (or `wgt_reject` for kind 1 with an unknown peer key).
#[no_mangle]
pub unsafe extern "C" fn wgt_udp_recv(
    iface: *mut Iface,
    src_ip4: *const u8,
    src_port: u16,
    data: *const u8,
    len: i32,
    now_ms: i64,
    out: *mut WgtRecv,
) -> i32 {
    if src_ip4.is_null() {
        return E_BAD_ARG;
    }
    let ip = core::slice::from_raw_parts(src_ip4, 4);
    let addr = core::net::SocketAddr::from(([ip[0], ip[1], ip[2], ip[3]], src_port));
    udp_recv(iface, addr, data, len, now_ms, out)
}

/// Same as `wgt_udp_recv` for an IPv6 source (16-byte address).
#[no_mangle]
pub unsafe extern "C" fn wgt_udp_recv6(
    iface: *mut Iface,
    src_ip6: *const u8,
    src_port: u16,
    data: *const u8,
    len: i32,
    now_ms: i64,
    out: *mut WgtRecv,
) -> i32 {
    if src_ip6.is_null() {
        return E_BAD_ARG;
    }
    let ip = core::slice::from_raw_parts(src_ip6, 16);
    let mut o16 = [0u8; 16];
    o16.copy_from_slice(ip);
    let addr = core::net::SocketAddr::V6(core::net::SocketAddrV6::new(
        core::net::Ipv6Addr::from(o16),
        src_port,
        0,
        0,
    ));
    udp_recv(iface, addr, data, len, now_ms, out)
}

unsafe fn udp_recv(
    iface: *mut Iface,
    addr: core::net::SocketAddr,
    data: *const u8,
    len: i32,
    now_ms: i64,
    out: *mut WgtRecv,
) -> i32 {
    if iface.is_null() || data.is_null() || out.is_null() {
        return E_BAD_ARG;
    }
    let st = &mut *iface;
    let o = &mut *out;
    o.kind = 0;
    o.token = 0;
    o.tunnel = 0;
    o.peer_key = [0; 32];
    o.data = core::ptr::null_mut();
    o.data_len = 0;

    let dg = core::slice::from_raw_parts(data, len.max(0) as usize);

    match st.inner.receive(addr, dg, ts(now_ms)) {
        Ok(Received::SendCookieReply(dg)) => {
            o.kind = 5;
            let (p, l) = leak_vec(dg.to_vec());
            o.data = p;
            o.data_len = l;
        }
        Ok(Received::Message(msg)) => {
            let kind = match &msg {
                ReceivedMessage::HandshakeInitiation(_) => 1,
                ReceivedMessage::HandshakeResponse(_) => 2,
                ReceivedMessage::CookieReply(_) => 3,
                ReceivedMessage::TransportData(_) => 4,
            };
            let mut peer_key = [0u8; 32];
            let mut tunnel = 0u32;
            match &msg {
                ReceivedMessage::HandshakeInitiation(init) => {
                    peer_key = init.peer_static_public().to_bytes();
                }
                ReceivedMessage::HandshakeResponse(r) => {
                    tunnel = tid_for(st, r.tunnel_id());
                }
                ReceivedMessage::CookieReply(c) => {
                    tunnel = tid_for(st, c.tunnel_id());
                }
                ReceivedMessage::TransportData(d) => {
                    tunnel = tid_for(st, d.tunnel_id());
                }
            }
            let token = st.next_token;
            st.next_token += 1;
            st.pending.insert(token, Pending { msg, raw: dg.to_vec() });
            o.kind = kind;
            o.peer_key = peer_key;
            o.tunnel = tunnel;
            o.token = token;
        }
        Err(e) => return err_code(e),
    }
    0
}

/// Drop a parked message without accepting it (e.g. initiation from an
/// unauthorized peer, or data for an unknown tunnel).
#[no_mangle]
pub unsafe extern "C" fn wgt_reject(iface: *mut Iface, token: u64) {
    if !iface.is_null() {
        (*iface).pending.remove(&token);
    }
}

/// Route a parked message to its tunnel.
/// out.kind: 0 ok/nothing, 1 datagram to send back, 2 decrypted packet
/// (zero-padded to a multiple of 16; caller strips padding).
/// Returns 0 only if the tunnel authenticated the message; any error means
/// the datagram proves nothing about its sender.
#[no_mangle]
pub unsafe extern "C" fn wgt_accept(
    iface: *mut Iface,
    tid: u32,
    token: u64,
    now_ms: i64,
    out: *mut WgtOut,
) -> i32 {
    if iface.is_null() || out.is_null() {
        return E_BAD_ARG;
    }
    let st = &mut *iface;
    let o = &mut *out;
    o.kind = 0;
    o.data = core::ptr::null_mut();
    o.data_len = 0;

    let Some(p) = st.pending.remove(&token) else {
        return E_NOT_FOUND;
    };
    let was_data = matches!(p.msg, ReceivedMessage::TransportData(_));
    let Some(t) = st.tunnels.get_mut(&tid) else {
        return E_NOT_FOUND;
    };
    let now = ts(now_ms);
    let r: Result<Option<Vec<u8>>, sanstun::Error> = match p.msg {
        ReceivedMessage::HandshakeInitiation(init) => {
            t.handle_handshake_initiation(init, now).map(|dg| Some(dg.to_vec()))
        }
        ReceivedMessage::HandshakeResponse(resp) => {
            t.handle_handshake_response(resp, now).map(|dg| Some(dg.to_vec()))
        }
        ReceivedMessage::CookieReply(c) => t.handle_cookie_reply(c, now).map(|_| None),
        ReceivedMessage::TransportData(td) => (|| {
            let decrypted = t
                .begin_decapsulate(td, now)?
                .finish()
                .decrypt([(p.raw.as_slice(), alloc::vec![0u8; p.raw.len()])]);
            let batch = t.commit_decapsulate(decrypted, now)?;
            // A message that failed to decrypt or was a replay fails on its
            // own inside the batch. Surface that: the host treats success
            // as proof the datagram came from the peer (endpoint roaming).
            let mut result = Err(sanstun::Error::InvalidPacket);
            for committed in batch {
                result = committed.map(|c| match c {
                    Committed::Data { buffer, len } => Some(buffer[..len].to_vec()),
                    Committed::Keepalive => None,
                });
            }
            result
        })(),
    };
    match r {
        Ok(Some(bytes)) => {
            o.kind = if was_data { 2 } else { 1 };
            let (ptr, l) = leak_vec(bytes);
            o.data = ptr;
            o.data_len = l;
            0
        }
        Ok(None) => 0,
        Err(e) => err_code(e),
    }
}

// ---------------------------------------------------------------------------
// outbound packets

/// Encrypt one IP packet into a datagram.
/// out.kind: 1 datagram to send, or an error code (e.g. -21 NoCurrentSession).
#[no_mangle]
pub unsafe extern "C" fn wgt_encapsulate(
    iface: *mut Iface,
    tid: u32,
    now_ms: i64,
    pkt: *const u8,
    len: i32,
    out: *mut WgtOut,
) -> i32 {
    if iface.is_null() || pkt.is_null() || out.is_null() {
        return E_BAD_ARG;
    }
    let o = &mut *out;
    o.kind = 0;
    o.data = core::ptr::null_mut();
    o.data_len = 0;
    let Some(t) = (*iface).tunnels.get_mut(&tid) else {
        return E_NOT_FOUND;
    };
    let packet = core::slice::from_raw_parts(pkt, len.max(0) as usize);
    let now = ts(now_ms);
    let r = (|| {
        let pending = t.begin_encapsulate(now)?.finish(NonZeroUsize::MIN)?;
        let mut buf = alloc::vec![0u8; packet.len().next_multiple_of(16) + 32];
        // The borrow of `buf` lives in `it`; confine it to this block.
        {
            let mut it = pending.encrypt([(packet, buf.as_mut_slice())]);
            match it.next() {
                Some(Ok(_)) => Ok(()),
                Some(Err(e)) => Err(e),
                None => Err(sanstun::Error::InvalidPacket),
            }
        }?;
        Ok(buf)
    })();
    match r {
        Ok(bytes) => {
            o.kind = 1;
            let (p, l) = leak_vec(bytes);
            o.data = p;
            o.data_len = l;
            0
        }
        Err(e) => err_code(e),
    }
}

// ---------------------------------------------------------------------------
// events and timers

/// Drain one event. out.kind: 0 none, 1 send initiation datagram,
/// 2 send keepalive datagram, 3 established, 4 connection expired.
#[no_mangle]
pub unsafe extern "C" fn wgt_poll_event(iface: *mut Iface, tid: u32, out: *mut WgtOut) -> i32 {
    if iface.is_null() || out.is_null() {
        return E_BAD_ARG;
    }
    let o = &mut *out;
    o.kind = 0;
    o.data = core::ptr::null_mut();
    o.data_len = 0;
    let Some(t) = (*iface).tunnels.get_mut(&tid) else {
        return E_NOT_FOUND;
    };
    match t.poll_event() {
        Some(Event::SendHandshakeInitiation(dg)) => {
            o.kind = 1;
            let (p, l) = leak_vec(dg.to_vec());
            o.data = p;
            o.data_len = l;
        }
        Some(Event::SendKeepalive(dg)) => {
            o.kind = 2;
            let (p, l) = leak_vec(dg.to_vec());
            o.data = p;
            o.data_len = l;
        }
        Some(Event::Established { .. }) => o.kind = 3,
        Some(Event::ConnectionExpired) => o.kind = 4,
        None => {}
    }
    0
}

/// Next timer deadline as Unix ms, or -1.
#[no_mangle]
pub unsafe extern "C" fn wgt_poll_timeout(iface: *mut Iface, tid: u32) -> i64 {
    if iface.is_null() {
        return -1;
    }
    match (*iface).tunnels.get(&tid) {
        Some(t) => t.poll_timeout().map(ts_ms).unwrap_or(-1),
        None => -1,
    }
}

/// Drive timers forward; afterwards drain `wgt_poll_event`.
#[no_mangle]
pub unsafe extern "C" fn wgt_handle_timeout(iface: *mut Iface, tid: u32, now_ms: i64) {
    if iface.is_null() {
        return;
    }
    if let Some(t) = (*iface).tunnels.get_mut(&tid) {
        t.handle_timeout(ts(now_ms));
    }
}

// ---------------------------------------------------------------------------
// misc

/// Free a buffer produced by this library.
#[no_mangle]
pub unsafe extern "C" fn wgt_buf_free(ptr: *mut u8, len: i32) {
    // free through the host allocator rather than Vec::from_raw_parts:
    // leak_vec hands over only ptr+len, and a Vec's capacity may exceed
    // its len — reconstructing with cap = len would pass the wrong
    // Layout to dealloc
    if !ptr.is_null() && len > 0 {
        wg_free(ptr, len as usize, 1);
    }
}

/// Derive the X25519 public key for a 32-byte private key (wg pubkey).
#[no_mangle]
pub unsafe extern "C" fn wgt_x25519_public(priv32: *const u8, out32: *mut u8) -> i32 {
    if priv32.is_null() || out32.is_null() {
        return E_BAD_ARG;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(core::slice::from_raw_parts(priv32, 32));
    let secret = StaticSecret::from(Zeroizing::new(key));
    let public = PublicKey::from(&secret).to_bytes();
    core::ptr::copy_nonoverlapping(public.as_ptr(), out32, 32);
    0
}
