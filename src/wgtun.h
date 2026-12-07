/* wgtun — C ABI over sanstun (sans-IO WireGuard).
 * The host binary must provide: wg_alloc, wg_free, wg_panic.
 * Serialize all calls on a single wgt_iface.
 */
#pragma once

typedef void           wgt_iface;
typedef signed   char  i8;
typedef unsigned char  u8;
typedef   signed short i16;
typedef unsigned short u16;
typedef   signed int   i32;
typedef unsigned int   u32;
typedef   signed long long i64;
typedef unsigned long long u64;

typedef struct {
    i32  kind;        /* 0 none, 1 initiation, 2 response, 3 cookie reply,
                         4 transport data, 5 cookie-reply datagram to send */
    u64  token;       /* for wgt_accept / wgt_reject (kinds 1-4) */
    u32  tunnel;      /* local tunnel handle (kinds 2-4) */
    u8   peer_key[32];/* kind 1: peer static public key */
    u8  *data;        /* kind 5: datagram to send back (wgt_buf_free) */
    i32  data_len;
} WgtRecv;

typedef struct {
    i32  kind;        /* generic: 0 none, 1 datagram to send, 2 decrypted packet.
                         poll_event: 0 none, 1 send initiation, 2 send keepalive,
                         3 established, 4 expired. negative: error */
    u8  *data;
    i32  data_len;
} WgtOut;

#ifdef __cplusplus
extern "C" {
#endif

wgt_iface *wgt_iface_new(const u8 *seed32, const u8 *priv32_or_null, i64 now_ms);
void       wgt_iface_free(wgt_iface *iface);
i32        wgt_iface_public(wgt_iface *iface, u8 *out32);

i32  wgt_tunnel_new(wgt_iface *iface, const u8 *peer_pub32, const u8 *psk32_or_null,
                    u32 keepalive_secs, i64 now_ms);
void wgt_tunnel_drop(wgt_iface *iface, u32 tid);
i32  wgt_tunnel_expired(wgt_iface *iface, u32 tid);
i64  wgt_handshake_age_ms(wgt_iface *iface, u32 tid, i64 now_ms);

i32 wgt_initiate(wgt_iface *iface, u32 tid, i64 now_ms, WgtOut *out);
i32 wgt_udp_recv(wgt_iface *iface, const u8 *src_ip4, u16 src_port,
                 const u8 *data, i32 len, i64 now_ms, WgtRecv *out);
i32 wgt_udp_recv6(wgt_iface *iface, const u8 *src_ip6, u16 src_port,
                  const u8 *data, i32 len, i64 now_ms, WgtRecv *out);
void wgt_reject(wgt_iface *iface, u64 token);
i32  wgt_accept(wgt_iface *iface, u32 tid, u64 token, i64 now_ms, WgtOut *out);

i32 wgt_encapsulate(wgt_iface *iface, u32 tid, i64 now_ms,
                    const u8 *pkt, i32 len, WgtOut *out);

i32 wgt_poll_event(wgt_iface *iface, u32 tid, WgtOut *out);
i64 wgt_poll_timeout(wgt_iface *iface, u32 tid);
void wgt_handle_timeout(wgt_iface *iface, u32 tid, i64 now_ms);

void wgt_buf_free(u8 *ptr, i32 len);
i32  wgt_x25519_public(const u8 *priv32, u8 *out32);

#ifdef __cplusplus
}
#endif
