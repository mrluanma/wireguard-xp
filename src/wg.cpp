/* wg — WireGuard for Windows XP: tunnel engine + CLI.
 * Freestanding: no CRT (-nostdlib), entry mainCRTStartup.
 *
 *   wg genkey            print a new private key (base64)
 *   wg pubkey            stdin private key -> public key
 *   wg selftest          in-process handshake/packet roundtrip (no net)
 *   wg run <conf>        run a tunnel (foreground; control pipe \\.\pipe\wgxp-<name>)
 *   wg show <name>       query a running tunnel (UAPI dump)
 *   wg down <name>       stop a running tunnel
 *   wg downall           stop every running tunnel
 *   wg install-tap       install the tap0901 driver (XP)
 *   wg bench             loopback throughput smoke test
 */

#include "wgbase.h"
#include "wgtun.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <setupapi.h>
#include <newdev.h>
#include <sddl.h>

// ---------------------------------------------------------------------------
// host services for the Rust staticlib

extern "C" u8 *wg_alloc(size_t size, size_t align)
{
    size_t extra = align + sizeof(void *);
    void *base = HeapAlloc(GetProcessHeap(), 0, size + extra);
    if (!base) return 0;
    uptr p = ((uptr)base + sizeof(void *) + align - 1) & ~(uptr)(align - 1);
    *(void **)(p - sizeof(void *)) = base;
    return (u8 *)p;
}
extern "C" void wg_free(u8 *p, size_t, size_t)
{
    if (p) HeapFree(GetProcessHeap(), 0, *(void **)(p - sizeof(void *)));
}
extern "C" __declspec(noreturn) void wg_panic(const u8 *msg, size_t len)
{
    DWORD n;
    HANDLE errh = GetStdHandle(STD_ERROR_HANDLE);
    WriteFile(errh, "rust panic: ", 12, &n, 0);
    WriteFile(errh, msg, (DWORD)len, &n, 0);
    WriteFile(errh, "\n", 1, &n, 0);
    ExitProcess(3);
}

// ---------------------------------------------------------------------------

static Arena  *perm;
static bufout *out, *err;

static void die(s8 msg)
{
    print(err, "wg: ");
    print(err, msg);
    print(err, "\n");
    flush(err);
    ExitProcess(1);
}

static void rand32(u8 *o)
{
    HCRYPTPROV h;
    if (!CryptAcquireContextW(&h, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)
        || !CryptGenRandom(h, 32, o)) {
        die("CryptGenRandom failed\n");
    }
    CryptReleaseContext(h, 0);
}

static s8  b64key(Arena *a, const u8 *key) { return b64encode(a, key, 32); }
static s8  b64key(u8 *buf44, const u8 *key) { return b64encode(buf44, key, 32); }

static b32 unb64key(s8 s, u8 *o)
{
    size n;
    return b64decode(s, o, 32, &n) && n == 32;
}

// ---------------------------------------------------------------------------
// config (wg-quick INI subset)

struct Cidr { u32 ip, mask; };
struct Cidr6 { u8 net[16], plen; };   // plen 0 = no entry; mask = /plen

struct PeerCfg {
    u8   pub[32], psk[32];
    b32  has_psk = false;
    s8   endpoint = {};
    s8   allowed;                    // "a.b.c.d/n,x.y.z.w/m"
    u32  keepalive = 0;
    Cidr cidrs[8];
    i32  ncidrs = 0;
    Cidr6 cidrs6[8];
    i32  ncidrs6 = 0;
};

struct Conf {
    s8      name;
    u8      priv[32];
    u32     listen = 0;
    u32     mtu = 1420;           // wireguard's canonical MTU
    u32     ip = 0, mask = 0;
    u8      ip6[16];              // tunnel v6 address; plen6==0 -> none
    u8      plen6 = 0;
    s8      dns = {};
    u32     adapter = 0;    // nth tap0901/tap0801 adapter (extension)
    PeerCfg peers[8];
    i32     npeers = 0;
};

// "a.b.c.d[/n]" -> host order; mask defaults /32. 0 on parse failure.
static b32 parse_ipv4(s8 s, u32 *ip, u32 *mask)
{
    u32 v = 0;
    i64 num;
    *ip = 0;
    *mask = 0xffffffffu;
    size i = 0;
    for (i32 part = 0; part < 4; part++) {
        size j = i;
        while (j < s.len && s.data[j] != '.' && s.data[j] != '/') j++;
        if (!parse_int(s8{s.data + i, j - i}, &num) || num < 0 || num > 255)
            return false;
        v = v << 8 | (u32)num;
        if (part < 3) {
            if (j >= s.len || s.data[j] != '.') return false;
            i = j + 1;
        } else if (j < s.len && s.data[j] == '/') {
            size k = j + 1;
            while (k < s.len && s.data[k] != ' ' && s.data[k] != ',') k++;
            i64 bits;
            if (!parse_int(s8{s.data + j + 1, k - j - 1}, &bits) || bits < 0 || bits > 32)
                return false;
            *mask = bits ? 0xffffffffu << (32 - bits) : 0;
            i = k;
        } else {
            i = j;
        }
    }
    // part 3 can leave data unconsumed: "1.2.3.4.5" parsed as 1.2.3.4
    if (i != s.len) return false;
    *ip = v;
    return true;
}

// "h:h:...::/plen" -> 16-byte address + prefix len (-1 -> /128).
// The address keeps its host bits; callers wanting a network call
// mask6(). Returns plen, or -1 on parse failure.
static i32 parse_ipv6(s8 s, u8 *n)
{
    memset(n, 0, 16);
    u16 grp[9] = {};              // 8 groups + tail marker
    i32 ng = 0, dbl = -1;         // dbl = index where "::" spliced
    size i = 0, len = s.len;
    // strip /plen
    size slash = len;
    i64 plen = 128;
    for (size k = 0; k < len; k++) {
        if (s.data[k] == '/') { slash = k; break; }
    }
    if (slash < len) {
        size k = slash + 1;
        while (k < len && s.data[k] >= '0' && s.data[k] <= '9') k++;
        if (k < len   // trailing junk after the prefix length ("::/64x")
            || !parse_int(s8{s.data + slash + 1, k - slash - 1}, &plen)
            || plen < 0 || plen > 128) return -1;
    }
    while (i < slash) {
        if (s.data[i] == ':') {
            if (dbl >= 0 || i + 1 >= slash || s.data[i + 1] != ':')
                return -1;                      // stray ":" or 2nd "::"
            dbl = ng; i += 2; continue;
        }
        if (ng == 9) return -1;
        size j = i;
        u32 v = 0, filled = 0;
        while (j < slash && s.data[j] != ':') {
            i32 c = s.data[j++];
            i32 lo = (c | 32) - 'a';
            i32 d = (c - '0') < 10 ? c - '0'
                  : (lo >= 0 && lo < 6) ? lo + 10 : -1;
            if (d < 0) {
                if (c == '.') {   // trailing a.b.c.d (v4-mapped)
                    u32 m, v4 = 0;
                    if (!parse_ipv4(s8{s.data + i, slash - i}, &v4, &m)
                        || !v4 || ng > 6) return -1;
                    grp[ng++] = (u16)(v4 >> 16);
                    grp[ng++] = (u16)v4;
                    filled = 1;
                    break;
                }
                return -1;
            }
            v = v * 16 + (u32)d;
            if (v > 0xffff) return -1;
        }
        if (!filled) grp[ng++] = (u16)v;
        if (j >= slash) { i = j; break; }
        // at a separator ':'; "::" only when the next char is ':' too
        if (j + 1 < slash && s.data[j + 1] == ':') {
            if (dbl >= 0) return -1;
            dbl = ng; i = j + 2;
        } else {
            i = j + 1;
            if (i == slash) return -1;          // dangling ":"
        }
    }
    if (i != slash) return -1;
    if (dbl < 0 && ng != 8) return -1;
    // "::" must compress at least one group: 8 named groups + "::" is
    // malformed, and 9 would memmove below grp[0]
    if (dbl >= 0 && ng > 7) return -1;
    // splice "::" gap
    if (dbl >= 0) {
        i32 tail = ng - dbl;
        memmove(grp + 8 - tail, grp + dbl, (size)tail * 2);
        for (i32 k = dbl; k < 8 - tail; k++) grp[k] = 0;
        ng = 8;
    }
    for (i32 k = 0; k < 8; k++) { n[2*k] = (u8)(grp[k] >> 8); n[2*k+1] = (u8)grp[k]; }
    return (i32)plen;
}

// zero the bits right of plen: turn an address into its network
static void mask6(u8 *n, i32 plen)
{
    for (i32 bit = plen; bit < 128; bit++)
        n[bit >> 3] &= (u8)~(0x80 >> (bit & 7));
}

// uncompressed "xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx" for netsh
static void fmt6(const u8 *n, char *out)
{
    static const char h[] = "0123456789abcdef";
    for (i32 g = 0; g < 8; g++) {
        u32 v = (u32)(n[2*g] << 8) | n[2*g + 1];
        *out++ = h[(v >> 12) & 15]; *out++ = h[(v >> 8) & 15];
        *out++ = h[(v >> 4) & 15];  *out++ = h[v & 15];
        if (g < 7) *out++ = ':';
    }
    *out = 0;
}

static s8 csv_next(s8 *cursor)
{
    s8 c = *cursor;
    size i = 0;
    while (i < c.len && c.data[i] != ',') i++;
    s8 tok = s8{c.data, i};
    *cursor = s8{c.data + (i < c.len ? i + 1 : i), c.len - (i < c.len ? i + 1 : i)};
    return trim(tok);
}

static Conf *parse_conf(Arena *a, s8 path)
{
    Arena tmp(*a);
    wchar_t *wpath = towide(&tmp, path);
    s8 text = slurp(a, wpath);
    if (!text.data) die("cannot read config\n");
    if (text.len >= 3 && !memcmp(text.data, "\xef\xbb\xbf", 3)) {
        text.data += 3; text.len -= 3;    // Notepad's UTF-8 BOM
    }
    Conf *c = alloc<Conf>(a);
    PeerCfg *peer = 0;

    size i = 0;
    while (i < text.len) {
        size j = i;
        while (j < text.len && text.data[j] != '\n') j++;
        s8 line = trim(s8{text.data + i, j - i});
        i = j + 1;
        if (!line.len || line.data[0] == '#' || line.data[0] == ';') continue;

        if (line.data[0] == '[') {
            // a bare "[" would underflow len-2 into a giant s8
            s8 sec = line.len >= 2
                   ? trim(s8{line.data + 1, line.len - 2})
                   : s8{};
            peer = 0;
            if (sec == "Peer") {
                if (c->npeers == countof(c->peers)) die("too many peers\n");
                peer = c->peers + c->npeers++;
            } else if (!(sec == "Interface")) {
                // unknown-section keys used to parse in Interface scope:
                // "[Foo]\nAddress=x" would silently set the tunnel addr
                die("unknown section\n");
            }
            continue;
        }
        size eq = 0;
        while (eq < line.len && line.data[eq] != '=') eq++;
        if (eq == line.len) continue;
        s8 key = trim(s8{line.data, eq});
        s8 val = trim(s8{line.data + eq + 1, line.len - eq - 1});

        if (!peer) {  // [Interface]
            if (key == "PrivateKey") {
                if (!unb64key(val, c->priv)) die("bad PrivateKey\n");
            } else if (key == "Address") {
                s8 cur = val;
                for (s8 t = csv_next(&cur); t.len; t = csv_next(&cur)) {
                    b32 v6 = false;
                    for (size k = 0; k < t.len; k++)
                        if (t.data[k] == ':') { v6 = true; break; }
                    if (v6) {
                        if (!c->plen6) {
                            i32 p6 = parse_ipv6(t, c->ip6);
                            if (p6 < 0) die("bad Address\n");
                            c->plen6 = (u8)p6;
                        }
                    } else if (!c->ip) {
                        if (!parse_ipv4(t, &c->ip, &c->mask))
                            die("bad Address\n");
                    }
                }
                if (!c->ip && !c->plen6) die("no Address\n");
            } else if (key == "ListenPort") {
                i64 v;
                // 0 = ephemeral (stock wg semantics), else 1..65535
                if (!parse_int(val, &v) || v < 0 || v > 65535)
                    die("bad ListenPort\n");
                c->listen = (u32)v;
            } else if (key == "MTU") {
                // cap at what the datapath can actually carry: encrypted
                // datagrams ride in 1600-byte uq slots, and the 16-byte
                // transport header + 16-byte tag + zero-padding to a
                // multiple of 16 leaves exactly 1568 for the inner packet.
                // A larger accepted MTU silently dropped every oversize
                // frame (jumbo or otherwise)
                i64 v; if (parse_int(val, &v) && v >= 68 && v <= 1568)
                    c->mtu = (u32)v;
                else die("bad MTU\n");
            } else if (key == "DNS") {
                c->dns = copy(a, val);
            } else if (key == "Adapter") {
                i64 v;
                if (!parse_int(val, &v) || v < 0) die("bad Adapter\n");
                c->adapter = (u32)v;
            }
        } else {      // [Peer]
            if (key == "PublicKey") {
                if (!unb64key(val, peer->pub)) die("bad PublicKey\n");
            } else if (key == "PresharedKey") {
                if (!unb64key(val, peer->psk)) die("bad PresharedKey\n");
                peer->has_psk = true;
            } else if (key == "Endpoint") {
                peer->endpoint = copy(a, val);
            } else if (key == "AllowedIPs") {
                peer->allowed = copy(a, val);
                s8 cur = val;
                for (s8 t = csv_next(&cur); t.len; t = csv_next(&cur)) {
                    b32 v6 = false;
                    for (size k = 0; k < t.len; k++)
                        if (t.data[k] == ':') { v6 = true; break; }
                    if (v6) {
                        if (peer->ncidrs6 >= countof(peer->cidrs6))
                            die("too many AllowedIPs\n");
                        Cidr6 *c6 = peer->cidrs6 + peer->ncidrs6;
                        i32 p6 = parse_ipv6(t, c6->net);
                        if (p6 < 0) die("bad AllowedIPs\n");
                        mask6(c6->net, p6);
                        c6->plen = (u8)p6;
                        peer->ncidrs6++;
                    } else {
                        if (peer->ncidrs >= countof(peer->cidrs))
                            die("too many AllowedIPs\n");
                        Cidr *cd = peer->cidrs + peer->ncidrs;
                        if (!parse_ipv4(t, &cd->ip, &cd->mask))
                            die("bad AllowedIPs\n");
                        cd->ip &= cd->mask;
                        peer->ncidrs++;
                    }
                }
            } else if (key == "PersistentKeepalive") {
                i64 v;
                if (!parse_int(val, &v) || v < 0 || v > 65535)
                    die("bad PersistentKeepalive\n");
                peer->keepalive = (u32)v;
            }
        }
    }
    b32 have_priv = 0;
    for (i32 k = 0; k < 32; k++) have_priv |= c->priv[k];
    if (!have_priv) die("no PrivateKey\n");
    for (i32 i = 0; i < c->npeers; i++) {
        b32 have_pub = 0;
        for (i32 k = 0; k < 32; k++) have_pub |= c->peers[i].pub[k];
        if (!have_pub) die("peer without PublicKey\n");
    }
    // name = file stem
    s8 base = path;
    for (size k = 0; k < path.len; k++)
        if (path.data[k] == '/' || path.data[k] == '\\') base = s8{path.data + k + 1, path.len - k - 1};
    size dot = base.len;
    while (dot && base.data[dot - 1] != '.') dot--;
    c->name = copy(a, s8{base.data, dot ? dot - 1 : base.len});
    // pipe_name truncates the stem at 110 wide chars; reject longer
    // names outright instead of letting two long stems silently
    // collide on the same control pipe
    if (MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)c->name.data,
                            (i32)c->name.len, 0, 0) > 110)
        die("config file name too long\n");
    return c;
}

// ---------------------------------------------------------------------------
// TAP adapter (tap0901, NDIS5)

#define TAP_CONTROL_CODE(request, method) \
    CTL_CODE(FILE_DEVICE_UNKNOWN, request, method, FILE_ANY_ACCESS)
#define TAP_IOCTL_GET_MAC        TAP_CONTROL_CODE(1, METHOD_BUFFERED)
#define TAP_IOCTL_GET_VERSION    TAP_CONTROL_CODE(2, METHOD_BUFFERED)
#define TAP_IOCTL_GET_MTU        TAP_CONTROL_CODE(3, METHOD_BUFFERED)
#define TAP_IOCTL_GET_INFO       TAP_CONTROL_CODE(4, METHOD_BUFFERED)
#define TAP_IOCTL_CONFIG_POINT_TO_POINT TAP_CONTROL_CODE(5, METHOD_BUFFERED)
#define TAP_IOCTL_SET_MEDIA_STATUS        TAP_CONTROL_CODE(6, METHOD_BUFFERED)
#define TAP_IOCTL_CONFIG_DHCP_MASQ        TAP_CONTROL_CODE(7, METHOD_BUFFERED)
#define TAP_IOCTL_GET_LOG_LINE            TAP_CONTROL_CODE(8, METHOD_BUFFERED)
#define TAP_IOCTL_CONFIG_DHCP_SET_OPT     TAP_CONTROL_CODE(9, METHOD_BUFFERED)
#define TAP_IOCTL_CONFIG_TUN              TAP_CONTROL_CODE(10, METHOD_BUFFERED)

static s8 tap_guid(Arena *a, u32 want = 0)
{
    HKEY cls;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
                      L"{4D36E972-E325-11CE-BFC1-08002BE10318}",
                      0, KEY_READ, &cls)) {
        return s8{};
    }
    for (DWORD idx = 0;; idx++) {
        wchar_t sub[16];
        DWORD sublen = countof(sub);
        if (RegEnumKeyExW(cls, idx, sub, &sublen, 0, 0, 0, 0)) break;
        wchar_t key[128];
        lstrcpyW(key, sub);
        HKEY k;
        if (RegOpenKeyExW(cls, key, 0, KEY_READ, &k)) continue;
        char comp[64];
        DWORD clen = sizeof(comp), typ = 0;
        LONG ok = RegQueryValueExA(k, "ComponentId", 0, &typ, (LPBYTE)comp, &clen);
        if (ok) { RegCloseKey(k); continue; }
        comp[clen < sizeof(comp) ? clen : sizeof(comp) - 1] = 0;
        if (lstrcmpA(comp, "tap0901") && lstrcmpA(comp, "tap0801")) {
            RegCloseKey(k);
            continue;
        }
        wchar_t guid[64];
        DWORD glen = sizeof(guid);
        ok = RegQueryValueExW(k, L"NetCfgInstanceId", 0, 0, (LPBYTE)guid, &glen);
        RegCloseKey(k);
        if (!ok && !want--) return fromwide(a, guid, lstrlenW(guid));
    }
    RegCloseKey(cls);
    return s8{};
}

static HANDLE tap_open(s8 guid)
{
    s8 path;
    {
        u8 buf[64];
        size n = 0;
        memcpy(buf, "\\\\.\\Global\\", 11); n = 11;
        // guid is registry data — cap at what's left
        size gl = guid.len < 48 ? guid.len : 48;
        memcpy(buf + n, guid.data, gl); n += gl;
        memcpy(buf + n, ".tap", 4); n += 4;
        path = s8{buf, n};
        HANDLE h = CreateFileW(towide(perm, path), GENERIC_READ | GENERIC_WRITE,
                               0, 0, OPEN_EXISTING,
                               FILE_ATTRIBUTE_SYSTEM | FILE_FLAG_OVERLAPPED, 0);
        return h;
    }
}

// build HKLM root key path: "pre" + guid + "post" -> key (wide)
static void regpath_guid(wchar_t *key, const wchar_t *pre, s8 guid,
                         const wchar_t *post)
{
    i32 l = 0;
    while (*pre && l < 240) key[l++] = *pre++;
    // guid is registry data — leave room for post + NUL (callers: 256)
    for (size i = 0; i < guid.len && l < 240; i++)
        key[l++] = (wchar_t)guid.data[i];
    while (*post && l < 255) key[l++] = *post++;
    key[l] = 0;
}

// set the TAP adapter's MTU. XP exposes no knob for a live interface's
// v4 MTU (netsh "interface ip" lacks `set interface` before Vista), so:
// persist what TCP/IP and the miniport read at bind, then DICS_DISABLE/
// DICS_ENABLE the devnode to force a rebind. Runs BEFORE tap_open so no
// handle is stranded by the bounce.
static b32 tap_set_mtu(s8 guid, u32 mtu)
{
    wchar_t key[256];
    HKEY k;
    regpath_guid(key,
        L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\",
        guid, L"");
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_ALL_ACCESS, &k)) {
        RegSetValueExW(k, L"MTU", 0, REG_DWORD, (LPBYTE)&mtu, 4);
        RegCloseKey(k);
    }
    // driver-side value (read by the miniport at device start); only
    // under services that actually exist on this box
    wchar_t wmtu[8];
    {
        i32 n = 0;
        for (u32 m = mtu; m; m /= 10) n++;
        if (!n) wmtu[n++] = '0';
        for (u32 m = mtu, i = n; m; m /= 10) wmtu[--i] = (wchar_t)('0' + m % 10);
        wmtu[n] = 0;
    }
    for (i32 s = 0; s < 2; s++) {
        const wchar_t *svc = s ? L"tap0801" : L"tap0901";
        wchar_t pkey[192];
        i32 l = 0;
        const wchar_t *pre = L"SYSTEM\\CurrentControlSet\\Services\\";
        while (*pre) pkey[l++] = *pre++;
        while (*svc) pkey[l++] = *svc++;
        const wchar_t *mid = L"\\Parameters\\Interfaces\\";
        while (*mid) pkey[l++] = *mid++;
        // guid is registry data — cap (pkey is 192, prefix is ~64)
        for (size i = 0; i < guid.len && l < 180; i++)
            pkey[l++] = (wchar_t)guid.data[i];
        pkey[l] = 0;
        if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, pkey, 0, KEY_ALL_ACCESS, &k)) {
            RegSetValueExW(k, L"MTU", 0, REG_SZ, (LPBYTE)wmtu,
                           (DWORD)(lstrlenW(wmtu) + 1) * 2);
            RegCloseKey(k);
        }
    }

    // bounce: PnpInstanceID lives under the Network Connection key
    regpath_guid(key,
        L"SYSTEM\\CurrentControlSet\\Control\\Network\\"
        L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\",
        guid, L"\\Connection");
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ, &k)) return false;
    {
        wchar_t pnp[128];
        DWORD plen = sizeof(pnp), ty = 0;
        LONG r = RegQueryValueExW(k, L"PnpInstanceID", 0, &ty, (LPBYTE)pnp, &plen);
        RegCloseKey(k);
        if (r || ty != REG_SZ) return false;
        HDEVINFO hdi = SetupDiCreateDeviceInfoList(0, 0);
        if (hdi == INVALID_HANDLE_VALUE) return false;
        SP_DEVINFO_DATA d = {sizeof(d)};
        if (!SetupDiOpenDeviceInfoW(hdi, pnp, 0, 0, &d)) {
            SetupDiDestroyDeviceInfoList(hdi);
            return false;
        }
        for (i32 i = 0; i < 2; i++) {
            SP_PROPCHANGE_PARAMS p = {};
            p.ClassInstallHeader.cbSize = sizeof(p.ClassInstallHeader);
            p.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
            p.StateChange = i ? DICS_ENABLE : DICS_DISABLE;
            p.Scope = DICS_FLAG_GLOBAL;
            SetupDiSetClassInstallParamsW(hdi, &d, &p.ClassInstallHeader,
                                          sizeof(p));
            SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, hdi, &d);
            Sleep(400);
        }
        SetupDiDestroyDeviceInfoList(hdi);
    }
    return true;
}

static b32 tap_ioctl(HANDLE tap, DWORD code, void *in, DWORD inlen, void *outb, DWORD outlen)
{
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    DWORD got = 0;
    b32 ok = DeviceIoControl(tap, code, in, inlen, outb, outlen, &got, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        ok = GetOverlappedResult(tap, &ov, &got, TRUE);
    }
    CloseHandle(ov.hEvent);
    return ok;
}

// ---------------------------------------------------------------------------
// wintun backend (Vista+): wintun.dll carries the signed driver and installs
// it on WintunCreateAdapter; the DLL and the Vista-only iphlpapi calls are
// resolved at runtime so the same exe still runs on XP

typedef void *WTA;  // WINTUN_ADAPTER_HANDLE
typedef void *WTS;  // WINTUN_SESSION_HANDLE
static struct {
    WTA    (WINAPI *create)(const wchar_t *, const wchar_t *, const GUID *);
    WTA    (WINAPI *open)(const wchar_t *);
    BOOL   (WINAPI *close)(WTA);
    WTS    (WINAPI *start)(WTA, DWORD);
    void   (WINAPI *end)(WTS);
    HANDLE (WINAPI *wait_ev)(WTS);
    u8    *(WINAPI *recv)(WTS, DWORD *);
    void   (WINAPI *recv_done)(WTS, const u8 *);
    u8    *(WINAPI *send_alloc)(WTS, DWORD);
    void   (WINAPI *send)(WTS, const u8 *);
    void   (WINAPI *luid)(WTA, u64 *);
    DWORD  (WINAPI *luid_to_index)(const u64 *, DWORD *);
    void   (WINAPI *init_unicast)(void *);
    DWORD  (WINAPI *create_unicast)(const void *);
    void   (WINAPI *init_fwd2)(void *);
    DWORD  (WINAPI *create_fwd2)(const void *);
    DWORD  (WINAPI *delete_fwd2)(const void *);
    DWORD  (WINAPI *delete_unicast)(const void *);
    DWORD  (WINAPI *fwd_table2)(u16, void **);      // GetIpForwardTable2
    DWORD  (WINAPI *unicast_table)(u16, void **);   // GetUnicastIpAddressTable
    void   (WINAPI *free_mib)(void *);             // FreeMibTable
} wt;

// C++ forbids casting FARPROC to a function pointer; memcpy dodges it
static b32 loadproc(HMODULE m, const char *n, void *out)
{
    FARPROC f = GetProcAddress(m, n);
    if (!f) return 0;
    memcpy(out, &f, sizeof(f));
    return 1;
}

static b32 wintun_load()
{
    // load by full exe-relative path, not the bare name: the process is
    // elevated, and a bare name falls through the DLL search order
    // (including the current directory) whenever the DLL is missing
    // beside the exe — a plantable path into an admin process
    wchar_t path[MAX_PATH];
    i32 ml = GetModuleFileNameW(0, path, MAX_PATH);
    if (!ml || ml >= MAX_PATH - 12) return 0;
    i32 last = 0;
    for (i32 i = 0; i < ml; i++)
        if (path[i] == L'\\' || path[i] == L'/') last = i;
    lstrcpyW(path + last + 1, L"wintun.dll");
    HMODULE dll = LoadLibraryW(path);
    if (!dll) return 0;
    const char *names[] = {
        "WintunCreateAdapter", "WintunOpenAdapter", "WintunCloseAdapter",
        "WintunStartSession", "WintunEndSession", "WintunGetReadWaitEvent",
        "WintunReceivePacket", "WintunReleaseReceivePacket",
        "WintunAllocateSendPacket", "WintunSendPacket", "WintunGetAdapterLUID",
    };
    void **pp = (void **)&wt;
    for (size i = 0; i < countof(names); i++) {
        FARPROC f = GetProcAddress(dll, names[i]);
        if (!f) return 0;
        memcpy(pp + i, &f, sizeof(f));
    }
    HMODULE ip = GetModuleHandleW(L"iphlpapi.dll");
    return ip
        && loadproc(ip, "ConvertInterfaceLuidToIndex", &wt.luid_to_index)
        && loadproc(ip, "InitializeUnicastIpAddressEntry", &wt.init_unicast)
        && loadproc(ip, "CreateUnicastIpAddressEntry", &wt.create_unicast)
        && loadproc(ip, "InitializeIpForwardEntry", &wt.init_fwd2)
        && loadproc(ip, "CreateIpForwardEntry2", &wt.create_fwd2)
        && loadproc(ip, "DeleteIpForwardEntry2", &wt.delete_fwd2)
        && loadproc(ip, "DeleteUnicastIpAddressEntry", &wt.delete_unicast)
        && loadproc(ip, "GetIpForwardTable2", &wt.fwd_table2)
        && loadproc(ip, "GetUnicastIpAddressTable", &wt.unicast_table)
        && loadproc(ip, "FreeMibTable", &wt.free_mib);
}

// hand-packed MIB_IPFORWARD_ROW2 (104 bytes): the v1 route API rejects
// on-link rows on wintun NICs with ERROR_BAD_ARGUMENTS, the Vista+ v2
// API takes an explicit interface LUID and a zero (on-link) nexthop
static i32 cidr_rows2(const Cidr *cd, u8 (*rows)[112], u64 luid, u32 ifidx)
{
    i32 n = (!cd->ip && !cd->mask) ? 2 : 1;
    for (i32 i = 0; i < n; i++) {
        u8 *r = rows[i];
        wt.init_fwd2(r);                              // zero + defaults
        *(u64 *)(r + 0)  = luid;                      // InterfaceLuid
        *(u32 *)(r + 8)  = ifidx;                     // InterfaceIndex
        u32 plen = 0;
        for (u32 m = cd->mask; m & 0x80000000; m <<= 1) plen++;
        *(u16 *)(r + 12) = AF_INET;                   // DestinationPrefix v4
        *(u32 *)(r + 16) = htonl(n == 2 ? i * 0x80000000u : cd->ip);
        r[40]            = (u8)(n == 2 ? 1 : plen);   // PrefixLength
        *(u16 *)(r + 44) = AF_INET;                   // NextHop 0.0.0.0 = on-link
        *(u32 *)(r + 88) = 3;                         // Protocol = NETMGMT
        r[94] = r[95] = 1;                            // Publish, Immortal
    }
    return n;
}

// v6 variant: same row shape — SOCKADDR_INET is 28 bytes either way,
// only the family tag and the 16-byte address offset change. The
// (plen+1) split matches v6_route: it outranks RA-learned (RIO) routes
// of the same length on the LAN interface.
static i32 cidr6_rows2(const Cidr6 *cd, u8 (*rows)[112], u64 luid, u32 ifidx)
{
    i32 n = cd->plen == 128 ? 1 : 2;
    for (i32 i = 0; i < n; i++) {
        u8 *r = rows[i];
        wt.init_fwd2(r);
        *(u64 *)(r + 0)  = luid;
        *(u32 *)(r + 8)  = ifidx;
        u8 net[16];
        memcpy(net, cd->net, 16);
        if (i) net[cd->plen >> 3] |= (u8)(0x80 >> (cd->plen & 7));
        *(u16 *)(r + 12) = AF_INET6;                  // DestinationPrefix v6
        memcpy(r + 20, net, 16);                      // sin6_addr @ +8
        r[40]            = cd->plen == 128 ? 128 : (u8)(cd->plen + 1);
        *(u16 *)(r + 44) = AF_INET6;                  // NextHop :: = on-link
        *(u32 *)(r + 88) = 3;
        r[94] = r[95] = 1;
    }
    return n;
}

// assign the conf Address to the adapter: pokes a hand-packed
// MIB_UNICASTIPADDRESS_ROW (80 bytes) by offset because i686-gcc's u64
// alignment does not match the MSVC layout the API expects
static b32 wintun_set_addr(u64 luid, u32 ifidx, u32 ip, u32 mask)
{
    u32 plen = 0;
    for (u32 m = mask; m & 0x80000000; m <<= 1) plen++;
    u8 row[80];
    wt.init_unicast(row);                    // zero + defaults
    *(u16 *)(row + 0)  = AF_INET;            // Address.Ipv4.sin_family
    *(u32 *)(row + 4)  = htonl(ip);          // Address.Ipv4.sin_addr
    *(u64 *)(row + 32) = luid;               // InterfaceLuid
    *(u32 *)(row + 40) = ifidx;              // InterfaceIndex
    row[60]            = (u8)plen;           // OnLinkPrefixLength
    *(u32 *)(row + 64) = 4;                  // DadState = IpDadStatePreferred
    return !wt.create_unicast(row);
}

// v6 variant: family + 16-byte Address.Ipv6.sin6_addr at offset 8
static void v6_row(u8 *row, const u8 *ip6, u8 plen, u64 luid, u32 ifidx)
{
    wt.init_unicast(row);
    *(u16 *)(row + 0)  = AF_INET6;
    memcpy(row + 8, ip6, 16);
    *(u64 *)(row + 32) = luid;
    *(u32 *)(row + 40) = ifidx;
    row[60]            = plen;
    *(u32 *)(row + 64) = 4;
}

static b32 wintun_set_addr6(u64 luid, u32 ifidx, const u8 *ip6, u8 plen)
{
    u8 row[80];
    v6_row(row, ip6, plen, luid, ifidx);
    return !wt.create_unicast(row);
}

static void wintun_del_addr6(u64 luid, u32 ifidx, const u8 *ip6, u8 plen)
{
    u8 row[80];
    v6_row(row, ip6, plen, luid, ifidx);
    wt.delete_unicast(row);
}

// crash recovery: rows are created Publish+Immortal so they survive the
// session, but a crash or forced kill never runs the shutdown cleanup.
// The adapter is reused by name across runs, so anything already sitting
// on this LUID at startup is stale by definition — delete it before
// re-adding, otherwise CreateUnicastIpAddressEntry/CreateIpForwardEntry2
// collide with ghosts. Stack-owned v6 link-local rows are left alone.
// Rows are 80/104 bytes with the same hand-packed offsets used at create
// time; tables are NumEntries u32 then rows 8-aligned at offset 8
static void wintun_reconcile(u64 luid)
{
    void *t = 0;
    if (!wt.unicast_table((u16)AF_UNSPEC, &t) && t) {
        u32 n = *(u32 *)t;
        u8 *rows = (u8 *)t + 8;
        for (u32 i = 0; i < n; i++) {
            u8 *r = rows + i * 80;
            if (*(u64 *)(r + 32) != luid) continue;
            if (*(u16 *)r == AF_INET6 && r[8] == 0xfe && (r[9] & 0xc0) == 0x80)
                continue;
            wt.delete_unicast(r);
        }
        wt.free_mib(t);
    }
    t = 0;
    if (!wt.fwd_table2((u16)AF_UNSPEC, &t) && t) {
        u32 n = *(u32 *)t;
        u8 *rows = (u8 *)t + 8;
        for (u32 i = 0; i < n; i++) {
            u8 *r = rows + i * 104;
            if (*(u64 *)r == luid)
                wt.delete_fwd2(r);
        }
        wt.free_mib(t);
    }
}

// ---------------------------------------------------------------------------
// tunnel runtime

struct Peer : PeerCfg {
    i32           tid = 0;
    sockaddr_storage ep = {};     // current endpoint (ep_set when valid)
    b32           ep_set = false;
    b32           up = false;     // established once
    u64           rx = 0, tx = 0;
    i64           last_hs = 0;    // unix ms of last established
    b32           esc_ours = 0;   // we added the v4 escape route
    u32           esc_addr = 0;   // ...for this endpoint (host order)
    u32           esc6_if = 0;    // ifindex of installed v6 escape route
    b32           esc6_gwd = 0;   // ... via esc6_gw (vs on-link direct)
    b32           esc6_ours = 0;  // we added it (vs pre-existing)
    u8            esc6_addr[16];  // ...for this endpoint
    u16           cidr_own = 0;   // bit k*2+j: we created row j of cidrs[k]
    u16           cidr6_own = 0;  // ...same for cidrs6 (both halves' rows)
};

struct Tun {
    wgt_iface *iface;
    Conf      *conf;
    Peer      *peers;
    i32        npeers;
    HANDLE     tap;
    WTA        wt_ad = 0;
    WTS        wt_sess = 0;
    u64        wt_luid = 0;
    SOCKET     udp;
    SOCKET     udp6;              // AF_INET6 transport (v6 endpoints)
    u32        tun_remote;        // remote end of the p2p link
    u32        if_index;
    u32        esc_gw, esc_if;    // pre-tunnel default route (endpoint escape)
    u32        esc_ip, esc_mask;  // escape interface's own addr/subnet
    u8         esc6_gw[16];       // pre-tunnel v6 default nexthop (wintun only)
    u32        esc6_if;
    s8         guid;              // adapter NetCfgInstanceId
    s8         ifname;            // "Local Area Connection N" (netsh v6)
    b32        v6ready;           // v6 stack up + address assigned
    s8         dns_old = {};      // NameServer before set_dns (absent = delete)
    s8         dns6_old = {};     // ...same for the Tcpip6 key
    b32        dns_set = 0;       // set_dns wrote the v4 key
    b32        dns6_set = 0;      // ...the v6 key
    HANDLE     quit;              // event: set to stop
    HANDLE     roam;              // endpoint moved -> routes need re-check
    u64        tsc_per_ms;        // calibrated rdtsc rate
    CRITICAL_SECTION lock;
    s8         log[32];
    u8         logmem[32][160];    // inline storage: ring must not eat perm
    i32        log_head = 0, log_len = 0;
};

static Tun G;

static CRITICAL_SECTION outlock;
static void tlog(s8 msg);

static void tlog_err(const char *what, DWORD gle)
{
    u8 mem[96];
    bufout b = {};
    b.buf = mem;
    b.cap = sizeof(mem);
    print(&b, what);
    print(&b, " err=");
    print(&b, (i64)gle);
    tlog(s8{b.buf, b.len});
}

static void tlog(s8 msg)
{
    EnterCriticalSection(&G.lock);
    u8 *slot = G.logmem[G.log_head];
    size n = msg.len < sizeof(G.logmem[0]) ? msg.len : sizeof(G.logmem[0]);
    memcpy(slot, msg.data, n);
    G.log[G.log_head] = s8{slot, n};
    G.log_head = (G.log_head + 1) % countof(G.log);
    if (G.log_len < countof(G.log)) G.log_len++;
    LeaveCriticalSection(&G.lock);
    // serialize the write itself: concurrent threads otherwise interleave
    // into the shared bufout — not just line-mixing but overlapping
    // memcpy into one buffer with corrupted len. Never nested the other
    // way round, so G.lock -> outlock is a consistent order
    EnterCriticalSection(&outlock);
    print(out, msg);
    print(out, "\n");
    flush(out);
    LeaveCriticalSection(&outlock);
}

static Peer *peer_by_pub(const u8 *pub)
{
    for (i32 i = 0; i < G.npeers; i++)
        if (!memcmp(G.peers[i].pub, pub, 32)) return G.peers + i;
    return 0;
}

static Peer *peer_by_tid(u32 tid)
{
    for (i32 i = 0; i < G.npeers; i++)
        if (G.peers[i].tid == (i32)tid) return G.peers + i;
    return 0;
}

// sockaddr_storage endpoint helpers (v4 or v6)
static u16 ep_port(const sockaddr_storage *e)
{
    return e->ss_family == AF_INET6 ? ((const sockaddr_in6 *)e)->sin6_port
                                  : ((const sockaddr_in *)e)->sin_port;
}

static void ep_set_port(sockaddr_storage *e, u16 nport)
{
    if (e->ss_family == AF_INET6) ((sockaddr_in6 *)e)->sin6_port = nport;
    else                          ((sockaddr_in *)e)->sin_port = nport;
}

static i32 ep_len(const sockaddr_storage *e)
{
    return e->ss_family == AF_INET6 ? sizeof(sockaddr_in6)
                                  : sizeof(sockaddr_in);
}

static b32 ep_same(const sockaddr_storage *a, const sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family) return false;
    if (a->ss_family == AF_INET6) {
        const sockaddr_in6 *x = (const sockaddr_in6 *)a;
        const sockaddr_in6 *y = (const sockaddr_in6 *)b;
        return !memcmp(&x->sin6_addr, &y->sin6_addr, 16)
            && x->sin6_port == y->sin6_port;
    }
    const sockaddr_in *x = (const sockaddr_in *)a;
    const sockaddr_in *y = (const sockaddr_in *)b;
    return x->sin_addr.s_addr == y->sin_addr.s_addr
        && x->sin_port == y->sin_port;
}

// transport socket for an endpoint's family (INVALID_SOCKET if absent)
static SOCKET ep_sock(const sockaddr_storage *e)
{
    return e->ss_family == AF_INET6 ? G.udp6 : G.udp;
}

static Peer *peer_for_dst(u32 dst)    // longest-prefix match in allowed IPs
{
    Peer *best = 0;
    u32 bestmask = 0;
    for (i32 i = 0; i < G.npeers; i++)
        for (i32 c = 0; c < G.peers[i].ncidrs; c++) {
            Cidr *cd = G.peers[i].cidrs + c;
            if ((dst & cd->mask) == cd->ip && (!best || cd->mask > bestmask)) {
                best = G.peers + i;
                bestmask = cd->mask;
            }
        }
    return best;
}

static Peer *peer_for_dst6(const u8 *dst)   // v6 longest-prefix, net-order dst
{
    Peer *best = 0;
    i32 bestplen = -1;
    for (i32 i = 0; i < G.npeers; i++)
        for (i32 c = 0; c < G.peers[i].ncidrs6; c++) {
            Cidr6 *cd = G.peers[i].cidrs6 + c;
            if (cd->plen <= bestplen) continue;
            i32 bit = 0;
            for (; bit < cd->plen; bit++) {
                i32 m = 0x80 >> (bit & 7);
                if ((dst[bit >> 3] & m) != (cd->net[bit >> 3] & m)) break;
            }
            if (bit == cd->plen) { best = G.peers + i; bestplen = cd->plen; }
        }
    return best;
}

// decrypted packet from peer p: its true IP length (padding stripped), or
// 0 when it is malformed or its source is not one of p's allowed IPs
// (cryptokey routing: a peer may only speak for addresses routed to it)
static u32 inner_len(Peer *p, const u8 *d, u32 n)
{
    if (n < 20) return 0;
    u32 len;
    if (d[0] >> 4 == 4) {
        len = (u32)d[2] << 8 | d[3];
        u32 ihl = (u32)(d[0] & 15) * 4;
        u32 src;
        memcpy(&src, d + 12, 4);
        // validate the declared lengths: the total must cover the header
        // the packet itself claims — forwarding a contradictory packet
        // hands the host tcpip stack a parser hazard
        if (ihl < 20 || len < ihl || peer_for_dst(ntohl(src)) != p) return 0;
    } else if (d[0] >> 4 == 6 && n >= 40) {
        len = 40 + ((u32)d[4] << 8 | d[5]);
        if (peer_for_dst6(d + 8) != p) return 0;
    } else {
        return 0;
    }
    return len <= n ? len : 0;
}

// cycle counters per pipeline stage (rdtsc; dumped via uapi "get=1")
static u64 prof_cycles[16], prof_count[16];
static u64 rdtsc()
{
    u64 v;
    __asm__ volatile ("rdtsc" : "=A"(v));
    return v;
}

// UDP send queue: producers hold G.lock; udpw_thread drains to the NIC so a
// blocking sendto never stalls the crypto path (SPSC ring, same as tapq)
enum { UQ = 128 };
static struct {
    volatile u32 head, tail;
    HANDLE have, room;
    sockaddr_storage dst[UQ];
    u32  len[UQ];
    u8   data[UQ][1600];
} uq;

// pending packets collected under G.lock and flushed after it is released,
// so a full ring applies backpressure to the producer thread instead of
// either deadlocking the crypto path or dropping packets in software
enum { MAXPEND = 8 };
typedef struct { sockaddr_storage dst; u32 len; u8 tap; u8 data[2048]; } PendPkt;
typedef struct { PendPkt p[MAXPEND]; i32 n; } PendQ;
static void pend_put(PendQ *q, const sockaddr_storage *to, const u8 *d,
                     u32 n, u8 tap);
static void pend_flush(PendQ *q);

// serialize each ring's producers (G.lock not held); one lock per ring so
// a stalled TAP writer does not also hold up UDP sends, and vice versa
static CRITICAL_SECTION uqlock, tqlock;

static void udpq_push(const sockaddr_storage *to, const u8 *d, u32 n)
{
    // slots are 1600; pend_put admits up to 2048 — bound here too or a
    // future caller overflows the ring silently
    if (n > sizeof(uq.data[0])) { prof_count[14]++; return; }
    EnterCriticalSection(&uqlock);
    u32 t = uq.tail;
    while (t - uq.head >= UQ) {
        if (WaitForSingleObject(uq.room, 250) == WAIT_TIMEOUT) {
            prof_count[13]++;               // writer stalled: drop
            LeaveCriticalSection(&uqlock);
            return;
        }
    }
    uq.dst[t % UQ] = *to;
    memcpy(uq.data[t % UQ], d, n);
    uq.len[t % UQ] = n;
    uq.tail = t + 1;
    if (t - uq.head == 0) SetEvent(uq.have);
    LeaveCriticalSection(&uqlock);
}

static DWORD WINAPI udpw_thread(void *)
{
    for (;;) {
        u32 h = uq.head;
        if (h == uq.tail) {
            if (WaitForSingleObject(uq.have, 500) != WAIT_OBJECT_0
                && WaitForSingleObject(G.quit, 0) == WAIT_OBJECT_0)
                return 0;
            continue;
        }
        u32 i = h % UQ;
        u64 t0 = rdtsc();
        sendto(ep_sock(&uq.dst[i]), (const char *)uq.data[i],
               uq.len[i], 0, (sockaddr *)&uq.dst[i],
               ep_len(&uq.dst[i]));
        prof_cycles[10] += rdtsc() - t0;
        prof_count[10]++;
        // free the slot before waking the producer: signaled first, it
        // can re-check, still see a full ring, and sleep through its
        // 250ms timeout with nobody left to signal it again
        b32 full = uq.tail - h >= UQ;
        uq.head = h + 1;
        if (full) SetEvent(uq.room);
    }
    return 0;
}

static void udp_send(Peer *p, const sockaddr_storage *to, const u8 *data,
                     i32 len, PendQ *pq)
{
    // only count what actually goes on the wire
    if (len <= (i32)sizeof(uq.data[0])) {
        pend_put(pq, to, data, (u32)len, 0);
        p->tx += len;
    }
}

static void drain_events(Peer *p, PendQ *pq)
{
    for (;;) {
        WgtOut o = {};
        if (wgt_poll_event(G.iface, (u32)p->tid, &o) || !o.kind) break;
        if ((o.kind == 1 || o.kind == 2) && p->ep_set) {
            udp_send(p, &p->ep, o.data, o.data_len, pq);
        }
        if (o.kind == 3) {
            p->up = true;
            p->last_hs = now_ms();
            tlog("peer handshake established\n");
        } else if (o.kind == 4) {
            tlog("peer connection expired, re-creating tunnel\n");
            wgt_tunnel_drop(G.iface, (u32)p->tid);
            p->tid = wgt_tunnel_new(G.iface, p->pub,
                                    p->has_psk ? p->psk : 0, p->keepalive, now_ms());
            p->up = false;
            WgtOut kick = {};
            wgt_initiate(G.iface, (u32)p->tid, now_ms(), &kick);
            if (kick.kind == 1 && p->ep_set)
                udp_send(p, &p->ep, kick.data, kick.data_len, pq);
            if (kick.data) wgt_buf_free(kick.data, kick.data_len);
        }
        if (o.data) wgt_buf_free(o.data, o.data_len);
    }
}

// TAP write queue: udp_thread produces, tapw_thread consumes (SPSC ring,
// signaled only on empty->nonempty / full->nonfull transitions)
enum { TQ = 64 };
static struct {
    volatile u32 head, tail;
    HANDLE have, room;
    u32  len[TQ];
    u8   data[TQ][2048];
} tq;

// producers: udp_thread (decrypted packets) and the tap reader (ND
// advertisements) — serialized on tqlock like udpq_push
static void tapq_push(const u8 *d, u32 n)
{
    if (n > sizeof(tq.data[0])) { prof_count[14]++; return; }
    EnterCriticalSection(&tqlock);
    u32 t = tq.tail;
    while (t - tq.head >= TQ) {
        if (WaitForSingleObject(tq.room, 250) == WAIT_TIMEOUT) {
            prof_count[12]++;               // writer stalled: drop
            LeaveCriticalSection(&tqlock);
            return;
        }
    }
    memcpy(tq.data[t % TQ], d, n);
    tq.len[t % TQ] = n;
    tq.tail = t + 1;
    if (t - tq.head == 0) SetEvent(tq.have);
    LeaveCriticalSection(&tqlock);
}

static void pend_put(PendQ *q, const sockaddr_storage *to, const u8 *d,
                     u32 n, u8 tap)
{
    if (q->n == MAXPEND || n > sizeof(q->p[0].data)) { prof_count[14]++; return; }
    PendPkt *p = q->p + q->n++;
    p->tap = tap;
    if (to) p->dst = *to;
    p->len = n;
    memcpy(p->data, d, n);
}

static void pend_flush(PendQ *q)
{
    for (i32 i = 0; i < q->n; i++)
        if (q->p[i].tap) tapq_push(q->p[i].data, q->p[i].len);
        else udpq_push(&q->p[i].dst, q->p[i].data, q->p[i].len);
    q->n = 0;
}

static DWORD WINAPI tapw_thread(void *)
{
    OVERLAPPED ov = {};
    ov.hEvent = CreateEventW(0, TRUE, FALSE, 0);
    for (;;) {
        u32 h = tq.head;
        if (h == tq.tail) {
            if (WaitForSingleObject(tq.have, 500) != WAIT_OBJECT_0
                && WaitForSingleObject(G.quit, 0) == WAIT_OBJECT_0)
                return 0;
            continue;
        }
        u32 i = h % TQ;
        DWORD w = 0;
        u64 t0 = rdtsc();
        if (G.wt_sess) {
            u8 *p = wt.send_alloc(G.wt_sess, tq.len[i]);
            if (p) {
                memcpy(p, tq.data[i], tq.len[i]);
                wt.send(G.wt_sess, p);
            }
        } else if (!WriteFile(G.tap, tq.data[i], tq.len[i], &w, &ov)
            && GetLastError() == ERROR_IO_PENDING) {
            // bounded completion wait: a wedged TAP write must not pin
            // shutdown. CancelIo only cancels the calling thread's I/O
            // before Vista — but this IS the issuing thread, so cancel
            // and leave rather than relying on TerminateThread, which
            // can catch a thread mid-HeapAlloc and orphan the heap lock
            for (;;) {
                if (WaitForSingleObject(ov.hEvent, 100) == WAIT_OBJECT_0) {
                    GetOverlappedResult(G.tap, &ov, &w, FALSE);
                    break;
                }
                if (WaitForSingleObject(G.quit, 0) == WAIT_OBJECT_0) {
                    CancelIo(G.tap);
                    WaitForSingleObject(ov.hEvent, 250);
                    return 0;
                }
            }
        }
        prof_cycles[11] += rdtsc() - t0;
        prof_count[11]++;
        b32 full = tq.tail - h >= TQ;               // see udpw_thread
        tq.head = h + 1;
        if (full) SetEvent(tq.room);
    }
    return 0;
}

// internet checksum accumulator (RFC 1071)
static u32 cksum_add(u32 s, const u8 *d, u32 n)
{
    for (u32 i = 0; i + 1 < n; i += 2) s += ((u32)d[i] << 8) + d[i + 1];
    if (n & 1) s += (u32)d[n - 1] << 8;
    return s;
}

// answer an ICMPv6 neighbor solicitation ourselves: XP's stack does ND
// even on the point-to-point TAP, so the remote end never sees packets
// until a neighbor entry exists (wireguard-nt's driver does the same)
static void nd_advertise(const u8 *ns, u32 n)
{
    if (n < 40 + 24) return;
    static const u8 zero[16] = {};
    if (!memcmp(ns + 8, zero, 16)) return;      // src :: = DAD probe
    const u8 *target = ns + 40 + 8;
    u8 na[72];
    memset(na, 0, sizeof(na));
    na[0] = 0x60; na[6] = 58; na[7] = 255;    // v6, icmpv6, hop 255
    memcpy(na + 8, target, 16);               // src = solicited target
    memcpy(na + 24, ns + 8, 16);              // dst = NS source
    na[4] = 0; na[5] = 32;                    // payload len
    u8 *ic = na + 40;
    ic[0] = 136;                              // neighbor advertisement
    ic[4] = 0x60;                             // flags: solicited|override
    memcpy(ic + 8, target, 16);
    ic[24] = 2; ic[25] = 1;                   // opt: target link-layer addr
    memcpy(ic + 26, "\x02\x77\x67\x78\x70\x6e", 6);   // fake local MAC
    u32 s = 0;
    u8 ph[8] = {0, 0, 0, 32, 0, 0, 0, 58};    // ulp len + nexthdr
    s = cksum_add(s, na + 8, 32);             // pseudo hdr: src, dst
    s = cksum_add(s, ph, 8);
    s = cksum_add(s, ic, 32);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    u16 c = (u16)~s;
    ic[2] = (u8)(c >> 8); ic[3] = (u8)c;
    tapq_push(na, sizeof(na));
}

// one IPv4/IPv6 packet off the tunnel device -> encrypt -> UDP (shared by
// the tap and wintun readers)
static void ingest_ip(const u8 *buf, u32 n, PendQ *pend)
{
    if (n < 20) return;
    u8 v = buf[0] >> 4;
    if (v != 4 && v != 6) return;
    prof_count[5]++;
    Peer *p;
    if (v == 4) {
        p = peer_for_dst(ntohl(*(const u32 *)(buf + 16)));
    } else {
        if (n < 40) return;
        const u8 *dst = buf + 24;
        if (dst[0] == 0xff) {                 // multicast
            // ff02::1:ffxx:xxxx + icmpv6 NS -> answer ND ourselves
            if (buf[6] == 58 && n >= 40 + 24 && (dst[1] & 15) == 2
                && dst[11] == 1 && dst[12] == 0xff && buf[40] == 135)
                nd_advertise(buf, n);
            return;
        }
        p = peer_for_dst6(dst);
    }
    u64 t0 = rdtsc();
    EnterCriticalSection(&G.lock);
    prof_cycles[6] += rdtsc() - t0;
    t0 = rdtsc();
    if (p && p->ep_set) {
        WgtOut o = {};
        i32 rc = wgt_encapsulate(G.iface, (u32)p->tid, now_ms(),
                                 buf, (i32)n, &o);
        prof_cycles[7] += rdtsc() - t0;
        t0 = rdtsc();
        if (!rc && o.kind == 1)
            udp_send(p, &p->ep, o.data, o.data_len, pend);
        if (o.data) wgt_buf_free(o.data, o.data_len);
    }
    prof_cycles[8] += rdtsc() - t0;
    LeaveCriticalSection(&G.lock);
    pend_flush(pend);
}

// UDP reader: datagram -> sanstun -> action (arg = SOCKET, one loop per
// family — v6 endpoints get their own AF_INET6 socket + loop)
static DWORD WINAPI udp_loop(void *arg)
{
    SOCKET udp = (SOCKET)(uptr)arg;
    // one queue per loop (v4 and v6 run this concurrently, and the flush
    // happens outside G.lock); heap, not stack: 17KB frame, no probes
    PendQ *pendp = (PendQ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                      sizeof(PendQ));
    if (!pendp) return 0;
    PendQ &pend = *pendp;
    u8 buf[2048];
    sockaddr_storage from;
    for (;;) {
        i32 flen = sizeof(from);
        u64 t0 = rdtsc();
        i32 n = recvfrom(udp, (char *)buf, sizeof(buf), 0, (sockaddr *)&from, &flen);
        prof_cycles[0] += rdtsc() - t0;
        if (n <= 0) {
            // shutdown closes the socket: exit instead of spinning
            if (WaitForSingleObject(G.quit, 0) == WAIT_OBJECT_0) break;
            Sleep(1);
            continue;                       // no spin on socket errors
        }
        prof_count[0]++;
        t0 = rdtsc();
        EnterCriticalSection(&G.lock);
        prof_cycles[1] += rdtsc() - t0;
        t0 = rdtsc();
        i64 now = now_ms();
        WgtRecv r = {};
        i32 rc;
        if (from.ss_family == AF_INET6) {
            sockaddr_in6 *f6 = (sockaddr_in6 *)&from;
            rc = wgt_udp_recv6(G.iface, (u8 *)&f6->sin6_addr,
                               ntohs(f6->sin6_port), buf, n, now, &r);
        } else {
            sockaddr_in *f4 = (sockaddr_in *)&from;
            rc = wgt_udp_recv(G.iface, (u8 *)&f4->sin_addr.s_addr,
                              ntohs(f4->sin_port), buf, n, now, &r);
        }
        prof_cycles[2] += rdtsc() - t0;
        t0 = rdtsc();
        if (!rc && r.kind == 5) {
            pend_put(&pend, &from, r.data, (u32)r.data_len, 0);
        } else if (!rc && r.kind >= 1 && r.kind <= 4) {
            Peer *p = r.kind == 1 ? peer_by_pub(r.peer_key) : peer_by_tid(r.tunnel);
            if (!p) {
                wgt_reject(G.iface, r.token);
            } else {
                WgtOut o = {};
                i32 ac = wgt_accept(G.iface, (u32)p->tid, r.token, now, &o);
                if (!ac) {
                    // endpoint may now be trusted to have moved here — but
                    // only on peer-authenticating messages: cookie replies
                    // (kind 3) are a DoS mitigation, not identity proof, and
                    // must not move the endpoint
                    if (r.kind != 3 && !ep_same(&p->ep, &from)) {
                        p->ep = from;
                        p->ep_set = true;
                        SetEvent(G.roam);
                    }
                    p->rx += n;
                    if (o.kind == 1) udp_send(p, &p->ep, o.data, o.data_len, &pend);
                    else if (o.kind == 2) {
                        // decrypted IP packet (zero-padded): hand to tap writer
                        u32 len = inner_len(p, o.data, (u32)o.data_len);
                        if (len) pend_put(&pend, 0, o.data, len, 1);
                        else prof_count[15]++;      // spoofed/malformed: drop
                    }
                }
                if (o.data) wgt_buf_free(o.data, o.data_len);
            }
        }
        if (r.data) wgt_buf_free(r.data, r.data_len);
        prof_cycles[3] += rdtsc() - t0;
        t0 = rdtsc();
        for (i32 i = 0; i < G.npeers; i++) drain_events(G.peers + i, &pend);
        prof_cycles[4] += rdtsc() - t0;
        LeaveCriticalSection(&G.lock);
        pend_flush(&pend);
    }
    HeapFree(GetProcessHeap(), 0, pendp);
    return 0;
}

// TAP reader: IP packet -> encrypt -> UDP.
// NRD overlapped reads stay armed so the driver copies packets into our
// buffers while the crypto path is busy; each completed read signals an
// event harvested with WaitForMultipleObjects.
enum { NRD = 8 };
static DWORD WINAPI tap_thread(void *)
{
    static PendQ pend;
    static u8 bufs[NRD][2048];
    static OVERLAPPED ovs[NRD];
    static HANDLE evs[NRD];
    for (i32 i = 0; i < NRD; i++) {
        evs[i] = CreateEventW(0, TRUE, FALSE, 0);
        ovs[i].hEvent = evs[i];
        if (!ReadFile(G.tap, bufs[i], sizeof(bufs[i]), 0, &ovs[i])
            && GetLastError() != ERROR_IO_PENDING) {
            tlog("tap read failed, stopping reader\n");
            return 0;
        }
    }
    HANDLE ws[NRD + 1];
    memcpy(ws, evs, sizeof(evs));
    ws[NRD] = G.quit;
    for (;;) {
        u64 t0 = rdtsc();
        DWORD k = WaitForMultipleObjects(NRD + 1, ws, FALSE, INFINITE);
        prof_cycles[5] += rdtsc() - t0;
        if (k == WAIT_OBJECT_0 + NRD) return 0;   // quit
        if (k < WAIT_OBJECT_0 || k >= WAIT_OBJECT_0 + NRD) return 0;
        k -= WAIT_OBJECT_0;
        DWORD n = 0;
        if (!GetOverlappedResult(G.tap, &ovs[k], &n, FALSE)) continue;
        ingest_ip(bufs[k], n, &pend);
        t0 = rdtsc();
        if (!ReadFile(G.tap, bufs[k], sizeof(bufs[k]), 0, &ovs[k])
            && GetLastError() != ERROR_IO_PENDING) {
            tlog("tap read failed, stopping reader\n");
            return 0;
        }
        prof_cycles[9] += rdtsc() - t0;
    }
}

// wintun reader: drain the session ring after its wait event fires
static DWORD WINAPI wintun_thread(void *)
{
    static PendQ pend;
    HANDLE evs[2] = { wt.wait_ev(G.wt_sess), G.quit };
    for (;;) {
        if (WaitForMultipleObjects(2, evs, FALSE, INFINITE) != WAIT_OBJECT_0)
            return 0;
        for (;;) {
            DWORD n = 0;
            u8 *pkt = wt.recv(G.wt_sess, &n);
            if (!pkt) break;
            ingest_ip(pkt, n, &pend);
            wt.recv_done(G.wt_sess, pkt);
        }
    }
}

// timers: drive handshake retries, rekey, keepalive
static DWORD WINAPI timer_thread(void *)
{
    static PendQ pend;
    for (;;) {
        if (WaitForSingleObject(G.quit, 100) == WAIT_OBJECT_0) return 0;
        EnterCriticalSection(&G.lock);
        i64 now = now_ms();
        for (i32 i = 0; i < G.npeers; i++) {
            Peer *p = G.peers + i;
            i64 dl = wgt_poll_timeout(G.iface, (u32)p->tid);
            if (dl >= 0 && dl <= now) {
                wgt_handle_timeout(G.iface, (u32)p->tid, now);
            }
            drain_events(p, &pend);
        }
        LeaveCriticalSection(&G.lock);
        pend_flush(&pend);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// control pipe: UAPI-ish text protocol
//   get=1\n\n -> dump, errno=0\n\n
//   down=1\n\n -> errno=0\n\n then shutdown
//   log=1\n\n -> recent log lines, errno=0\n\n

static void uapi_dump(bufout *b)
{
    // snapshot under the lock, format outside it: holding G.lock for
    // the whole dump starves packet threads under load, and barging
    // newcomers can starve this wait almost indefinitely
    i32 nsnap = G.npeers;                     // immutable after conf parse
    Peer *snap = (Peer *)HeapAlloc(GetProcessHeap(), 0, nsnap * sizeof(Peer));
    u8 pub[32], kb[44];   // not perm: this runs on every GUI poll
    i64 tsc;
    u64 cyc[16], cnt[16];
    EnterCriticalSection(&G.lock);
    wgt_iface_public(G.iface, pub);
    if (snap) {
        memcpy(snap, G.peers, nsnap * sizeof(Peer));
        i64 now = now_ms();
        for (i32 i = 0; i < nsnap; i++) {
            // Established fires only for the FIRST session; the
            // handshake-age timer ticks on every completion, rekey
            // included — turn it into the epoch the field carries
            i64 age = wgt_handshake_age_ms(G.iface, (u32)snap[i].tid, now);
            snap[i].last_hs = age >= 0 ? now - age : 0;
        }
    } else nsnap = 0;
    tsc = G.tsc_per_ms;
    memcpy(cyc, (void *)prof_cycles, sizeof(cyc));
    memcpy(cnt, (void *)prof_count, sizeof(cnt));
    LeaveCriticalSection(&G.lock);
    print(b, "private_key=");
    print(b, b64key(kb, G.conf->priv));
    print(b, "\npublic_key=");
    print(b, b64key(kb, pub));
    print(b, "\nlisten_port=");
    print(b, (i64)G.conf->listen);
    print(b, "\n");
    for (i32 i = 0; i < nsnap; i++) {
        Peer *p = snap + i;
        print(b, "public_key=");
        print(b, b64key(kb, p->pub));
        print(b, "\nendpoint=");
        if (p->ep_set && p->ep.ss_family == AF_INET6) {
            sockaddr_in6 *e6 = (sockaddr_in6 *)&p->ep;
            char a6[64];
            fmt6((u8 *)&e6->sin6_addr, a6);
            print(b, "[");
            print(b, a6);
            print(b, "]:");
            print(b, (i64)ntohs(e6->sin6_port));
        } else if (p->ep_set) {
            sockaddr_in *e4 = (sockaddr_in *)&p->ep;
            u32 a = ntohl(e4->sin_addr.s_addr);
            print(b, (i64)(a >> 24)); print(b, ".");
            print(b, (i64)(a >> 16 & 255)); print(b, ".");
            print(b, (i64)(a >> 8 & 255)); print(b, ".");
            print(b, (i64)(a & 255)); print(b, ":");
            print(b, (i64)ntohs(e4->sin_port));
        } else {
            print(b, "(none)");
        }
        print(b, "\nallowed_ip=");
        print(b, p->allowed);
        print(b, "\nlatest_handshake=");
        print(b, p->last_hs / 1000);
        print(b, "\ntransfer_rx=");
        print(b, (i64)p->rx);
        print(b, "\ntransfer_tx=");
        print(b, (i64)p->tx);
        print(b, "\npersistent_keepalive_interval=");
        print(b, (i64)p->keepalive);
        print(b, "\n");
    }
    print(b, "tsc_per_ms=");
    print(b, tsc);
    print(b, "\n");
    for (i32 i = 0; i < 16; i++) {
        print(b, "prof_");
        print(b, (i64)i);
        print(b, "=");
        print(b, (i64)cyc[i]);
        print(b, "/");
        print(b, (i64)cnt[i]);
        print(b, "\n");
    }
    print(b, "errno=0\n\n");
    if (snap) HeapFree(GetProcessHeap(), 0, snap);
}

static DWORD WINAPI pipe_conn(void *arg)
{
    HANDLE h = (HANDLE)arg;
    u8 cmd[256] = {};   // memcmp reads past n on short commands
    DWORD n = 0;
    if (!ReadFile(h, cmd, sizeof(cmd), &n, 0) || !n) {
        CloseHandle(h);
        return 0;
    }
    // big buffer: heap rather than stack (8KB frames are wasteful even
    // though the __alloca probe now makes them safe)
    u8 *reply = (u8 *)HeapAlloc(GetProcessHeap(), 0, 8192);
    if (!reply) {
        CloseHandle(h);
        return 0;
    }
    bufout b = {reply, 0, 8192, h};
    // clients send "verb\n\n": strip the newlines, then exact-match —
    // a 5-byte prefix test would treat "down=10" or "get=1extra" as valid
    DWORD v = n;
    while (v && cmd[v - 1] == '\n') v--;
    if (v == 5 && !memcmp(cmd, "get=1", 5)) {
        uapi_dump(&b);
    } else if (v == 6 && !memcmp(cmd, "down=1", 6)) {
        print(&b, "errno=0\n\n");
        SetEvent(G.quit);
    } else if (v == 5 && !memcmp(cmd, "log=1", 5)) {
        EnterCriticalSection(&G.lock);
        for (i32 i = 0; i < G.log_len; i++) {
            i32 k = (G.log_head - G.log_len + i + (i32)countof(G.log)) % (i32)countof(G.log);
            print(&b, G.log[k]);
            print(&b, "\n");
        }
        LeaveCriticalSection(&G.lock);
        print(&b, "errno=0\n\n");
    } else {
        print(&b, "errno=1\n\n");
    }
    DWORD w;
    WriteFile(h, b.buf, (DWORD)b.len, &w, 0);
    FlushFileBuffers(h);
    DisconnectNamedPipe(h);
    CloseHandle(h);
    HeapFree(GetProcessHeap(), 0, reply);
    return 0;
}

// \\.\pipe\wgxp-<name> — used by the server, the client, and shutdown
static void pipe_name(s8 name, wchar_t *wname)
{
    lstrcpyW(wname, L"\\\\.\\pipe\\wgxp-");
    i32 nl = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)name.data, (i32)name.len,
                                 wname + 14, 110);
    wname[14 + nl] = 0;
}

static DWORD WINAPI pipe_thread(void *)
{
    // own buffer for the name — no arena use here (shared perm is not thread-safe)
    wchar_t wname[128];
    pipe_name(G.conf->name, wname);
    // the UAPI dump carries the interface private key: restrict the
    // pipe to SYSTEM + Administrators — the default DACL would let
    // any local user read it
    SECURITY_ATTRIBUTES sa = {sizeof(sa), 0, FALSE};
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
        &sa.lpSecurityDescriptor, 0);
    // the first instance carries FILE_FLAG_FIRST_PIPE_INSTANCE so a
    // second "wg run" on the same conf fails here and quits — two
    // tunnels would silently split the shared UDP port's datagrams and
    // answer the same pipe. The flag must be dropped for further
    // instances since it denies them even in this process. h0 is closed
    // once the first real instance exists: an instance is connectable
    // the moment it's created, so a client can land on h0 while nothing
    // ever ConnectNamedPipe's it — it writes fine, then wedges forever
    // in FlushFileBuffers waiting for a server read that never comes.
    // Closing h0 only after the next instance exists keeps the pipe
    // non-empty, so a second process still loses the flag check.
    HANDLE h0 = CreateNamedPipeW(wname,
                                 PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                 PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                 8, 8192, 8192, 0, &sa);
    if (h0 == INVALID_HANDLE_VALUE) {
        const char *m = GetLastError() == ERROR_ACCESS_DENIED
                      ? "a tunnel with this name is already running\n"
                      : "CreateNamedPipe failed\n";
        tlog(s8{(u8 *)m, (size)strlen(m)});
        // any failure leaves the tunnel without its control pipe —
        // an uncontrollable tunnel shouldn't keep running
        SetEvent(G.quit);
        return 0;
    }
    for (;;) {
        HANDLE h = CreateNamedPipeW(wname, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                    8, 8192, 8192, 0, &sa);
        if (h == INVALID_HANDLE_VALUE) {
            tlog("CreateNamedPipe failed\n");
            return 0;
        }
        if (h0) {
            CloseHandle(h0);
            h0 = 0;
        }
        if (WaitForSingleObject(G.quit, 0) == WAIT_OBJECT_0) {
            CloseHandle(h);
            return 0;
        }
        ConnectNamedPipe(h, 0);
        HANDLE t = CreateThread(0, 0, pipe_conn, h, 0, 0);
        if (t) {
            CloseHandle(t);
        } else {
            // nobody will service this instance: an accepted client
            // left unread wedges forever in FlushFileBuffers
            DisconnectNamedPipe(h);
            CloseHandle(h);
        }
    }
    return 0;
}

static s8 uapi_call(Arena *a, s8 name, const char *cmd)
{
    wchar_t wname[128];
    pipe_name(name, wname);
    HANDLE h = INVALID_HANDLE_VALUE;
    for (i32 i = 0; i < 30 && h == INVALID_HANDLE_VALUE; i++) {
        // SQOS + IDENTIFICATION: the server can't impersonate this
        // client beyond identify-level if the pipe name was squatted
        h = CreateFileW(wname, GENERIC_READ | GENERIC_WRITE, 0, 0,
                        OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        0);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY) break;
            WaitNamedPipeW(wname, 2000);
        }
    }
    if (h == INVALID_HANDLE_VALUE) return s8{};
    DWORD w;
    // no FlushFileBuffers: it waits for the server to read, which is the
    // exact op that wedges forever on an unserviced instance. The write
    // itself lands in the pipe buffer; the peek loop below is bounded.
    WriteFile(h, cmd, (DWORD)strlen(cmd), &w, 0);
    u8  *rbuf = alloc<u8>(a, 1 << 16);
    DWORD got = 0;
    // bounded reply wait: a wedged tunnel must not hang show/down callers.
    // the reply can span several pipe messages — the server flushes its
    // buffer as it fills — so keep reading messages until the server
    // disconnects (PeekNamedPipe fails) instead of stopping at the first
    for (i32 i = 0; i < 200;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, 0, 0, 0, &avail, 0)) break;
        if (!avail) { Sleep(50); i++; continue; }
        if (got >= 1 << 16) break;
        DWORD rd = 0;
        if (!ReadFile(h, rbuf + got, (1 << 16) - got, &rd, 0) || !rd) break;
        got += rd;
    }
    CloseHandle(h);
    return s8{rbuf, (size)got};
}

// ---------------------------------------------------------------------------

// stash the key's prior NameServer into *old, then set the new value
static void set_dns_key(const wchar_t *key, u8 *flat, size n, s8 *old)
{
    HKEY k;
    if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, 0, 0, KEY_ALL_ACCESS, 0, &k, 0)) {
        u8 prev[256];
        DWORD olen = sizeof(prev), oty = 0;
        if (!RegQueryValueExA(k, "NameServer", 0, &oty, prev, &olen)
            && oty == REG_SZ && olen > 1)
            *old = copy(perm, s8{prev, (size)olen - 1});
        RegSetValueExA(k, "NameServer", 0, REG_SZ, flat, (DWORD)n + 1);
        RegCloseKey(k);
    }
}

static void set_dns(s8 guid, s8 dns)
{
    // HKLM\...\Tcpip[6]\Parameters\Interfaces\{guid} :
    // NameServer = space-separated addresses. v4 servers go to the
    // Tcpip key, v6 servers to Tcpip6 — the v4 key alone never programs
    // the v6 resolver. Entries are validated: a typoed address used to
    // land in NameServer verbatim and break resolution opaquely
    s8 cur = dns;
    u8 flat4[128], flat6[128];
    size n4 = 0, n6 = 0;
    for (s8 t = csv_next(&cur); t.len; t = csv_next(&cur)) {
        u32 ip, mask;
        u8 a6[16];
        b32 v6 = false;
        for (size k = 0; k < t.len; k++)
            if (t.data[k] == ':') { v6 = true; break; }
        b32 ok = v6 ? parse_ipv6(t, a6) >= 0
                    : (parse_ipv4(t, &ip, &mask) && ip != 0);
        if (!ok) {
            tlog("ignoring invalid DNS server: ");
            tlog(t);
            tlog("\n");
            continue;
        }
        u8 *flat = v6 ? flat6 : flat4;
        size *n = v6 ? &n6 : &n4;
        if (*n + t.len + 1 < 128) {
            memcpy(flat + *n, t.data, t.len); *n += t.len;
            flat[(*n)++] = ' ';
        }
    }
    wchar_t key[256];
    if (n4) {
        flat4[--n4] = 0;
        regpath_guid(key,
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\",
            guid, L"");
        set_dns_key(key, flat4, n4, &G.dns_old);
        G.dns_set = 1;
    }
    if (n6) {
        flat6[--n6] = 0;
        regpath_guid(key,
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\",
            guid, L"");
        set_dns_key(key, flat6, n6, &G.dns6_old);
        G.dns6_set = 1;
    }
}

// put back whatever one NameServer key held before set_dns
static void restore_dns_key(const wchar_t *key, s8 old)
{
    HKEY k;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_ALL_ACCESS, &k)) {
        if (old.len)
            RegSetValueExA(k, "NameServer", 0, REG_SZ, old.data,
                           (DWORD)old.len + 1);
        else
            RegDeleteValueA(k, "NameServer");
        RegCloseKey(k);
    }
}

static void restore_dns(s8 guid)
{
    wchar_t key[256];
    if (G.dns_set) {
        regpath_guid(key,
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\",
            guid, L"");
        restore_dns_key(key, G.dns_old);
    }
    if (G.dns6_set) {
        regpath_guid(key,
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\",
            guid, L"");
        restore_dns_key(key, G.dns6_old);
    }
}

// fetch the adapter list into a heap block; caller HeapFrees. The size
// is queried first — a fixed-cap static buffer returns
// ERROR_BUFFER_TOO_SMALL and drops every adapter on machines with more
// NICs than fit
static IP_ADAPTER_INFO *adapters()
{
    DWORD len = 0;
    // a NULL buffer always fails with ERROR_BUFFER_TOO_SMALL (111; mingw
    // doesn't define it) and the required size — no adapters means len
    // stays 0
    GetAdaptersInfo(0, &len);
    if (!len) return 0;
    IP_ADAPTER_INFO *info = (IP_ADAPTER_INFO *)HeapAlloc(GetProcessHeap(), 0, len);
    if (!info) return 0;
    if (GetAdaptersInfo(info, &len)) {
        HeapFree(GetProcessHeap(), 0, info);
        return 0;
    }
    return info;
}

// NetCfgInstanceId of the adapter with this ifindex (wintun path — the
// tap path enumerates the class key by ComponentId instead)
static s8 nic_guid_by_index(Arena *a, u32 want)
{
    IP_ADAPTER_INFO *info = adapters();
    if (!info) return s8{};
    s8 r = {};
    for (IP_ADAPTER_INFO *it = info; it; it = it->Next)
        if (it->Index == want) {
            r = copy(a, s8{(u8 *)it->AdapterName,
                           (size)strlen(it->AdapterName)});
            break;
        }
    HeapFree(GetProcessHeap(), 0, info);
    return r;
}

// adapter's DHCP_MASQ address arrives asynchronously; routes via the link's
// remote end can only be installed once the interface holds a real address
static u32 adapter_ready(s8 guid)
{
    IP_ADAPTER_INFO *info = adapters();
    if (!info) return 0;
    u32 r = 0;
    for (IP_ADAPTER_INFO *it = info; it; it = it->Next) {
        s8 gn = {(u8 *)it->AdapterName, (size)strlen(it->AdapterName)};
        if (!(gn == guid)) continue;
        char *ip = it->IpAddressList.IpAddress.String;
        if (!lstrcmpA(ip, "0.0.0.0") || !memcmp(ip, "169.254.", 8)) continue;
        r = it->Index;
        break;
    }
    HeapFree(GetProcessHeap(), 0, info);
    return r;
}

// adapter's connection name ("Local Area Connection N") — XP has no v6
// route/address APIs in iphlpapi, so everything v6 goes through netsh,
// which keys interfaces by this name rather than the NetCfgInstanceId
static s8 if_name(Arena *a, s8 guid)
{
    static const wchar_t pre[] =
        L"SYSTEM\\CurrentControlSet\\Control\\Network\\"
        L"{4D36E972-E325-11CE-BFC1-08002BE10318}\\";
    static const wchar_t suf[] = L"\\Connection";
    wchar_t path[160], *w = path;
    for (i32 i = 0; pre[i]; i++) *w++ = pre[i];
    wchar_t *gw = towide(a, guid);
    // guid is registry data; leave room for suf + NUL
    for (i32 i = 0; gw[i] && w < path + 140; i++) *w++ = gw[i];
    for (i32 i = 0; suf[i]; i++) *w++ = suf[i];
    *w = 0;
    HKEY k;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k)) return {};
    wchar_t name[128];
    DWORD len = sizeof(name), ty;
    LONG r = RegQueryValueExW(k, L"Name", 0, &ty, (LPBYTE)name, &len);
    RegCloseKey(k);
    if (r || ty != REG_SZ || len < 4) return {};
    return fromwide(a, name, len / 2 - 1);
}

// netsh interface <ctx> <args> — spawn and wait; returns exit code
static i32 netsh_ctx(const char *ctx, const char *args)
{
    char cmd[512];
    i32 l = 0;
    const char *p = "netsh.exe interface ";
    while (*p && l < 500) cmd[l++] = *p++;
    while (*ctx && l < 500) cmd[l++] = *ctx++;
    if (l < 500) cmd[l++] = ' ';
    while (*args && l < 500) cmd[l++] = *args++;
    cmd[l] = 0;
    STARTUPINFOA si = {}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessA(0, cmd, 0, 0, FALSE, CREATE_NO_WINDOW,
                        0, 0, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD rc = 1;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return (i32)rc;
}
static i32 netsh6(const char *args) { return netsh_ctx("ipv6", args); }

// MTU on the interface's ip interfaces: netsh set interface works on
// every NT6 stack (ipv4+ipv6) and on XP's ipv6; XP's v4 path can't set
// a live MTU — that's what tap_set_mtu's rebind is for. store=active
// keeps it runtime-only.
static void netsh_mtu(DWORD ifidx, u32 mtu)
{
    char cmd[96], *q = cmd;
    const char *pre = "set interface ";
    while (*pre) *q++ = *pre++;
    {
        char d[12]; i32 n = 0;
        for (DWORD i = ifidx ? ifidx : 1; i || !n; i /= 10)
            d[n++] = (char)('0' + i % 10);
        while (n) *q++ = d[--n];
    }
    const char *mid = " mtu=";
    while (*mid) *q++ = *mid++;
    {
        char d[8]; i32 n = 0;
        for (u32 i = mtu; i || !n; i /= 10) d[n++] = (char)('0' + i % 10);
        while (n) *q++ = d[--n];
    }
    const char *suf = " store=active";
    while (*suf) *q++ = *suf++;
    *q = 0;
    netsh_ctx("ipv4", cmd);
    netsh6(cmd);
}

// assign/remove the conf's v6 address on the adapter by friendly name;
// returns netsh's exit code (nonzero also covers "stack not installed",
// which the caller treats as the install trigger)
static i32 set_v6_addr(s8 name, const u8 *ip6, b32 add)
{
    char cmd[256], a6[64];
    fmt6(ip6, a6);
    i32 l = 0;
    const char *p = add ? "add address \"" : "delete address \"";
    while (*p) cmd[l++] = *p++;
    // cmd is 256; name is registry data — cap so the '" <v6>' fits
    for (size i = 0; i < name.len && l < 205; i++)
        cmd[l++] = (char)name.data[i];
    cmd[l++] = '"'; cmd[l++] = ' ';
    for (const char *s = a6; *s; s++) cmd[l++] = *s;
    cmd[l] = 0;
    return netsh6(cmd);
}

static void v6_route_cmd(char *cmd, const char *op, const u8 *m, u8 p, s8 name)
{
    char a6[64];
    fmt6(m, a6);
    i32 l = 0;
    for (const char *s = op; *s; s++) cmd[l++] = *s;
    for (const char *s = a6; *s; s++) cmd[l++] = *s;
    cmd[l++] = '/';
    if (p >= 100) cmd[l++] = (char)('0' + p / 100);
    if (p >= 10)  cmd[l++] = (char)('0' + (p / 10) % 10);
    cmd[l++] = (char)('0' + p % 10);
    cmd[l++] = ' '; cmd[l++] = '"';
    // callers' cmd[] is 256 and name is registry data — bound the copy
    for (size i = 0; i < name.len && l < 250; i++) cmd[l++] = (char)name.data[i];
    cmd[l++] = '"'; cmd[l] = 0;
}

// add/del an on-link v6 route on the adapter. Every cidr shorter than
// /128 installs as its two (plen+1) halves: strictly-longer prefixes are
// the only reliable way to outrank same-length RA-learned (RIO) routes
// on the LAN interface — and a /0 likewise becomes ::/1 + 8000::/1.
// add is delete-then-add so retries stay idempotent; returns the first
// nonzero netsh exit code.
static i32 v6_route(s8 name, const u8 *net, u8 plen, b32 add)
{
    u8 m[16];
    i32 n = plen == 128 ? 1 : 2, rc = 0;
    for (i32 i = 0; i < n; i++) {
        u8 p = plen == 128 ? 128 : (u8)(plen + 1);
        memcpy(m, net, 16);
        if (i) m[plen >> 3] |= (u8)(0x80 >> (plen & 7));
        char cmd[256];
        if (add) {
            v6_route_cmd(cmd, "delete route ", m, p, name);
            netsh6(cmd);
        }
        v6_route_cmd(cmd, add ? "add route " : "delete route ", m, p, name);
        i32 r = netsh6(cmd);
        if (r && !rc) rc = r;   // a failed first half must not be masked
    }
    return rc;
}

// forward rows for one allowed cidr; a /0 expands into the two /1 halves
// so a /32 endpoint exception still outranks it
static i32 cidr_rows(const Cidr *cd, MIB_IPFORWARDROW *rows, u32 nexthop, u32 ifidx)
{
    i32 n = (!cd->ip && !cd->mask) ? 2 : 1;
    for (i32 i = 0; i < n; i++) {
        MIB_IPFORWARDROW *r = rows + i;
        memset(r, 0, sizeof(*r));
        r->dwForwardDest = htonl(n == 2 ? i * 0x80000000u : cd->ip);
        r->dwForwardMask = htonl(n == 2 ? 0x80000000u : cd->mask);
        r->dwForwardNextHop = nexthop;
        r->dwForwardIfIndex = ifidx;
        // zero nexthop = on-link (wintun); Vista+ rejects INDIRECT with it
        r->dwForwardType = nexthop ? MIB_IPROUTE_TYPE_INDIRECT
                                 : MIB_IPROUTE_TYPE_DIRECT;
        r->dwForwardProto = MIB_IPPROTO_NETMGMT;
        r->dwForwardMetric1 = 1;
    }
    return n;
}

// remember the pre-tunnel default route; endpoints get a /32 exception so
// the tunnel's own UDP never routes back into itself
static void find_escape()
{
    if (G.esc_gw) return;
    // heap, not the shared perm arena: this runs on route_thread, and
    // arenas are not thread-safe. Size queries first so a route table
    // bigger than any fixed cap can't starve the escape discovery.
    DWORD len = 0;
    if (GetIpForwardTable(0, &len, FALSE) != ERROR_INSUFFICIENT_BUFFER)
        return;
    MIB_IPFORWARDTABLE *tab = (MIB_IPFORWARDTABLE *)
        HeapAlloc(GetProcessHeap(), 0, len);
    if (!tab) return;
    if (GetIpForwardTable(tab, &len, FALSE)) { HeapFree(GetProcessHeap(), 0, tab); return; }
    DWORD best = ~0u;
    for (DWORD i = 0; i < tab->dwNumEntries; i++) {
        MIB_IPFORWARDROW *r = tab->table + i;
        if (r->dwForwardDest || !r->dwForwardNextHop) continue;
        if (r->dwForwardMetric1 < best) {
            best = r->dwForwardMetric1;
            G.esc_gw = r->dwForwardNextHop;
            G.esc_if = r->dwForwardIfIndex;
        }
    }
    HeapFree(GetProcessHeap(), 0, tab);
    if (!G.esc_gw) return;
    // the escape interface's own address: needed to tell on-link
    // endpoints (which must go direct, not via the gateway)
    DWORD alen = 0;
    if (GetIpAddrTable(0, &alen, FALSE) != ERROR_INSUFFICIENT_BUFFER)
        return;
    MIB_IPADDRTABLE *atab = (MIB_IPADDRTABLE *)
        HeapAlloc(GetProcessHeap(), 0, alen);
    if (!atab) return;
    if (GetIpAddrTable(atab, &alen, FALSE)) { HeapFree(GetProcessHeap(), 0, atab); return; }
    for (DWORD i = 0; i < atab->dwNumEntries; i++) {
        MIB_IPADDRROW *a = atab->table + i;
        if (a->dwIndex != G.esc_if) continue;
        G.esc_ip = ntohl(a->dwAddr);
        G.esc_mask = ntohl(a->dwMask);
        break;
    }
    HeapFree(GetProcessHeap(), 0, atab);
}

static void escape_row(const sockaddr_in *ep, MIB_IPFORWARDROW *r)
{
    memset(r, 0, sizeof(*r));
    r->dwForwardDest = ep->sin_addr.s_addr;   // already network order
    r->dwForwardMask = 0xffffffffu;
    r->dwForwardIfIndex = G.esc_if;
    r->dwForwardProto = MIB_IPPROTO_NETMGMT;
    r->dwForwardMetric1 = 1;
    // an endpoint on the escape interface's own subnet goes direct:
    // routing it via the gateway hairpins bulk TCP into a dead end
    u32 eph = ntohl(ep->sin_addr.s_addr);
    if (G.esc_ip && (eph & G.esc_mask) == (G.esc_ip & G.esc_mask)) {
        r->dwForwardNextHop = htonl(G.esc_ip);
        r->dwForwardType = MIB_IPROUTE_TYPE_DIRECT;
    } else {
        r->dwForwardNextHop = G.esc_gw;
        r->dwForwardType = MIB_IPROUTE_TYPE_INDIRECT;
    }
}

// v6 escape: GetIpForwardTable2 rows are real MSVC-packed
// MIB_IPFORWARD_ROW2s (104-byte stride, first row 8 bytes into the
// table). find the lowest-metric ::/0 row with a v6 nexthop
static void find_escape6()
{
    if (G.esc6_if) return;
    void *tp = 0;
    if (wt.fwd_table2(AF_INET6, &tp)) return;
    u8 *tab = (u8 *)tp;
    u32 n = *(u32 *)tab;
    u8 *r = tab + 8;
    u32 best = ~0u;
    static const u8 zero[16] = {};
    for (u32 i = 0; i < n; i++, r += 104) {
        if (*(u16 *)(r + 12) != AF_INET6 || r[40]) continue;   // not ::/0
        if (*(u16 *)(r + 44) != AF_INET6) continue;
        if (!memcmp(r + 52, zero, 16)) continue;               // on-link, no gw
        u32 m = *(u32 *)(r + 84);                              // Metric
        if (m < best) {
            best = m;
            G.esc6_if = *(u32 *)(r + 8);
            memcpy(G.esc6_gw, r + 52, 16);
        }
    }
    wt.free_mib(tab);
}

// ifindex of the best on-link (nexthop ::) v6 route containing dst,
// excluding the tunnel's own interface; 0 = dst is not on-link anywhere
static u32 v6_onlink_if(const u8 *dst)
{
    void *tp = 0;
    if (wt.fwd_table2(AF_INET6, &tp)) return 0;
    u8 *tab = (u8 *)tp;
    u32 n = *(u32 *)tab;
    u8 *r = tab + 8;
    u32 ifidx = 0;
    u8 bestplen = 0;
    static const u8 zero[16] = {};
    for (u32 i = 0; i < n; i++, r += 104) {
        if (*(u16 *)(r + 12) != AF_INET6) continue;
        u8 plen = r[40];
        // PrefixLength is a BYTE: a malformed row >128 reads dst[] OOB
        if (!plen || plen > 128 || plen <= bestplen) continue;
        if (*(u16 *)(r + 44) != AF_INET6) continue;
        if (memcmp(r + 52, zero, 16)) continue;                // has a gateway
        if (*(u32 *)(r + 8) == G.if_index) continue;           // tunnel iface
        const u8 *net = r + 20;
        i32 bit = 0;
        for (; bit < plen; bit++) {
            i32 m = 0x80 >> (bit & 7);
            if ((dst[bit >> 3] & m) != (net[bit >> 3] & m)) break;
        }
        if (bit == plen) { bestplen = plen; ifidx = *(u32 *)(r + 8); }
    }
    wt.free_mib(tab);
    return ifidx;
}

// /128 endpoint escape row: direct (on-link) when gw is null, else via gw
static void escape6_row(u8 *r, const u8 *addr, u32 ifidx, const u8 *gw)
{
    wt.init_fwd2(r);
    *(u32 *)(r + 8)  = ifidx;              // ifindex alone suffices
    *(u16 *)(r + 12) = AF_INET6;
    memcpy(r + 20, addr, 16);
    r[40]            = 128;
    *(u16 *)(r + 44) = AF_INET6;
    if (gw) memcpy(r + 52, gw, 16);        // else :: = on-link
    *(u32 *)(r + 88) = 3;
    r[94] = r[95] = 1;
}

// install a route per allowed cidr via the link's remote end, retrying
// until the adapter is ready; a roaming endpoint is not re-resolved —
// wg down/up refreshes it
static DWORD WINAPI route_thread(void *)
{
    i32 allok = 0;
    b32 settled = 0;
    for (i32 tries = 0;; tries++) {
        // roam sets G.roam for an immediate pass; otherwise poll —
        // faster while still converging, slower once settled
        HANDLE ws[2] = {G.quit, G.roam};
        DWORD w = WaitForMultipleObjects(2, ws, FALSE,
                                         settled ? 2000 : 250);
        if (w == WAIT_OBJECT_0) return 0;
        // retry inside the loop: the default route may land with DHCP
        // after we start (both calls early-out once their gateway is
        // known, so the repeat cost is a table dump)
        find_escape();
        if (G.wt_sess) find_escape6();
        // wintun adapters carry their address from boot; the TAP path has
        // to wait for the fake DHCP lease to land
        u32 idx = G.wt_sess ? G.if_index : adapter_ready(G.guid);
        if (!idx) continue;
        if (!G.if_index) netsh_mtu(idx, G.conf->mtu);   // covers XP's v6
        G.if_index = idx;
        allok = 1;
        if (G.conf->plen6 && !G.v6ready) {
            if (G.wt_sess) {
                // Vista+: real API, no stack install needed
                if (wintun_set_addr6(G.wt_luid, idx, G.conf->ip6,
                                     G.conf->plen6)) {
                    G.v6ready = true;
                } else {
                    if (!tries) tlog("v6 addr failed\n");
                    allok = 0;
                }
            } else {
                EnterCriticalSection(&G.lock);
                if (!G.ifname.len) G.ifname = if_name(perm, G.guid);
                LeaveCriticalSection(&G.lock);
                // the add itself is the probe: XP ships v6 uninstalled, so
                // a failure triggers `install` (no-op when present) and the
                // retry loop converges once the stack binds to the adapter.
                // It spawns netsh, so a persistently-failing add must not
                // run every pass — throttle it like the install below
                i32 rc = -1;
                if (G.ifname.len && !(tries % (tries < 240 ? 10 : 40)))
                    rc = set_v6_addr(G.ifname, G.conf->ip6, true);
                if (!rc) {
                    G.v6ready = true;
                } else {
                    // bound the install spawning: this used to exit the
                    // loop at 240 tries, but the thread must stay alive
                    // for roams — retry installs ~10s apart instead
                    if (!(tries % 40)) netsh6("install");
                    static b32 logged;
                    if (!logged) {
                        logged = true;
                        u8 mem[128]; bufout b = {};
                        b.buf = mem; b.cap = sizeof(mem);
                        print(&b, "v6 addr on \"");
                        print(&b, G.ifname);
                        print(&b, "\" rc=");
                        print(&b, (i64)rc);
                        tlog(s8{b.buf, b.len});
                    }
                    allok = 0;
                }
            }
        }
        for (i32 i = 0; i < G.conf->npeers; i++) {
            Peer *p = G.peers + i;
            // snapshot the endpoint under the lock: udp_loop rewrites it
            // on roam and a torn read would install a route for garbage
            sockaddr_storage ep;
            EnterCriticalSection(&G.lock);
            ep = p->ep;
            LeaveCriticalSection(&G.lock);
            u32 eph = ep.ss_family == AF_INET
                    ? ntohl(((sockaddr_in *)&ep)->sin_addr.s_addr) : 0;
            if (eph && (eph >> 24) != 127 && G.esc_gw) {   // no /32 for loopback
                // roamed? the old endpoint's /32 would leak forever
                if (p->esc_ours && p->esc_addr != eph) {
                    sockaddr_in oe = {};
                    oe.sin_family = AF_INET;
                    oe.sin_addr.s_addr = htonl(p->esc_addr);
                    MIB_IPFORWARDROW old;
                    escape_row(&oe, &old);
                    DeleteIpForwardEntry(&old);
                    p->esc_ours = 0;
                }
                MIB_IPFORWARDROW r;
                escape_row((sockaddr_in *)&ep, &r);
                DWORD gle = CreateIpForwardEntry(&r);
                if (!gle) { p->esc_ours = 1; p->esc_addr = eph; }
                else if (gle != ERROR_OBJECT_ALREADY_EXISTS) {
                    allok = 0;
                    if (tries == 0) tlog_err("escape route failed", gle);
                }
            } else if (G.wt_sess && ep.ss_family == AF_INET6) {
                // v6 endpoint escape (Vista+ only — XP has no v6 route
                // API). Link-local is on-link on its scope; an address
                // under a LAN on-link prefix goes direct; anything else
                // needs the v6 default gateway
                const sockaddr_in6 *e6 = (const sockaddr_in6 *)&ep;
                const u8 *a = e6->sin6_addr.u.Byte;
                // roamed? drop the escape for the previous endpoint —
                // but only if we created it: a pre-existing row is not
                // ours to delete. Either way forget it so the new
                // endpoint gets a fresh escape below
                if (p->esc6_if && memcmp(p->esc6_addr, a, 16)) {
                    if (p->esc6_ours) {
                        u8 old[112];
                        escape6_row(old, p->esc6_addr, p->esc6_if,
                                    p->esc6_gwd ? G.esc6_gw : 0);
                        wt.delete_fwd2(old);
                    }
                    p->esc6_if = 0;
                    p->esc6_ours = 0;
                }
                b32 loop6 = !memcmp(a, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1", 16);
                if (!loop6 && !p->esc6_if) {
                    u32 ifx = 0; b32 gwd = 0;
                    if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
                        ifx = e6->sin6_scope_id ? e6->sin6_scope_id
                                                : G.esc6_if;
                    else if ((ifx = v6_onlink_if(a))) ;
                    else if (G.esc6_if) { ifx = G.esc6_if; gwd = 1; }
                    if (ifx) {
                        u8 row[112];
                        escape6_row(row, a, ifx, gwd ? G.esc6_gw : 0);
                        DWORD gle = wt.create_fwd2(row);
                        if (!gle || gle == ERROR_OBJECT_ALREADY_EXISTS) {
                            p->esc6_if = ifx;
                            p->esc6_gwd = gwd;
                            p->esc6_ours = !gle;
                            memcpy(p->esc6_addr, a, 16);
                        } else {
                            allok = 0;
                            if (!tries) tlog_err("v6 escape route failed",
                                                 gle);
                        }
                    }
                }
            }
            for (i32 k = 0; k < p->ncidrs; k++) {
                if (G.wt_sess) {
                    u8 rows[2][112];
                    i32 n = cidr_rows2(p->cidrs + k, rows, G.wt_luid, idx);
                    for (i32 j = 0; j < n; j++) {
                        DWORD gle = wt.create_fwd2(rows[j]);
                        if (!gle) p->cidr_own |= (u16)(1 << (k * 2 + j));
                        else if (gle != ERROR_OBJECT_ALREADY_EXISTS) {
                            allok = 0;
                            if (tries == 0) tlog_err("cidr route failed", gle);
                        }
                    }
                } else {
                    MIB_IPFORWARDROW rows[2];
                    i32 n = cidr_rows(p->cidrs + k, rows, htonl(G.tun_remote), idx);
                    for (i32 j = 0; j < n; j++) {
                        DWORD gle = CreateIpForwardEntry(rows + j);
                        if (!gle) p->cidr_own |= (u16)(1 << (k * 2 + j));
                        else if (gle != ERROR_OBJECT_ALREADY_EXISTS) {
                            allok = 0;
                            if (tries == 0) tlog_err("cidr route failed", gle);
                        }
                    }
                }
            }
            if (G.v6ready) {
                for (i32 k = 0; k < p->ncidrs6; k++) {
                    if (G.wt_sess) {
                        u8 rows[2][112];
                        i32 n = cidr6_rows2(p->cidrs6 + k, rows,
                                            G.wt_luid, idx);
                        for (i32 j = 0; j < n; j++) {
                            DWORD gle = wt.create_fwd2(rows[j]);
                            if (!gle) p->cidr6_own |= (u16)(1 << (k * 2 + j));
                            else if (gle != ERROR_OBJECT_ALREADY_EXISTS) {
                                allok = 0;
                                if (!tries)
                                    tlog_err("cidr6 route failed", gle);
                            }
                        }
                    } else {
                        // each half is a netsh delete+add — two process
                        // launches, so only retry halves not yet installed.
                        // XP has no v6 route query API: re-issuing them is
                        // the only probe, so re-verify installed halves
                        // every 240th pass (~8min settled) — an externally
                        // flushed route would otherwise never come back
                        i32 nh = p->cidrs6[k].plen == 128 ? 1 : 2;
                        u16 want = (u16)(((1 << nh) - 1) << (k * 2));
                        if ((p->cidr6_own & want) != want || !(tries % 240)) {
                            i32 rc = v6_route(G.ifname, p->cidrs6[k].net,
                                              p->cidrs6[k].plen, true);
                            if (!rc) p->cidr6_own |= want;
                            else {
                                // a failed probe clears the bits so the
                                // next pass fast-retries the missing half
                                p->cidr6_own &= (u16)~want;
                                allok = 0;
                                if (!tries)
                                    tlog_err("cidr6 route failed",
                                             (DWORD)rc);
                            }
                        }
                    }
                }
            }
        }
        settled = allok;
        if (allok) continue;
        if (tries == 240) tlog("route add timed out\n");
    }
}

static i32 cmd_run(Conf *c)
{
    WSAData wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) die("WSAStartup failed\n");

    memset(&G, 0, sizeof(G));
    InitializeCriticalSection(&G.lock);
    InitializeCriticalSection(&uqlock);
    InitializeCriticalSection(&tqlock);
    InitializeCriticalSection(&outlock);
    G.quit = CreateEventW(0, TRUE, FALSE, 0);
    G.roam = CreateEventW(0, FALSE, FALSE, 0);
    G.conf = c;

    // tunnel device: wintun when its DLL resolves (Vista+), else TAP
    HANDLE tap = 0;
    u32 local = c->ip, mask = c->mask, remote;
    s8 guid = {};
    if (wintun_load()) {
        const wchar_t *wname = towide(perm, c->name);
        WTA ad = wt.open(wname);
        if (!ad) ad = wt.create(wname, L"WireGuardXP", 0);
        if (!ad) die("WintunCreateAdapter failed\n");
        G.wt_ad = ad;
        G.wt_sess = wt.start(ad, 4 << 20);
        if (!G.wt_sess) die("WintunStartSession failed\n");
        u64 luid = 0;
        wt.luid(ad, &luid);
        G.wt_luid = luid;
        DWORD ifidx = 0;
        if (wt.luid_to_index(&luid, &ifidx) || !ifidx)
            die("wintun adapter has no ifindex\n");
        G.if_index = ifidx;
        wintun_reconcile(luid);
        if (local && !wintun_set_addr(luid, ifidx, local, mask))
            tlog("CreateUnicastIpAddressEntry failed\n");
        netsh_mtu(ifidx, c->mtu);
        remote = 0;                     // on-link: v1 route API wants a
                                        // zero nexthop (own address gets
                                        // ERROR_BAD_ARGUMENTS on Vista+)
        guid = nic_guid_by_index(perm, ifidx);
    } else {
        guid = tap_guid(perm, c->adapter);
        if (!guid.data) die("no TAP-Windows adapter found\n");
        // CONFIG_TUN + DHCP_MASQ + adapter_ready all key on a v4 address;
        // a v6-only conf can't drive the TAP path (wintun can)
        if (!local) die("TAP path needs an IPv4 Address\n");
        // false -> registry MTU lands on the next adapter bind instead
        if (!tap_set_mtu(guid, c->mtu))
            tlog("MTU applies on next adapter restart\n");
        tap = tap_open(guid);
        if (tap == INVALID_HANDLE_VALUE) die("cannot open TAP device\n");
        // force a fresh DHCP discover below: an old lease would persist
        // through a mere handle close, and the option set wouldn't apply
        u32 media0 = 0;
        tap_ioctl(tap, TAP_IOCTL_SET_MEDIA_STATUS, &media0, 4, 0, 0);
        u8 ver[64] = {};
        tap_ioctl(tap, TAP_IOCTL_GET_VERSION, 0, 0, ver, sizeof(ver));
        // TUN subnet mode: {local, network, netmask} — all in network order
        u32 ep[3] = {htonl(local), htonl(local & mask), htonl(mask)};
        if (!tap_ioctl(tap, TAP_IOCTL_CONFIG_TUN, ep, sizeof(ep), 0, 0))
            die("CONFIG_TUN failed\n");

        // adapter is DHCP-enabled: arm the driver's built-in DHCP server so
        // it hands us `local`; a static AddIPAddress is dropped on DHCP renew.
        // Mixed ioctl endianness (tap-windows6 dhcp.c/device.c): addresses
        // go on the wire raw so they must be network order, but the driver
        // applies htonl to the lease itself — passing it pre-swapped put a
        // byte-swapped ~68-year lease on the wire instead of one year
        remote = (local & mask) | (~mask & 0xfffffffe); // last usable, fake gw
        u32 dm[4] = {htonl(local), htonl(mask), htonl(remote), 31536000};
        if (!tap_ioctl(tap, TAP_IOCTL_CONFIG_DHCP_MASQ, dm, sizeof(dm), 0, 0))
            tlog("DHCP_MASQ failed, adapter may not get an address\n");

        // DHCP option 26 (interface MTU) in the masq lease — must precede
        // SET_MEDIA_STATUS so the very first discover carries it
        u8 dopt[] = {26, 2, (u8)(c->mtu >> 8), (u8)c->mtu, 0xff};
        tap_ioctl(tap, TAP_IOCTL_CONFIG_DHCP_SET_OPT, dopt, sizeof(dopt), 0, 0);

        u32 media = 1;
        if (!tap_ioctl(tap, TAP_IOCTL_SET_MEDIA_STATUS, &media, 4, 0, 0))
            die("SET_MEDIA_STATUS failed\n");
    }

    G.guid = guid;
    if (c->dns.len && guid.data) set_dns(guid, c->dns);

    // UDP socket
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (udp == INVALID_SOCKET) die("socket failed\n");
    // exclusive bind: without it any local process can SO_REUSEADDR the
    // same port and hijack an indeterminate share of the tunnel's
    // datagrams (no special privileges needed). Available since NT4SP4,
    // admin-only on XP — which the tunnel always is
    {
        i32 excl = 1;
        setsockopt(udp, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   (const char *)&excl, 4);
    }
    {
        // don't let an ICMP port-unreachable poison the socket: a
        // recorded WSAECONNRESET otherwise latches recvfrom indefinitely
        DWORD b = FALSE, ret = 0;
        WSAIoctl(udp, SIO_UDP_CONNRESET, &b, sizeof(b), 0, 0, &ret, 0, 0);
    }
    // a VPN transport socket bursts hard: 256KB holds ~180 datagrams,
    // one scheduler slice against a line-rate flood and the peer's
    // window of packets is dropped wholesale (CI loopback test showed
    // ~1% delivery under a 28MB blast)
    i32 sbuf = 4 << 20;
    setsockopt(udp, SOL_SOCKET, SO_RCVBUF, (const char *)&sbuf, 4);
    setsockopt(udp, SOL_SOCKET, SO_SNDBUF, (const char *)&sbuf, 4);
    sockaddr_in bind_addr = {};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons((u16)c->listen);
    if (bind(udp, (sockaddr *)&bind_addr, sizeof(bind_addr)))
        die("UDP bind failed\n");
    i32 blen = sizeof(bind_addr);
    if (!getsockname(udp, (sockaddr *)&bind_addr, &blen))
        c->listen = ntohs(bind_addr.sin_port);

    // runtime state
    u8 seed[32];
    rand32(seed);
    G.iface = wgt_iface_new(seed, c->priv, now_ms());
    if (!G.iface) die("wgt_iface_new failed\n");
    G.tap = tap;
    G.udp = udp;
    G.tun_remote = remote;
    G.npeers = c->npeers;
    G.peers = alloc<Peer>(perm, c->npeers);
    for (i32 i = 0; i < c->npeers; i++) {
        (PeerCfg &)G.peers[i] = c->peers[i];
        Peer *p = G.peers + i;
        if (p->endpoint.len) {
            // split host:port — "[v6]:port" or "host[:port]" — resolve
            s8 host, port;
            if (p->endpoint.data[0] == '[') {
                size rb = 0;
                while (rb < p->endpoint.len && p->endpoint.data[rb] != ']')
                    rb++;
                host = s8{p->endpoint.data + 1, rb ? rb - 1 : 0};
                port = rb + 1 < p->endpoint.len
                     ? s8{p->endpoint.data + rb + 2, p->endpoint.len - rb - 2}
                     : s8{};
            } else {
                size colon = p->endpoint.len;
                while (colon && p->endpoint.data[colon - 1] != ':') colon--;
                host = s8{p->endpoint.data, colon ? colon - 1 : 0};
                port = colon ? s8{p->endpoint.data + colon,
                                  p->endpoint.len - colon}
                             : s8{};
            }
            addrinfo *ai = 0;
            u8 hbuf[128];
            if (host.len && host.len < sizeof(hbuf)) {
                memcpy(hbuf, host.data, host.len);
                hbuf[host.len] = 0;
                if (!getaddrinfo((char *)hbuf, 0, 0, &ai) && ai) {
                    for (addrinfo *it = ai; it; it = it->ai_next) {
                        if (it->ai_family != AF_INET
                            && it->ai_family != AF_INET6) continue;
                        memcpy(&p->ep, it->ai_addr, (size)it->ai_addrlen);
                        p->ep_set = true;
                        break;
                    }
                    freeaddrinfo(ai);
                }
            }
            if (!p->ep_set) die("cannot resolve Endpoint\n");
            // no :port or a bad/out-of-range one used to leave sin_port
            // at 0 (or wrap past 65535) -> handshakes to :0 that can
            // never establish
            i64 pv;
            if (!port.len || !parse_int(port, &pv) || pv <= 0 || pv > 65535)
                die("bad or missing port in Endpoint\n");
            ep_set_port(&p->ep, htons((u16)pv));
        }
    }
    // AF_INET6 transport: required by v6 endpoints, but also wanted
    // whenever we listen — endpointless roaming peers can otherwise never
    // reach us over IPv6 even though ListenPort is set. The v6 stack may
    // still be installing on XP, so retry past the netsh call; a missing
    // stack is fatal only when a configured v6 endpoint demands it
    b32 must6 = 0, want6 = c->listen != 0;
    for (i32 i = 0; i < G.npeers; i++)
        if (G.peers[i].ep.ss_family == AF_INET6) { want6 = 1; must6 = 1; }
    G.udp6 = INVALID_SOCKET;
    if (want6) {
        for (i32 k = 0; k < 4 && G.udp6 == INVALID_SOCKET; k++) {
            G.udp6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            // netsh install is a persistent system-wide change: force it
            // only when a configured v6 endpoint demands the stack, not
            // merely because ListenPort is set
            if (G.udp6 == INVALID_SOCKET && must6) {
                netsh6("install");
                Sleep(500);
            }
        }
        if (G.udp6 == INVALID_SOCKET) {
            if (must6) die("IPv6 endpoint but no IPv6 stack\n");
            tlog("no IPv6 stack, listening on IPv4 only\n");
        }
    }
    if (G.udp6 != INVALID_SOCKET) {
        {
            i32 excl = 1;
            setsockopt(G.udp6, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                       (const char *)&excl, 4);
        }
        DWORD b = FALSE, ret = 0;
        WSAIoctl(G.udp6, SIO_UDP_CONNRESET, &b, sizeof(b), 0, 0, &ret, 0, 0);
        i32 sbuf = 4 << 20;
        setsockopt(G.udp6, SOL_SOCKET, SO_RCVBUF, (const char *)&sbuf, 4);
        setsockopt(G.udp6, SOL_SOCKET, SO_SNDBUF, (const char *)&sbuf, 4);
        sockaddr_in6 b6 = {};
        b6.sin6_family = AF_INET6;
        b6.sin6_port = htons((u16)c->listen);
        if (bind(G.udp6, (sockaddr *)&b6, sizeof(b6)))
            die("UDPv6 bind failed\n");
    }

    for (i32 i = 0; i < G.npeers; i++) {
        Peer *p = G.peers + i;
        p->tid = wgt_tunnel_new(G.iface, p->pub, p->has_psk ? p->psk : 0,
                                p->keepalive, now_ms());
        if (p->tid <= 0) die("wgt_tunnel_new failed\n");
    }
    tq.have = CreateEventW(0, FALSE, FALSE, 0);
    tq.room = CreateEventW(0, FALSE, FALSE, 0);
    uq.have = CreateEventW(0, FALSE, FALSE, 0);
    uq.room = CreateEventW(0, FALSE, FALSE, 0);

    // kick off handshakes toward configured endpoints
    {
        static PendQ pend;
        for (i32 i = 0; i < G.npeers; i++) {
            Peer *p = G.peers + i;
            if (!p->ep_set) continue;
            WgtOut o = {};
            wgt_initiate(G.iface, (u32)p->tid, now_ms(), &o);
            if (o.kind == 1) udp_send(p, &p->ep, o.data, o.data_len, &pend);
            if (o.data) wgt_buf_free(o.data, o.data_len);
        }
        pend_flush(&pend);
    }

    {   // calibrate rdtsc (cycles per millisecond)
        u64 a = rdtsc();
        Sleep(200);
        G.tsc_per_ms = (rdtsc() - a) / 200;
        if (!G.tsc_per_ms) G.tsc_per_ms = 1;
    }

    tlog("tunnel up\n");
    HANDLE t1 = CreateThread(0, 0, udp_loop, (void *)(uptr)G.udp, 0, 0);
    HANDLE t2 = CreateThread(0, 0, G.wt_sess ? wintun_thread : tap_thread, 0, 0, 0);
    HANDLE t3 = CreateThread(0, 0, timer_thread, 0, 0, 0);
    HANDLE t4 = CreateThread(0, 0, pipe_thread, 0, 0, 0);
    HANDLE t5 = CreateThread(0, 0, tapw_thread, 0, 0, 0);
    HANDLE t6 = CreateThread(0, 0, udpw_thread, 0, 0, 0);
    HANDLE t7 = CreateThread(0, 0, route_thread, 0, 0, 0);
    HANDLE t8 = G.udp6 != INVALID_SOCKET
              ? CreateThread(0, 0, udp_loop, (void *)(uptr)G.udp6, 0, 0) : 0;
    // every one of these is essential: a silently missing reader or
    // timer degrades the tunnel in ways that look like network failure
    if (!t1 || !t2 || !t3 || !t4 || !t5 || !t6 || !t7
        || (G.udp6 != INVALID_SOCKET && !t8))
        die("CreateThread failed\n");
    WaitForSingleObject(G.quit, INFINITE);
    // wake anything blocked: closing the sockets fails recvfrom, and a
    // dummy connect unblocks pipe_thread's ConnectNamedPipe (its loop
    // head re-checks quit). Join before route cleanup: TerminateThread
    // can catch a thread mid-HeapAlloc and the netsh CreateProcess
    // below then deadlocks on the orphaned heap lock.
    closesocket(G.udp);
    G.udp = INVALID_SOCKET;
    if (G.udp6 != INVALID_SOCKET) { closesocket(G.udp6); G.udp6 = INVALID_SOCKET; }
    {
        wchar_t wname[128];
        pipe_name(c->name, wname);
        HANDLE hc = CreateFileW(wname, GENERIC_READ | GENERIC_WRITE, 0, 0,
                                OPEN_EXISTING, 0, 0);
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
    }
    HANDLE ts[8] = {t1, t2, t3, t4, t5, t6, t7, t8};
    i32 nts = 0;
    for (i32 i = 0; i < 8; i++) if (ts[i]) ts[nts++] = ts[i];
    if (nts) WaitForMultipleObjects(nts, ts, TRUE, 3000);
    for (i32 i = 0; i < nts; i++)
        if (WaitForSingleObject(ts[i], 0) == WAIT_TIMEOUT)
            TerminateThread(ts[i], 0);
    // remove routes
    if (G.if_index) {
        for (i32 i = 0; i < c->npeers; i++) {
            if (G.peers[i].esc_ours) {
                sockaddr_in oe = {};
                oe.sin_family = AF_INET;
                oe.sin_addr.s_addr = htonl(G.peers[i].esc_addr);
                MIB_IPFORWARDROW r;
                escape_row(&oe, &r);
                DeleteIpForwardEntry(&r);
            }
            if (G.peers[i].esc6_ours) {
                u8 row[112];
                escape6_row(row, G.peers[i].esc6_addr,
                            G.peers[i].esc6_if,
                            G.peers[i].esc6_gwd ? G.esc6_gw : 0);
                wt.delete_fwd2(row);
            }
            for (i32 k = 0; k < c->peers[i].ncidrs; k++) {
                if (G.wt_sess) {
                    u8 rows[2][112];
                    i32 n = cidr_rows2(c->peers[i].cidrs + k, rows,
                                       G.wt_luid, G.if_index);
                    for (i32 j = 0; j < n; j++)
                        if (G.peers[i].cidr_own & (1 << (k * 2 + j)))
                            wt.delete_fwd2(rows[j]);
                } else {
                    MIB_IPFORWARDROW rows[2];
                    i32 n = cidr_rows(c->peers[i].cidrs + k, rows,
                                      htonl(remote), G.if_index);
                    for (i32 j = 0; j < n; j++)
                        if (G.peers[i].cidr_own & (1 << (k * 2 + j)))
                            DeleteIpForwardEntry(rows + j);
                }
            }
            if (G.v6ready) {
                for (i32 k = 0; k < c->peers[i].ncidrs6; k++) {
                    if (G.wt_sess) {
                        u8 rows[2][112];
                        i32 n = cidr6_rows2(c->peers[i].cidrs6 + k, rows,
                                            G.wt_luid, G.if_index);
                        for (i32 j = 0; j < n; j++)
                            if (G.peers[i].cidr6_own & (1 << (k * 2 + j)))
                                wt.delete_fwd2(rows[j]);
                    } else {
                        // skip the netsh spawns when neither half was
                        // ever installed — delete is idempotent but
                        // still two process launches per half
                        i32 nh = c->peers[i].cidrs6[k].plen == 128 ? 1 : 2;
                        u16 want = (u16)(((1 << nh) - 1) << (k * 2));
                        if (G.peers[i].cidr6_own & want)
                            v6_route(G.ifname, c->peers[i].cidrs6[k].net,
                                     c->peers[i].cidrs6[k].plen, false);
                    }
                }
            }
        }
    }
    if (G.v6ready && c->plen6) {
        if (G.wt_sess) wintun_del_addr6(G.wt_luid, G.if_index, c->ip6,
                                        c->plen6);
        else set_v6_addr(G.ifname, c->ip6, false);
    }
    if (c->dns.len && guid.data) restore_dns(guid);
    return 0;
}

// ---------------------------------------------------------------------------

static i32 cmd_genkey()
{
    u8 priv[32];
    rand32(priv);
    print(out, b64key(perm, priv));
    print(out, "\n");
    flush(out);
    return 0;
}

static i32 cmd_pubkey(Arena *args)
{
    u8  *buf = alloc<u8>(args, 1 << 10);
    DWORD got = 0;
    ReadFile(GetStdHandle(STD_INPUT_HANDLE), buf, 1 << 10, &got, 0);
    u8 priv[32], pub[32];
    if (!unb64key(s8{buf, (size)got}, priv)) die("bad private key on stdin\n");
    if (wgt_x25519_public(priv, pub)) die("x25519_public failed\n");
    print(out, b64key(perm, pub));
    print(out, "\n");
    flush(out);
    return 0;
}

static i32 cmd_show(Arena *a, s8 name)
{
    s8 reply = uapi_call(a, name, "get=1\n\n");
    if (!reply.data) die("no such running tunnel\n");
    // pretty-print a wg-like view
    print(out, "interface: "); print(out, name); print(out, "\n");
    s8 cur = reply;
    while (cur.len) {
        size j = 0;
        while (j < cur.len && cur.data[j] != '\n') j++;
        s8 line = {cur.data, j};
        // j == cur.len on a newline-less tail (truncated reply): the
        // naive len-j-1 would wrap size negative -> endless OOB scan
        cur = s8{cur.data + j, cur.len - j};
        if (cur.len) { cur.data++; cur.len--; }   // and the '\n'
        if (starts_with(line, "private_key=")) continue;
        if (starts_with(line, "public_key=")) print(out, "peer: ");
        if (starts_with(line, "transfer_rx=")) {
            print(out, "transfer: ");
            print(out, s8{line.data + 12, line.len - 12});
            print(out, " B received, ");
            continue;
        }
        if (starts_with(line, "transfer_tx=")) {
            print(out, s8{line.data + 12, line.len - 12});
            print(out, " B sent\n");
            continue;
        }
        print(out, line);
        print(out, "\n");
    }
    flush(out);
    return 0;
}

static i32 cmd_down(Arena *a, s8 name)
{
    s8 reply = uapi_call(a, name, "down=1\n\n");
    if (!reply.data) die("no such running tunnel\n");
    print(out, "tunnel "); print(out, name); print(out, " stopped\n");
    flush(out);
    return 0;
}

// send down=1 to every running tunnel: FindFirstFile can list the
// pipe namespace, but only a bare \\.\pipe\* glob — prefix filtering
// happens here (case-insensitive; pipe names are). Used by the
// installer before taskkill so tunnels get a chance to undo routes/DNS.
static i32 cmd_downall(Arena *a)
{
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    i32 n = 0;
    if (f != INVALID_HANDLE_VALUE) {
        do {
            s8 name = fromwide(a, fd.cFileName,
                               (size)lstrlenW(fd.cFileName));
            if (name.len < 5) continue;
            b32 ours = 1;
            for (i32 i = 0; i < 5; i++) {
                u8 c = name.data[i];
                if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
                if (c != (u8)"wgxp-"[i]) { ours = 0; break; }
            }
            if (!ours) continue;
            s8 reply = uapi_call(a, s8{name.data + 5, name.len - 5},
                                 "down=1\n\n");
            if (reply.data) {
                print(out, "tunnel ");
                print(out, s8{name.data + 5, name.len - 5});
                print(out, " stopped\n");
                n++;
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    flush(out);
    return n ? 0 : 1;
}

static void bench_report(s8 what, u64 bytes, i64 t0)
{
    i64 ms = mono_ms() - t0;
    if (!ms) ms = 1;
    print(out, what);
    print(out, (i64)bytes);
    print(out, " bytes in ");
    print(out, ms);
    print(out, " ms = ");
    print(out, (i64)(bytes * 8 / ms / 1000));
    print(out, " Mbit/s (");
    print(out, (i64)(bytes / 1024 / ms * 1000 / 1024));
    print(out, " MB/s)\n");
    flush(out);
}

static i32 cmd_bench(Arena *a, Slice<s8> args)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) die("WSAStartup failed\n");
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) die("socket failed\n");
    u8 *buf = alloc<u8>(a, 1 << 16);

    if (args[2] == "sink" && args.len > 3) {
        i64 port = 0;
        parse_int(args[3], &port);
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u16)port);
        if (bind(s, (sockaddr *)&sa, sizeof(sa)) || listen(s, 1))
            die("bind/listen failed\n");
        SOCKET c = accept(s, 0, 0);
        if (c == INVALID_SOCKET) die("accept failed\n");
        i32 bs = 1 << 20;
        setsockopt(c, SOL_SOCKET, SO_RCVBUF, (const char *)&bs, 4);
        u64 total = 0;
        i64 t0 = mono_ms();
        for (;;) {
            i32 n = recv(c, (char *)buf, 1 << 16, 0);
            if (n <= 0) break;
            total += (u64)n;
        }
        closesocket(c);
        bench_report(s8{"received "}, total, t0);
    } else if (args[2] == "send" && args.len > 5) {
        i64 port = 0, mb = 0;
        parse_int(args[4], &port);
        parse_int(args[5], &mb);
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u16)port);
        u32 a4, m;
        if (!parse_ipv4(args[3], &a4, &m)) die("bad ip\n");
        sa.sin_addr.s_addr = htonl(a4);
        i32 bs = 1 << 20;
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&bs, 4);
        if (connect(s, (sockaddr *)&sa, sizeof(sa))) die("connect failed\n");
        u64 total = 0, goal = (u64)mb << 20;
        i64 t0 = mono_ms();
        while (total < goal) {
            u32 chunk = (u32)((goal - total) < (u64)(1 << 16) ? goal - total : 1 << 16);
            i32 n = send(s, (const char *)buf, (i32)chunk, 0);
            if (n <= 0) die("send failed\n");
            total += (u64)n;
        }
        shutdown(s, SD_SEND);
        // drain until the peer closes so its byte count completes
        while (recv(s, (char *)buf, 1 << 16, 0) > 0);
        bench_report(s8{"sent     "}, total, t0);
    } else if (args[2] == "usink" && args.len > 3) {
        closesocket(s);
        s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        i64 port = 0;
        parse_int(args[3], &port);
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u16)port);
        if (bind(s, (sockaddr *)&sa, sizeof(sa))) die("bind failed\n");
        i32 tv = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, 4);
        u64 total = 0, pkts = 0;
        i64 t0 = mono_ms();
        for (;;) {
            i32 n = recvfrom(s, (char *)buf, 1 << 16, 0, 0, 0);
            if (n <= 0) break;
            total += (u64)n;
            pkts++;
        }
        bench_report(s8{"received "}, total, t0);
        print(out, pkts < 0 ? 0 : (i64)pkts);
        print(out, " packets\n");
        flush(out);
    } else if (args[2] == "usend" && args.len > 5) {
        closesocket(s);
        s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        i64 port = 0, mb = 0;
        parse_int(args[4], &port);
        parse_int(args[5], &mb);
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u16)port);
        u32 a4, m;
        if (!parse_ipv4(args[3], &a4, &m)) die("bad ip\n");
        sa.sin_addr.s_addr = htonl(a4);
        u64 total = 0, goal = (u64)mb << 20, pkts = 0;
        i64 t0 = mono_ms();
        while (total < goal) {
            if (sendto(s, (const char *)buf, 1400, 0,
                       (sockaddr *)&sa, sizeof(sa)) <= 0) die("sendto failed\n");
            total += 1400;
            pkts++;
        }
        bench_report(s8{"sent     "}, total, t0);
        print(out, (i64)pkts);
        print(out, " packets\n");
        flush(out);
    } else {
        die("usage: wg bench sink|usink <port> | send|usend <ip> <port> <mb>\n");
    }
    closesocket(s);
    WSACleanup();
    return 0;
}

static i32 cmd_selftest(Arena *)
{
    u8 seed[32], priv[32], pub[32];
    rand32(seed); rand32(priv);
    if (wgt_x25519_public(priv, pub)) die("x25519_public failed\n");

    wgt_iface *alice = wgt_iface_new(seed, 0, now_ms());
    wgt_iface *bob   = wgt_iface_new(seed, priv, now_ms());
    if (!alice || !bob) die("iface_new failed\n");

    u8 bpub[32], apub[32];
    if (wgt_iface_public(bob, bpub)) die("iface_public failed\n");
    wgt_iface_public(alice, apub);
    i32 at = wgt_tunnel_new(alice, bpub, 0, 25, now_ms());
    i32 bt = wgt_tunnel_new(bob, apub, 0, 0, now_ms());
    if (at <= 0 || bt <= 0) die("tunnel_new failed\n");

    WgtOut o = {};
    if (wgt_initiate(alice, (u32)at, now_ms(), &o) || o.kind != 1)
        die("initiate produced no datagram\n");
    WgtRecv r = {};
    u8 sip[4] = {192, 0, 2, 1};
    if (wgt_udp_recv(bob, sip, 51820, o.data, o.data_len, now_ms(), &r) || r.kind != 1)
        die("bob did not see initiation\n");
    wgt_buf_free(o.data, o.data_len);
    if (memcmp(r.peer_key, apub, 32)) die("peer key mismatch\n");
    i32 ac = wgt_accept(bob, bt, r.token, now_ms(), &o);
    if (ac || o.kind != 1) { print(err, "bob accept: "); print(err, (i64)ac); print(err, "\n"); die("bob produced no response\n"); }
    if (wgt_udp_recv(alice, sip, 51821, o.data, o.data_len, now_ms(), &r) || r.kind != 2)
        die("alice did not see response\n");
    wgt_buf_free(o.data, o.data_len);
    if (wgt_accept(alice, at, r.token, now_ms(), &o) || o.kind != 1)
        die("alice produced no confirmation\n");
    if (wgt_udp_recv(bob, sip, 51820, o.data, o.data_len, now_ms(), &r) || r.kind != 4)
        die("bob did not see data message\n");
    wgt_buf_free(o.data, o.data_len);
    if (wgt_accept(bob, bt, r.token, now_ms(), &o)) die("bob reject keepalive\n");

    u8 pkt[64] = {};
    pkt[0] = 0x45;
    *(u16 *)(pkt + 2) = 0x4000;
    pkt[8] = 64; pkt[9] = 1;
    memset(pkt + 12, 10, 4); memset(pkt + 16, 10, 4);
    if (wgt_encapsulate(alice, (u32)at, now_ms(), pkt, sizeof(pkt), &o) || o.kind != 1)
        die("encapsulate failed\n");
    if (wgt_udp_recv(bob, sip, 51820, o.data, o.data_len, now_ms(), &r) || r.kind != 4)
        die("bob did not see packet\n");
    wgt_buf_free(o.data, o.data_len);
    if (wgt_accept(bob, bt, r.token, now_ms(), &o) || o.kind != 2)
        die("decapsulate failed\n");
    if (o.data_len != 64 || memcmp(o.data, pkt, 64)) die("plaintext mismatch\n");
    wgt_buf_free(o.data, o.data_len);

    if (wgt_handshake_age_ms(alice, (u32)at, now_ms()) < 0) die("no session age\n");
    wgt_iface_free(alice);
    wgt_iface_free(bob);
    print(out, "selftest ok: handshake + packet roundtrip through sanstun\n");
    flush(out);
    return 0;
}

// ---------------------------------------------------------------------------

static Slice<s8> getargs(Arena *a)
{
    int argc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    Slice<s8> r = {alloc<s8>(a, argc), (size)argc};
    for (size i = 0; i < r.len; i++) {
        r[i] = fromwide(a, wargv[i], (size)lstrlenW(wargv[i]));
    }
    LocalFree(wargv);
    return r;
}

static LONG WINAPI oncrash(EXCEPTION_POINTERS *ep)
{
    u8 b[160];
    i32 l = 0;
    const char *m = "CRASH code=";
    memcpy(b + l, m, strlen(m)); l += (i32)strlen(m);
    u32 code = (u32)ep->ExceptionRecord->ExceptionCode;
    for (i32 i = 7; i >= 0; i--) b[l++] = (u8)"0123456789abcdef"[(code >> (i * 4)) & 15];
    memcpy(b + l, " addr=", 6); l += 6;
    uptr addr = (uptr)ep->ExceptionRecord->ExceptionAddress;
    for (i32 i = 7; i >= 0; i--) b[l++] = (u8)"0123456789abcdef"[(addr >> (i * 4)) & 15];
    b[l++] = '\n';
    DWORD n;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), b, l, &n, 0);
    return EXCEPTION_EXECUTE_HANDLER;
}

// devcon-style driver install: stage the inf, create a root-enumerated
// devnode for the hardware id, then bind the driver to it
static i32 cmd_install_tap(Arena *a, s8 inf_path, s8 hwid, bool force)
{
    Arena tmp(*a);
    wchar_t *winf = towide(&tmp, inf_path);
    wchar_t oemw[MAX_PATH];
    DWORD need = 0;
    wchar_t *part = 0;
    if (SetupCopyOEMInfW(winf, 0, SPOST_PATH, 0, oemw, MAX_PATH, &need, &part))
        print(out, "staged\n");
    else {
        print(err, "SetupCopyOEMInf failed, gle=");
        print(err, (i64)GetLastError());
        print(err, "\n");
        flush(err);
    }

    wchar_t whwid[64];
    {
        size n = hwid.len < 63 ? hwid.len : 63;
        for (size i = 0; i < n; i++) whwid[i] = hwid.data[i];
        whwid[n] = 0;
    }

    // dedup: a devnode with this hwid AND a bound driver means we're done.
    // A matching node with no driver is an orphan from a failed install —
    // fall through to UpdateDriverForPlugAndPlayDevices to bind it instead
    // of creating yet another node.
    bool orphan = false;
    if (!force) {
        HDEVINFO all = SetupDiGetClassDevsW(0, 0, 0, DIGCF_ALLCLASSES | DIGCF_PRESENT);
        if (all != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA d;
            memset(&d, 0, sizeof(d));
            d.cbSize = sizeof(d);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(all, i, &d); i++) {
                u8 hw[512];
                memset(hw, 0, sizeof(hw));
                if (!SetupDiGetDeviceRegistryPropertyA(all, &d, SPDRP_HARDWAREID,
                                                     0, hw, sizeof(hw), 0))
                    continue;
                // a >512B multi-sz is truncated mid-string with no NUL
                hw[510] = hw[511] = 0;
                for (u8 *p = hw; *p; p += strlen((char *)p) + 1)
                    if (hwid.len == strlen((char *)p) &&
                        !memcmp(hwid.data, p, hwid.len)) {
                        u8 drv[256];
                        if (SetupDiGetDeviceRegistryPropertyW(all, &d, SPDRP_DRIVER,
                                                            0, drv, sizeof(drv), 0)) {
                            SetupDiDestroyDeviceInfoList(all);
                            print(out, "already installed\n");
                            flush(out);
                            return 0;
                        }
                        orphan = true;
                    }
            }
            SetupDiDestroyDeviceInfoList(all);
        }
    }

    HDEVINFO hdi = INVALID_HANDLE_VALUE;
    if (!orphan) {
        static const GUID CLS_NET =
            {0x4d36e972, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
        hdi = SetupDiCreateDeviceInfoList(&CLS_NET, 0);
        if (hdi == INVALID_HANDLE_VALUE) {
            print(err, "SetupDiCreateDeviceInfoList failed\n");
            flush(err);
            return 1;
        }
        SP_DEVINFO_DATA did;
        memset(&did, 0, sizeof(did));
        did.cbSize = sizeof(did);
        if (!SetupDiCreateDeviceInfoW(hdi, whwid, &CLS_NET,
                                      L"WireGuard XP TAP Adapter", 0,
                                      DICD_GENERATE_ID, &did)) {
            print(err, "SetupDiCreateDeviceInfo failed, gle=");
            print(err, (i64)GetLastError());
            print(err, "\n");
            flush(err);
            SetupDiDestroyDeviceInfoList(hdi);
            return 1;
        }
        wchar_t hwids[64];
        {
            size n = hwid.len < 62 ? hwid.len : 62;
            for (size i = 0; i < n; i++) hwids[i] = hwid.data[i];
            hwids[n] = hwids[n + 1] = 0;    // REG_MULTI_SZ terminator
        }
        if (!SetupDiSetDeviceRegistryPropertyW(hdi, &did, SPDRP_HARDWAREID,
                                               (BYTE *)hwids,
                                               (lstrlenW(hwids) + 2) * 2)) {
            print(err, "set hwid failed\n");
            flush(err);
            SetupDiDestroyDeviceInfoList(hdi);
            return 1;
        }
        if (!SetupDiRegisterDeviceInfo(hdi, &did, force ? 0 : SPRDI_FIND_DUPS,
                                       0, 0, 0)) {
            print(err, "register failed, gle=");
            print(err, (i64)GetLastError());
            print(err, "\n");
            flush(err);
            SetupDiDestroyDeviceInfoList(hdi);
            return 1;
        }
    }
    BOOL reboot = FALSE;
    if (!UpdateDriverForPlugAndPlayDevicesW(0, whwid, winf,
                                          INSTALLFLAG_FORCE, &reboot)) {
        print(err, "UpdateDriverForPlugAndPlayDevices failed, gle=");
        print(err, (i64)GetLastError());
        print(err, "\n");
        flush(err);
        if (hdi != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(hdi);
        return 1;
    }
    if (hdi != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(hdi);
    print(out, "installed\n");
    flush(out);
    return 0;
}

extern "C" BOOL WINAPI IsUserAnAdmin(void);   // shell32; mingw hides it

// elevation check: TokenElevation answers directly on Vista+ (a
// non-elevated split token reports zero); XP has no split tokens and
// doesn't know the class, so fall back to IsUserAnAdmin there. (The
// obvious CheckTokenMembership alternative is a trap on XP: it demands
// an impersonation token and fails against the primary one, which
// misreads every admin as non-elevated.)
static bool running_as_admin(void)
{
    HANDLE tok = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return false;
    DWORD elevated = 0, got = 0;
    BOOL ok = GetTokenInformation(tok, (TOKEN_INFORMATION_CLASS)20 /*TokenElevation*/,
                                  &elevated, sizeof(elevated), &got);
    CloseHandle(tok);
    if (ok) return elevated != 0;
    return IsUserAnAdmin() != FALSE;
}

// append one argument to a command line using CommandLineToArgvW quoting
// rules; returns wide chars written
static size quote_arg_wide(wchar_t *dst, size cap, const wchar_t *arg, size len)
{
    size n = 0;
    if (n < cap) dst[n++] = L'"';
    size slashes = 0;
    for (size i = 0; i < len && n < cap; i++) {
        wchar_t c = arg[i];
        if (c == L'\\') { slashes++; continue; }
        if (c == L'"') {
            while (slashes-- && n + 1 < cap) { dst[n++] = L'\\'; dst[n++] = L'\\'; }
            slashes = 0;
            if (n + 1 < cap) { dst[n++] = L'\\'; dst[n++] = L'"'; }
            continue;
        }
        while (slashes-- && n < cap) dst[n++] = L'\\';
        slashes = 0;
        dst[n++] = c;
    }
    while (slashes-- && n + 1 < cap) { dst[n++] = L'\\'; dst[n++] = L'\\'; }
    if (n < cap) dst[n++] = L'"';
    return n;
}

// relaunch this exe elevated with the same arguments. The elevated child
// cannot inherit this console (the consent service spawns it in a new
// session), so its stdout/stderr go to a temp file named by the extra
// "--outrelay" argument; this parent waits, echoes the file, and exits
// with the child's code. Applies to every admin command including run —
// the foreground wait preserves normal CLI semantics
static u32 elevate_and_relay(Arena *a, Slice<s8> args)
{
    Arena tmp(*a);
    wchar_t exe[MAX_PATH];
    GetModuleFileNameW(0, exe, MAX_PATH);
    wchar_t tdir[MAX_PATH], tfile[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tdir) ||
        !GetTempFileNameW(tdir, L"wgx", 0, tfile)) {
        print(err, "wg: elevation relay: GetTempFileName failed\n");
        flush(err);
        return 1;
    }
    size cap = 8192, n = 0;
    wchar_t *params = alloc<wchar_t>(&tmp, cap);
    for (size i = 1; i < args.len; i++) {
        wchar_t *wa = towide(&tmp, args[i]);
        n += quote_arg_wide(params + n, cap - n, wa, (size)lstrlenW(wa));
        if (n < cap) params[n++] = L' ';
    }
    const wchar_t rw[] = L"--outrelay";
    for (size i = 0; i < 10 && n < cap; i++) params[n++] = rw[i];
    if (n < cap) params[n++] = L' ';
    if (n < cap) params[n++] = L'"';
    for (size i = 0; tfile[i] && n < cap; i++) params[n++] = tfile[i];
    if (n < cap) params[n++] = L'"';
    params[n < cap ? n : cap - 1] = 0;

    SHELLEXECUTEINFOW sei = {};
    sei.cbSize       = sizeof(sei);
    sei.fMask        = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb       = L"runas";
    sei.lpFile       = exe;
    sei.lpParameters = params;
    sei.nShow        = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        print(err, "wg: this command needs administrator rights (runas failed, gle=");
        print(err, (i64)GetLastError());
        print(err, ")\n");
        flush(err);
        DeleteFileW(tfile);
        return 1;
    }
    WaitForSingleObject(sei.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);

    HANDLE hf = CreateFileW(tfile, GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            0, OPEN_EXISTING, 0, 0);
    if (hf != INVALID_HANDLE_VALUE) {
        u8 *chunk = (u8 *)alloc<wchar_t>(&tmp, 2048);
        DWORD got = 0, put = 0;
        HANDLE so = GetStdHandle(STD_OUTPUT_HANDLE);
        while (ReadFile(hf, chunk, 4096, &got, 0) && got)
            WriteFile(so, chunk, got, &put, 0);
        CloseHandle(hf);
    }
    DeleteFileW(tfile);
    flush(out);
    flush(err);
    return code;
}

extern "C" void mainCRTStartup(void)
{
    SetUnhandledExceptionFilter(oncrash);
    // 8 MiB covers the config, peers, and pipe dumps many times over —
    // the big rings are statics, not arena. 64 MiB committed per
    // invocation was absurd on XP-era memory sizes, and every CLI
    // command (even genkey) paid it. MEM_COMMIT: failure check matters.
    void *mem = VirtualAlloc(0, 8 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        const char m[] = "out of memory\n";
        DWORD w;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), m, sizeof(m) - 1, &w, 0);
        ExitProcess(1);
    }
    Arena a0{(u8 *)mem, 8 << 20};
    perm = &a0;

    Slice<s8> args = getargs(perm);
    // elevated children launched by elevate_and_relay carry a trailing
    // "--outrelay <file>": send all console output there so the
    // non-elevated parent can echo it back to its own console
    if (args.len >= 3 && args[args.len - 2] == "--outrelay") {
        wchar_t *rp = towide(perm, args[args.len - 1]);
        HANDLE hf = CreateFileW(rp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, 0);
        if (hf != INVALID_HANDLE_VALUE) {
            SetStdHandle(STD_OUTPUT_HANDLE, hf);
            SetStdHandle(STD_ERROR_HANDLE, hf);
        }
        args.len -= 2;
    }

    out  = newbufout(perm, GetStdHandle(STD_OUTPUT_HANDLE));
    err  = newbufout(perm, GetStdHandle(STD_ERROR_HANDLE));

    if (args.len < 2) {
        print(err, "usage: wg genkey|pubkey|selftest|bench|run <conf>|show <name>|down <name>|downall|install-tap <inf> [hwid] [force]\n");
        flush(err);
        ExitProcess(1);
    }
    s8 cmd = args[1];
    bool admincmd = cmd == "run" || cmd == "show" || cmd == "down" ||
                    cmd == "downall" || cmd == "install-tap";
    if (admincmd && !running_as_admin())
        ExitProcess(elevate_and_relay(perm, args));
    if (cmd == "genkey")        ExitProcess(cmd_genkey());
    else if (cmd == "pubkey")   ExitProcess(cmd_pubkey(perm));
    else if (cmd == "selftest") ExitProcess(cmd_selftest(perm));
    else if (cmd == "bench" && args.len > 3) ExitProcess(cmd_bench(perm, args));
    else if (cmd == "run" && args.len > 2) {
        Conf *c = parse_conf(perm, args[2]);
        ExitProcess(cmd_run(c));
    } else if (cmd == "show" && args.len > 2) {
        ExitProcess(cmd_show(perm, args[2]));
    } else if (cmd == "down" && args.len > 2) {
        ExitProcess(cmd_down(perm, args[2]));
    } else if (cmd == "downall") {
        ExitProcess(cmd_downall(perm));
    } else if (cmd == "install-tap" && args.len > 2) {
        s8 hwid = args.len > 3 ? args[3] : s8{(u8 *)"tap0901", 7};
        bool force = args.len > 4 && args[4] == "force";
        ExitProcess(cmd_install_tap(perm, args[2], hwid, force));
    }
    print(err, "wg: unknown command\n");
    flush(err);
    ExitProcess(1);
}
