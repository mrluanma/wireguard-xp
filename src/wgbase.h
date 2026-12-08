/* wgbase — shared base: types, arena, strings, slices.
 * Freestanding style: no C++ headers, no CRT. Win32 prototypes come
 * from <windows.h> (headers don't require the CRT to be linked).
 */
#pragma once

#include <windows.h>

typedef unsigned char      u8;
typedef signed char        i8;
typedef unsigned short     u16;
typedef signed short       i16;
typedef unsigned int       u32;
typedef signed int         i32;
typedef unsigned long long u64;
typedef signed long long   i64;
typedef u32                b32;
typedef size_t             size;
typedef ptrdiff_t          isize;
typedef float              f32;
typedef double             f64;
typedef uintptr_t          uptr;

#define countof(a)  (size)(sizeof(a) / sizeof(*(a)))

// freestanding: no library placement new
inline void *operator new(size_t, void *p) { return p; }
inline void *operator new[](size_t, void *p) { return p; }

// ---------------------------------------------------------------------------
// CRT-free essentials

extern "C" void *memset(void *d, int c, size_t n)
{
    u8 *p = (u8 *)d;
    while (n--) *p++ = (u8)c;
    return d;
}
extern "C" void *memcpy(void *d, const void *s, size_t n)
{
    u8 *p = (u8 *)d; const u8 *q = (const u8 *)s;
    while (n--) *p++ = *q++;
    return d;
}
extern "C" void *memmove(void *d, const void *s, size_t n)
{
    u8 *p = (u8 *)d; const u8 *q = (const u8 *)s;
    if (p < q) while (n--) *p++ = *q++;
    else { p += n; q += n; while (n--) *--p = *--q; }
    return d;
}
extern "C" int memcmp(const void *a, const void *b, size_t n)
{
    const u8 *p = (const u8 *)a, *q = (const u8 *)b;
    while (n && *p == *q) { p++; q++; n--; }
    return n ? *p - *q : 0;
}
extern "C" size_t strlen(const char *s)
{
    const char *e = s;
    while (*e) e++;
    return e - s;
}

// ---------------------------------------------------------------------------
// arena (beg/end bump allocator; destructors tracked, run LIFO at ~Arena)

struct Dtor {
    Dtor *next;
    void *objects;
    size  count;
    void (*dtor)(void *objects, size count);
};

struct Arena {
    u8   *beg;
    u8   *end;
    Dtor *dtors = 0;

    Arena(u8 *mem, size len) : beg{mem}, end{mem + len} {}
    // scoped scratch over the parent's REMAINING space — the parent's
    // beg is not bumped: it must not alloc until this sub-arena dies,
    // or the two hand out the same bytes
    Arena(Arena &a) : beg{a.beg}, end{a.end} {}
    void operator=(Arena &) = delete;

    ~Arena()
    {
        while (dtors) {
            Dtor *dead = dtors;
            dtors = dead->next;
            dead->dtor(dead->objects, dead->count);
        }
    }
};

static void oom_fail(size want, size have);   // defined after bufout

template<typename T>
T *raw_alloc(Arena *a, size count = 1)
{
    size objsize = sizeof(T);
    size pad     = -(uptr)a->beg & (alignof(T) - 1);
    size avail   = (size)(a->end - a->beg);
    // pad > avail wraps avail-pad negative -> (size) of it is huge and
    // the OOM check misfires into a write past `end`; and `>` lets an
    // exact fit succeed instead of failing on the last legal alloc
    if (pad >= avail || count > (avail - pad) / objsize)
        oom_fail(count * objsize, avail);
    void *r = a->beg + pad;
    a->beg += pad + count * objsize;
    return new (r) T[count]{};
}

template<typename T>
void destroy(void *ptr, size count)
{
    T *objects = (T *)ptr;
    for (size i = count; i-- > 0;) {
        objects[i].~T();
    }
}

template<typename T>
T *alloc(Arena *a, size count = 1)
{
    if (__has_trivial_destructor(T) || !count) {
        return raw_alloc<T>(a, count);
    }
    Dtor *dtor    = raw_alloc<Dtor>(a);
    T    *r       = raw_alloc<T>(a, count);
    dtor->next    = a->dtors;
    dtor->objects = r;
    dtor->count   = count;
    dtor->dtor    = destroy<T>;
    a->dtors = dtor;
    return r;
}

// ---------------------------------------------------------------------------
// strings: u8 pointer + length; owns nothing

struct s8 {
    u8  *data = 0;
    size len  = 0;

    s8() = default;
    template<size N>
    s8(const char (&s)[N]) : data{(u8 *)s}, len{N - 1} {}
    s8(u8 *data, size len) : data{data}, len{len} {}
    s8(u8 *beg, u8 *end) : data{beg}, len{end - beg} {}

    u8 &operator[](size i) { return data[i]; }
    b32 operator==(s8 s) { return len == s.len && (!len || !memcmp(data, s.data, len)); }
};

static s8 s8span(u8 *beg, u8 *end) { return s8{beg, end}; }

template<typename T>
struct Slice {
    T   *data = 0;
    size len  = 0;

    T       &operator[](size i) { return data[i]; }
    explicit operator bool()    { return !!len; }
    T       *begin()            { return data; }
    T       *end()              { return data + len; }
};

// ---------------------------------------------------------------------------
// utilities

static s8 copy(Arena *a, s8 s)
{
    s8 r = s;
    r.data = alloc<u8>(a, s.len);
    if (r.len) memcpy(r.data, s.data, r.len);
    return r;
}

static s8 concat(Arena *a, s8 head, s8 tail)
{
    if (!head.data || head.data + head.len != a->beg) {
        head = copy(a, head);
    }
    head.len += copy(a, tail).len;
    return head;
}

static b32 starts_with(s8 s, s8 prefix)
{
    return s.len >= prefix.len && !memcmp(s.data, prefix.data, prefix.len);
}

static s8 trim(s8 s)
{
    while (s.len && (s.data[0] == ' ' || s.data[0] == '\t' || s.data[0] == '\r')) {
        s.data++; s.len--;
    }
    while (s.len && (s.data[s.len - 1] == ' ' || s.data[s.len - 1] == '\t'
                  || s.data[s.len - 1] == '\r' || s.data[s.len - 1] == '\n')) {
        s.len--;
    }
    return s;
}

static b32 parse_int(s8 s, i64 *out)
{
    s = trim(s);
    if (!s.len) return false;
    i64 sign = 1;
    size i = 0;
    if (s.data[0] == '-') { sign = -1; i = 1; }
    if (i == s.len) return false;
    i64 v = 0;
    for (; i < s.len; i++) {
        u8 c = s.data[i];
        if (c < '0' || c > '9') return false;
        v = v * 10 + (c - '0');
    }
    *out = sign * v;
    return true;
}

// ---------------------------------------------------------------------------
// output (stdout / stderr via WriteFile)

struct bufout {
    u8     *buf;
    size    len = 0;
    size    cap;
    HANDLE  fd;
    b32     err = false;

    u8 *avail() { return buf + len; }
    void advance(size n) { len += n; }
};

static bufout *newbufout(Arena *a, HANDLE fd, size cap = 1 << 16)
{
    bufout *b = alloc<bufout>(a);
    b->buf = alloc<u8>(a, cap);
    b->cap = cap;
    b->fd  = fd;
    return b;
}

static void flush(bufout *b)
{
    for (size off = 0; off < b->len;) {
        DWORD n = 0;
        if (!WriteFile(b->fd, b->buf + off, (DWORD)(b->len - off), &n, 0) || !n) {
            break;
        }
        off += n;
    }
    b->len = 0;
}

static void print(bufout *b, s8 s)
{
    if (b->len + s.len > b->cap) flush(b);
    if (s.len > b->cap) {
        DWORD n;
        WriteFile(b->fd, s.data, (DWORD)s.len, &n, 0);
        return;
    }
    memcpy(b->buf + b->len, s.data, s.len);
    b->len += s.len;
}

static void print(bufout *b, i64 v)
{
    u8 tmp[32];
    u8 *end = tmp + 32, *beg = end;
    u64 u = v < 0 ? (u64)-v : (u64)v;
    do { *--beg = (u8)('0' + u % 10); u /= 10; } while (u);
    if (v < 0) *--beg = '-';
    print(b, s8span(beg, end));
}

static void print(bufout *b, u64 v) { print(b, (i64)v); }

static void print(bufout *b, const char *s) { print(b, s8{(u8 *)s, (size)strlen(s)}); }

// arena OOM policy: arenas are sized to never get here — when one does,
// die loudly on stderr. A silent spin reads as a live process doing
// nothing (and the GUI just freezes with no diagnostic).
static void oom_fail(size want, size have)
{
    u8 msg[128];
    bufout b = {msg, 0, sizeof(msg), GetStdHandle(STD_ERROR_HANDLE)};
    print(&b, "fatal: arena out of memory, wanted ");
    print(&b, (i64)want);
    print(&b, "B, have ");
    print(&b, (i64)have);
    print(&b, "B\n");
    flush(&b);
    ExitProcess(1);
}

// ---------------------------------------------------------------------------
// utf8 <-> utf16 (for *W APIs)

static wchar_t *towide(Arena *a, s8 s)
{
    wchar_t *w = alloc<wchar_t>(a, s.len + 1);
    size o = 0;
    for (size i = 0; i < s.len; i++) {
        u32 c = s.data[i];
        size extra = c >> 4 == 0xe ? 2 : c >> 5 == 0x6 ? 1 : c >> 7 ? 3 : 0;
        if (extra && i + extra < s.len) {
            c &= (0x7f >> extra);
            for (size j = 0; j < extra; j++) {
                c = c << 6 | (s.data[++i] & 63);
            }
        }
        if (c > 0xffff) {
            c -= 0x10000;
            w[o++] = (wchar_t)(0xd800 + (c >> 10));
            w[o++] = (wchar_t)(0xdc00 + (c & 1023));
        } else {
            w[o++] = (wchar_t)c;
        }
    }
    w[o] = 0;
    return w;
}

static s8 fromwide(Arena *a, const wchar_t *w, size wlen)
{
    u8 *buf = alloc<u8>(a, wlen * 3 + 1);
    size o = 0;
    for (size i = 0; i < wlen; i++) {
        u32 c = w[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < wlen) {
            c = 0x10000 + ((c - 0xd800) << 10) + (w[++i] - 0xdc00);
        }
        if (c < 128) buf[o++] = (u8)c;
        else if (c < 0x800) {
            buf[o++] = (u8)(0xc0 | c >> 6);
            buf[o++] = (u8)(0x80 | (c & 63));
        } else if (c < 0x10000) {
            buf[o++] = (u8)(0xe0 | c >> 12);
            buf[o++] = (u8)(0x80 | (c >> 6 & 63));
            buf[o++] = (u8)(0x80 | (c & 63));
        } else {
            buf[o++] = (u8)(0xf0 | c >> 18);
            buf[o++] = (u8)(0x80 | (c >> 12 & 63));
            buf[o++] = (u8)(0x80 | (c >> 6 & 63));
            buf[o++] = (u8)(0x80 | (c & 63));
        }
    }
    return s8{buf, (size)o};
}

// ---------------------------------------------------------------------------
// files / time

static s8 slurp(Arena *a, const wchar_t *path)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, 0,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (h == INVALID_HANDLE_VALUE) return s8{};
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart > (1LL << 30)) {
        CloseHandle(h);
        return s8{};
    }
    u8  *buf = alloc<u8>(a, (size)sz.QuadPart + 1);
    DWORD got = 0;
    b32 ok = ReadFile(h, buf, (DWORD)sz.QuadPart, &got, 0) && got == sz.QuadPart;
    CloseHandle(h);
    if (!ok) return s8{};
    return s8{buf, (size)got};
}

// unix epoch milliseconds, but never backwards. sanstun feeds this to
// both its protocol timers and the TAI64N handshake stamp; a backwards
// wall step (NTP correction, dead CMOS) would stall timers and get
// handshakes replay-rejected. Anchor wall time to QPC once, resync only
// on FORWARD steps (harmless — stamps stay ahead of the peer's last
// seen), and clamp each call strictly above the last return so equal
// millisecond values can never produce equal stamps.
static i64 now_ms()
{
    static volatile i64 off  = (i64)1 << 62;   // unset sentinel
    static volatile i64 last = 0;
    static volatile i64 loaded = 0, next_save = 0;

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    u64 t = (u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    i64 w = (i64)(t / 10000);

    LARGE_INTEGER f, c;
    i64 m = (i64)GetTickCount();
    if (QueryPerformanceFrequency(&f) && f.QuadPart
        && QueryPerformanceCounter(&c))
        m = (i64)(c.QuadPart * 1000 / f.QuadPart);

    // recover the floor: a process restarted while the clock is still
    // behind (dead CMOS) must keep stamps ahead of what peers accepted —
    // and the anchor must move up to it too, or the clamp below only
    // advances +1ms per call and timers crawl for the whole gap
    if (!InterlockedCompareExchange64(&loaded, 0, 0)) {
        HKEY k;
        if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WireGuardXP",
                           0, KEY_READ, &k)) {
            u64 sv = 0; DWORD sz = sizeof(sv), ty = 0;
            if (!RegQueryValueExW(k, L"LastStamp", 0, &ty, (LPBYTE)&sv, &sz)
                && ty == REG_QWORD && sz == sizeof(sv)) {
                InterlockedCompareExchange64(&last, (i64)sv, 0);
                // i386 has no atomic 64-bit store: a plain write can
                // tear against the CAS below, and a torn `off` emits a
                // garbage stamp that `last` then ratchets up for good
                InterlockedExchange64(&off, (i64)sv - m);
            }
            RegCloseKey(k);
        }
        InterlockedCompareExchange64(&loaded, 1, 0);
    }

    i64 o = InterlockedCompareExchange64(&off, 0, 0);
    if (o == (i64)1 << 62)
        InterlockedCompareExchange64(&off, w - m, o);
    o = InterlockedCompareExchange64(&off, 0, 0);

    i64 v = m + o;
    if (w > v) {                                 // forward step: re-anchor
        InterlockedCompareExchange64(&off, w - m, o);
        v = w;
    }
    for (;;) {
        i64 cur = InterlockedCompareExchange64(&last, 0, 0);
        i64 nv = v > cur ? v : cur + 1;
        if (InterlockedCompareExchange64(&last, nv, cur) == cur) {
            if (nv >= next_save) {
                next_save = nv + 30000;
                HKEY k;
                if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE,
                                     L"SOFTWARE\\WireGuardXP", 0, 0, 0,
                                     KEY_ALL_ACCESS, 0, &k, 0)) {
                    u64 sv = (u64)nv;
                    RegSetValueExW(k, L"LastStamp", 0, REG_QWORD,
                                   (LPBYTE)&sv, 8);
                    RegCloseKey(k);
                }
            }
            return nv - 11644473600000LL;
        }
    }
}

static i64 mono_ms() { return (i64)GetTickCount(); }

// ---------------------------------------------------------------------------
// base64 (wg keys)

static const u8 b64tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// out must hold (n + 2) / 3 * 4 bytes
static s8 b64encode(u8 *out, const u8 *in, size n)
{
    size o = 0;
    for (size i = 0; i < n; i += 3) {
        u32 v = in[i] << 16 | (i + 1 < n ? in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = b64tab[v >> 18];
        out[o++] = b64tab[v >> 12 & 63];
        out[o++] = (u8)(i + 1 < n ? b64tab[v >> 6 & 63] : '=');
        out[o++] = (u8)(i + 2 < n ? b64tab[v & 63] : '=');
    }
    return s8{out, (size)o};
}

static s8 b64encode(Arena *a, const u8 *in, size n)
{
    return b64encode(alloc<u8>(a, (n + 2) / 3 * 4), in, n);
}

static b32 b64decode(s8 s, u8 *out, size cap, size *n)
{
    static i8 inv[256];
    static b32 init = 0;
    if (!init) {
        memset(inv, -1, 256);
        for (i32 i = 0; i < 64; i++) inv[b64tab[i]] = (i8)i;
        init = 1;
    }
    s = trim(s);
    size o = 0;
    u32 acc = 0;
    i32 bits = 0;
    for (size i = 0; i < s.len; i++) {
        u8 c = s.data[i];
        if (c == '=') break;
        if (inv[c] < 0) return false;
        acc = acc << 6 | (u8)inv[c];
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return false;
            out[o++] = (u8)(acc >> bits);
        }
    }
    *n = o;
    return true;
}
