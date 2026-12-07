// iperf3x.c — minimal iperf3 client, freestanding (kernel32+ws2_32 only)
// usage: iperf3x <ip> [-t secs] [-R]       (default: upload 10s)
// Works with stock `iperf3 -s`. Protocol per iperf_api.c (iperf 3.x):
//   connect :5201, send len+cookie+json params, then 1-byte states
//   drive CREATE_STREAMS/TEST_START/.../EXCHANGE_RESULTS/IPERF_DONE.
#include <winsock2.h>
#include <windows.h>

enum { TEST_START=1, TEST_RUNNING=2, TEST_END=4, PARAM_EXCHANGE=9,
       CREATE_STREAMS=10, SERVER_TERMINATE=11, CLIENT_TERMINATE=12,
       EXCHANGE_RESULTS=13, DISPLAY_RESULTS=14, IPERF_START=15, IPERF_DONE=16 };
enum { ACCESS_DENIED=-1, SERVER_ERROR=-3 };

// pointer form only: GCC turns while(s[n]) into a strlen() call
// (loop-distribute-patterns), which tail-jumps to itself here
__SIZE_TYPE__ strlen(const char *s) { const char *e = s; while (*e) e++; return e - s; }

static void out(const char *s) {
    DWORD n = 0;
    for (const char *p = s; *p; p++) n++;
    DWORD w;
    WriteFile(GetStdHandle((DWORD)-11), s, n, &w, 0);
}

static char *u64s(unsigned long long v, char *e) {  // backwards into e; *e stays NUL
    do { *--e = (char)('0' + v % 10); v /= 10; } while (v);
    return e;
}

static char nb[25] = {0};  // nb[24] must stay NUL for cat() termination

static char *cat(char *d, const char *s) {
    while (*s) *d++ = *s++;
    return d;
}

static int xatoi(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + *s++ - '0';
    return v;
}

static int nread(SOCKET s, void *buf, int n) {
    char *p = buf;
    while (n > 0) {
        int r = recv(s, p, n, 0);
        if (r <= 0) return -1;
        p += r; n -= r;
    }
    return 0;
}

// client -> server messages: cookie[37] once after connect, then
// len-prefixed JSON blobs (length covers the JSON only).
static int send_json(SOCKET s, const char *json, int jlen) {
    unsigned long len = htonl((unsigned long)jlen);
    if (send(s, (char *)&len, 4, 0) != 4) return -1;
    return send(s, json, jlen, 0) < 0 ? -1 : 0;
}

static SOCKET dial(const char *ip, int port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    a.sin_addr.s_addr = inet_addr(ip);
    if (connect(s, (struct sockaddr *)&a, sizeof a)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static char params[512], jres[512], line[256], buf[65536], rbuf[1 << 16];

void mainCRTStartup(void) {
    LPSTR cmd = GetCommandLineA();
    // argv-lite: iperf3x <ip> [-t N] [-R]
    char ip[64] = "10.77.0.1";
    int secs = 10, reverse = 0;
    while (*cmd && *cmd != ' ') cmd++;
    while (*cmd) {
        while (*cmd == ' ') cmd++;
        if (!*cmd) break;
        if (*cmd == '-' && cmd[1] == 't') {
            cmd += 2;
            while (*cmd == ' ') cmd++;
            secs = xatoi(cmd);
            while (*cmd && *cmd != ' ') cmd++;
        } else if (*cmd == '-' && cmd[1] == 'R') {
            reverse = 1;
            while (*cmd && *cmd != ' ') cmd++;
        } else {
            int i = 0;
            while (*cmd && *cmd != ' ' && i < 63) ip[i++] = *cmd++;
            ip[i] = 0;
        }
    }
    if (!secs) secs = 10;


    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    SOCKET ctl = dial(ip, 5201);
    if (ctl == INVALID_SOCKET) { out("control connect failed\n"); ExitProcess(1); }

    // the client generates the 37-byte cookie; it rides inside the params
    // JSON, and each data stream echoes it raw on connect for verification
    char cookie[38];
    {
        unsigned long r = GetTickCount() * 2654435761UL;
        for (int i = 0; i < 37; i++) {
            r = r * 6364136223846793005ULL + (unsigned)r;
            cookie[i] = (char)('a' + (r >> 28) % 26);
        }
        cookie[37] = 0;
    }

    char *p = line;
    p = cat(p, "connect ");
    p = cat(p, ip);
    p = cat(p, " time=");
    p = cat(p, u64s((unsigned)secs, nb + 24));
    p = cat(p, reverse ? " -R\n" : "\n");
    *p = 0;
    out(line); 

    p = params;
    p = cat(p, "{\"tcp\":true,\"omit\":0,\"time\":");
    p = cat(p, u64s((unsigned)secs, nb + 24));
    p = cat(p, ",\"num_streams\":1,\"len\":65536,\"server_port\":5201,"
               "\"client_version\":\"3.9\",\"cookie\":\"");
    p = cat(p, cookie);
    p = cat(p, "\"");
    if (reverse) p = cat(p, ",\"reverse\":true");
    p = cat(p, "}");
    // server reads cookie[37] raw off the control socket first
    if (send(ctl, cookie, 37, 0) != 37 ||
        send_json(ctl, params, (int)(p - params))) {
        out("params send failed\n"); ExitProcess(1);
    }

    SOCKET ds = INVALID_SOCKET;
    unsigned long long bytes = 0;
    unsigned long nsend = 0, lasterr = 0;
    unsigned long t0 = GetTickCount();
    char st;

    for (;;) {
        if (nread(ctl, &st, 1)) { out("control closed\n"); break; }
        switch ((signed char)st) {
        case CREATE_STREAMS:
            ds = dial(ip, 5201);
            if (ds == INVALID_SOCKET) { out("stream connect failed\n"); goto done; }
            send(ds, cookie, 37, 0);   // stream cookie verification
            {
                u_long nb = 1;
                ioctlsocket(ds, FIONBIO, &nb);   // never stall: poll ctl too
            }
            break;
        case TEST_START:
        case TEST_RUNNING:
            if (!bytes) t0 = GetTickCount();
            out(reverse ? "receiving\n" : "sending\n");
            {
                unsigned long deadline = t0 + (unsigned)secs * 1000;
                int ended = 0;
                for (;;) {
                    if ((long)(GetTickCount() - deadline) >= 0) { ended = 1; break; }
                    fd_set rd, wr;
                    FD_ZERO(&rd); FD_ZERO(&wr);
                    FD_SET(ctl, &rd);
                    if (reverse) FD_SET(ds, &rd); else FD_SET(ds, &wr);
                    struct timeval tv = {0, 10000};
                    select(0, &rd, &wr, 0, &tv);
                    if (FD_ISSET(ctl, &rd)) break;   // server state pending
                    int n;
                    if (reverse) {
                        if (!FD_ISSET(ds, &rd)) continue;
                        n = recv(ds, buf, sizeof buf, 0);
                    } else {
                        // probe send() directly rather than trusting
                        // select() writability (FD_WRITE is edge-recorded)
                        n = send(ds, buf, sizeof buf, 0);
                    }
                    if (n <= 0) {
                        int e = WSAGetLastError();
                        lasterr = e;
                        if (e == WSAEWOULDBLOCK) continue;
                        break;
                    }
                    nsend++;
                    bytes += (unsigned)n;
                }
                if (ended) {
                    // client owns the duration: TEST_END, then server drives
                    // EXCHANGE_RESULTS/DISPLAY_RESULTS
                    char e = TEST_END;
                    send(ctl, &e, 1, 0);
                    if (ds != INVALID_SOCKET) { closesocket(ds); ds = INVALID_SOCKET; }
                }
            }
            break;
        case TEST_END:
            if (ds != INVALID_SOCKET) { closesocket(ds); ds = INVALID_SOCKET; }
            break;
        case EXCHANGE_RESULTS:
            p = jres;
            p = cat(p, "{\"cpu_util_total\":0,\"cpu_util_user\":0,"
                       "\"cpu_util_system\":0,\"sender_has_retransmits\":0,"
                       "\"streams\":[{\"id\":1,\"bytes\":");
            p = cat(p, u64s(bytes, nb + 24));
            p = cat(p, ",\"retransmits\":0,\"jitter\":0,\"errors\":0,"
                       "\"omitted_errors\":0,\"packets\":0,\"omitted_packets\":0,"
                       "\"start_time\":0,\"end_time\":");
            p = cat(p, u64s((unsigned)secs, nb + 24));
            p = cat(p, "}]}");
            send_json(ctl, jres, (int)(p - jres));
            {
                unsigned long len;
                if (nread(ctl, &len, 4)) goto done;
                len = ntohl(len);
                if (len && len < sizeof rbuf - 1) {
                    if (!nread(ctl, rbuf, (int)len)) {
                        rbuf[len] = 0;
                        out("server results received\n");
                    }
                }
            }
            break;
        case DISPLAY_RESULTS:
            {
                char d = IPERF_DONE;
                send(ctl, &d, 1, 0);
            }
            goto report;
        case IPERF_DONE:
            goto report;
        case ACCESS_DENIED: out("access denied\n"); goto done;
        case SERVER_ERROR:  out("server error\n");  goto done;
        default:
            p = line;
            p = cat(p, "state ");
            p = cat(p, u64s((unsigned long long)(signed char)st & 0xff, nb + 24));
            p = cat(p, "\n");
            *p = 0;
            out(line); 
            break;
        }
    }

report:
    {
        unsigned long ms = GetTickCount() - t0;
        if (ms && bytes) {
            unsigned long long mbps100 = (bytes * 8ULL * 100 * 1000) / ((unsigned long long)ms * 1000000);
            p = line;
            p = cat(p, u64s(bytes, nb + 24));
            p = cat(p, " bytes in ");
            p = cat(p, u64s(ms / 1000, nb + 24));
            p = cat(p, ".");
            p = cat(p, u64s((ms % 1000) / 100, nb + 24));
            p = cat(p, "s = ");
            p = cat(p, u64s(mbps100 / 100, nb + 24));
            *p++ = '.';
            p = cat(p, u64s(mbps100 % 100 + 100, nb + 24) + 1);
            p = cat(p, " Mbits/s nsend=");
            p = cat(p, u64s(nsend, nb + 24));
            p = cat(p, " err=");
            p = cat(p, u64s(lasterr, nb + 24));
            p = cat(p, "\n");
            *p = 0;
            out(line); 
        }
    }
done:
    if (ds != INVALID_SOCKET) closesocket(ds);
    closesocket(ctl);
    ExitProcess(0);
}
