/* wg-gui — simple WireGuard tunnel manager for Windows XP
 * Lists *.conf files in the ACLed conf\ subdirectory, activates/deactivates them via
 * wg.exe, and shows tunnel status through the named-pipe UAPI.
 * Freestanding: no CRT (-nostdlib), entry WinMainCRTStartup.
 */
#include "wgbase.h"
#include <sddl.h>

#define ID_LIST    100
#define ID_STATUS  101
#define ID_UP      102
#define ID_DOWN    103
#define ID_REFRESH 104
#define ID_NEW     105
#define ID_EDIT    106
#define ID_EDSAVE  108
#define ID_EDCAN   109
#define ID_EDGEN   110
#define ID_EDEXTRA 111
#define ID_EDF0    120   // ..128: one per conf field
#define ID_TIMER   1

static Arena  *perm, *scratch;
static HWND    listw, statusw, mainw;
static s8      exedir;               // directory holding the exes
static s8      confdir;              // exedir\conf — ACLed, holds the conf files
static s8      ed_text;              // pending editor text (consumed on WM_CREATE)

// --- pipe UAPI (same protocol as wg.exe) ------------------------------------

static void pipe_name(s8 name, wchar_t *wname)
{
    lstrcpyW(wname, L"\\\\.\\pipe\\wgxp-");
    i32 nl = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)name.data, (i32)name.len,
                                 wname + 14, 110);
    wname[14 + nl] = 0;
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
    // bounded reply wait: a wedged tunnel must not hang the GUI thread.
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

static b32 tunnel_running(s8 name)
{
    wchar_t wname[128];
    pipe_name(name, wname);
    return WaitNamedPipeW(wname, 1);
}

static s8   selected_name(void);

// run a command, capture its stdout (child inherits a pipe as stdout)
static s8 run_capture(Arena *a, wchar_t *cmdline)
{
    SECURITY_ATTRIBUTES sa = {sizeof(sa), 0, TRUE};
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return s8{};
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(0, cmdline, 0, 0, TRUE, CREATE_NO_WINDOW,
                        0, 0, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return s8{};
    }
    CloseHandle(pi.hThread);
    CloseHandle(wr);
    // bound the child first: a hung child that keeps its stdout open
    // would block the ReadFile (and the GUI) forever. After the
    // process dies its pipe end is closed, so the read always returns.
    if (WaitForSingleObject(pi.hProcess, 10000) == WAIT_TIMEOUT)
        TerminateProcess(pi.hProcess, 1);
    u8   *buf = alloc<u8>(a, 1 << 12);
    DWORD got = 0;
    ReadFile(rd, buf, 1 << 12, &got, 0);
    CloseHandle(rd);
    CloseHandle(pi.hProcess);
    return s8{buf, (size)got};
}
static void show_status(s8 name);
static s8   slurp(Arena *a, const wchar_t *path);

// --- conf scanning --------------------------------------------------------------

static s8 stem(s8 file)   // strip directory and extension
{
    size b = 0, dot = file.len;
    for (size i = 0; i < file.len; i++) {
        if (file.data[i] == '/' || file.data[i] == '\\') b = i + 1;
        if (file.data[i] == '.') dot = i;
    }
    return dot > b ? s8{file.data + b, dot - b} : s8{file.data + b, file.len - b};
}

static void scan_confs(void)
{
    u8 *save = scratch->beg;
    // remember current selection so the rescan can restore it
    s8 sel = {};
    i32 cur = (i32)SendMessageW(listw, LB_GETCURSEL, 0, 0);
    if (cur != LB_ERR) {
        wchar_t wb[128];
        // LB_GETTEXT is unbounded: a >127-char filename would smash wb
        if (SendMessageW(listw, LB_GETTEXTLEN, cur, 0) < countof(wb)
            && SendMessageW(listw, LB_GETTEXT, cur, (LPARAM)wb) != LB_ERR) {
            sel = copy(scratch, fromwide(scratch, wb, lstrlenW(wb)));
            // the label may carry the "  [up]" suffix; compare on stem
            if (sel.len > 6
                && !memcmp(sel.data + sel.len - 6, "  [up]", 6))
                sel.len -= 6;
        }
    }

    SendMessageW(listw, LB_RESETCONTENT, 0, 0);
    s8 pat = concat(scratch, confdir, s8{"\\*.conf"});
    WIN32_FIND_DATAW fd;
    HANDLE fh = FindFirstFileW(towide(scratch, pat), &fd);
    i32 pick = -1;
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            s8 file = fromwide(scratch, fd.cFileName,
                               (size)lstrlenW(fd.cFileName));
            s8 name = stem(file);
            s8 label = tunnel_running(name)
                       ? concat(scratch, name, s8{"  [up]"})
                       : name;
            i32 idx = (i32)SendMessageW(listw, LB_ADDSTRING, 0,
                                        (LPARAM)towide(scratch, label));
            if (sel.len && name == sel) pick = idx;
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    if (pick < 0 && (i32)SendMessageW(listw, LB_GETCOUNT, 0, 0) > 0) pick = 0;
    if (pick >= 0) {
        SendMessageW(listw, LB_SETCURSEL, pick, 0);
        show_status(selected_name());
    }
    scratch->beg = save;
}

// --- status pane ---------------------------------------------------------------

static void set_status(s8 text)   // convert \n -> \r\n for the edit control
{
    u8 *buf = alloc<u8>(scratch, text.len * 2 + 2);
    size n = 0;
    for (size i = 0; i < text.len; i++) {
        if (text.data[i] == '\n') buf[n++] = '\r';
        buf[n++] = text.data[i];
    }
    buf[n] = 0;
    SetWindowTextW(statusw, towide(scratch, s8{buf, n}));
}

// open the selected conf in Notepad; convert bare-LF files to CRLF first so
// Notepad (which can't render Unix line endings) shows them correctly
static void open_conf(s8 name)
{
    if (!name.len) return;
    u8 *save = scratch->beg;
    s8 path = concat(scratch, confdir, s8{"\\"});
    path = concat(scratch, path, name);
    path = concat(scratch, path, s8{".conf"});
    wchar_t *wpath = towide(scratch, path);
    s8 text = slurp(scratch, wpath);
    if (text.data) {
        b32 bare = 0;
        for (size i = 0; i < text.len; i++)
            if (text.data[i] == '\n' && (!i || text.data[i - 1] != '\r')) { bare = 1; break; }
        if (bare) {
            bufout b = {alloc<u8>(scratch, text.len * 2 + 16), 0, text.len * 2 + 16, 0};
            for (size i = 0; i < text.len; i++) {
                if (text.data[i] == '\n' && (!i || text.data[i - 1] != '\r'))
                    print(&b, "\r");
                print(&b, s8{text.data + i, 1});
            }
            // write a sibling temp and swap in place: CREATE_ALWAYS
            // truncates first, so a failed write would leave a husk
            s8 tmp8 = concat(scratch, path, s8{".tmp"});
            wchar_t *wtmp = towide(scratch, tmp8);
            HANDLE f = CreateFileW(wtmp, GENERIC_WRITE, 0, 0, CREATE_ALWAYS,
                                   FILE_ATTRIBUTE_NORMAL, 0);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD w;
                WriteFile(f, b.buf, (DWORD)b.len, &w, 0);
                CloseHandle(f);
                if (w == b.len)
                    MoveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING);
                else
                    DeleteFileW(wtmp);
            }
        }
    }
    ShellExecuteW(0, L"open", L"notepad.exe", wpath, 0, SW_SHOW);
    scratch->beg = save;
}

// --- in-app conf editor ----------------------------------------------------

#define NEDF 9

static HWND    edf[NEDF];            // one EDIT control per conf key
static HWND    edextra;              // unrecognized lines, kept verbatim
static wchar_t ed_wpath[MAX_PATH];

static const char *ED_KEY[NEDF] = {
    "PrivateKey", "Address", "ListenPort", "DNS",
    "PublicKey", "PresharedKey", "Endpoint", "AllowedIPs",
    "PersistentKeepalive",
};
// ED_Y[i]: row y for field i; sections: 0-3 [Interface], 4-8 [Peer]
static const i32 ED_Y[NEDF] = {30, 60, 90, 120, 176, 206, 236, 266, 296};

static s8 nextline(s8 *t)
{
    if (!t->len) return s8{};
    for (size i = 0; i < t->len; i++)
        if (t->data[i] == '\n') {
            s8 l = s8{t->data, i};
            t->data += i + 1; t->len -= i + 1;
            return l;
        }
    s8 l = *t;
    t->len = 0;
    return l;
}

static s8 ed_get(HWND e)
{
    i32 n = GetWindowTextLengthW(e) + 1;
    wchar_t *wb = alloc<wchar_t>(scratch, (size)n);
    GetWindowTextW(e, wb, n);
    return trim(fromwide(scratch, wb, (size)lstrlenW(wb)));
}

static void ed_set(HWND e, s8 v)
{
    SetWindowTextW(e, towide(scratch, v));
}

// field index for (section, key): 1=[Interface] -> 0..3, 2=[Peer] -> 4..8
static i32 ed_index(i32 sect, s8 key)
{
    if (sect == 1) {
        if (key == "PrivateKey") return 0;
        if (key == "Address") return 1;
        if (key == "ListenPort") return 2;
        if (key == "DNS") return 3;
    } else if (sect == 2) {
        if (key == "PublicKey") return 4;
        if (key == "PresharedKey") return 5;
        if (key == "Endpoint") return 6;
        if (key == "AllowedIPs") return 7;
        if (key == "PersistentKeepalive") return 8;
    }
    return -1;
}

static void ed_load(s8 text)
{
    bufout extra = {alloc<u8>(scratch, text.len * 2 + 64), 0,
                    text.len * 2 + 64, 0};
    i32 sect = 0;
    s8 t = text;
    for (s8 l; (l = nextline(&t)).data;) {
        s8 s = trim(l);
        if (!s.len) continue;
        if (s.data[0] == '[') {
            if (s == "[Interface]") sect = 1;
            else if (s == "[Peer]") sect = 2;
            else { print(&extra, s); print(&extra, "\r\n"); }
            continue;
        }
        size eq = s.len;
        for (size i = 0; i < s.len; i++)
            if (s.data[i] == '=') { eq = i; break; }
        i32 idx = -1;
        s8 val = {};
        if (eq < s.len) {
            s8 key = trim(s8{s.data, eq});
            val = trim(s8{s.data + eq + 1, s.len - eq - 1});
            idx = ed_index(sect, key);
        }
        if (idx >= 0) ed_set(edf[idx], val);
        else { print(&extra, s); print(&extra, "\r\n"); }
    }
    ed_set(edextra, s8{extra.buf, extra.len});
}

static LRESULT CALLBACK edproc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: {
        HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        CreateWindowExW(0, L"STATIC", L"Interface",
                        WS_CHILD | WS_VISIBLE,
                        8, 8, 200, 16, w, 0, 0, 0);
        CreateWindowExW(0, L"STATIC", L"Peer",
                        WS_CHILD | WS_VISIBLE,
                        8, 154, 200, 16, w, 0, 0, 0);
        CreateWindowExW(0, L"STATIC", L"Extra (kept verbatim)",
                        WS_CHILD | WS_VISIBLE,
                        8, 326, 300, 16, w, 0, 0, 0);
        for (i32 i = 0; i < NEDF; i++) {
            wchar_t lbl[32];
            MultiByteToWideChar(CP_UTF8, 0, ED_KEY[i], -1, lbl, 32);
            CreateWindowExW(0, L"STATIC", lbl, WS_CHILD | WS_VISIBLE,
                            8, ED_Y[i] + 3, 110, 16, w, 0, 0, 0);
            edf[i] = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", 0,
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                122, ED_Y[i], i ? 354 : 288, 22, w,
                (HMENU)(uptr)(ID_EDF0 + i), 0, 0);
        }
        CreateWindowExW(0, L"BUTTON", L"Gen",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        414, ED_Y[0], 62, 22, w, (HMENU)ID_EDGEN, 0, 0);
        edextra = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", 0,
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_WANTRETURN
            | WS_VSCROLL | ES_AUTOVSCROLL,
            8, 344, 468, 44, w, (HMENU)ID_EDEXTRA, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Save",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        8, 396, 100, 26, w, (HMENU)ID_EDSAVE, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Cancel",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        116, 396, 100, 26, w, (HMENU)ID_EDCAN, 0, 0);
        for (HWND c = GetWindow(w, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)f, 1);
        {
            u8 *save = scratch->beg;
            ed_load(ed_text);
            scratch->beg = save;
        }
        return 0;
    }
    case WM_COMMAND: {
        // handlers allocate scratch freely but must hand it back:
        // leak a 64KB bufout per Save and the 4MB arena's OOM policy
        // (an infinite loop) hangs the GUI after enough edits
        u8 *save = scratch->beg;
        switch (LOWORD(wp)) {
        case ID_EDGEN: {
            s8 cmd = concat(scratch, s8{"\""}, exedir);
            cmd = concat(scratch, cmd, s8{"\\wg.exe\" genkey"});
            s8 key = trim(run_capture(scratch, towide(scratch, cmd)));
            if (key.len) ed_set(edf[0], key);
        } break;
        case ID_EDSAVE: {
            bufout b = {alloc<u8>(scratch, 1 << 16), 0, 1 << 16, 0};
            print(&b, "[Interface]\r\n");
            for (i32 i = 0; i < 4; i++) {
                s8 v = ed_get(edf[i]);
                if (v.len) { print(&b, ED_KEY[i]); print(&b, " = ");
                             print(&b, v); print(&b, "\r\n"); }
            }
            // extra lines were captured in section order but the box
            // is single-scope: emit them under [Interface], where
            // unknown keys like MTU/Adapter keep working. Peer-scope
            // leftovers are inert there too (unknown keys are ignored).
            s8 x = ed_get(edextra);
            if (x.len) { print(&b, "\r\n"); print(&b, x); print(&b, "\r\n"); }
            print(&b, "\r\n[Peer]\r\n");
            for (i32 i = 4; i < NEDF; i++) {
                s8 v = ed_get(edf[i]);
                if (v.len) { print(&b, ED_KEY[i]); print(&b, " = ");
                             print(&b, v); print(&b, "\r\n"); }
            }
            // temp + rename like open_conf: CREATE_ALWAYS truncates
            // first, so a failed write used to leave a husk silently
            wchar_t *wtmp = towide(scratch, concat(scratch,
                fromwide(scratch, ed_wpath, lstrlenW(ed_wpath)),
                s8{".tmp"}));
            HANDLE f = CreateFileW(wtmp, GENERIC_WRITE, 0, 0,
                                   CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
            DWORD wr = 0;
            b32 ok = false;
            if (f != INVALID_HANDLE_VALUE) {
                WriteFile(f, b.buf, (DWORD)b.len, &wr, 0);
                CloseHandle(f);
                ok = wr == b.len
                  && MoveFileExW(wtmp, ed_wpath,
                                 MOVEFILE_REPLACE_EXISTING
                                 | MOVEFILE_WRITE_THROUGH);
            }
            if (!ok) {
                DeleteFileW(wtmp);
                MessageBoxW(w, L"save failed", L"WireGuard XP",
                            MB_ICONERROR);
                break;
            }
            DestroyWindow(w);
        } break;
        case ID_EDCAN: DestroyWindow(w); break;
        }
        scratch->beg = save;
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        EnableWindow(mainw, TRUE);
        SetForegroundWindow(mainw);
        if (ed_text.data) {
            HeapFree(GetProcessHeap(), 0, ed_text.data);
            ed_text = s8{};
        }
        scan_confs();
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

static void edit_conf(s8 name)
{
    if (!name.len) return;
    u8 *save = scratch->beg;
    s8 path = concat(scratch, confdir, s8{"\\"});
    path = concat(scratch, path, name);
    path = concat(scratch, path, s8{".conf"});
    lstrcpynW(ed_wpath, towide(scratch, path), MAX_PATH);
    // heap, not perm/scratch: beg is restored on return (leaking every
    // Edit into perm), and ed_load would allocate over scratch text it
    // is still parsing. Freed in WM_DESTROY.
    s8 sl = slurp(scratch, ed_wpath);
    ed_text.len = sl.len;
    ed_text.data = (u8 *)HeapAlloc(GetProcessHeap(), 0, sl.len ? sl.len : 1);
    if (sl.len) memcpy(ed_text.data, sl.data, sl.len);

    // the editor is single-peer by design: a second [Peer] would load
    // into the same fields and collapse on save. Send multi-peer confs
    // to Notepad instead of destroying them.
    i32 npeer = 0;
    s8 t = ed_text;
    for (s8 l; (l = nextline(&t)).data;) {
        s8 s = trim(l);
        if (s == "[Peer]") npeer++;
    }
    if (npeer > 1) {
        HeapFree(GetProcessHeap(), 0, ed_text.data);
        ed_text = s8{};
        open_conf(name);
        scratch->beg = save;
        return;
    }

    s8 title = concat(scratch, name, s8{".conf - WireGuard XP"});
    WNDCLASSW wc = {};
    wc.lpfnWndProc = edproc;
    wc.hInstance = (HINSTANCE)GetWindowLongW(mainw, GWL_HINSTANCE);
    wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
    wc.lpszClassName = L"wg-confed";
    wc.hIcon = LoadIconW(wc.hInstance, (LPCWSTR)1);
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    RegisterClassW(&wc);
    EnableWindow(mainw, FALSE);
    HWND ed = CreateWindowExW(0, L"wg-confed", towide(scratch, title),
                              WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU
                              | WS_VISIBLE,
                              CW_USEDEFAULT, CW_USEDEFAULT, 500, 460,
                              mainw, 0, wc.hInstance, 0);
    // window creation failed -> never leave mainw disabled
    if (!ed) {
        EnableWindow(mainw, TRUE);
        HeapFree(GetProcessHeap(), 0, ed_text.data);
        ed_text = s8{};
    }
    scratch->beg = save;
}

// create newN.conf with a fresh private key + skeleton, then edit it
static void new_conf(void)
{
    u8 *save = scratch->beg;
    // first free name: new.conf, new2.conf, ...
    s8 name = s8{(u8 *)"new", 3};
    for (i32 i = 2;; i++) {
        s8 path = concat(scratch, confdir, s8{"\\"});
        path = concat(scratch, path, name);
        path = concat(scratch, path, s8{".conf"});
        if (GetFileAttributesW(towide(scratch, path))
            == INVALID_FILE_ATTRIBUTES) break;
        u8 *nb = alloc<u8>(scratch, 16);
        memcpy(nb, "new", 3);
        size nl = 3;
        u8 d[12];
        i32 nd = 0;
        for (i32 t = i; t; t /= 10) d[nd++] = (u8)('0' + t % 10);
        while (nd) nb[nl++] = d[--nd];
        name = s8{nb, nl};
    }
    name = copy(scratch, name);

    s8 cmd = concat(scratch, s8{"\""}, exedir);
    cmd = concat(scratch, cmd, s8{"\\wg.exe\" genkey"});
    s8 key = trim(run_capture(scratch, towide(scratch, cmd)));

    s8 path = concat(scratch, confdir, s8{"\\"});
    path = concat(scratch, path, name);
    path = concat(scratch, path, s8{".conf"});
    HANDLE f = CreateFileW(towide(scratch, path), GENERIC_WRITE, 0, 0,
                           CREATE_NEW, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) {
        set_status(s8{"failed to create conf"});
        scratch->beg = save;
        return;
    }
    bufout b = {alloc<u8>(scratch, 1 << 12), 0, 1 << 12, 0};
    print(&b, "[Interface]\r\nPrivateKey = ");
    print(&b, key.len ? key : s8{(u8 *)"<private key>", 13});
    print(&b, "\r\nAddress = 10.0.0.2/32\r\n\r\n[Peer]\r\nPublicKey = \r\n"
              "AllowedIPs = 10.0.0.0/24\r\nEndpoint = host:51820\r\n");
    DWORD w;
    WriteFile(f, b.buf, (DWORD)b.len, &w, 0);
    CloseHandle(f);

    scan_confs();
    SendMessageW(listw, LB_SELECTSTRING, (WPARAM)-1, (LPARAM)towide(scratch, name));
    show_status(selected_name());
    edit_conf(name);
    scratch->beg = save;
}

static s8 selected_name(void)
{
    i32 sel = (i32)SendMessageW(listw, LB_GETCURSEL, 0, 0);
    if (sel == LB_ERR) return s8{};
    wchar_t wb[128];
    if (SendMessageW(listw, LB_GETTEXTLEN, sel, 0) >= countof(wb)
        || SendMessageW(listw, LB_GETTEXT, sel, (LPARAM)wb) == LB_ERR)
        return s8{};
    s8 name = fromwide(scratch, wb, (size)lstrlenW(wb));
    if (name.len > 6 && !memcmp(name.data + name.len - 6, "  [up]", 6))
        name.len -= 6;
    return name;
}

static s8 status_text(Arena *a, s8 name)
{
    s8 reply = uapi_call(a, name, "get=1\n\n");
    if (!reply.data) return concat(a, name, s8{"  (not running)"});
    bufout b = {alloc<u8>(a, 1 << 16), 0, 1 << 16, 0};
    print(&b, name); print(&b, "  (running)\n\n");
    s8 cur = reply;
    while (cur.len) {
        size j = 0;
        while (j < cur.len && cur.data[j] != '\n') j++;
        s8 line = {cur.data, j};
        // j == cur.len on a newline-less tail (truncated reply): the
        // naive len-j-1 would wrap size negative -> huge OOB scan
        cur = s8{cur.data + j, cur.len - j};
        if (cur.len) { cur.data++; cur.len--; }   // and the '\n'
        if (!line.len || line == "errno=0") continue;
        size eq = 0;
        while (eq < line.len && line.data[eq] != '=') eq++;
        if (eq >= line.len) continue;   // truncated/malformed: no '='
        s8 key = {line.data, eq};
        s8 val = {line.data + eq + 1, line.len - eq - 1};
        if (key == "private_key") continue;
        print(&b, "  ");
        print(&b, key);
        print(&b, ": ");
        if (key == "latest_handshake") {
            i64 t = 0;
            parse_int(val, &t);
            if (t > 0) {
                print(&b, now_ms() / 1000 - t);
                print(&b, " seconds ago");
            } else {
                print(&b, "never");
            }
        } else {
            print(&b, val);
        }
        print(&b, "\n");
    }
    return s8{b.buf, b.len};
}

// --- activate / deactivate ------------------------------------------------------

// Blocking work (process spawn, pipe calls, sleeps) runs off the UI
// thread on a private heap arena — scratch/perm are main-thread only.
// Completion arrives as WM_OP_DONE: OP_UP/OP_DOWN refresh the list,
// OP_STATUS carries the formatted text.  o->text points into o->mem,
// so the Op is freed by the WM_OP_DONE handler, not the thread.

#define WM_OP_DONE (WM_APP + 1)

enum { OP_UP, OP_DOWN, OP_STATUS };

struct Op {
    i32     op;
    b32     failed;
    wchar_t name[128];   // listbox labels reach 127 chars
    s8      text;
    u8      mem[192 << 10];
};

static volatile LONG status_busy;    // at most one status poll in flight

static DWORD WINAPI op_thread(void *arg)
{
    Op *o = (Op *)arg;
    Arena a(o->mem, sizeof(o->mem));
    s8 name = fromwide(&a, o->name, (size)lstrlenW(o->name));
    if (o->op == OP_UP) {
        s8 conf = concat(&a, confdir, s8{"\\"});
        conf = concat(&a, conf, name);
        conf = concat(&a, conf, s8{".conf"});
        bufout b = {alloc<u8>(&a, 1 << 12), 0, 1 << 12, 0};
        print(&b, "\"");
        print(&b, exedir);
        print(&b, "\\wg.exe\" run \"");
        print(&b, conf);
        print(&b, "\"");
        // wg.exe's diagnostics go to its stdout — without redirection a
        // bad config died silently and the GUI could only say "failed".
        // Capture them in <name>.log beside the conf and show the log
        // when the tunnel doesn't come up
        s8 logpath = concat(&a, confdir, s8{"\\"});
        logpath = concat(&a, logpath, name);
        logpath = concat(&a, logpath, s8{".log"});
        SECURITY_ATTRIBUTES sa = {sizeof(sa), 0, TRUE};
        HANDLE lf = CreateFileW(towide(&a, logpath), GENERIC_WRITE,
                                FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, 0);
        STARTUPINFOW si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (lf != INVALID_HANDLE_VALUE) {
            si.dwFlags |= STARTF_USESTDHANDLES;
            si.hStdOutput = lf;
            si.hStdError = lf;
        }
        PROCESS_INFORMATION pi = {};
        if (!CreateProcessW(0, towide(&a, s8{b.buf, b.len}), 0, 0, lf != INVALID_HANDLE_VALUE,
                            CREATE_NO_WINDOW, 0, 0, &si, &pi)) {
            o->failed = 1;
        } else {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            Sleep(1500);    // let wg.exe create its pipe before rescan
            if (!tunnel_running(name)) {
                o->failed = 1;
                s8 lg = slurp(&a, towide(&a, logpath));
                if (lg.len) {
                    // Op.text is shown on failure; trim to the tail so
                    // the actual error line survives the status pane
                    if (lg.len > 400) lg = s8{lg.data + lg.len - 400, 400};
                    o->text = lg;
                }
            }
        }
        if (lf != INVALID_HANDLE_VALUE) CloseHandle(lf);
    } else if (o->op == OP_DOWN) {
        uapi_call(&a, name, "down=1\n\n");
        Sleep(500);         // let the tunnel tear down before rescan
    } else {
        o->text = status_text(&a, name);
    }
    PostMessageW(mainw, WM_OP_DONE, (WPARAM)o->op, (LPARAM)o);
    return 0;
}

static void kick_op(i32 op, s8 name)
{
    Op *o = (Op *)HeapAlloc(GetProcessHeap(), 0, sizeof(Op));
    if (!o) {
        // same cleanup as the thread-failure path: an unreset
        // status_busy stops all future polls
        if (op == OP_STATUS) InterlockedExchange(&status_busy, 0);
        else set_status(s8{"worker alloc failed"});
        return;
    }
    o->op = op;
    o->failed = 0;
    o->text = s8{};
    lstrcpynW(o->name, towide(scratch, name), (i32)countof(o->name));
    HANDLE t = CreateThread(0, 0, op_thread, o, 0, 0);
    if (t) {
        CloseHandle(t);
    } else {
        HeapFree(GetProcessHeap(), 0, o);
        if (op == OP_STATUS) InterlockedExchange(&status_busy, 0);
        else set_status(s8{"worker thread failed"});
    }
}

static void activate(s8 name)
{
    if (name.data) kick_op(OP_UP, name);
}

static void deactivate(s8 name)
{
    if (name.data) kick_op(OP_DOWN, name);
}

// a wedged pipe can hold uapi_call for ~70s; don't let the 3s timer
// pile up status workers
static void show_status(s8 name)
{
    if (!name.data || InterlockedExchange(&status_busy, 1)) return;
    kick_op(OP_STATUS, name);
}

// --- window ---------------------------------------------------------------------

static LRESULT CALLBACK wndproc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_CREATE: {
        listw = CreateWindowExW(0, L"LISTBOX", 0,
                                WS_CHILD | WS_VISIBLE | WS_BORDER | WS_VSCROLL
                                | LBS_NOTIFY | LBS_HASSTRINGS,
                                8, 8, 200, 296, w, (HMENU)ID_LIST, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"New",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        8, 310, 97, 26, w, (HMENU)ID_NEW, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Edit",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        111, 310, 97, 26, w, (HMENU)ID_EDIT, 0, 0);
        statusw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", 0,
                                  WS_CHILD | WS_VISIBLE | ES_MULTILINE
                                  | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                                  216, 72, 336, 256, w, (HMENU)ID_STATUS, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Activate",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        216, 8, 100, 26, w, (HMENU)ID_UP, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Deactivate",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        324, 8, 100, 26, w, (HMENU)ID_DOWN, 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Refresh",
                        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                        452, 8, 100, 26, w, (HMENU)ID_REFRESH, 0, 0);
        HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        for (HWND c = GetWindow(w, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)f, 1);
        scan_confs();
        SetTimer(w, ID_TIMER, 3000, 0);
        return 0;
    }
    case WM_COMMAND: {
        // selected_name() allocs scratch before the callee's own
        // save/restore can reclaim it — hand it back here. The WM_TIMER
        // path leaks ~30 bytes per 3s tick otherwise (4MB arena, OOM
        // spins forever).
        u8 *save = scratch->beg;
        switch (LOWORD(wp)) {
        case ID_LIST:
            if (HIWORD(wp) == LBN_SELCHANGE) show_status(selected_name());
            else if (HIWORD(wp) == LBN_DBLCLK) open_conf(selected_name());
            break;
        case ID_UP:      activate(selected_name());   break;
        case ID_DOWN:    deactivate(selected_name()); break;
        case ID_REFRESH: scan_confs();                break;
        case ID_NEW:     new_conf();                  break;
        case ID_EDIT:    edit_conf(selected_name());  break;
        }
        scratch->beg = save;
        return 0;
    }
    case WM_TIMER:
        if (wp == ID_TIMER) {
            u8 *save = scratch->beg;
            s8 name = selected_name();
            if (name.data) show_status(name);
            scratch->beg = save;
        }
        return 0;
    case WM_OP_DONE: {
        // set_status allocs ~2x the reply into scratch every 3s poll —
        // save/restore or the arena OOM-spins after ~20 min of uptime
        u8 *save = scratch->beg;
        Op *o = (Op *)lp;
        if (o) {
            if (wp == OP_STATUS) {
                InterlockedExchange(&status_busy, 0);
                if (o->text.data) set_status(o->text);
            } else if (o->failed) {
                set_status(o->text.data ? o->text
                         : s8{"failed to start wg.exe"});
            }
            HeapFree(GetProcessHeap(), 0, o);
        }
        if (wp == OP_UP || wp == OP_DOWN) scan_confs();
        scratch->beg = save;
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(w, m, wp, lp);
}

extern "C" void WinMainCRTStartup(void)
{
    // sized far past actual use (configs, labels, status text) — the
    // editor's text lives on the heap and op threads have own arenas.
    // MEM_COMMIT can fail on starved XP machines; don't run on a null arena
    void *mem = VirtualAlloc(0, 4 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *smem = VirtualAlloc(0, 2 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem || !smem) ExitProcess(1);
    Arena a0{(u8 *)mem, 4 << 20};
    perm = &a0;
    Arena s0{(u8 *)smem, 2 << 20};
    scratch = &s0;

    // exedir = directory containing this exe
    wchar_t mod[MAX_PATH];
    i32 ml = GetModuleFileNameW(0, mod, MAX_PATH);
    i32 last = 0;
    for (i32 i = 0; i < ml; i++)
        if (mod[i] == L'\\' || mod[i] == L'/') last = i;
    exedir = fromwide(perm, mod, (size)last);

    // confs hold private keys: keep them in a conf\ subdirectory created
    // with a DACL restricted to SYSTEM + Administrators — the Program
    // Files default ACL would let any local user read the keys. (No-op
    // on FAT32/XP, where the GUI runs as admin anyway.) An existing
    // directory keeps whatever ACL it already has.
    confdir = concat(perm, exedir, s8{"\\conf"});
    {
        SECURITY_ATTRIBUTES sa = {sizeof(sa), 0, FALSE};
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1,
            &sa.lpSecurityDescriptor, 0);
        CreateDirectoryW(towide(scratch, confdir), &sa);
        if (sa.lpSecurityDescriptor) LocalFree(sa.lpSecurityDescriptor);
    }
    // migrate confs older versions saved next to the exe
    {
        s8 pat = concat(scratch, exedir, s8{"\\*.conf"});
        WIN32_FIND_DATAW fd;
        HANDLE fh = FindFirstFileW(towide(scratch, pat), &fd);
        if (fh != INVALID_HANDLE_VALUE) {
            do {
                s8 fn = fromwide(scratch, fd.cFileName,
                                 (size)lstrlenW(fd.cFileName));
                s8 src = concat(scratch, exedir, s8{"\\"});
                src = concat(scratch, src, fn);
                s8 dst = concat(scratch, confdir, s8{"\\"});
                dst = concat(scratch, dst, fn);
                // no REPLACE_EXISTING: never clobber a conf already moved
                MoveFileW(towide(scratch, src), towide(scratch, dst));
            } while (FindNextFileW(fh, &fd));
            FindClose(fh);
        }
    }

    WNDCLASSW wc = {};
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(0);
    wc.hCursor = LoadCursorW(0, (LPCWSTR)IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_3DFACE + 1);
    wc.lpszClassName = L"wg-gui";
    wc.hIcon = LoadIconW(wc.hInstance, (LPCWSTR)1);
    if (!RegisterClassW(&wc)) ExitProcess(1);
    mainw = CreateWindowExW(0, L"wg-gui", L"WireGuard XP",
                            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU
                            | WS_MINIMIZEBOX,
                            CW_USEDEFAULT, CW_USEDEFAULT, 580, 390,
                            0, 0, wc.hInstance, 0);
    ShowWindow(mainw, SW_SHOW);
    MSG msg;
    while (GetMessageW(&msg, 0, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ExitProcess(0);
}
