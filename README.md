# WireGuard XP

A WireGuard client for Windows XP.

WireGuard is roughly 15 years younger than Windows XP — XP shipped in
October 2001, WireGuard's first release was in 2016, and XP lost
support entirely two years before that. This project ports a working
WireGuard tunnel back to it anyway: a freestanding C++ engine (no CRT)
linked against a Rust `no_std` WireGuard core, a small GUI manager,
and an NSIS installer that bundles the TAP-Win32 network driver.

![WireGuard XP GUI](docs/screenshot.png)

## Requirements

- Windows XP SP3 (i386)
- One TAP-Win32 (`tap0901`) network adapter — installed automatically
  by the setup program, or manually with `wg install-tap driver\oem5.inf`

The same `wg.exe` also runs on Vista and later (x86 or x64 via WoW64):
if `wintun.dll` resolves next to the exe it uses a
[wintun](https://www.wintun.net) adapter automatically — the signed
driver installs itself on first run and no `install-tap` is needed.
Wintun does not support XP, so the TAP backend remains the fallback
there and on machines without the DLL.

## Install

`wireguard-xp-setup.exe` installs `wg.exe` and `wg-gui.exe` to
`Program Files\WireGuard XP`, installs the TAP adapter, and puts a
shortcut on the desktop.

## Usage

Drop `*.conf` files next to `wg-gui.exe` (standard `wg`-format
`[Interface]`/`[Peer]` files; CRLF, LF and UTF-8 BOM are all accepted),
then pick a tunnel and press **Activate**. **New** creates a config
skeleton with a fresh keypair, **Edit** opens the selected config in a
structured editor, and double-clicking a conf opens it in Notepad —
Unix line endings are converted for you.

CLI equivalent:

```
wg genkey                       print a new private key
wg pubkey                       stdin private key -> public key
wg run <conf>                   run a tunnel in the foreground
wg show <name>                  dump a running tunnel (wg-format UAPI)
wg down <name>                  stop a tunnel
wg install-tap <inf> [hwid]     install the TAP adapter
wg selftest | wg bench          in-process crypto/datapath checks
```

Each running tunnel listens on `\\.\pipe\wgxp-<name>` and answers the
same `get=1`/`set=1` UAPI protocol as `wg-quick`/`wg` elsewhere.

## Architecture

```
wg.exe    freestanding C++ engine — no CRT, entry mainCRTStartup.
          conf parser, TAP0901 device I/O (overlapped reads), UDP
          transport, pipelined worker threads, named-pipe UAPI server.
wgtun/    Rust no_std staticlib — vendored sanstun WireGuard core
          (handshake, ChaCha20-Poly1305, timers, roaming).
wg-gui.exe  tiny listbox/dialog manager that spawns `wg run` and
          queries tunnels over the pipe.
driver/   TAP-Win32 V9 (tap0901) INF+SYS bundled for the installer.
```

## Building

Cross-compile from macOS/Linux:

```
brew install mingw-w64 rust makensis   # plus cargo target i686-pc-windows-gnu
make                                 # wg.exe + wg-gui.exe
make wireguard-xp-setup.exe          # NSIS installer
```

## Credits

- The WireGuard protocol core (`wgtun/`) is built on
  [sanstun](https://github.com/mrluanma/sanstun), a `no_std` Rust
  implementation of the WireGuard protocol.
- TAP-Win32 driver from the OpenVPN project.

## License

[UNLICENSE](UNLICENSE) — public domain.

---

<sub>WireGuard is a registered trademark of Jason A. Donenfeld. sanstun is not sponsored or endorsed by Jason A. Donenfeld.</sub>
