# WireGuard XP

A WireGuard client for Windows XP — and every Windows release since.

WireGuard is roughly 15 years younger than Windows XP — XP shipped in
October 2001, WireGuard's first release was in 2016, and XP lost
support entirely two years before that. This project ports a working
WireGuard tunnel back to it anyway: a freestanding C++ engine (no CRT)
linked against a Rust `no_std` WireGuard core, a small GUI manager,
and an NSIS installer. The same i386 binaries run unmodified on
Vista through Windows 11, including x64 editions via WoW64.

![WireGuard XP GUI](docs/screenshot.png)

## Requirements

- Windows XP SP3 (i386) — one TAP-Win32 (`tap0901`) network adapter,
  installed automatically by the setup program or manually with
  `wg install-tap driver\oem5.inf`
- Windows Vista or later (x86, or x64 via WoW64) — the bundled x86
  `wintun.dll`; no TAP adapter is installed on these systems

The driver backend is picked automatically at startup: if
`wintun.dll` resolves next to `wg.exe`, a signed
[wintun](https://www.wintun.net) adapter is created — the driver
installs itself on first run. Wintun does not support XP, so TAP
remains the backend there (and on any machine without the DLL).
On Vista+ the binaries must run elevated — the embedded manifest
already requests `requireAdministrator`, so shells/UAC handle it.

## Install

`wireguard-xp-setup.exe` installs `wg.exe` and `wg-gui.exe` to
`Program Files\WireGuard XP` and puts a shortcut on the desktop.
On XP it also installs the TAP adapter; on Vista+ it drops
`wintun.dll` next to the exes instead.

## Usage

Drop `*.conf` files in the `conf` subdirectory next to `wg-gui.exe`
(created on first run with an ACL restricted to administrators, since
the files hold private keys; configs saved next to the exe by older
versions are migrated automatically). Files use the standard
`wg`-format `[Interface]`/`[Peer]` sections; CRLF, LF and UTF-8 BOM are
all accepted. Then pick a tunnel and press **Activate**. **New** creates a config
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

Each running tunnel listens on `\\.\pipe\wgxp-<name>` (ACLed to
SYSTEM + Administrators) and answers a wg-style UAPI subset:
`get=1` dumps state, `down=1` stops the tunnel, `log=1` dumps the
in-memory log ring. There is no `set=1` — tunnels are configured only
from their conf file.

The conf parser accepts a wg-quick subset: `PrivateKey`, `Address`,
`ListenPort`, `MTU` (capped at 1568, the largest inner packet the
datapath carries), `DNS`, `Adapter` in `[Interface]`; `PublicKey`,
`PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` in
`[Peer]`. Unknown wg-quick keys (`Table`, `PreUp`/`PostUp`,
`SaveConfig`, `FwMark`, ...) are ignored, so a config relying on them
behaves differently from stock wg-quick.

## IPv6

`Address`, `AllowedIPs`, and `Endpoint` all accept IPv6 — tunnel
addresses like `fd00::9/128`, v6 prefixes in allowed-ips, and
`[v6]:port` endpoints both work on every supported OS.

On XP, iphlpapi predates the IPv6 management APIs, so configuration
runs through `netsh interface ipv6`: the v6 stack itself is installed
on demand (`netsh` ships it uninstalled), addresses and routes go on
the adapter by its friendly name. On Vista+ the same setup goes
through `CreateUnicastIpAddressEntry`/`CreateIpForwardEntry2` like
everything else.

Two details worth knowing:

- Neighbor discovery is answered in-process. Both tap0901 and wintun
  present a generic L3 NIC, so tcpip still NS-resolves on-link
  destinations — `wg.exe` answers those NS messages with a fabricated
  NA (the same role wireguard-nt's driver plays internally). Until
  then nothing flows, which makes ND resolution a hard dependency,
  not an optimization.
- Every `AllowedIPs` prefix shorter than /128 installs as its two
  `(plen+1)` halves. Strictly-longer prefixes deterministically beat
  routes learned from LAN router advertisements, where an
  equal-length manual route can lose.

Limitations:

- No v6 escape host route on the XP/TAP backend — XP exposes no v6
  route-table API, so there is no gateway to discover. A v6 `Endpoint`
  works fine there with any AllowedIPs short of `::/0`; `::/0` plus a
  v6 endpoint hairpins the handshake UDP. (Vista+/wintun does install
  a /128 escape via `GetIpForwardTable2` + `CreateIpForwardEntry2`,
  on-link or via the v6 default gateway as needed.)
- On XP/TAP a config must still carry a v4 `Address` — the tap0901
  setup path (fake-DHCP addressing) is v4-shaped. Wintun configs can
  be v6-only.

## Architecture

```
wg.exe    freestanding C++ engine — no CRT, entry mainCRTStartup.
          conf parser, TAP0901 (XP) or wintun (Vista+) device I/O,
          UDP transport, pipelined worker threads, named-pipe UAPI
          server. All Vista+ APIs are resolved at runtime, so one
          binary covers XP through Windows 11, x86 and x64.
wgtun/    Rust no_std staticlib — vendored sanstun WireGuard core
          (handshake, ChaCha20-Poly1305, timers, roaming).
wg-gui.exe  tiny listbox/dialog manager that spawns `wg run` and
          queries tunnels over the pipe.
driver/   TAP-Win32 V9 (tap0901) INF+SYS for XP; wintun.dll is
          fetched and sha256-verified by the Makefile for Vista+.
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

[UNLICENSE](UNLICENSE) — public domain. Third-party components carry
their own licenses; see `licenses/THIRD-PARTY-NOTICES.txt` (also
installed alongside the binaries).

---

<sub>WireGuard is a registered trademark of Jason A. Donenfeld. sanstun is not sponsored or endorsed by Jason A. Donenfeld.</sub>
