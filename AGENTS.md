# wireguard-xp

WireGuard client for Windows XP through Windows 11 (i386; x64 via WoW64),
nullprogram/skeeto coding style
(freestanding `-nostdlib` C++, arenas, counted `s8` strings, no STL).

## Layout

- `wgtun/` — `#![no_std]` Rust staticlib wrapping sanstun (sans-IO WireGuard)
  behind a small C ABI (`src/wgtun.h`). Vendored git main in `vendor/sanstun/`
  (crates.io 0.1.0 is std-only; pin recorded in `vendor/sanstun/SANSTUN-REV.txt`).
  The lib has no std: the C++ side must export `wg_alloc`, `wg_free`, `wg_panic`.
- `src/wgbase.h` — shared base: `Arena` (dtor-tracking bump allocator), `s8`,
  `Slice`, `bufout`, utf8<->16 helpers, base64, freestanding `mem*`/`strlen`,
  `now_ms`/`mono_ms`.
- `src/wg.cpp` — `wg.exe`: `genkey|pubkey|selftest|run <conf>|show <name>|down <name>|downall|
install-tap|bench`.
  `run` = TAP (XP) or wintun (Vista+) setup + UDP/device/timer/pipe threads;
  named pipe
  `\\.\pipe\wgxp-<name>` serves UAPI `get=1` / `down=1`.
- `src/wg-gui.cpp` — `wg-gui.exe`: window listing `*.conf` next to the exe,
  Activate/Deactivate/Refresh, live status via the same pipe.

## Build (host: macOS aarch64)

- `cd wgtun && cargo build --release --target i686-pc-windows-gnu`
- `make` → `wg.exe` + `wg-gui.exe` via `i686-w64-mingw32-g++`
  (`-Os -nostdlib -static -mno-stack-arg-probe`).

## Test (UTM VMs, see ../XP/AGENTS.md)

- Deploy: `scp wg.exe wg-gui.exe xp:C:/wgxp/` (kill running copies first —
  a running exe locks its file: `ssh xp 'taskkill /F /IM wg.exe'`).
- **Remote shell is Git Bash**, not cmd: use `cat`/`cp`/`rm`, forward-slash
  paths. `type`/`copy`/`del`/`cmd` builtins don't exist or misfire.
- **MSYS arg conversion**: XP-side bash rewrites `/<flag>` args into paths —
  `setup.exe /S` and `cmd /c` silently break. The conversion runs on the
  *remote* side, so the env var must go inside the ssh command:
  `ssh xp 'export MSYS2_ARG_CONV_EXCL="*"; ...'` (local export is useless),
  or use `taskkill -f -im` style flags. `cmd /c` through two bash layers is
  nearly impossible to quote — prefer a foreground `ssh xp 'wg.exe run ...'`
  in a dedicated shell session for tunnel testing.
- Keep `wg run` alive across ssh sessions: launch detached —
  `ssh xp 'cmd /c start "" /min C:\WINDOWS\system32\cmd.exe /c "C:\wgxp\wg.exe run C:\wgxp\test.conf > C:\wgxp\run.log 2>&1"'`
  (a plain `ssh xp 'wg run &'` is killed when the session ends).
- `wg selftest` on XP = full in-process handshake+packet through the FFI.
- End-to-end vs Alpine (`ssh alpine`, real kernel wg on `wg0` port 51820):
  tunnel IPs 10.77.0.1 (alpine) <-> 10.77.0.2 (XP tap). `ping` on XP is the
  stock one: `ping -n 3 -w 3000 10.77.0.1` (`-c`/`-W` don't exist).
  **Alpine's LAN IP is DHCP-assigned and changes** (seen .7 and .10) —
  check `ssh alpine 'ip -4 addr show eth0'` and fix the conf Endpoint
  instead of trusting notes here. If XP can't even ARP-resolve it
  (`arp -a` shows `00-00-00-00-00-00 invalid`), that's the wrong-IP
  symptom, not a wg bug.
- Throughput: `tools/iperf3x.exe` (built by `make`, minimal iperf3 client)
  vs stock `iperf3 -s -D` on alpine —
  `ssh xp 'C:/wgxp/iperf3x.exe 10.77.0.1 -t 8'` for upload, append `-R`
  for download. Ballpark on the UTM VMs: ~21 Mbit/s up, ~32 down
  (XP's CPU/NIC ceiling, not MTU). iperf3x prints a spurious "access
  denied" against iperf 3.16+ after the test — the server-side log
  shows the real, completed numbers.
- GUI driving: `ssh xp 'C:/w64devkit/bin/winctl.exe shot "WireGuard"'`;
  `winctl cmd "WireGuard" <id>` posts WM_COMMAND (102=Activate, 103=Deactivate,
  104=Refresh). `winctl click`/`key` do NOT reach child controls (listbox).

## Hard-won gotchas

- **Stack probes are active**: frames >4KB emit calls to libgcc's `__alloca`,
  which touches every page so the guard page grows the stack correctly.
  (Historically `-mno-stack-arg-probe` made big frames SEGV silently on
  thread entry; that flag is gone — don't re-add it. Big buffers still
  belong in heap/arena for frame economy.)
- **Arenas are not thread-safe**: only touch `perm` under `G.lock` or on the
  main thread. `tlog`/`uapi_dump` already lock; pipe paths use stack/heap.
- **TAP addressing**: the tap0901 adapter is DHCP-mode — `AddIPAddress` gets
  reverted by the DHCP client. Arm the driver's fake DHCP server instead:
  `TAP_IOCTL_CONFIG_DHCP_MASQ {local, mask, fake_gw, lease}` (network order)
  after `CONFIG_TUN {local, local&mask, mask}`.
- **XP firewall** blocks inbound ICMP echo by default — tunnel may test "dead"
  inbound while TCP works: `netsh firewall set icmpsetting 8 enable`.
- `RegQueryValueExW` wants `L"NetCfgInstanceId"` for the adapter GUID; device
  path is `\\.\Global\{GUID}.tap`.
- **Wintun backend**: `wintun.dll` + all Vista+ iphlpapi exports resolved via
  `GetProcAddress` at startup — success means wintun, failure means TAP, so
  the same exe runs on XP. Hand-pack `MIB_UNICASTIPADDRESS_ROW` (80B) and
  `MIB_IPFORWARD_ROW2` (104B) by offset; hand-packing keeps the layout
  compiler-independent (u64 alignment differs between toolchains).
  Wintun routes MUST go through `CreateIpForwardEntry2` — the v1 API rejects
  every on-link row on a wintun NIC (err=160). wintun CI test on
  windows-latest: two adapters peering over 127.0.0.1.
