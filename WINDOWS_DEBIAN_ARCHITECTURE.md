# Gold Debian 13 Windows Architecture (`feat/windows-debian`)

Cross-platform extension of Gold VM Manager `v1.7.5` delivering a native Windows 10/11 (x64) desktop experience backed by **Debian 13 (Trixie) AMD64** virtual machines, **QEMU + WHPX**, **Red Hat `gvproxy`**, and a minimal **WebView2** native shell—with zero regression to macOS.

## Design Goals

- **Zero macOS regression**: `packet_policy.py` is byte-for-byte untouched; macOS Apple Silicon VZ (`GoldDebianVM.swift`), Tart preinstalls, and `install_app.py` package closure stay 100% green.
- **Same Debian 13 guest stack**: Reuses Openbox + TigerVNC + Chromium + Fcitx 5 Pinyin + Mihomo TUN + official Anthropic APT `claude-desktop` + Claude Code CLI, parameterized for `amd64`.
- **Fail-closed network isolation**: `DebianPacketPolicy` sits inline in `QemuPacketRelay` between QEMU (`-netdev socket,connect=127.0.0.1:<relay_port>`) and Windows `gvproxy --listen-qemu tcp://127.0.0.1:<gv_port>`.
  - Enforces one-shot accept + Windows peer PID verification (`GetExtendedTcpTable`).
  - Allows only DHCP/ARP, gateway-initiated VNC (`:5901`), pinned public IPv4 VPN endpoints (protected mode), and—only when host shares are configured—a single ephemeral loopback WebDAV port (`192.168.127.254:<share_port>`).
  - Offline mode (`offline=True`) allows zero external egress.
- **Minimal, elegant Option A desktop shell**: `windows/GoldVMManager/Program.cs` (~280 lines C# .NET 8 + system Edge WebView2, NOT Electron) mirrors `NativeApp.swift`:
  - Single-instance mutex (`Local\GoldVMManager_SingleInstance_v1`).
  - Launches `bootstrap.py --emit-url` over stdout pipe (no `#token=` in shell history or browser tabs).
  - Configures `--proxy-bypass-list=<-loopback>;127.0.0.1` so host Clash/proxy tools never hijack the local UI.
  - Strict localhost-only navigation guard + automatic default-browser fallback if WebView2 Runtime is missing.

## Component Map

| File | Role |
| --- | --- |
| `platform_compat.py` | Cross-platform locks (`fcntl` vs Win32 `LockFileEx`), private ACLs (POSIX `0700`/`0600` vs Win32 protected DACL), PID liveness, `GetExtendedTcpTable` listener/peer verification, clipboard, WHPX check, native file/folder pickers. |
| `iso9660_builder.py` | Pure-Python ISO-9660 + Joliet image generator for `cidata` cloud-init seed ISOs and private `GVMSECRETS` ISOs (no `hdiutil` or `mkisofs`). |
| `vnc_auth.py` | Pure-Python TigerVNC / RFB 8-byte DES-ECB password obfuscator (eliminates Ruby/OpenSSL runtime dependency). |
| `qemu_net_relay.py` | QEMU 4-byte length-prefixed Ethernet frame codec, loopback TCP `QemuPacketRelay` with peer PID verification, and `QmpClient` (`system_powerdown`, `eject`, `quit`). |
| `win_share_server.py` | Host-side loopback WebDAV share server (`127.0.0.1:0`) with 256-bit constant-time Basic Auth, canonical path jail, symlink/reparse rejection, and host-enforced `read_only=True`. |
| `safe_yaml.py` | Strict fail-closed pure-Python Clash YAML parser matching `_RUBY_YAML` limits for Windows hosts without Ruby. |
| `windows/GoldVMManager/` | Minimal .NET 8 WebView2 native desktop shell (`GoldVMManager.exe`). |
| `windows/build_windows_bundle.py` | AST import-closure verifier and portable Windows bundle assembler. |
| `windows/installer.iss` | Per-user Inno Setup installer (`%LOCALAPPDATA%\Programs\Gold VM Manager`, no admin required). |

## Pinned Official Windows / AMD64 Artifacts

- **Debian 13 AMD64 cloud image**: `debian-13-genericcloud-amd64-20261130-2678.qcow2` (343,998,464 bytes, pinned SHA-512 from `cloud.debian.org`).
- **Mihomo Linux AMD64**: `mihomo-linux-amd64-v1.19.34.gz` (22,731,319 bytes, pinned SHA-256).
- **Red Hat `gvproxy` Windows**: `gvproxy-windows.exe` `v0.9.1` (13,983,232 bytes, pinned SHA-256).
