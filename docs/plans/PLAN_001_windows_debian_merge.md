# PLAN_001 (v2.1): Windows Debian 13 分支（`feat/windows-debian`）与最新 `main`（`v1.7.7+`）安全融合与发版方案

- **版本**：v2.1（第 1 轮审查 P0×2/P1×11 全部闭环；第 2 轮复审 **`APPROVE WITH REVISIONS`**，零 P0/P1；本版已补齐全部 R-1..R-13 与 N-1..N-7 修订项，冻结为编码与第 4 步代码审查基线）
- **日期**：2026-12-07
- **主干基线**：`origin/main` @ `4c6f963`（含 `4aec8a4` 全量审计修复、`f17d011` VNC 密码按需显示、`v1.7.6` macOS 14.0+ 与 Debian 构建鲁棒性/Fake-IP 预检、`v1.7.7` 国内镜像源加速、`470ccc8`/`6fefbd0`/`4c6f963` 文档与统计）
- **待合入分支**：`origin/feat/windows-debian` @ `7b6b6dc`（基于 `713f1f4` / `v1.7.5`，14 个提交，30 个文件，+8,162 / -441 行）
- **目标工作分支**：`feat/windows-debian-merge`（基于 `origin/main` 拉出，保持原 `origin/main` 与 `origin/feat/windows-debian` 完整不动）
- **`packet_policy.py` 基线 SHA-256（不可变更）**：`3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`

---

## 1. 目标与非目标

### 1.1 目标
1. **无损融合双端能力**：将 `feat/windows-debian` 的 Windows 10/11 (x64) QEMU+WHPX / `gvproxy` / WebDAV 共享 / .NET 8 WebView2 桌面壳能力，与 `origin/main` 上自 `v1.7.5` 以来的全部安全审计、鲁棒性与国内镜像能力完整融合。
2. **补齐 Windows 构建期网络隔离缺口（高危安全修复）**：将 Windows 母镜像构建中 `QemuPacketRelay(..., policy=None)` 升级为强制启用 `DebianBuildPacketPolicy(guest_mac=GUEST_MAC, proxy_port=proxy_port)`，并补齐中继层与进程层旁路不变量（§3.5），使 Windows 构建期 fail-closed 与 macOS 等价。
3. **跨平台原生支持 `v1.7.6` / `v1.7.7` 全部能力**：Windows 同步获得国内云镜像（`amd64` `.qcow2`）与国内 APT 镜像加速（同时修复 `sjtu` 307 重定向至 `s3.jcloud.sjtu.edu.cn` 的白名单——此修复为**有意的跨平台行为改进**，macOS 侧亦同步从“回退官方源”改善为“直走 SJTU CDN 并逐跳白名单校验”，见 R-12）、Fake-IP 秒级预检、代理 `CONNECT` 校验、停滞看门狗、协作式取消、`poweroff -ff` 关机兜底与按需显示/复制 VNC 密码。
4. **零 macOS 回归 & 双端打包闭包完整**：`packet_policy.py` 逐字节不变（CI 哈希断言）；macOS Apple Silicon VZ、Tart 一键预装、`install_app.py` 打包闭包保持零回归；Windows AST 闭包校验（`windows/build_windows_bundle.py --verify-only`）100% 绿灯。
5. **补齐安全合规的 Windows CI 打包流水线**：在 `.github/workflows/build-windows.yml` 补齐最小权限、全 Action SHA 固定、单版本源校验、Inno Setup 6 安装程序构建（`Gold-VM-Manager-<ver>-win64-setup.exe`）、便携版 `.zip` 与 `SHA256SUMS-win64.txt`。

### 1.2 非目标
- **绝不修改 `packet_policy.py`**（CI 校验其 SHA-256 等于基线值）。
- 不将 macOS 专属模块（`lifecycle.py`、`oneclick.py`、`host_tools.py`、`host_artifacts.py`、`quarantine_policy.py`、`preinstall_*` 等）移植到 Windows。
- 不放宽 `DebianBuildPacketPolicy` 对 `198.18.0.0/15`（Fake-IP）、loopback、RFC1918、链路本地、CGNAT 或未授权宿主端口的拦截。

---

## 2. 精确文件清单与 13 个重叠文件融合矩阵

### 2.1 仅 Windows 分支改动/新增的 17 个文件（确切清单）
1. `.github/workflows/build-windows.yml`
2. `WINDOWS_DEBIAN_ARCHITECTURE.md`
3. `iso9660_builder.py`
4. `managed_registry.py`（核对与 `main` 单测权限/symlink 契约完全一致）
5. `platform_compat.py`
6. `process_identity.py`（核对 PID + 进程创建时间校验防复用）
7. `qemu_net_relay.py`
8. `runtime_shares.py`（已有 Windows `_protected_paths` 与 UNC/设备路径拒绝；补全单测）
9. `safe_yaml.py`
10. `tests/test_windows_debian.py`
11. `vnc_auth.py`（与 `debian_engine.py` 重复的 DES 逻辑合并为单一实现）
12. `vpn_config.py`（已核实 `713f1f4..origin/main` 未改此文件；按 R-6，在此模块实现平台确定性解析器选择：macOS 固定 Ruby/Psych，Windows 固定 `safe_yaml.py`，不按“是否存在 Ruby”动态切换）
13. `win_share_server.py`
14. `windows/GoldVMManager/GoldVMManager.csproj`
15. `windows/GoldVMManager/Program.cs`
16. `windows/build_windows_bundle.py`
17. `windows/installer.iss`

### 2.2 13 个双端重叠文件逐一融合策略（已按 `origin/main` 真实代码行号与真实 API 对齐）

| # | 文件 | Git 冲突 | 精确融合策略与安全不变量 |
|---|---|---|---|
| 1 | `.gitignore` | 有 | 保留第 49 行 `GoldVMManager/` 后的负向规则 `!/windows/GoldVMManager/`，忽略 `/windows/GoldVMManager/bin/` 与 `/windows/GoldVMManager/obj/`；在 `*.yml` 白名单中保留 `update-usage-days.yml`、`update-download-stats.yml` 与 `build-windows.yml`。CI 增加 `git check-ignore -v windows/GoldVMManager/Program.cs windows/GoldVMManager/GoldVMManager.csproj` 非忽略断言（P1-11、N-1）。 |
| 2 | `install_app.py` | 自动合并 | 保留 `main` 的 `LSMinimumSystemVersion: '14.0'` 与版本号体系；`FILES` 保留 6 个新增跨平台模块（`platform_compat.py`、`iso9660_builder.py`、`vnc_auth.py`、`qemu_net_relay.py`、`win_share_server.py`、`safe_yaml.py`）。AST 闭包校验同时禁止动态导入（`importlib.import_module`/`__import__`），并确保 6 个模块顶层无未守卫的 `msvcrt`/`winreg`/`ctypes.windll`（P2-9）。 |
| 3 | `bootstrap.py` | 有 | 保留 `main` 已有的 `--emit-url`（`bootstrap.py:104-106`）与 `4aec8a4` 审计修复；Windows 下 `STATE` 私有性校验走 §3.6（Protected DACL + 禁止 reparse point），子进程环境走 `pcompat.child_env()`（P1-3），端口探测使用 `SO_EXCLUSIVEADDRUSE`（P2-1）。**取消 webbrowser 直接拼 `#token=` 的自动兜底**：若缺少 WebView2 Runtime，仅提示用户安装 WebView2，不把 `#token=` 写入默认浏览器历史/云同步（P2-6）。 |
| 4 | `vpn_store.py` | 自动合并 | 保留 `main` 全部 `4aec8a4` 加固。macOS 路径保持原有 `dir_fd` / `openat` 链 / 目录 `flock` 不变；Windows 路径完整定义于 §3.6（`CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle` 卷序列号/文件索引复核 + 独立私有锁文件 `LockFileEx` + 保护 DACL 校验）（P1-2；YAML 解析器确定性选择位于 `vpn_config.py`，见 R-6）。 |
| 5 | `debian_policy.py` | 自动合并 | 更新 `DebianPacketPolicy` docstring 为架构无关；保留 `host_ip` / `host_share_port`（构造期严格校验 `type(host_share_port) is int`、`1024 <= port <= 65535`、`port not in (vnc_port, 53, 18765)`；仅当 `host_share_port is not None` 时才进入 `host_ip` 的 ARP 与客机发起 TCP 分支；macOS 调用点不传此参数且单测固化 `snapshot()` 零变化）。`DebianBuildPacketPolicy` 保持无 `host_share_port` 形参（加 `inspect.signature` 断言测试），明确记录并测试“发往公网 `:53` 亦放行”的既有语义（P1-9）。 |
| 6 | `debian_artifacts.py` | 有 | 1) 将 `host_artifacts`、`host_tools`、`quarantine_policy` 导入及 `_gvproxy_matches_pin` / `ensure_debian_gvproxy` 的 macOS 调用路径与异常捕获（含 `quarantine_policy.QuarantineError`）完整收拢于 `if not pcompat.IS_WINDOWS:` 守卫与平台分支中，确保 Windows 路径绝不触发 `NameError`；2) `PinnedArtifact` 新增显式 `hash_algo: Literal['sha256', 'sha512'] = 'sha256'` 与统一校验入口 `verify_digest(artifact, path)`（并在 `__post_init__` 断言摘要十六进制长度与 `hash_algo` 严格匹配：64 vs 128，见 R-4）；保留 `DEBIAN_13_IMAGE` 作为 `DEBIAN_13_IMAGE_ARM64` 别名不破坏既有引用（R-5），`DEBIAN_13_IMAGE_AMD64` 使用官方 `SHA512SUMS` 摘要；本地 staged 文件（`arm64` `.tar.xz` / `amd64` `.qcow2`）先完整校验摘要再交给解压器或 `qemu-img`（R-11）；3) `debian_cloud_image_candidates(mirror_key: str = 'official', *, arch: Literal['arm64', 'amd64'] = 'arm64')` 显式默认 `'arm64'`，未知 `arch` 抛 `DebianArtifactError('invalid_arch', ...)`，不按宿主自动推断，macOS 现有调用点零变化；4) 为 `sjtu` 增加精确重定向白名单主机 `cloud_redirect_hosts=('s3.jcloud.sjtu.edu.cn',)`（已于 2026-12-07 实测 `mirror.sjtu.edu.cn` 对 `arm64` 与 `amd64` 均 307 重定向至此精确主机），禁止通配符且每一跳重定向均过白名单并补 macOS+Windows 双端单测（R-12）；5) `ensure_mihomo_linux` 按 `arch: Literal['arm64', 'amd64']` 参数化，缓存文件与回执写入并校验 `arch`，并核查/测试 `MIHOMO_LINUX_AMD64` 在 TCG `-cpu max` 与 WHPX 下的 GOAMD64 兼容性（若为 v3 则改钉官方 `amd64-compatible` 资产或补启动自检）；6) 保留 macOS `gvproxy` 的 `shutil.copyfileobj` + `fsync` 隔离属性拷贝修复（`ce0f889`）与 `deadline_seconds: int = 1800`；7) 替换所有 `st_blocks` 为 `pcompat.allocated_bytes()`（Windows 用 `GetCompressedFileSizeW`）；8) `import_golden_template` 按 `guest_arch`/`disk_format` 参数化文件名（`disk.raw`/`disk.qcow2`）、`os` 与 `label`，并在发布 `qcow2` 母镜像前用 `qemu-img info --output=json` 断言不存在 `backing-filename` 与 `data-file`（P1-4、P1-5）；9) Windows 根证书容错严格遵守 §3.7 硬约束（P1-6）；10) `pinned_urlopen` User-Agent 与 `bootstrap.CONTROLLER_VERSION` 同源（R-7、Nit）。 |
| 7 | `debian_builder.py` | 有 | 1) **移除顶层 `import fcntl` 与 `os.getuid()`**，统一走 `pcompat` 跨平台非阻塞排他锁与 SID/UID 属主校验；2) **拆分构建脚本为“共享安装核心（必填参数 `arch ∈ {'arm64', 'amd64'}`）+ 平台 I/O 适配层”**（P0-1）：`Architectures:` 由 `arch` 参数渲染；shell 辅助函数 `emit_step` / `emit_apt` / `emit_fail` / `emit_ok` 在 macOS 写 virtiofs `/mnt/gvm-out`，在 Windows 写串口（含运行时计算的 `HMAC/SHA256(nonce, 'BUILD_OK')` 防回显伪造，确保脚本不含 `virtiofs` / `/dev/hvc0` 字面量且关闭 `set -x` 回显）；Windows 仅在需要时安装 `davfs2` 并在 `cloud-init clean` 前执行同级 `exit 1` 断言校验无 `/etc/davfs2/secrets`、无 `fstab` 共享项、无 APT 镜像残留；3) **Windows 构建期强制启用 `DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC)`**（关键字参数，见 R-1）接入 `QemuPacketRelay`，诊断复用 `_format_build_diagnostics` 并从 `policy.snapshot()['counters']` 读取 `out.dropped` 与 `drop.*`（P0-2、P2-4）；4) 看门狗采用通道无关进度签名（macOS 为 `gvm_out` 字节/步骤签名；Windows 为串口日志字节偏移 + 最后 STEP 标记），防止 dpkg 无网络阶段被误杀（P0-1）；5) `preflight_build_network` 增加纵深防御，显式拒绝 `proxy_port ∈ {18765} ∪ range(debian_registry.VNC_PORT_MIN, debian_registry.VNC_PORT_MAX + 1) ∪ 当前共享端口`（直接引用 `debian_registry` 常量不另写字面量，见 P2-5、R-13），并支持客机内核参数/sysctl 关闭 IPv6 减少 `drop.ethertype` 噪声（P2-10）；6) 构建期 QEMU 明确**不传 `-no-shutdown`**、保留 `-nodefaults` + 唯一 `-netdev socket` + `-cpu max`（TCG）+ `CREATE_SUSPENDED` 挂起后加入 `WindowsJobObject(KILL_ON_JOB_CLOSE)` 再恢复（P0-2、P1-10）；7) 取消机制（R-9）：macOS 保持 SIGTERM/SIGINT 置位 `cancel_requested`；Windows 上 `is_cancelled()` 自身主动轮询私有 DACL 保护的每任务 `cancel.request` 文件（覆盖制品下载 `cancel_check` 回调以及 QEMU 运行主循环每 ≤1s 轮询点），超时后由引擎升级 `TerminateJobObject`（P1-1）；8) 保留 `ensure_debian_base_tar` 与 `--debian-tar-xz` 兼容别名，新增 `ensure_debian_base_image(state_dir, *, arch='arm64', mirror='official', staged_file=None, ...)` 与 `--debian-image` 支持双架构本地导入（R-11、Nit）。 |
| 8 | `debian_registry.py` | 有 | 1) 保留 `main` 的每机独立 `vnc-secret.json`、端口冲突检查（Windows 同时避开 Hyper-V 排除端口段 `netsh int ipv4 show excludedportrange`，见 P2-2/N-5）、VPN 归一化校验与 `_purge_vpn_tickets`；**明确说明**：`mirror` 偏好仍由前端 `localStorage`（`DEBIAN_MIRROR_KEYS`）管理，不写入注册表；2) 融合 Windows 的 `guest_arch`、`disk_format`（`qcow2`/`raw`）、`vm_disk_path`、`disk_usage_mib`（改用 `pcompat.allocated_bytes()`，不再直接读 `st_blocks`）与 SID/UID 属主校验；3) `qcow2` overlay 建盘强制 `-F qcow2`，backing 路径写私有目录下绝对路径且启动前校验位于 `releases/<gen>/`；旧代际清理/GC 必须扫描所有 VM overlay 引用（P1-4）；4) **双向兼容与引擎取值**（R-10）：macOS 条目 `engine` 保持 `'debian-vz'`，Windows 条目 `engine` 为 `'debian-qemu'`；旧 macOS 注册表缺 `disk_format`/`guest_arch` 默认回落为 `raw`/`arm64`；回滚单测使用**冻结的 v1.7.7 `_validate_registry` 夹具副本**验证新版写入的 macOS 注册表可被 v1.7.7 无损加载（P1-4、P2-8）。 |
| 9 | `debian_launcher.py` | 有 | 融合 `main` 的 `_acquire_run_lock`（`pcompat` 跨平台锁）、`_cleanup_stale_run_dirs`（SID/UID 属主校验）、`_scan_serial_for_mihomo_failure`、`_AcpiShutdownTracker`；按 P1-10 补齐 Windows 边界：1) `_secure_unlink` / `_cleanup_stage_secrets`：先通过 QMP `eject`（`force: true` 绕过客机 `eject -i on` 托盘锁）并等待 `DEVICE_TRAY_MOVED` 或 `query-block` 确认已弹出，再覆写+删除并做有界退避重试，**失败必须记录状态告警不得静默**，并在 VM 停止与 `_cleanup_stale_run_dirs` 兜底再删；2) `_check_gvproxy_vnc_listener`：Windows 通过 `GetExtendedTcpTable` 校验 PID **且本地绑定地址严格等于 `127.0.0.1`**，`unverified` 视为失败不放行密钥清理；3) `_detect_host_timezone`：Windows 使用内置固定 CLDR `windowsZones` 映射表并通过 `_TZ_RE` 校验，未命中返回 `None` 不抛异常；4) `QmpReverseServer` 强制 `127.0.0.1` + `SO_EXCLUSIVEADDRUSE` + 单次 `accept` + 对端 PID 与进程创建时间校验 + 握手超时 + 接受后立即关监听；5) 启动 QEMU 与 `gvproxy` 均采用 `CREATE_SUSPENDED` → `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` → `ResumeThread`；6) 保留 `WinShareServer` 与 `davfs2` `use_locks 0`（遵循 §3.5 / P1-9）。 |
| 10 | `debian_engine.py` | 有 | 1) 按 `main` 真实接口统一：`start_golden_build(..., mirror=..., proxy_port=...)`（支持 `staged_tar`/`staged_image`，见 R-11）、`cancel_golden_build()`、VM 动作 `reveal-vnc-password` 与 `copy-vnc-password`（N-4）；2) **消除重复实现**：将 `debian_engine.py` 中的 `_vnc_des_obfuscate` 与 `vnc_auth.py` 合并为单一 `vnc_auth` 模块并补 RFB 已知测试向量（P2-3）；3) **跨平台信号与取消**（P1-1）：Windows 取消构建写私有 `cancel.request` 文件（等待协作退出，超时 `TerminateJobObject`），不再调用 `os.getpgid`/`os.killpg`/`SIGTERM`；Windows 关机走 QMP `system_powerdown`（不再发 `SIGUSR2`）；`recover` 先验 PID + 进程创建时间再终止 Job；4) **子进程环境与工具定位**（P1-3）：全量替换硬编码 Unix `PATH` 为 `pcompat.child_env()`；QEMU/TigerVNC 通过固定路径或注册表定位并校验签名/哈希；5) **VNC 密码与剪贴板安全**（P2-3、N-4）：Windows 避免在磁盘遗留混淆密码（若 TigerVNC 仅支持文件参数，写私有 DACL 临时文件并在连接建立后立即覆写删除）；在 `copy-vnc-password` 及任何复制 VNC 密码到 Windows 剪贴板的路径上设置 `ExcludeClipboardContentFromMonitorProcessing` 与 `CanIncludeInClipboardHistory=0` 防止进入剪贴板历史/云同步。 |
| 11 | `manager.py` | 有 | 1) **导入层拆分**（P1-7）：将 `fcntl`、`lifecycle`、`oneclick`、`vm_deletion`、`vm_disk_growth`、`setup_profile` 等 macOS 专属导入严格移入 `if not pcompat.IS_WINDOWS:`（抽出 `MacController` mixin），Windows 启动时用 `sys.modules` 断言它们从未加载；服务锁走 `pcompat`，Windows 上 `AppServer.allow_reuse_address = False` 且在 `server_bind` 前设置 `SO_EXCLUSIVEADDRUSE`（单测断言 `SO_REUSEADDR == 0`，避免 `WSAEINVAL`，见 R-3、P2-1）；2) **按 `main` 真实路由对齐**：保留 `/api/debian/golden/prepare`、`/api/debian/golden/build`（接受 `mirror`/`proxy_port`）、`/api/debian/golden/cancel`、`/api/debian/vms/<name>/action`（含 `reveal-vnc-password` / `copy-vnc-password`）及既有的 `POST /api/debian/vms/<name>/vpn`（N-2）；3) 新增的 `/api/debian/pick-directory`、`/api/debian/pick-file` 以及扩展后的 `POST /api/debian/vms/<name>/vpn`（新增 `yaml_text` 与结构化节点字段）**全部强制经过 `_guard(mutation=True)` 与严格字段白名单校验**；为 `/api/debian/vms/<name>/vpn` 显式放宽 HTTP 线路上限至与 `VPN_VALIDATE_MAX_WIRE` 对齐（覆盖 `vpn_config.MAX_INPUT_BYTES` 256 KiB JSON 转义膨胀，避免被 65536 B 默认上限误伤，见 R-2），并同步更新 `API_CONTRACT.md` 与 `tests/test_manager.py`；4) Windows 后端对全部 macOS 专属路由返回固定 `501` 与明确错误码（不依赖前端隐藏）。 |
| 12 | `static/debian.css` | 自动合并 | 合并双方样式（VNC 密码显示条、国内镜像选择器、诊断卡片、手动 YAML 粘贴与结构化节点表单），排查选择器冲突与长报错截断。 |
| 13 | `static/debian.js` | 有 | 保留 `main` 的 `DEBIAN_MIRROR_KEYS`（`localStorage` 记忆）、`proxy_port` 记忆、Fake-IP 引导、取消构建、详细诊断与 `reveal-vnc-password` 按需显示/复制；融合 Windows 的手动 YAML 粘贴 / 结构化单节点填写与按 `capabilities.platform` 隐藏 macOS 专属面板。继续严禁 `innerHTML`/`insertAdjacentHTML`/`eval`/`new Function`（合并后 grep 断言 + `node --check static/debian.js`）。 |

---

## 3. 核心安全边界、旁路不变量与状态机设计

### 3.1 构建期与运行期网络策略矩阵（Fail-Closed）

| 场景 | 策略类 | 允许流量 | 明确拦截 |
|---|---|---|---|
| **母镜像构建（macOS VZ & Windows QEMU）** | `DebianBuildPacketPolicy(proxy_port=..., guest_mac=...)` | 1) `192.168.127.0/24` ARP/DHCP；2) `192.168.127.1:53` DNS；3) 仅当显式授权 `proxy_port` 时允许客机发起至 `192.168.127.254:{proxy_port}` 的 TCP（及对应 `host_ip` ARP）；4) 全局可路由公网单播 IPv4（含公网 `:53`） | `198.18.0.0/15`（Fake-IP）、`127.0.0.0/8`、RFC1918、`169.254.0.0/16`、CGNAT `100.64.0.0/10`、IPv6、IP 分片/选项、ICMP、未授权 `192.168.127.254:*`（**无 `host_share_port` 形参**） |
| **受保护运行（Protected Start）** | `DebianPacketPolicy(offline=False, ...)` | 1) ARP/DHCP；2) 网关发起 `:5901` VNC；3) 已钉死的公网 IPv4 VPN 端点；4) **仅 Windows 且配置了宿主共享时**允许客机发起至 `192.168.127.254:<host_share_port>` 的 TCP（及对应 ARP） | 一切直连公网流量（代理断不回退直连）、控制面 `18765`、DNS `53` 劫持、非授权宿主端口 |
| **离线运行（Offline Start）** | `DebianPacketPolicy(offline=True, ...)` | 仅 ARP/DHCP、`:5901` VNC、（可选）单个已授权 `host_share_port` | 0 外部出站 |

### 3.2 Windows 母镜像构建状态机（合并后）
```text
idle
  └─> acquire_build_lock (pcompat non-blocking LockFileEx on dedicated lock file; stale dirs cleaned with SID check)
       └─> preflight_build_network (reject proxy_port in {18765}|VNC|share; DNS Fake-IP 198.18.0.0/15 check; 5s CONNECT check; host public IPv4 mirror_apt_direct check)
            └─> ensure_artifacts (polled via cancel_check callback at every chunk/step):
                  - ensure_debian_base_image(arch='amd64', mirror=..., proxy_port=...) [USTC/NJU/SJTU(->s3.jcloud.sjtu.edu.cn) -> official; exact 343,998,464 B & SHA-512 BEFORE qemu-img]
                  - ensure_mihomo_linux(arch='amd64', proxy_port=...)                 [exact SHA-256 + arch receipt]
                  - ensure_windows_gvproxy(proxy_port=...)                            [exact SHA-256]
                  - verify_qemu_and_ovmf_fixed_paths()                                [no PATH fallback]
                 └─> boot_isolated_build_vm:
                       - QemuPacketRelay(policy=DebianBuildPacketPolicy(proxy_port=proxy_port, guest_mac=GUEST_MAC), peer_pid_verify=True, SO_EXCLUSIVEADDRUSE)
                       - QEMU launched CREATE_SUSPENDED -> AssignProcessToJobObject(KILL_ON_JOB_CLOSE) -> ResumeThread; -nodefaults, single -netdev socket, NO -no-shutdown, -cpu max (TCG) / whpx
                       - cidata.iso via iso9660_builder (shared core with arch='amd64' + Windows serial I/O adapter + HMAC(nonce,'BUILD_OK') + mirror restore/davfs2 residue assert + cloud-init clean fallback + poweroff -ff)
                       - Channel-agnostic watchdog (serial byte offset + last STEP) + cancel_check polling (cancel.request file)
                      └─> verify_exit_and_computed_nonce (returncode == 0 && computed BUILD_OK token matched && no FAILED marker)
                           └─> verify_qcow2_headers (qemu-img info --output=json asserts NO backing-filename & NO data-file)
                                └─> atomic_publish_golden (disk.qcow2, os='debian-13-amd64')
                                     └─> completed (cleanup work dir & release lock)
```

### 3.3 打包闭包与依赖隔离约束
1. **Windows AST 闭包**（`windows/build_windows_bundle.py --verify-only`）：
   - 确认 `WINDOWS_PYTHON_FILES` 完整包含全部传递依赖（含 `debian_registry -> runtime_shares, vpn_store -> vpn_config`、`manager -> github_star`；若任何 Windows 路径引用 `error_codes.py` 则显式加入，否则不引入）。
   - 扩展 AST 校验：**禁止无条件动态导入**（出现 `importlib.import_module` / `__import__` 即失败）；所有 `FORBIDDEN_UNCONDITIONAL_POSIX_IMPORTS` 与 `MACOS_ONLY_MODULES` 必须在 `if not pcompat.IS_WINDOWS:` 守卫内。
2. **macOS 闭包**（`install_app.py`）：
   - `FILES` 含 6 个跨平台模块；同样禁止动态导入盲区；通过 `test_host_tools.py`、`test_CleanVMInstaller.py` 确认 macOS 打包/签名零回归。

### 3.4 Windows CI 与发版流水线升级（`.github/workflows/build-windows.yml`）
1. **最小权限与供应链锁定**（P1-11）：
   - 顶层 `permissions: {}`，job 级仅 `contents: read`；`actions/checkout` 带 `persist-credentials: false`；禁止 `pull_request_target`；`actions/checkout`、`setup-python`、`setup-dotnet`、`upload-artifact`、`attest-build-provenance` **全部固定到 commit SHA**。
2. **确定性构建环境与依赖锁**（R-8）：
   - 固定 runner 为 `windows-2022`（避免 `windows-latest` 镜像漂移），构建前执行 `Get-Command iscc` 断言（若缺失则从固定官方版本下载并校验 SHA-256）。
   - `windows/GoldVMManager/GoldVMManager.csproj` 设置 `RestorePackagesWithLockFile=true` 并提交 `packages.lock.json`；CI 先执行 `dotnet restore --locked-mode`，再执行 `dotnet publish --no-restore`；WebView2 Loader 与打包的 embeddable Python 均钉 SHA-256。
3. **单一版本号来源**（R-7、N-3）：
   - 以 `bootstrap.CONTROLLER_VERSION` 为唯一真源，CI 断言 `bootstrap.CONTROLLER_VERSION`、`manager.VERSION`、`install_app.py`、`GoldVMManager.csproj`、`installer.iss`（或通过 `/DMyAppVersion=<ver>` 传入）以及 `debian_artifacts.py` User-Agent 全部一致。
4. **产出物与签名说明**：
   - 产出便携包 `Gold-VM-Manager-<ver>-win64-portable.zip`、Inno Setup 6 安装程序 `Gold-VM-Manager-<ver>-win64-setup.exe`、`SHA256SUMS-win64.txt` 并生成 `actions/attest-build-provenance`；文档明确说明未做商业 Authenticode 签名时 SmartScreen 提示及核验方式。

### 3.5 Windows 进程、中继与 WebDAV 旁路不变量（回应 P0-2、P1-9、P1-10、P2-1）
1. **QEMU 网卡零旁路**：构建与运行均强制带 `-nodefaults` 且仅允许 1 个 `-netdev socket` 指向本机中继；单测解析最终 QEMU `argv`，断言 `-netdev` 恰好 1 个且不含 `user`/`tap`/`hubport`。
2. **中继严格分帧（`qemu_net_relay.py`）**：4 字节大端长度前缀；收紧 `MAX_ETH_FRAME_LEN` 在标准 MTU=1500 下策略层强制 `14..1514`（同时将 `QemuStreamDecoder` 超限帧直接抛 `ProtocolError` 断开连接，绝不截断转发或跨帧拼接）；`gvproxy` 固定 `--mtu 1500`。
3. **中继崩溃即终止 VM**：中继主循环/转发发生任何异常，立即终止 QEMU（通过 `WindowsJobObject.terminate()`），**绝不**降级直连 `gvproxy`；入站与出站均必须经过 `policy.allow_inbound` / `policy.allow_outbound`。
4. **本地监听零抢占**：`manager.py`、`bootstrap.py`、`QemuPacketRelay`、`QmpReverseServer`、`WinShareServer` 在 Windows 上全部绑定 `127.0.0.1` + `SO_EXCLUSIVEADDRUSE`；中继与 QMP 监听均严格单次 `accept` → `GetExtendedTcpTable` 校验对端 PID（及进程创建时间）→ 立即关闭监听套接字。
5. **Job Object 无逃逸窗口**：Windows 创建 QEMU 与 `gvproxy` 子进程均采用 `CREATE_SUSPENDED` → `AssignProcessToJobObject`（已配置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）→ `ResumeThread`，杜绝“创建到加入 Job 之间父进程崩溃产生孤儿 VM”的窗口。
6. **WebDAV 共享服务端强制隔离（`win_share_server.py`）**：
   - 每次启动生成 256-bit 随机 Basic 凭据，经 `GVMSECRETS` ISO 下发，恒定时间比对；仅绑定 `127.0.0.1` + `SO_EXCLUSIVEADDRUSE`。
   - **只读在服务端强制执行**：只读共享对 `PUT`/`DELETE`/`MKCOL`/`MOVE`/`COPY`/`PROPPATCH`/`LOCK` 一律返回 `403`，不依赖客机 `davfs2 ro`。
   - 规范化路径严格拒绝 `..`、symlink、junction（`FILE_ATTRIBUTE_REPARSE_POINT`）、ADS（`:`）、8.3 短名、UNC、设备路径、末尾点/空格；限制 `PROPFIND Depth: infinity` 与请求体大小。

### 3.6 Windows 私有状态与 `vpn_store` 安全模型（回应 P1-2、P1-3、P1-8）
1. **固定私有状态根**：`STATE_DIR` 固定为 `%LOCALAPPDATA%\GoldVMManager`，绝不跟随便携 `.zip` 解压目录（避免 `C:\Tools` 等目录继承 `Authenticated Users` 写权限）。
2. **受保护 DACL**：`pcompat.private_dir` / `write_private` 在 Windows 上显式设置受保护 DACL（禁用继承，仅当前用户 SID 与 `SYSTEM` 具备 `FullControl`）；读取私有文件（`server.json`、`vnc-secret.json`、`vpn-bundle.json`、密钥 ISO）前校验 DACL 无额外非授权 ACE。
3. **Reparse Point 全路径拦截**：校验路径每一级组件无 `FILE_ATTRIBUTE_REPARSE_POINT`（覆盖 symlink 与 NTFS junction），并拒绝 `\\?\`、`\\.\`、UNC、ADS（`:`）及末尾点/空格。
4. **`vpn_store` Windows 等价防 TOCTOU**：通过 `CreateFileW`（含 `FILE_FLAG_OPEN_REPARSE_POINT`）打开目标文件并调用 `GetFileInformationByHandle` 比对 `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` 等价替代 POSIX `dir_fd` + inode 校验；排他锁使用独立私有锁文件的第 0 字节 `LockFileEx`（提供双进程互斥单测）。
5. **确定性 YAML 解析与差分测试**：macOS 固定走 Ruby/Psych，Windows 固定走 `safe_yaml.py`（不按“是否存在 Ruby”动态切换）；`safe_yaml.py` 对 YAML 1.1 歧义标量（`yes/no/on/off`、八进制 `0443`、六十进制 `1:20`、未加引号日期）采取严格拒绝而非猜测，且错误消息不回显原始输入。

### 3.7 Windows 证书自动更新（Auto-Root Update）硬约束（回应 P1-6）
- 仅在 `pcompat.IS_WINDOWS` 下启用（macOS 路径单测断言零调用）。
- 仅当 `ssl.SSLCertVerificationError` 发生且目标主机（含重定向目标）属于当前 `PinnedArtifact.allowed_hosts` 并通过 `_MIRROR_HOST_RE` 校验时触发。
- 使用固定参数系统调用（不经过 shell，不拼接任意输入），带严格超时与 `cancel_check` 响应。
- 每个 URL 最多重试一次，重试时新建默认 `ssl.create_default_context()`，**严禁** `CERT_NONE`、`check_hostname=False`、`certifi` 或自定义 CA。

---

## 4. 回滚策略

1. 所有开发与合并均在独立分支 `feat/windows-debian-merge` 上完成，**原 `origin/main` 与 `origin/feat/windows-debian` 均不动**。
2. 合并回 `main` 若产生 merge commit，代码级回滚使用 `git revert -m 1 <merge_sha>`（后续重新合入前需 revert 该 revert 提交）。
3. **数据层回滚可验证性**（P1-4、P2-8）：单测专门验证 `v1.7.7` 的 `debian_registry._validate_registry` 读取新版写入的注册表（含 `disk_format` / `guest_arch` 字段）能够正常加载而不报错；macOS 用户不产生 `qcow2` 文件，保证回滚到 `v1.7.7` 后已有 macOS VM 零受损。

---

## 5. 验收测试矩阵（合并前全部必须通过）

| # | 验收项 | 覆盖的审查项 | 环境 | 通过标准 |
|---|---|---|---|---|
| 1 | `packet_policy.py` SHA-256 基线不变断言（固定比对 `3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`） | §1.2、P2-11、N-6 | macOS + Windows CI | 逐字节等于基线哈希 |
| 2 | 闭包与静态检查：`windows/build_windows_bundle.py --verify-only`（含禁动态导入）、`install_app.py` 闭包、`node --check static/debian.js`、grep 零 `innerHTML`/`eval`、`git check-ignore -v windows/GoldVMManager/{Program.cs,GoldVMManager.csproj}` | P1-11、P2-9 | macOS + Windows CI | 100% 绿灯，零警告 |
| 3 | 构建脚本渲染与语法检查：`arch='arm64'` 与 `arch='amd64'` 分别 `bash -n`；Windows 脚本断言无 `virtiofs`/`/dev/hvc0` 字面量、含 `Architectures: amd64`、含 `davfs2` 与镜像残留 `exit 1` 断言、含计算型 `BUILD_OK` 令牌 | P0-1、P2-7 | macOS + Windows CI | 100% PASS |
| 4 | Windows 构建期 fail-closed 与旁路防线单测：QEMU `argv` 断言（`-nodefaults`、单 `-netdev`、无 `-no-shutdown`）、`QemuPacketRelay` 接 `DebianBuildPacketPolicy`（放行 DHCP/DNS/公网/授权代理，拦截 `198.18.x.x`/RFC1918/未授权宿主端口/超长帧断连）、中继抛异常故障注入终止 QEMU、入站 `allow_inbound` 测试、`DebianBuildPacketPolicy` 签名不含 `host_share_port` | P0-2、P1-9 | macOS + Windows CI | 100% PASS |
| 5 | Windows 私有状态与并发锁单测：受保护 DACL 拒绝 Everyone/Users 继承 ACE、NTFS junction 被拒、`vpn_store` 句柄卷/索引复核、`LockFileEx` 双进程互斥、`pcompat.child_env()` 剔除代理/PYTHON 变量 | P1-2、P1-3、P1-10 | Windows CI | 100% PASS |
| 6 | Windows 取消、关机、端口分配与密钥清理单测：`cancel_golden_build`（`cancel.request` 轮询覆盖下载与 QEMU 主循环 → 状态 `cancelled`、零孤儿进程）、QMP `eject(force=True)` + `_secure_unlink` 句柄占用重试与失败状态记录、`_check_gvproxy_vnc_listener` 拒绝 `0.0.0.0`、CLDR 时区映射、Hyper-V 排除端口段跳过与明确错误码（P2-2/N-5）、`SO_REUSEADDR == 0` 断言（R-3） | P1-1、P1-10、P2-2、R-3、R-9 | Windows CI | 100% PASS |
| 7 | `safe_yaml.py` vs Ruby/Psych 差分语料测试（≥50 例：含 YAML 1.1 歧义标量 `yes/no/on/off`/`0443`/`1:20`/日期、重复键、超深/超限、anchor/alias/tag） | P1-8 | macOS | 结果完全一致或 `safe_yaml` 更严格，零输入回显 |
| 8 | 双架构镜像与 `qcow2` 校验单测：`debian_cloud_image_candidates(arch='arm64'|'amd64')`、SJTU 精确重定向 `s3.jcloud.sjtu.edu.cn`（含 macOS+Windows 逐跳白名单测试，R-12）、`PinnedArtifact` `verify_digest` 长度错配拒绝（R-4）、`mihomo` 按架构回执、Auto-Root Update 白名单/单次重试/macOS 零调用、`qcow2` `qemu-img info` 无 `backing-filename`/`data-file`、冻结 v1.7.7 `_validate_registry` 夹具回滚双向兼容（R-10） | P1-4、P1-5、P1-6、P2-8、R-4、R-10、R-12 | macOS + Windows CI | 100% PASS |
| 9 | API 契约与权限测试：`manager.py` 在 Windows 下 `sys.modules` 零 macOS 模块、macOS 路由固定返回 `501`、`/api/debian/pick-*` 与 `/api/debian/vms/<name>/vpn` 走 `_guard(mutation=True)` 与 `VPN_VALIDATE_MAX_WIRE` 边界值测试（上限、上限+1，R-2）、`copy-vnc-password` 剪贴板历史防护（N-4）、单一 `vnc_auth` RFB 向量测试 | P1-7、P2-3、R-2、N-4 | macOS + Windows CI | 100% PASS |
| 10 | macOS 全量既有单测回归（`test_debian_*`、`test_host_tools.py`、`test_preinstall_*`、`test_CleanVMInstaller.py`、`test_manager.py`、`test_vpn_config.py`、`test_lifecycle.py`、`test_update_download_stats.py`） | 零回归 | 本机 macOS 26.6.2 | 100% PASS |
| 11 | Windows CI 完整编译与打包：`.NET 8 --locked-mode` + 便携 `.zip` + Inno Setup 6 `Gold-VM-Manager-<ver>-win64-setup.exe` + `SHA256SUMS-win64.txt` + 构建溯源证明 | P1-11 | GitHub `windows-2022` CI | 全步绿灯 |
| 12 | 独立代码与安全审查 + 实机双端端到端验收（macOS VZ + Windows 10/11 WHPX 物理机：安装程序 → 国内镜像构建母镜像 → 建机 → 挂代理启动 → 开桌面 → 只读共享校验） | 终验 | macOS + Windows 实机 | 审查无阻断项、实机全流程通过 |
