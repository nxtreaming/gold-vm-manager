# PLAN_007: Windows 可选扩展桥接（`addon_bridge` / WebView2）与 `davfs2` 共享目录一致性方案（v1.7.17）

- **状态**：v2.1（`REVIEW_PLAN_007_v2_recheck` 判 `PASS_WITH_MINOR` 批准编码；已全部落实 3M/4L v2.1 勘误）
- **目标版本**：`gold-vm-manager v1.7.17`（Build `32`）
- **基准提交**：`origin/main`（`89ac6e4`，`v1.7.16`）
- **适用范围**：仅开源底座 `gold-vm-manager`（严禁混入任何闭源实现、私有路径或内部代号）

---

## 0. v2.0 修订对照（逐项关闭 `REVIEW_PLAN_007` 4H / 9M / 8L）

| 审查项 | 修订要点（对应正文位置） |
|---|---|
| **H-1** | C# 宿主桥接逐字对齐 `NativeApp.swift:288-293 / 343-348` 与 `manager.py:385-388, 1665-1679`：全部使用 `POST` + JSON body + `Authorization: Bearer <token>` + `Origin: http://127.0.0.1:<port>`；`Program.cs` 从 `StartAndResolveControllerUrlAsync` 解析的 `Uri.Fragment` 提取并内存保存 `token`；`HttpClientHandler` 强制 `UseProxy=false, AllowAutoRedirect=false, UseCookies=false`、10s 超时、4096B 响应上限；严禁放宽服务端 `_guard`（§4.2） |
| **H-2 & M-8** | 全面复用既有 `platform_compat.py:382` `verify_windows_owner()`（要求 Owner == 当前用户 SID + `SE_DACL_PROTECTED` + ACE 仅限当前用户与 SYSTEM）与 `platform_compat.py:472` `harden_private_path()`；删除任何 `Administrators` 或路径条件放行；删除不存在的 `make_private_dir`/`write_private_file` 引用；对 `mkdtemp` 临时目录立即调用 `pcompat.harden_private_path(tmp, is_dir=True)`（§3 #6, #9） |
| **H-3** | 所有 `os.open`（含 tarball 读取 `L306`、写入 `L392`、许可证读写 `L215`/`L1418`）在 Windows 上统一经 `pcompat.open_nofollow()`（强制 `O_BINARY` 并拒绝末端重解析点）或显式叠加 `getattr(os, 'O_BINARY', 0)`，并新增含 `0x0D0A`/`0x1A` 字节的 tar.gz 解包单测（§3 #3, #5, #9） |
| **H-4** | 新增独立「§2.3 Protocol 1 Windows 契约附录」：统一规定 `current-release.txt` 正则 `^v[0-9]+\.[0-9]+\.[0-9]+(\.[A-Za-z0-9_]{6,16})?$`（兼容 `mkdtemp(prefix='v%s.')` 随机后缀）、ASCII 无 BOM、≤64 字节、`nlink==1`、同目录原子写与 `install_root` ACL 收紧义务、capability `win_pointer_v1`、`MIN_RELEASE_VERSION_WINDOWS = '1.0.7'`，以及 `install` 后立即重解析失败返回 `entry_pointer_invalid`（§2.1, §2.3） |
| **M-1** | `_find_trusted_ssh_keygen()` 改用 `SHGetKnownFolderPath(FOLDERID_System / FOLDERID_ProgramFiles)`（不信任环境变量），移除用户可写的 `%LocalAppData%\Programs\Git`，校验二进制 Owner ∈ `{TrustedInstaller, SYSTEM, Administrators}` 且无普通用户写 ACE；以内置正/反两组 Known-Answer 签名自检替代弱 `-Y` 探测；附 `pcompat.popen_hidden_kwargs()`（§3 #4） |
| **M-2** | `POST /api/addon/license-pick` 在任何 `lstat`/`open` 前拒绝 `\\`、`//`、设备路径，要求 `GetDriveTypeW ∈ {DRIVE_FIXED, DRIVE_REMOVABLE}`；引入原生壳独占一次性 `X-Gold-Native-Nonce`（由 `bootstrap.py` 通过启动握手回传原生壳，绝不暴露给页面 JS），页面脚本无法直接向 `license-pick` 提交任意路径（§4.1, §4.2） |
| **M-3** | `win_share_server.py` ETag 改为 `f'"{st.st_ino:x}-{st.st_mtime_ns:x}-{st.st_size:x}"'` 并在 `_apply_motw()` 之后 `stat`（201/204 同回 ETag）；实现 `GET/HEAD` `If-None-Match` → `304` 与 `PUT/DELETE/MOVE` `If-Match`/`If-None-Match: *` → `412`；修正表述为「显著降低同秒与保留时间戳复制导致的脏读」（§2.2） |
| **M-4** | `debian_launcher.py` 重试间执行 `mountpoint -q ... \|\| umount -l ...` 并清理 `/var/run/mount.davfs/*.pid`，总时长设硬上限；`gold-share-mount-failed:` 仅接受当前 VM 已知 `safe_name` 白名单、去重、最多 16 条；明确信箱发布协议约定 `.tmp`/`.part` + `MOVE` 及忽略 `.gvm-put-*`（§2.2） |
| **M-5** | `_run_entry()` 在 Windows 改用 `[sys.executable, '-I', '-X', 'utf8', '-B', str(ep)]`（避免 `-E` 屏蔽 UTF-8 及 `._pth` 干扰）；要求 `entry.py` 自行设置 `sys.path[0]`；使用 `pcompat.popen_in_job` 在超时时整树回收子进程；最小环境补 `APPDATA`（§3 #2, #8） |
| **M-6** | 新增 `tests/test_windows_addon_bridge.py` 纳入 CI；`.github/workflows/build-windows.yml` 分支增加 `feat/plan-007-*`；`build_windows_bundle.py --verify-only` 同步调用 `verify_version_and_policy_invariants()`；CI 导入隔离烟测增加 `import addon_bridge`；明确 macOS 回归为本机实跑（§4.1, §6） |
| **M-7 & M-9** | 将 `_is_safe_component` 下沉为 `platform_compat.is_safe_windows_component()`（补齐 `CONIN$`/`CONOUT$`/`CLOCK$`、上标 `COM¹²³`/`LPT¹²³`、8.3 短名 `~[0-9]+`、尾随空格/点、路径 < 240 字符），供 WebDAV、tar 解包与 `_compute_alias_candidate` 共用（非法别名回退 `vm-<sha256[:10]>`）（§3 #5, #11） |
| **L-1..L-8** | C# 严格对齐 Swift：`www.creem.io` + `^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$` + `flow_id` `{16,128}` + `System.Text.Json` 精确键集合；`Uri.TryCreate(args.Source)` 解析对比 + 单飞 1s 节流 + `MainWindow` 模态 owner；`IsAllowedExternalUrl` 精确匹配 `goldvmmanager.com` 与路径白名单；`status()` 显式返回 `supported: True, platform`；Windows 前端跳过 `/api/state`；删除 §4.1 冗余 `debian_delete` 项；安装根用 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` 核验；Python 3.9/3.12 `onexc`/`onerror` 兼容；`davfs2.conf` 改用 `sed` 去重替换块；新增 `scripts/check_commercial_isolation.py` 落地 CI 红线门禁 |

---

## 1. 背景与目标

`gold-vm-manager` 已在 Windows 10/11 x64（WHPX + QEMU + `gvproxy` + `win_share_server.py` 回环 WebDAV + 客机 `davfs2`）上实现 Debian 13 AMD64 隔离虚拟机与宿主机共享目录（`/mnt/shared/<name>`），但官方可选扩展桥接层目前仍仅在 macOS 启用：

1. `manager.py:38-45, 215-221, 1717-1721, 1783-1787` 在 Windows 下跳过导入 `addon_bridge`，`/api/addon/status` 返回 `supported: False`，`POST /api/addon/*` 返回 `501`。
2. `addon_bridge.py` 存在 11 处 macOS/POSIX 硬编码（安装目录、环境变量、`/usr/bin/ssh-keygen`、`/usr/bin/python3`、`os.getuid()`、缺 `O_BINARY`、`0o400` 清理、`current` 符号链接等）。
3. `windows/GoldVMManager/Program.cs` 尚未实现 WebView2 原生桥接，且 `static/addon-bridge.js` 仅调用 `window.webkit.messageHandlers`（并存在 `st.supported === false` 时误暴露 `#addon-restore-btn` 的既有缺陷）。
4. `win_share_server.py` + `debian_launcher.py` 的 `davfs2` 挂载默认采用 `dir_refresh 60` / `delay_upload 10` 且缺少强 `ETag` 与条件请求头，在高频率单向目录交互场景下存在明显可见性延迟与同秒脏读风险。

**本方案目标**：
1. 完善 Windows `win_share_server.py` 与 `debian_launcher.py` 的 `davfs2` 缓存一致性（强 `ETag` + `304`/`412` + `delay_upload 0` / `dir_refresh 1` + 有界挂载重试与白名单状态回报）。
2. 将 `addon_bridge.py` 完整跨平台化（复用 `platform_compat.py` 既有 Win32 ACL/所有者/重解析点原语），在 Windows 启用 `/api/addon/*` 与 Debian VM 绑定。
3. 在 `windows/GoldVMManager/Program.cs` 与 `bootstrap.py` 实现与 `NativeApp.swift` 严格对等的最小权限 WebView2 桥接（含原生壳独占 `X-Gold-Native-Nonce`），并在 `static/addon-bridge.js` 统一支持 WKWebView 与 WebView2。
4. 通过 `windows/build_windows_bundle.py`、`scripts/check_commercial_isolation.py` 与 `.github/workflows/build-windows.yml` 完成 Windows 真实 CI 验证，并确保 macOS 端零回归。

**明确非目标**：不在开源仓内包含任何闭源扩展代码、许可证签发或客机守护实现；不修改 `packet_policy.py`；不引入第三方 Python 依赖。

---

## 2. 跨平台接口契约与数据结构

### 2.1 Windows 路径与目录边界
| 用途 | macOS 路径（保持不变） | Windows 路径 | 安全边界说明 |
|---|---|---|---|
| 扩展安装根目录 | `~/Library/Application Support/GoldVMManager-Mailbox` | `<FOLDERID_LocalAppData>\GoldVMManager-Mailbox` | 通过 `SHGetKnownFolderPath(FOLDERID_LocalAppData)` 取得（若环境变量 `LOCALAPPDATA` 存在且与 KnownFolder 规范化后不一致则 fail-closed）；逐段校验非重解析点且通过 `pcompat.verify_windows_owner(..., is_dir=True)` |
| 扩展版本目录 | `<install_root>/releases/<release_dir>` | `<install_root>\releases\<release_dir>` | `<release_dir>` 严格匹配 `^v[0-9]+\.[0-9]+\.[0-9]+(\.[A-Za-z0-9_]{6,16})?$`，逐段无重解析点且通过 `verify_windows_owner` |
| 激活版本指针 | `<install_root>/current`（相对 symlink） | `<install_root>\current-release.txt`（原子指针文件） | 详见 §2.3 Protocol 1 Windows 附录；零 `WinError 1314`、零 NTFS junction |
| VM 单向共享目录 | `~/GoldMailboxes/<alias>/{in,out}` | `%USERPROFILE%\GoldMailboxes\<alias>\{in,out}` | `<alias>` 经 `is_safe_windows_component()` 过滤，非法/保留名/8.3 短名自动回退为 `vm-<sha256[:10]>`，确保 100% 通过 `runtime_shares.validate_shares()` |
| 扩展桥接状态 | `<state_dir>/addon_state.json` | `%LOCALAPPDATA%\GoldVMManager\addon_state.json` | 复用 `pcompat.default_state_dir()` 与 `pcompat.harden_private_path()` |

### 2.2 `davfs2` 一致性与强 `ETag` 协议（`win_share_server.py` + `debian_launcher.py`）
1. **`win_share_server.py` 强 `ETag` 与条件请求**：
   - 新增 `_format_etag(st) -> str`：返回 `f'"{st.st_ino:x}-{st.st_mtime_ns:x}-{st.st_size:x}"'`（NTFS `FileId` 在 `safe_replace` 原子替换后会变化，显著降低保留时间戳复制 + 同大小场景的缓存碰撞）。
   - `do_PUT` 在完成 `_apply_motw()`（写入 `:Zone.Identifier` ADS）**之后**再 `os.stat(target)` 计算 `ETag`，并在 `201 Created` / `204 No Content` 响应头中返回 `ETag`。
   - `_xml_propfind_response()` 对常规文件输出 `<D:getetag>{escape(etag)}</D:getetag>`；`do_GET` / `do_HEAD` 返回 `ETag` 与 `Cache-Control: no-store`，并支持 `If-None-Match` 命中时返回 `304 Not Modified`。
   - `do_PUT` / `do_DELETE` / `do_MOVE` 支持 `If-Match` 与 `If-None-Match: *` 条件头：不满足时返回 `412 Precondition Failed`（避免并发盲覆盖）。
   - 明确发布协议：客机写完临时文件（如 `.<name>.part`）后调用 `MOVE` 原子发布（服务端 `do_MOVE` 已支持同共享内 `safe_replace`），并明确宿主端应忽略 `win_share_server.py:414` 短暂出现的 `.gvm-put-*.tmp` 与 `*.part`。
2. **`debian_launcher.py` 客机 `davfs2.conf` 与挂载重试**：
   - 在 `_build_guest_boot_script(..., share_transport='qemu-iso-davfs')` 中，先用 `sed -i -E '/^[[:space:]]*(use_locks|delay_upload|dir_refresh|file_refresh|use_proxy)[[:space:]]/d' /etc/davfs2/davfs2.conf` 清除重复键，再整块写入带起止注释标记的配置段：
     ```conf
     # BEGIN GOLD-VM-MANAGER DAVFS2
     use_locks 0
     delay_upload 0
     dir_refresh 1
     file_refresh 1
     use_proxy 0
     # END GOLD-VM-MANAGER DAVFS2
     ```
   - 挂载性能评估：`dir_refresh 1` 下客机每次轮询仅在超过 1 秒时触发一次深度 1 的 `PROPFIND`（`MAX_PROPFIND_ENTRIES = 10000`），回环 `127.0.0.1` 耗时 < 2ms，CPU 占用可忽略。
   - **有界重试（最多 3 次，每次 `timeout 3` 硬上限）**：每次失败后执行 `if mountpoint -q "/mnt/shared/$safe_name"; then umount -l "/mnt/shared/$safe_name" 2>/dev/null || true; fi`，仅清理**该挂载点对应**的 pid 文件（按 `davfs2` 命名规则 `/var/run/mount.davfs/mnt-shared-${safe_name}.pid`，绝不用 `*.pid` 通配符误删其他共享），再等待 1 秒重试；仅在 `mountpoint -q` 返回 0 时输出 `gold-share-mounted: <safe_name>`，3 次均失败输出 `gold-share-mount-failed: <safe_name>`（失败后仍立即推进 `GVM_SECRETS_CONSUMED` 弹出 `secrets.iso`，不推迟销毁）。
   - 说明（412 行为）：当 `PUT` 因 `If-Match` 不匹配返回 `412` 时，`davfs2` 客户端会将冲突的本地缓存文件移入客机挂载点 `lost+found` 目录，由发版前真机验证覆盖该并发覆写用例。
   - 宿主机 `debian_launcher.py` 扫描 `serial.log` 时：仅接受属于当前 VM `enabled_shares` 已知 `safe_name` 白名单的失败标记，去重且最多记录 16 条，写入 `status.json` 的 `share_mount_failures` 字段。

### 2.3 Protocol 1 Windows 契约附录（开源 `addon_bridge` ↔ 扩展 `entry.py` 共用规范）
1. **最低 Windows 扩展版本**：`MIN_RELEASE_VERSION_WINDOWS = '1.0.7'`。Windows 下 `safe_extract_and_check()` 与 `_execute_verified_install()` 强制要求目标版本 `>= 1.0.7`，低于此版本时 fail-closed 返回 `windows_min_version_required`。
2. **指针文件格式（`current-release.txt` / `previous-release.txt`）**：
   - 位置：`<install_root>\current-release.txt`；
   - 编码：纯 ASCII、**无 BOM**、长度 ≤ 64 字节、可选单个结尾 `\n` 或 `\r\n`、正文去换行后严格匹配 `^v[0-9]+\.[0-9]+\.[0-9]+(\.[A-Za-z0-9_]{6,16})?$`；
   - 写入义务（由扩展 `entry.py install --protocol 1` 履行）：在 `<install_root>` 持排他锁下写入同目录临时文件 → `flush` + `os.fsync` → `os.replace` 原子覆盖，文件硬链接数 `nlink == 1`；
   - 读取义务（由开源 `addon_bridge.py` 履行）：经 `pcompat.open_nofollow()`（`O_BINARY`）打开并 `fstat` 校验常规文件、`st_nlink == 1`、≤ 64 字节、逐段无重解析点：`install_root` 要求 `pcompat.verify_windows_owner(..., require_protected=True)`（必须含 `SE_DACL_PROTECTED`），其下各子目录、指针文件与 `entry.py` 使用 `verify_windows_owner(..., require_protected=False)`（仍严格要求 Owner == 当前用户 SID、ACE 仅限当前用户与 `SYSTEM`、文件 `nlink == 1`、无重解析点，避免 NTFS 合法继承子对象误报）。
3. **目录与文件 ACL 收紧义务**：扩展 `entry.py install` 在 Windows 上必须对 `<install_root>` 执行受保护 DACL 收紧（`SE_DACL_PROTECTED`，Owner == 当前用户 SID，ACE 仅限当前用户与 `SYSTEM`），并对 `current-release.txt` 临时文件（`os.replace` 前）及 `entry.py` 同样收紧权限。
4. **能力协商与安装后自检**：
   - 扩展 `entry.py install` / `status` 返回 JSON 新增 `capabilities: ["win_pointer_v1"]`；Windows 下若响应缺少 `win_pointer_v1`，桥接方必须 fail-closed 返回 `windows_protocol_unsupported`；
   - `addon_bridge._execute_verified_install()` 在 `entry.py install` 返回成功后，**立即按 Windows 指针重新解析已安装 `entry.py`** 并校验其存在且有效；若解析失败返回 `entry_pointer_invalid`（绝不静默显示「未安装」）。
5. **嵌入式 Python 模块隔离与进程生命周期约定**：开源桥在 Windows 上以 `[sys.executable, '-I', '-X', 'utf8', '-B', str(ep), ...]` 在 `WindowsJobObject`（`KILL_ON_JOB_CLOSE`）内调用 `entry.py`；扩展 `entry.py` 启动时必须将自身与版本根目录显式前置到 `sys.path`、绝不依赖底座 `app/` 内模块，且**不得遗留后台常驻子进程或持有继承的 stdout 句柄**（超时或正常退出关闭 Job Object 时整树回收）。

---

## 3. `addon_bridge.py` 与 `platform_compat.py` 跨平台改造

### 3.1 `platform_compat.py` 增量复用与下沉
1. **下沉 `is_safe_windows_component(name: str) -> bool`**（统一替换 `win_share_server.py:49-63` 私有副本，供 WebDAV、`addon_bridge` tar 解包与 VM 别名校验共用）：
   - 拒绝空串、`.`、`..`、控制字符、`\`、`/`、`< > : " | ? *`、尾随点号或空格、8.3 短名（`~[0-9]+`）；
   - 完整保留设备名黑名单（按首个 `.` 之前 `rstrip(' .').upper()` 匹配）：`CON`、`PRN`、`AUX`、`NUL`、`CONIN$`、`CONOUT$`、`CLOCK$`、`COM1`–`COM9`、`LPT1`–`LPT9`、以及 Win11 上标变体 `COM¹`/`COM²`/`COM³`/`LPT¹`/`LPT²`/`LPT³`。
2. **新增 `known_folder_path(folder_id: str) -> Path`**（Windows 专用，调用 `shell32!SHGetKnownFolderPath` + `ole32!CoTaskMemFree`）：支持 `LocalAppData`、`System`（System32）、`ProgramFiles`，不依赖可被篡改的环境变量。
3. **新增 `check_system_binary_acl(path: Path) -> bool`**（Windows 专用）：调用 `advapi32!GetNamedSecurityInfoW` 验证系统可执行文件 Owner ∈ `{TrustedInstaller (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464), SYSTEM (S-1-5-18), BUILTIN\Administrators (S-1-5-32-544)}` 且 DACL 中无 `Everyone` / `Users` / `Authenticated Users` / 非特权用户的写权限 ACE。
4. **复用既有原语（零重复造轮子）**：
   - `pcompat.verify_windows_owner(path, is_dir=...)`（`platform_compat.py:382`）
   - `pcompat.harden_private_path(path, is_dir=...)`（`platform_compat.py:472`）
   - `pcompat.open_nofollow(path, flags, mode)`（`platform_compat.py:579`，已强制 `O_BINARY`）
   - `pcompat.is_reparse_or_symlink(path)`
   - `pcompat.popen_hidden_kwargs()` / `pcompat.popen_in_job(...)`

### 3.2 `addon_bridge.py` 11 处 POSIX 耦合清零清单
| # | 位置 | 改造详情 |
|---|---|---|
| 1 | 安装根（L40-41） | macOS 沿用 `home_dir / 'Library/Application Support/GoldVMManager-Mailbox'`；Windows 通过 `pcompat.known_folder_path('LocalAppData') / 'GoldVMManager-Mailbox'` 取得，若 `os.environ.get('LOCALAPPDATA')` 存在且与 KnownFolder 规范化后不一致则 fail-closed。 |
| 2 | `minimal_env()`（L180-187） | Windows 保留 `SYSTEMROOT`、`WINDIR`、`COMSPEC`、`TEMP`、`TMP`、`LOCALAPPDATA`、`APPDATA`、`USERPROFILE`，设置 `PYTHONUTF8=1`、`PYTHONIOENCODING=utf-8`，`PATH` 限定 `%SYSTEMROOT%\System32;%SYSTEMROOT%;%SYSTEMROOT%\System32\OpenSSH`。 |
| 3 | `read_regular_license_file()`（L208-247） | Windows 在任何 `lstat`/`open` 前拒绝 `\\`、`//`、设备路径，校验盘符为 `DRIVE_FIXED`/`DRIVE_REMOVABLE`（与 `runtime_shares._clean_path` 一致）；经 `pcompat.open_nofollow()`（`O_BINARY`）读取；调用 `pcompat.verify_windows_owner()`。 |
| 4 | `verify_release_signature()`（L250-296） | 新增 `_find_trusted_ssh_keygen()`：macOS 固定 `/usr/bin/ssh-keygen`；Windows 仅按 `SHGetKnownFolderPath(FOLDERID_System)\OpenSSH\ssh-keygen.exe` 与 `SHGetKnownFolderPath(FOLDERID_ProgramFiles)\Git\usr\bin\ssh-keygen.exe` 探测（移除 `%LocalAppData%\Programs\Git`），要求 `pcompat.check_system_binary_acl()` 通过，并在首次启用时执行 **Known-Answer 正/反双自检**（内置固定测试密钥对 + 固定命名空间 `gvm-selftest-v1` 的合法签名必须 `rc == 0`、篡改 1 字节签名必须 `rc != 0`，任一不符返回 `ssh_keygen_untrusted`，同时覆盖 System32 与 Git 两种候选）。写入 `allowed_signers` 与 `revoked_keys` 统一使用 `open(..., 'w', encoding='ascii', newline='\n')` 防止 Windows 输出 CRLF；子进程附 `pcompat.popen_hidden_kwargs()`；临时目录立即 `pcompat.harden_private_path(tmp, is_dir=True)`；Windows 下不对临时文件 `os.chmod(0o400)`；`shutil.rmtree` 清理采用 3.9/3.12 兼容的 `onexc`/`onerror` 回调。 |
| 5 | `safe_extract_and_check()`（L306-412） | **读取 tarball（L306）与写入解包文件（L392）全部经 `pcompat.open_nofollow()`（强制 `O_BINARY`）**；每段成员路径经 `pcompat.is_safe_windows_component()` 校验；Windows 下限制 `len(dest_real) + len(member_name) < 240`；逐段校验无重解析点。 |
| 6 | `_check_owned_non_writable()`（L700-726） | POSIX 保留 `st_uid == os.getuid()` 且 `(st_mode & 0o022) == 0`；Windows 直接调用 `pcompat.verify_windows_owner(p, is_dir=p.is_dir(), require_protected=is_root)`（对 `install_root` 强制要求 `SE_DACL_PROTECTED`，其下子孙对象校验 Owner == 当前用户 SID、ACE 仅限当前用户与 `SYSTEM`、文件 `nlink == 1`、无重解析点，无任何 `Administrators` 例外）。 |
| 7 | `ep.is_symlink()`（L932, 1008） | 对 `install_root` → `releases` → `<rel_dir>` → `installer` → `entry.py` 及 `current-release.txt` 逐段检查 `pcompat.is_reparse_or_symlink()` 与 `_check_owned_non_writable()`。 |
| 8 | `_run_entry()`（L939-947） | Windows 使用 `[sys.executable, '-I', '-X', 'utf8', '-B', str(ep)] + args`，使用 `pcompat.popen_in_job(...)`（含 `CREATE_NO_WINDOW`，超时时关闭 Job Object 整树回收子进程），UTF-8 解码 stdout/stderr。macOS 保持 `/usr/bin/python3 -I` 不变。 |
| 9 | `_execute_verified_install()` 临时目录（L1412-1428） | `mkdtemp` 后立即 `pcompat.harden_private_path(tmp, is_dir=True)`；许可证暂存文件经 `pcompat.open_nofollow()`（`O_BINARY`）写入。 |
| 10 | `current` 解析（L864-868, 932-938） | 按 §2.3 读取并校验 `current-release.txt`；安装完成后立即重解析，失败返回 `entry_pointer_invalid`。 |
| 11 | `_compute_alias_candidate` & `_validate_bind_dirs()`（L63, 1853, 1892） | Windows 下别名经 `pcompat.is_safe_windows_component()` 检查，非法（如 `con`/`nul`/`a.`/`vm~1`）自动回退为 `vm-<sha256[:10]>`；路径包含校验使用 `os.path.normcase()` 并拒绝重解析点。 |

---

## 4. `manager.py`、`bootstrap.py`、Windows WebView2 原生桥与前端

### 4.1 `manager.py`、`bootstrap.py` 与 `windows/build_windows_bundle.py`
1. `manager.py`：
   - 取消 Windows 下 `addon_bridge = None` 屏蔽与 `/api/addon/*` 501 短路；
   - `_all_vm_shares_map()`（L352-375）对 `self.bases()` 加 `if not pcompat.IS_WINDOWS:` 守卫；
   - `addon_action()`（L444-445, 499-511）Windows 下拒绝 `vm_type == 'macos'`（返回 `400 unsupported_vm_type`）；
   - `addon_bridge.py:1032`（`AddonUpgradeService.status()`）显式返回 `'supported': True, 'platform': 'windows' if pcompat.IS_WINDOWS else 'macos'`；
   - **`POST /api/addon/license-pick` 原生壳独占防线（M-2）**：由 **`manager.py` 控制器进程**在启动时生成**会话级** `native_nonce = secrets.token_urlsafe(24)`，与 `token` 一起写入经 `harden_private_path` 收紧的私有运行态文件（绝不出现在 URL `#token=` 或任何前端 HTML/JS 响应中）；`bootstrap.py` 通过 `running_info` 读取已有或新启动控制器的 `native_nonce`，**仅当调用方显式传 `--emit-native-nonce` 参数时**才在 stdout 第二行输出 `NATIVE_NONCE=<nonce>`（`Program.cs` 传该参数并按行解析，`NativeApp.swift` 本期不改、stdout 协议 100% 兼容）。服务端在 Windows 下强制校验 `X-Gold-Native-Nonce`（`hmac.compare_digest`）与 UNC/设备路径拒绝（主防线不依赖 nonce），macOS 端本期明确不强制 nonce 以确保既有 macOS 壳零破坏。
   - （注：`debian_delete()` L1285-1288 已具备 `self.addon.remove_vm_alias('debian:' + vm_id)`，解除 `self.addon = None` 后自动生效，无需额外改动。）
2. `windows/build_windows_bundle.py` 与 `scripts/check_commercial_isolation.py`：
   - 将 `'addon_bridge.py'` 从 `MACOS_ONLY_MODULES` 移入 `WINDOWS_PYTHON_FILES`，并断言 `addon_bridge` 导入集合仅含标准库 + `diagnostics`/`platform_compat`；
   - 让 `build_windows_bundle.py --verify-only` 自动连带执行 `verify_version_and_policy_invariants()`；
   - 新增 `scripts/check_commercial_isolation.py`（内置明确的闭源禁用词表扫描源码、`static/`、`docs/`），接入 `.github/workflows/build-windows.yml`；
   - `.github/workflows/build-windows.yml` 增加 `feat/plan-007-*` 分支触发、在 L56 导入隔离烟测增加 `import addon_bridge` 断言（同时继续断言 `lifecycle` 等 macOS 模块未加载）、发现并运行 `tests/test_windows_addon_bridge.py`。

### 4.2 Windows WebView2 原生桥（`windows/GoldVMManager/Program.cs`）
完全逐字对齐 `NativeApp.swift:281-355, 415` 安全契约：
1. **启动握手**：解析 `--emit-url` 返回的控制器 URL（提取并内存保存 `Uri.Fragment` 中的 `token`、`ControllerPort`）以及 `NATIVE_NONCE`（仅保存在进程内存私有字段，绝不写入日志/磁盘/DOM）。
2. **专用 `HttpClient`**：`new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false }) { Timeout = TimeSpan.FromSeconds(10) }`，读取响应体强制上限 `4096` 字节。
3. **`WebMessageReceived` 严格守卫**：
   - `Settings.IsWebMessageEnabled = true`；
   - 用 `Uri.TryCreate(args.Source, UriKind.Absolute, out var src)` 解析，**严格校验** `src.Scheme == "http" && src.Host == "127.0.0.1" && src.Port == _controllerPort`（绝不用字符串 `StartsWith`）；
   - 使用 `System.Text.Json.JsonDocument` 解析消息，仅接受精确键集合：
     - **`openExternalCheckout`**：键集合必须精确为 `{"type", "flow_id"}`，`flow_id` 匹配 `^[A-Za-z0-9_-]{16,128}$`；单飞锁 `_checkoutOpening` + 1 秒节流；发送 **`POST http://127.0.0.1:<port>/api/addon/checkout-url`**，头附 `Authorization: Bearer <token>` 与 `Origin: http://127.0.0.1:<port>`，body `{"flow_id": flowId}`；严格校验响应 `checkout_url`：仅允许 `https://www.creem.io`，路径匹配 `^/checkout/[A-Za-z0-9_]+/[A-Za-z0-9_]+$`，拒绝 `% ; ? #` 与空白，且 `new Uri(raw).AbsoluteUri == raw`；最后 `Process.Start(new ProcessStartInfo(raw) { UseShellExecute = true })`。
     - **`pickLicenseFile`**：键集合必须精确为 `{"type", "callback_id"}`，`callback_id` 匹配 `^[A-Za-z0-9_-]{1,64}$`；重入保护 `_pickerOpen`；以 `MainWindow` 为模态 owner 弹出 `OpenFileDialog`（Filter `*.gvmlic`、`DereferenceLinks = false`、`CheckFileExists = true`）；选中后发送 **`POST http://127.0.0.1:<port>/api/addon/license-pick`**，头附 `Authorization: Bearer <token>`、`Origin: http://127.0.0.1:<port>`、`X-Gold-Native-Nonce: <nonce>`，body `{"path": selectedPath}`；仅将服务端返回的不透明 `pick_id`（或 `cancelled: true`）通过 `CoreWebView2.PostWebMessageAsJson` 回传页面。
4. **`IsAllowedExternalUrl`**：保留已有 GitHub 白名单，额外仅精确允许 `Host == "goldvmmanager.com"`（`https`、无 userinfo、默认端口 443）、路径限定 `/`、`/privacy.html`、`/terms.html`、`/refund.html`、`/manual.html`、`/SHA256SUMS.txt`。

### 4.3 前端 `static/addon-bridge.js`
1. `renderSidebar(st)`：当 `st.supported === false` 时同时隐藏 `#addon-sidebar-wrap` **与** `#addon-restore-btn`。
2. 双端桥接：统一支持 `window.webkit?.messageHandlers`（macOS）与 `window.chrome?.webview`（Windows `postMessage` + 一次性 `callback_id` `message` 监听，120s 超时回收）。
3. Windows 平台适配：当 `st.platform === 'windows'` 时，`refreshVmDropdown` 跳过 `/api/state`（仅加载 `/api/debian/vms`），文案仅展示 Debian 虚拟机，不显示 macOS Tart 选项。

---

## 5. 异常边界、安全模型与回滚策略

- **安全不变量**：`agent-in` 宿主机硬只读（`403`）、`packet_policy.py` SHA-256 零修改、Ed25519 双公钥 + Known-Answer 自检 + 抗回滚（`MIN_RELEASE_VERSION_WINDOWS = '1.0.7'`）、无符号链接/重解析点、原生壳独占 `X-Gold-Native-Nonce` 阻断 UNC/NTLM 泄露、开源仓商业隔离门禁零命中。
- **回滚策略**：特性分支 `feat/plan-007-windows-mailbox-bridge` 独立隔离；若 Windows 桥接出现紧急问题，可在 `manager.py` 单点开关将 Windows `/api/addon/status` 切回 `supported: False` 或整笔 `git revert`，不影响 macOS 端与 Windows Debian 基础功能。

---

## 6. 验收测试矩阵

| # | 测试类别与用例 | 执行环境 |
|---|---|---|
| 1 | `win_share_server.py`：`PROPFIND` `<D:getetag>`、`GET/HEAD` `ETag` + `Cache-Control: no-store` + `If-None-Match` → `304`、`PUT` 后置 `_apply_motw` `ETag`、`PUT/DELETE/MOVE` `If-Match`/`If-None-Match:*` → `412`、同 mtime 同 size 不同内容（新 inode）ETag 必变、`read_only=True` 继续拦截全写操作 | 本机 macOS + Windows CI (`windows-2022`) |
| 2 | `debian_launcher.py`：`davfs2.conf` `sed` 去重整块写入（`delay_upload 0`, `dir_refresh 1`, `file_refresh 1`, `use_proxy 0`）、3 次重试 + `umount -l` / pid 清理、`gold-share-mount-failed:` 仅认白名单去重限 16 条 | 本机 macOS + Windows CI |
| 3 | `platform_compat.py`：`is_safe_windows_component`（覆盖 `CON`/`NUL`/`CONIN$`/`CONOUT$`/`CLOCK$`/`COM¹.txt`/`abc~1`/`x.`/`a:b`）、`known_folder_path`、`check_system_binary_acl` | 本机 macOS（mock）+ Windows CI（真实 Win32） |
| 4 | `addon_bridge.py`（`tests/test_windows_addon_bridge.py`）：1) `current-release.txt`（合法 `v1.0.7` 与 `v1.0.7.k3x_9a` 通过；BOM/超长/`../`/重解析点拒绝）；2) 含 `0x0D0A`/`0x1A` 字节的 tar.gz 在 Windows 真实解压校验通过（断言 `O_BINARY`）；3) `_find_trusted_ssh_keygen` Known-Answer 正/反自检拦截“永远返回 0”的假二进制与非系统路径；4) `license-pick` 拒绝 `\\evil\share`、设备路径与缺失 `X-Gold-Native-Nonce`；5) `mkdtemp` 后 `verify_windows_owner` 通过且无 `0o400` rmtree 泄漏；6) `_compute_alias_candidate` 对 `con`/`nul`/`a.` 回退 `vm-<hash>`；7) 打包后 `dist/python/python.exe -I -X utf8 -B` 集成测试 | 本机 macOS（mock）+ Windows CI（真实 Win32 + 打包嵌入式 Python） |
| 5 | `manager.py` + `Program.cs` + `addon-bridge.js`：Windows `GET /api/addon/status` 返回 `supported: True, platform: 'windows'`；`vm_type='macos'` 返回 400；C# `dotnet publish` 编译通过 + 真实 `Program.cs` 请求契约单测（POST + Bearer + Origin + `www.creem.io` 严格正则 + `goldvmmanager.com` 路径白名单 + `Uri.TryCreate`）；`addon-bridge.js` `supported === false` 同时隐藏 `wrap` 和 `restoreBtn` | 本机 macOS + Windows CI |
| 6 | 打包与红线门禁：`windows/build_windows_bundle.py --verify-only`（含 `addon_bridge.py` 闭包 + 6 文件版本一致 + `packet_policy.py` SHA-256）、`scripts/check_commercial_isolation.py` 零命中、Windows 导入隔离烟测含 `import addon_bridge`、本机 macOS 全量 `unittest`（含既有 `test_addon_bridge.py`）零回归 | 本机 macOS + Windows CI |
