# PLAN_013 · Debian 旧机一键原地升级 Claude（Desktop + CLI）设计方案（v1.1 修订版）

- **目标版本**：`v1.7.21`（macOS / Windows Build `37`）
- **基线提交**：`gold-vm-manager` `origin/main` @ `39dd8a6`（`v1.7.20`）
- **修订记录**：v1.1 针对独立审查报告 `docs/reviews/REVIEW_PLAN_013_v1.md` 完整闭环全部 **5 项 P0（P0-01…P0-05）+ 13 项 P1（P1-01…P1-13）+ 5 项 P2（P2-01…P2-05）**。
- **适用平台**：macOS（Apple Silicon `Virtualization.framework` / `arm64`）与 Windows（QEMU WHPX / `amd64`）
- **商业隔离红线**：本方案及后续实现严格零闭源协议、路径或私有文件名；提交与送审前须通过 `python3 -I scripts/check_commercial_isolation.py`（`COMMERCIAL_ISOLATION_GATE_OK`）。

---

## 1. 背景、目标、威胁模型与非目标

### 1.1 问题背景
在 GoldVM 当前设计中，Debian 虚拟机内的桌面用户 `golduser` 出于隔离安全原则**刻意不配置登录密码与 `sudo` 权限**，`root` 密码锁定。由此带来两类痛点：
- **Claude Code CLI**（`~/.local/bin/claude`）虽可在客机内由 `golduser` 手工执行 `claude update`，但缺少统一可视化一键升级入口；
- **Claude Desktop 桌面端**（`claude-desktop`）是在构建系统模板时通过 Anthropic 官方签名 APT 源装入系统目录（`/usr/...`）的 `.deb` 包，旧虚拟机内部无法自行升级，用户被迫重建模板、新建 VM 并迁移数据。

### 1.2 核心目标与系统不变量
在不削弱任何既有安全边界（不给客机加 `root` 密码、`sudo`、SSH、常驻 Guest Agent，不绕过 VPN 数据包硬锁）的前提下，为**已创建的旧 Debian 虚拟机**提供**宿主机事务化一键原地升级 Claude** 能力。

系统必须强制满足以下 **10 条不可违反不变量**：

| 编号 | 不可违反不变量 |
|---|---|
| **INV-A** | **没有已创建且已验证的平台恢复点，绝对禁止启动维护客机**（备份失败直接 fail-closed，绝不降级继续） |
| **INV-B** | **存在未决升级事务（`claude-upgrade-transaction.json`）或处于 `recovery_required` 时，禁止任何普通写盘启动、删除或二次升级** |
| **INV-C** | **VM 子进程或磁盘工具未确认退出（`child.poll() is not None`）前，绝对禁止执行回滚、替换或删除恢复点** |
| **INV-D** | **强停、超时、后端故障、非零退出码、串口协议错误或截断，一律无条件优先于客机成功结果并触发回滚** |
| **INV-E** | **在宿主机确认全部提交条件并把提交决定持久化写入事务日志之前，绝不删除唯一恢复点** |
| **INV-F** | **回滚执行失败时必须保留原始恢复材料并进入 `recovery_required`，绝不静默删除备份** |
| **INV-G** | **普通运行状态预约覆盖 `status.json` 绝不会破坏独立持久化事务日志 `claude-upgrade-transaction.json`** |
| **INV-H** | **客机串口输出只能影响业务结果字段，绝不可直接决定宿主机文件路径、删除目标或磁盘操作路径** |
| **INV-I** | **维护启动在读取用户共享与创建共享服务之前走独立模式分支，绝不创建 macOS 用户 VirtioFS 参数或 Windows `LoopbackShareServer`** |
| **INV-J** | **仅当宿主机实际验证回滚成功（`disk_outcome == 'rolled_back'`）时才向用户展示“已自动回滚”，严禁按错误码硬编码承诺** |

### 1.3 威胁模型声明与非目标
- **威胁模型边界**：客机侧隔离防护（root 锁定串口、root 私有工作目录、防 `/home/golduser` 符号链接写入、零 root 执行 CLI）建立在“普通桌面用户 `golduser` 不拥有客机 `root` 权限”的信任前提下。对于已被攻破获取客机 `root` 权限的虚拟机，无法通过客机自身脚本重新建立可信执行环境；此时宿主机侧的 VPN 数据包硬锁、零用户共享挂载、零 VNC/剪贴板、事务备份与串口解析白名单仍保护宿主机与外部隔离边界。
- **非目标（Out of Scope）**：
  - 不支持热升级运行中 VM（必须先正常关机 `state == 'stopped'`）。
  - 不支持无代理节点（`offline`）升级（严格维持 100% VPN 数据包硬锁，未绑 VPN 返回 `409 vpn_required`）。
  - 不升级整个 Debian 系统（禁止 `apt-get upgrade` / `dist-upgrade`），不自动修复升级前已损坏的第三方 dpkg 状态（遇 `dpkg_preexisting_dirty` 立即中止）。
  - 不给 `golduser` 授予 `sudo` 或新增常驻 Guest Agent。

---

## 2. 架构与安全边界设计

### 2.1 三路独立启动模式分派（闭环 P0-05）
在 `debian_launcher.py` 入口（macOS `run_vm` 与 Windows `_run_vm_windows_qemu`）引入显式三路模式枚举：
- `desktop`：常规桌面启动
- `headless`：常规无桌面后台启动
- `maintenance_upgrade_claude`：Claude 原地维护启动

**强制在读取用户共享配置、实例化 `LoopbackShareServer`、构造 `share_args` 与 `_vm_policy` 之前完成模式分支**：

| 维度 | `desktop` | `headless` | `maintenance_upgrade_claude` |
|---|---|---|---|
| 网络模式 | `protected` / `offline` | `protected` / `offline` | **强制仅 `protected`**（CLI 与控制器双重拒绝 `offline`） |
| 读共享配置 / 建共享服务 | 读取启用共享；Windows 建 `LoopbackShareServer` | 读取启用共享；Windows 建 `LoopbackShareServer` | **跳过 `read_debian_shares`；Windows 不创建 `LoopbackShareServer`；`host_share_port=None`；macOS 仅挂载私有 `gvm-vpn`** |
| VNC 与密码 | 启用 | 关闭 | **关闭**（不读 `vnc-pass`、无 VNC 端口转发、无 `gvm-vnc`） |
| 剪贴板 | 按配置 | 不适用 | **不适用 / 强制关闭**（独立参数构造，不走桌面剪贴板表） |
| `gold-headless/autostart` | 不执行 | 执行 | **完全隔离（不走 `_build_guest_boot_script`）** |
| 输入法 / 时区探测 / 桌面初始化 | 执行 | 时区 | **全部禁止带入维护环境** |
| `build_seed_iso` 脚本路径 | 白名单 `'gui'` → `/usr/local/bin/gold-start-gui.sh` | 白名单 `'gui'` | **内部固定白名单 `'upgrade_claude'` → `/usr/local/bin/gold-upgrade-claude.sh`**（不接受外部路径参数） |

### 2.2 供应链与客机路径安全（闭环 P0-04 / P1-03 / P1-08 / P1-09）

1. **Anthropic APT GPG 指纹强钉扎贯穿候选解析与最终安装（P0-04 + P1-03）**
   - 唯一指纹常量复用 `debian_artifacts.ANTHROPIC_APT_GPG_FPR`（`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`）。
   - 目录与路径安全前置核查：
     - 验证 `/etc/apt`、`/etc/apt/keyrings`（不存在时 `install -d -m 0755 -o root -g root` 安全创建）、`/etc/apt/sources.list.d` 均为真实目录（非符号链接）、`uid == 0` 且无组/其他用户写权限（`mode & 0022 == 0`）。
     - 若目标文件 `/etc/apt/keyrings/anthropic-claude.gpg` 或 `/etc/apt/sources.list.d/anthropic-claude.sources` 已存在，验证其为普通文件、非符号链接、`uid == 0`、`nlink == 1`、`mode & 0022 == 0`；否则立即 fail-closed 报 `apt_source_conflict`。
     - 扫描 `/etc/apt/sources.list` 与 `/etc/apt/sources.list.d/*`（排除规范 `anthropic-claude.sources`），若发现重复或冲突的 `downloads.claude.ai` / `claude-desktop` 源条目，拒绝静默覆盖并报 `apt_source_conflict`。
   - **同文件系统原子写入 + 落盘后二次指纹核验**：
     - 全脚本开启 `set -o pipefail`。
     - 下载 key 与验签临时文件放在 root 私有 `0700` 工作目录 `UP_RUN="$(mktemp -d /run/gold-upgrade.XXXXXX)"`（严禁使用 `/tmp`）。
     - 在目标同目录 `/etc/apt/keyrings/` 内用 `mktemp /etc/apt/keyrings/.anthropic-claude.gpg.XXXXXX` 创建独占临时文件，经 `gpg --dearmor` 写入、`chmod 0644`、`chown 0:0`、`sync` 后，**对 dearmor 后的最终临时文件再次执行 `gpg --show-keys --with-colons` 验证唯一主密钥指纹**（明确拒绝空文件、解析失败、多主密钥或指纹不符 → `gpg_fingerprint_mismatch`），验证通过后同文件系统 `mv -f` 原子替换目标文件。
     - `.sources` 文件同样在 `/etc/apt/sources.list.d/` 同目录创建独占临时文件写入、`sync` 后原子 `mv -f`（锁定 `URIs: https://downloads.claude.ai/claude-desktop/apt/stable`、`Suites: stable`、`Components: main`、`Architectures: {guest_arch}`、`Signed-By: /etc/apt/keyrings/anthropic-claude.gpg`）。若 keyring 更新成功但 `.sources` 写入失败，立即以失败退出触发宿主机磁盘回滚。
   - **目标包来源贯穿候选选择与安装（核心闭环 P0-04）**：
     - 在根分区创建本事务独占的 root `0700` APT 工作目录 `UP_APT="$(mktemp -d /var/cache/gold-upgrade.XXXXXX)"`（内含 `lists/partial`、`archives/partial`、`sources.d`、`preferences.d`），通过 `-o Dir::State::lists="$UP_APT/lists" -o Dir::Cache::archives="$UP_APT/archives"` 与宿主机/用户既有 `/var/lib/apt/lists` 彻底隔离，退出时仅清理 `$UP_APT`，**不破坏用户原有 `/var/lib/apt/lists` 缓存**（闭环 P1-06）。
     - 第一阶段（仅官方源）：`sources.d` 仅放 `anthropic-claude.sources`，执行 `apt-get "${apt_opts[@]}" -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="$UP_APT/sources.d" update`。若 `update` 失败（含签名校验失败 `apt_signature_failed` 或网络错误），**严禁复用旧索引宣称“已是最新”**，直接失败退出。
     - **候选来源与版本强绑定**：执行 `apt-cache`（带同一隔离 `Dir::State::lists` 与 `sources.d`）查询 `claude-desktop` 的精确候选版本 `CAND_VER` 与下载源 URI，校验：
       1. `CAND_VER` 非空且不等于 `(none)`；
       2. 候选来源 URI 严格以 `https://downloads.claude.ai/claude-desktop/apt/stable` 开头且架构匹配 `{guest_arch}`；
       3. 若已装版本 `DESKTOP_BEFORE != none`，使用 `dpkg --compare-versions "$CAND_VER" gt "$DESKTOP_BEFORE"` / `eq` / `lt` 严格判定方向：
          - `eq` → 直接判定 `already_latest`（无需安装）；
          - `lt` → 拒绝降级，报 `apt_source_conflict`；
          - `gt`（或未安装）→ 进入模拟与安装阶段。
     - **模拟安装门禁（`apt-get -s`）**：安装前先以精准版本 `claude-desktop=${CAND_VER}` 执行 `apt-get -s install --no-install-recommends` 模拟解析：
       - 若模拟输出包含非预期 `Remv `（删除已有软件包）或降级，拒绝执行并报 `desktop_upgrade_failed`；
       - 若仅因缺失 Debian 基础依赖包导致模拟失败（确认未进入任何写盘阶段，且错误属于依赖解析而非签名/锁/空间问题），方允许进入受控第二阶段依赖回退：
         - 在 `$UP_APT/preferences.d/pin-claude` 写入 APT Pin，将 `Package: claude-desktop` 的非 `origin "downloads.claude.ai"` 来源置为 `Pin-Priority: -1`，且仍强制指定 `claude-desktop=${CAND_VER}` 并再次校验 `apt-cache policy claude-desktop` 候选来源仅来自 `downloads.claude.ai`！
         - 用系统基础 Debian 源 + 官方 Anthropic 源刷新 `$UP_APT/lists` 后重新执行 `apt-get -s` 模拟核查（仍拒绝非预期删除与降级），通过后再执行实际安装。

2. **CLI 非特权更新与严格隔离（闭环 P1-08）**
   - **单目标最小执行**：当 `target == 'desktop'` 时，**绝不探测或执行**任何 `/home/golduser` 下的 `claude` 二进制（防止用户态可控程序在仅升级桌面端时被调用）。
   - **用户与目录身份校验**：执行 CLI 探测/更新前，验证 `golduser` 存在且 `uid > 0`、`passwd` HOME 为 `/home/golduser`、`/home/golduser` 为非符号链接目录且属主为 `golduser`、空间及 inode 充足（独立检查 `/home/golduser` 所在文件系统）。
   - **零 root 写入 `/home/golduser`**：全程通过 `runuser -u golduser -- env -i HOME=/home/golduser USER=golduser LOGNAME=golduser PATH="/home/golduser/.local/bin:/usr/local/bin:/usr/bin:/bin" http_proxy=... https_proxy=... HTTP_PROXY=... HTTPS_PROXY=... ALL_PROXY=... NO_PROXY="" no_proxy="" bash -c '...'` 执行，显式重定向 `</dev/null` 并关闭额外继承 FD，绝不把 `upgrade_nonce` 注入任何子进程环境或参数。
   - **禁止管道假成功与用户 `.curlrc` 干扰**：
     - 所有 `curl` 调用强制加 `--disable`（忽略 `~/.curlrc`）、`--fail --show-error --silent --location --proto '=https' --tlsv1.2`。
     - 回退安装拆为两步独立校验退出码：先 `curl ... -o "$cli_tmp/install.sh"`（位于 `golduser` 私有 `mktemp -d`），验证下载成功且非空后，再执行 `timeout -k 10 180 bash "$cli_tmp/install.sh"`（严禁 `curl ... | bash` 吞掉上游失败）。
   - **严格结果判定**：
     - 探测 `claude --version` 设独立超时 `timeout -k 5 15`，优先定位固定路径 `/home/golduser/.local/bin/claude`（兼容 PATH 中的合法非符号链接/受信任二进制）。
     - 仅当 `claude update`（`timeout -k 10 180`）或官方脚本回退**实际以 `rc == 0` 返回**且后置版本探测成功时，才允许按版本比较判定 `updated` 或 `already_latest`；若全部更新尝试均失败，即使旧二进制仍可运行，也**必须报告 `cli_st=failed`（`cli_upgrade_failed`）**。

3. **维护期一次性 Mihomo 与真实机密擦除追踪（闭环 P1-09）**
   - 维护模式下 Mihomo 二进制与 `config.yaml` 仅安装至 root 私有内存目录 `/run/gold-upgrade-vpn/`（`0700 root:root`），**绝不覆盖写入客机持久盘 `/usr/local/bin/mihomo` 或 `/etc/mihomo/config.yaml`**。
   - 客机启动 Mihomo 后，立即卸载 `gvm-vpn` / `GVMSECRETS` 并输出 `GVM_SECRETS_CONSUMED=<secrets_nonce>`；随后在 `proxy_timeout`（30 秒）内验证：
     1. `kill -0 "$mihomo_pid"` 存活；
     2. 通过显式代理 `$https_proxy`（保留正常 TLS 证书校验、`--disable --noproxy ''`）发起受限 HTTPS HEAD 探活（优先探测目标域名 `https://downloads.claude.ai/claude-desktop/key.asc` 或 `https://claude.ai`），确认绑定代理节点真实可用且无直连回退。
   - 维护全过程在关键步骤前复核 `kill -0 "$mihomo_pid"`，代理异常退出时快速中止报 `mihomo_failed`。
   - **宿主机机密擦除真实状态闭环**：
     - Windows `_eject_and_wipe_secrets()` 仅在 QMP `eject_device` **且** `_secure_unlink(secrets_iso)` 均返回成功后，才置 `ejected_secrets = True`；失败时记录告警并在后续轮询中按有界重试（最多 5 次）再次尝试，绝不吞错假成功。
     - macOS 仅在 `_cleanup_stage_secrets()` 确认全部暂存文件实际删除（返回值等于目标数且文件不存在）后，才置 `secrets_wiped = True`；否则记录 `secrets_wipe_warning` 并在退出清理阶段再次尝试。

### 2.3 串口协议、容量边界与防伪造（闭环 P1-04 / P1-05）
1. **如实正视双平台串口容量差异**：
   - Windows QEMU：`serial.log` 宿主机硬上限 `64 MiB`（超限触发 `serial_flood`）。
   - macOS VZ：`GoldDebianVM.swift:236, 250-251` 存在 **`8 MiB` 容量上限**，触达后 helper 会静默丢弃后续输出！
   - **双层防护方案**：
     1. **客机侧零噪音串口**：`apt-get`、`dpkg`、`curl`、`claude update`、Mihomo 的全部详细输出一律重定向到客机内存日志 `$UP_RUN/*.log`（不写入 `/dev/hvc0` 或 `/dev/ttyS0`）；维护脚本仅向串口输出不超过 ~10 行精简 ASCII 协议行（总字节 `< 2 KiB`）。
     2. **宿主机侧容量/截断感知**：macOS 监控 `serial.log` 大小，若在收到有效 `GVM_UPGRADE_RESULT` 前日志已接近或触及 helper 上限（`>= 8 * 1024 * 1024 - 4096`），立即判定 `serial_truncated` 并进入异常回滚路径；同时检测 `st_ino` / `st_size < offset` 异常替换或截断并报 `serial_protocol_error`。
2. **专用有界流式行解析器 `_UpgradeSerialParser`（替代子串匹配）**：
   - 维护游标 `offset`、已观测 `inode` 与有界残行缓冲区（单行硬上限 `4096` 字节，超长行标记污染并丢弃残余至下一个 `\n`）。
   - 仅接受以 `\n` 结尾的完整纯 ASCII 行（拒绝内嵌控制字符 `\x00-\x08, \x0b-\x1f, \x7f` 与非法 UTF-8）。
   - 精确前缀匹配：
     - `GVM_UPGRADE_PHASE=<upgrade_nonce>:<phase>`：验证 `<phase>` 在白名单且遵循允许的单调状态序（禁止非法回跳，如 `finishing` 后再出现 `checking`）。
     - `GVM_UPGRADE_RESULT=<upgrade_nonce>:<overall>:<desktop_st>:<desktop_before>:<desktop_after>:<cli_st>:<cli_before>:<cli_after>:<dpkg_ok>:<err_code>`：严格校验字段数量（恰好 10 段）、`upgrade_nonce` 全等、枚举白名单、版本号安全字符集（`^[A-Za-z0-9._:+~-]{1,64}$`，支持 Debian epoch `:` 与 `~`）与语义一致性。
     - **唯一性门禁**：终态 `GVM_UPGRADE_RESULT` 只允许出现一次；若出现重复或冲突的第二条终态行，立即置 `protocol_error = 'serial_protocol_error'` 并否决提交。
   - **退出后必做尾部排空读取**：主循环 `while child.poll() is None` 退出并确认 `child.poll() is not None` 后，在 macOS 额外短暂同步等待（最多 200ms 确认串口文件大小稳定）并**强制执行一次最终排空扫描**，彻底消除“客机输出终态后立刻退出导致漏读”的竞态。
3. **Nonce 生命周期精确声明（P1-05）**：
   - `upgrade_nonce`（128-bit）、`secrets_nonce`（128-bit）与宿主机 `transaction_id`（UUID/hex）三者严格分离，互不复用。
   - `upgrade_nonce` 用于单次启动串口消息关联；它必然出现在本次运行的 `seed.iso` 与宿主机私有 `serial.log`（`0600` / Windows Protected DACL）中，但**绝不写入 `status.json`、`claude-upgrade-transaction.json`、`last-claude-upgrade.json`、公开 API 响应、前端或普通诊断导出**，且绝不传入 `golduser` 子进程环境或命令行参数。
   - 维护脚本在 `EXIT` trap 中尽力清理 `$UP_RUN`、`/usr/local/bin/gold-upgrade-claude.sh` 及 cloud-init 本次实例运行缓存（`/var/lib/cloud/instances/$INSTANCE_ID` 中的 user-data 副本）。

---

## 3. 持久化事务、磁盘备份与回滚闭环（闭环 P0-01 / P0-02 / P0-03 / P1-01 / P1-02 / P1-07）

### 3.1 四类持久化文件职责严格分离

| 文件 | 路径 | 职责 | 损坏或异常时处理 |
|---|---|---|---|
| **运行实时态** | `vdir / 'status.json'` | 当前单次运行实例 PID、实时阶段、网络统计 | 保守判定运行态（`unknown`）；**不作为事务恢复依据** |
| **升级事务日志** | `vdir / 'claude-upgrade-transaction.json'` | **磁盘写前/写后恢复与提交的唯一权威依据** | **损坏、归属不明或身份不匹配时 fail-closed 进入 `recovery_required`，阻止任何普通写盘启动** |
| **历史结果摘要** | `vdir / 'last-claude-upgrade.json'` | 最近一次已完成升级的展示摘要（含公开 `result_id`） | 损坏/超限（`> 64 KiB`）/symlink 时安全忽略并告警，不阻塞启动 |
| **平台恢复点** | macOS：`vdir / 'disk.raw.upgrade-<tx_id>'`<br>Windows：`qcow2` 内部快照 `gvm-upg-<tx_id>` | 升级前磁盘完整状态 | 仅在提交决定持久化或回滚验证完成后才可删除 |

### 3.2 事务日志 Schema（`claude-upgrade-transaction.json`，Version 1）
仅由持有该 VM 独占 `run.lock` 的启动器（或显式恢复例程）经 `registry.write_private` + `sync_directory` 持久化修改：
```json
{
  "version": 1,
  "transaction_id": "a1b2c3d4e5f60718",
  "vm_id": "<vm-id>",
  "target": "all",
  "disk_path_name": "disk.raw",
  "disk_format": "raw",
  "disk_size_bytes": 17179869184,
  "backing_generation": null,
  "backup_kind": "apfs_cow",
  "backup_id": "disk.raw.upgrade-a1b2c3d4e5f60718",
  "state": "guest_running",
  "commit_decided": false,
  "rollback_required": true,
  "started_at": "2026-12-22T23:20:00Z",
  "updated_at": "2026-12-22T23:20:03Z",
  "last_error": null
}
```
- `state` 合法枚举：`preparing_backup` → `backup_verified` → `guest_running` → `commit_pending` / `rollback_pending` → `cleanup_pending` → 删除事务文件（或出错转入 `recovery_required`）。
- 文件在 **VM 子进程启动前** 必须已经落盘并 `fsync` 目录，确保哪怕下一毫秒宿主机断电，重启后依然有完整权威恢复依据（闭环 P0-02）。

### 3.3 跨平台备份创建与验证（强制 fail-closed，闭环 P0-01 / P1-01）
在持独占 `run.lock` 且 VM 未启动前执行：
1. **前置核查**：
   - 检查是否存在未决 `claude-upgrade-transaction.json`：若存在，**拒绝开始新升级**，须先走恢复流程（§3.5）。
   - 检查宿主机所在文件系统可用空间：至少预留 `>= 1 GiB`（否则返回 `host_disk_full`，不启动客机）。
   - 检查原盘 `disk_path` 为真实普通文件（非 symlink/reparse，`nlink == 1`）。
2. **macOS（`disk.raw`）**：
   - 使用事务唯一文件名 `backup_path = vdir / f'disk.raw.upgrade-{tx_id}'`，确保不存在且非符号链接。
   - 调用 `/bin/cp -c`（带超时 `60s`）执行 APFS CoW 克隆；克隆失败或超时 → 清理残余并**直接中止维护启动**（`backup_failed`）。
   - 克隆成功后验证：`backup_path` 为普通文件、非符号链接、`nlink == 1`、`st_size == orig_size`、`chmod 0600`、调用 `os.fsync` 及 `registry.sync_directory(vdir)`。
3. **Windows（`disk.qcow2`）**：
   - 若 `disk_format != 'qcow2'`（例如遗留 raw 磁盘），**直接拒绝**并返回 `unsupported_disk_format`（不提供无安全快照机制的原地升级）。
   - 前置执行 `_verify_vm_qcow2_backing_chain`（完整兼容独立 `qcow2` 链长 1 与带 `backing_generation` 的 overlay 链长 2，闭环 P1-01）。
   - 使用事务唯一快照名 `snap = f'gvm-upg-{tx_id}'`：先用 `qemu-img snapshot -l` 确认不存在同名快照，再执行 `qemu-img snapshot -c <snap> <disk.qcow2>`（超时 `60s`，严禁加 `-U`/绕锁参数）。
   - 创建后再次执行 `qemu-img snapshot -l` 确认 `snap` 确实存在且记录其实际快照 ID；任何步骤失败 → **直接中止维护启动**（`backup_failed`）。
4. **落盘事务日志**：备份验证通过后，写入 `state = 'guest_running'` 的事务日志并同步目录，至此才允许拉起 VM 子进程。

### 3.4 提交与回滚优先级决策矩阵（闭环 P0-03 / P1-02 / P1-07）
主循环结束后，首先确认子进程退出状态：
- 若 `child.poll() is None`：调用强化终止逻辑并再次轮询 `child.poll()`（最长 15s）；**若仍无法确认子进程已退出，绝对禁止操作磁盘或删除恢复点**，直接将事务标记为 `recovery_required` 并报错退出（满足 INV-C）。

确认 `child.poll() is not None` 并完成最终串口排空后，按以下**严格优先级顺序**判定（先命中者胜出）：

| 优先级 | 判定条件 | 磁盘决策（`disk_outcome`） | 业务状态（`overall_status`） |
|---|---|---|---|
| **1** | `force_stop` / `upgrade_timeout` / `shutdown_timeout` / `backend_error` / `serial_protocol_error` / `serial_truncated` / `rc != 0` / 未收到有效终态 `GVM_UPGRADE_RESULT` | **强制回滚** | `failed`（对应错误码） |
| **2** | 收到有效终态但 `dpkg_ok != '1'` 或 `err_code == 'dpkg_broken'` | **强制回滚** | `failed`（`dpkg_broken`） |
| **3** | 收到有效终态且 `overall` ∈ `{'ok', 'already_latest'}` 且满足全部提交条件（`rc == 0`、语义一致、无异常） | **提交保留新盘**（`committed`） | `ok` / `already_latest` |
| **4** | 收到有效终态且 `target == 'all'`、`desktop_st` ∈ `{'updated', 'already_latest'}`、`cli_st == 'failed'`、`dpkg_ok == '1'`、`rc == 0` | **提交保留已升级桌面端**（`committed`） | `partial`（`cli_upgrade_failed`，提示 CLI 为用户态可单独重试） |
| **5** | 其余所有失败情形（含单目标失败、`desktop` 失败 + `cli` 成功、启动后预检失败如 `guest_disk_full`/`gpg_fingerprint_mismatch`/`dpkg_preexisting_dirty`/`mihomo_failed` 等） | **强制回滚**（消除 cloud-init/mihomo/缓存残留，恢复干净原盘） | `failed`（保留真实 `err_code`） |

**两阶段持久化与失败降级**：
- **提交路径**：① 写事务日志 `state='commit_pending', commit_decided=True, rollback_required=False` + 同步目录 → ② 清理备份/快照（Windows 清理后再复核 `_verify_vm_qcow2_backing_chain`）→ ③ 写 `last-claude-upgrade.json` → ④ 删除事务日志。若第 ② 步清理备份失败，写 `state='cleanup_pending'` 并记录 `backup_cleanup_failed`（磁盘已安全提交，下次维护/恢复可幂等清理）。
- **回滚路径**：① 写事务日志 `state='rollback_pending'` + 同步目录 → ② 执行回滚：
  - macOS：验证备份文件完好后原子 `os.replace(backup_path, disk_path)` + `registry.sync_directory(vdir)`；
  - Windows：`qemu-img snapshot -a <snap> <disk.qcow2>`（超时 `120s`）+ 复核 `_verify_vm_qcow2_backing_chain`，随后 `state='cleanup_pending'` 再执行 `qemu-img snapshot -d <snap> <disk.qcow2>`（若 `-a` 成功但 `-d` 失败，保留 `cleanup_pending` 而非误报回滚失败）。
  - ③ 回滚本身失败时：**保留原始备份/快照**，将事务置 `state='recovery_required'`、写 `last-claude-upgrade.json`（`disk_outcome='rollback_failed'`），前端禁止普通启动并提示恢复。

### 3.5 掉电 / 崩溃 / 孤儿回收后的事务恢复流程（闭环 P0-02 / P1-02）
- 宿主机控制器在 `_live_state`、`action(start/upgrade-claude/delete)`、孤儿回收 `_recover_orphaned` 完成后，均检查 `vdir / 'claude-upgrade-transaction.json'`：
  - 若事务文件存在且 VM 未运行（无活跃 launcher/VM 进程且未持有 `run.lock`）：
    - 在 `/api/debian/state` 中暴露 `upgrade_recovery_required: true`（或 `claude_upgrade.phase = 'recovery_required'`），**阻止普通 `start`、`delete`、新建升级**（返回 `409 recovery_required`）。
    - 提供受控恢复动作 `POST /api/debian/vms/<name>/action` `{ "action": "recover-upgrade" }`（复用既有安全动作入口）：
      - 持独占 `run.lock` 确认无活跃 VM 进程；
      - 按事务日志状态幂等收尾：`preparing_backup`（未改盘）清理残余临时文件；`backup_verified`/`guest_running`/`rollback_pending` 执行 §3.4 回滚路径恢复原盘；`commit_pending`/`cleanup_pending` 完成幂等备份清理；
      - 仅在事务文件结构损坏或备份缺失无法自动恢复时保持 `recovery_required` 并给出明确人工排错提示。

---

## 4. 客机维护脚本与协调超时预算（闭环 P1-06 / P1-10 / P1-13）

### 4.1 协调超时预算（全部基于 `time.monotonic()`）
默认总超时 `upgrade_timeout = 600s`（CLI 允许范围 `180..1800s`，后续在实机 VZ/WHPX 上实测校准），各阶段受剩余时间预算约束：
- 启动至收到首个串口阶段（`boot_timeout`）：`120s`（若旧 VM `cloud-init` 未触发脚本，120s 内快速失败并回滚）
- 代理就绪（`proxy_timeout`）：`30s`
- 客机版本探测：`15s`
- Desktop APT 更新与安装：`<= min(300s, remaining - 60s)`
- CLI `claude update`：`<= min(150s, remaining - 60s)`；回退下载+安装：`<= min(150s, remaining - 45s)`（剩余预算 `< 60s` 时不启动新的长事务，直接以 `upgrade_timeout` 收尾）
- 收到终态后正常关机等待（`shutdown_timeout`）：`60s`（收到 `GVM_UPGRADE_RESULT` 后 10s 内客机未自退出则宿主机通过 `_AcpiShutdownTracker` / QMP `system_powerdown` 发送优雅关机；超过 60s 仍存活则强停并标记 `shutdown_timeout` → **触发回滚**，绝不盲目提交）。
- **macOS ACPI 就绪修复（P1-10）**：维护模式下 `vm_ready` 不依赖普通 `headless_ready` 标记，只要收到任意合法串口阶段或结果即视为可接收 ACPI 关机信号。

### 4.2 客机维护脚本步骤摘要（`/usr/local/bin/gold-upgrade-claude.sh`）
1. `set -u -o pipefail`，锁定串口 `0600 root:root`（校验为字符设备），创建 `$UP_RUN`（`0700`）并注册 `EXIT` trap：若尚未发出 `GVM_UPGRADE_RESULT` 则补发失败终态、清理 `$UP_RUN` / `$UP_APT` / 自身脚本，并触发 `sync && systemctl --no-block poweroff || poweroff`。
2. 消费 VPN 机密至 `/run/gold-upgrade-vpn/`，立即卸载共享/ISO 并输出 `GVM_SECRETS_CONSUMED=<secrets_nonce>`；启动 Mihomo 并通过 `$https_proxy` 完成 `proxy_timeout` 内 HTTPS 探活。
3. 阶段 `checking`：
   - 确认 `/` 为 `rw` 挂载；校验 `dpkg --print-architecture` 精确匹配预期 `guest_arch`（`arm64` / `amd64`）。
   - 按 `target` 检查必需工具（`desktop` 需 `dpkg-query`/`apt-get`/`apt-cache`/`gpg`/`curl`/`timeout`；`cli` 需 `runuser`/`curl`/`timeout`；缺任一即报 `guest_prerequisite_missing`）。
   - 检查空间与 inode：`desktop` 查 `/`（`>= 512 MiB` 且可用 inode `>= 20000`）；`cli` 另查 `/home/golduser` 所在挂载点（`>= 256 MiB` 且可用 inode `>= 5000`）。
   - 当 `target` 含 `desktop` 时，前置执行 `dpkg --audit` 与 `apt-get check`（同时校验退出码与输出），若有既有破损直接报 `dpkg_preexisting_dirty` 中止（**绝不自动跑 `dpkg --configure -a` 修改用户无关包**）。
   - 仅采集对应目标的 `BEFORE` 版本（`target == 'desktop'` 不执行 CLI）。
4. 阶段 `upgrading_desktop`（当 `target` 含 `desktop`）：按 §2.2.1 完成 keyring/sources 核验自愈、隔离 `UP_APT` 官方源刷新、候选来源+版本方向核查、`apt-get -s` 模拟门禁、受控安装（仅纯依赖缺失才触发加 Pin 的 Debian 依赖回退）、安装后 `dpkg --audit && apt-get check` 双重校验与 `DESKTOP_AFTER` 采集。
5. 阶段 `upgrading_cli`（当 `target` 含 `cli` 且未触发 `dpkg_broken`）：按 §2.2.2 以 `golduser` 干净环境执行 `claude update` / 拆分下载执行的官方脚本回退，核验退出码与 `CLI_AFTER`。
6. 阶段 `verifying` → `finishing`：
   - 执行全盘 `sync`；
   - 输出唯一终态行 `GVM_UPGRADE_RESULT=<nonce>:<overall>:<desktop_st>:<desktop_before>:<desktop_after>:<cli_st>:<cli_before>:<cli_after>:<dpkg_ok>:<err_code>`；
   - 请求正常关机 `systemctl --no-block poweroff`（兜底 `poweroff`）。

---

## 5. API、状态权威顺序与前端交互（闭环 P1-11 / P1-12 / P2-01 / P2-02 / P2-03）

### 5.1 状态权威顺序（消除 `operations` 与持久化竞态）
明确 5 层职责边界：
1. `operations[name]`：仅负责控制器短期 HTTP 互斥（启动预约中同时记录 `headless=True`、`maintenance_mode='upgrade-claude'`、`upgrade_target=target`、`run_instance_id`）。
2. `_live_state(vm_id)`：进程身份与 `run.lock` 实测判定。
3. `status.json`：当前运行实例（携带匹配 `run_instance_id`）的实时阶段、PID、是否允许强停（`can_force_stop`）。
4. `claude-upgrade-transaction.json`：未决事务与 `recovery_required` 的最高磁盘权威。
5. `last-claude-upgrade.json`：历史完成摘要（含独立 `result_id = uuid.uuid4().hex[:12]`，与 `upgrade_nonce` 无关；读取上限 `64 KiB`、拒绝 symlink/reparse、校验 `type(version) is int` 及全部字段语义一致性）。

### 5.2 API 严格白名单与互斥契约（闭环 P1-12）
- **`POST /api/debian/vms/<name>/action`**：
  - `action == 'upgrade-claude'` 时：
    - 请求键**严格限定**为 `{'action'}` 或 `{'action', 'target'}`（显式拒绝 `network_mode`、`headless`、`check_rich_clipboard`、`confirm_name`）。
    - `target` 缺省为 `'all'`；若传入，必须为严格字符串且 ∈ `{'all', 'desktop', 'cli'}`（`null`/bool/list/空串均返回 `400`）。
    - 门禁顺序：未决事务/恢复态 → `409 recovery_required`；维护中 → `409 upgrade_in_progress`；非 `stopped` → `409 wrong_state`（或 `orphaned_state`/`unknown_state`）；未绑 VPN → `409 vpn_required`；启动器缺少 `'upgrade-claude'` 能力 → `409 launcher_outdated`（写入预约前拒绝）；宿主机组件门禁按真实 `golden_status()` 字段校验（macOS：`gvproxy_ready` + `mihomo_ready`；Windows：`whpx_available` 或 `windows_tcg_dev_enabled()` + `qemu_ready` + `gvproxy_ready` + `mihomo_ready`）。
  - `action == 'recover-upgrade'` 时：仅允许 `{'action'}`；仅在存在未决事务且无活跃 VM 进程时允许，持锁完成幂等回滚/清理。
  - **维护活跃期互斥（优先于普通 `start` 幂等与普通 headless 判断）**：
    - `start` / `upgrade-claude` → `409 upgrade_in_progress`（绝不对维护中 VM 返回“已在运行”的 `start` 幂等 200！）
    - `open-vnc` / `copy-vnc-password` / `reveal-vnc-password` / `shutdown` → `409 maintenance_mode_active`
    - `delete` / `bind-vpn` / `save-shares` / `set-clipboard` → `409 maintenance_mode_active`（维护中或 `recovery_required` 时拒绝改配置或删机）
    - `force-stop`（需 `confirm_name == name`）：当启动预约尚未写入有效 launcher PID 或处于 `rolling_back` 时返回 `409 force_stop_unavailable`；处于客机运行阶段时允许中止并触发回滚。
  - Windows `forcestop.request` / `shutdown.request` 携带 `run_instance_id` 或在 launcher 持锁启动前先清理陈旧请求文件，防止跨运行误触。

### 5.3 `/api/debian/state` 扩展字段与前端设计（闭环 P2-02 / P2-03）
- VM 对象新增字段：
  - `maintenance_mode`: `'upgrade-claude'`（活跃维护时）或 `None`
  - `upgrade_recovery_required`: `bool`
  - `can_force_stop`: `bool`（预约无 PID 或 `rolling_back` 时为 `False`）
  - `claude_upgrade`:
    ```json
    {
      "active": false,
      "result_id": "9f8e7d6c5b4a",
      "target": "all",
      "phase": "done",
      "overall_status": "ok",
      "disk_outcome": "committed",
      "desktop": {"status": "updated", "before": "0.14.0", "after": "0.15.2"},
      "cli": {"status": "updated", "before": "2.1.10", "after": "2.1.45"},
      "error_code": null,
      "backup_created": true,
      "rolled_back": false,
      "started_at": "2026-12-22T23:20:00Z",
      "finished_at": "2026-12-22T23:21:18Z"
    }
    ```
- **前端 `static/debian.js` 关键规则**：
  1. **维护态优先级高于普通 `headless_effective`**：在 `chipFor()`、`passwordLine()`、`actionsFor()`、`renderCard()` 中先判 `vm.upgrade_recovery_required` 与 `vm.maintenance_mode === 'upgrade-claude'`，绝不误显“无桌面后台”或普通“关机”按钮。
  2. **完整阶段文案**：`preparing_backup`（创建备份）、`booting`（正在启动）、`starting_proxy`（连接代理）、`checking`（检查环境）、`upgrading_desktop`（更新桌面端）、`upgrading_cli`（更新命令行）、`verifying`（核验状态）、`finishing`（正在关机）、`rolling_back`（正在回滚磁盘）、`cleanup_pending`（清理备份）、`recovery_required`（需要恢复）。
  3. **密码与安全渲染**：进入维护模式时立即 `hideRevealedPassword(vm.name)` 清空已展示密码缓存；所有版本号与提示均使用 `el()` 文本节点（绝不用 `innerHTML`）；错误文案仅按 `disk_outcome` 如实说明是否已回滚（例如 `disk_outcome === 'rolled_back'` 才显示「已自动回滚至升级前状态」，`rollback_failed`/`recovery_required` 明确提示「磁盘恢复未完成，已锁定普通启动，请点击恢复」）。
  4. **关闭横幅持久化去重**：用户点击「知道了」后在前端按 `dismissedUpgradeResults.set(vm.name, result_id)` 记录，轮询不重复弹出，下次产生新 `result_id` 自动重新展示。
  5. **回滚失败/待恢复卡片**：当 `vm.upgrade_recovery_required` 为真时，主按钮改为「恢复升级前磁盘」（调用 `recover-upgrade`），禁用普通「启动」和「删除」。
  6. **增量渲染同步**：将 `vm.maintenance_mode`、`vm.upgrade_recovery_required`、`vm.can_force_stop` 及 `vm.claude_upgrade` 的渲染字段（不含高频变化字段）纳入 `cardModel(vm)` 与侧栏签名 `navSig`。

---

## 6. 错误码全集（无过度承诺，闭环 P2-03）

| 错误码 | 含义 | 中文用户提示（由 `disk_outcome` 独立决定是否追加“已回滚”） |
|---|---|---|
| `wrong_state` | 运行中/过渡态请求升级 | 升级 Claude 前请先关闭此虚拟机 |
| `vpn_required` | 未绑定代理节点 | 请先为此虚拟机绑定代理节点，再执行原地升级 |
| `launcher_outdated` | 启动器缺少 `upgrade-claude` 能力 | 当前内置启动器版本过旧，请重启或更新应用后再试 |
| `maintenance_mode_active` | 维护期间请求桌面/关机/改配置 | 此虚拟机正在执行 Claude 原地升级，暂不可执行此操作 |
| `upgrade_in_progress` | 维护期间重复触发启动或升级 | 此虚拟机正在升级 Claude，请等待完成 |
| `force_stop_unavailable` | 预约无 PID 或回滚中请求强停 | 当前阶段暂不可强制停止，请稍候 |
| `backup_failed` | 创建或验证恢复点失败 | 升级前磁盘备份失败，已安全中止（未修改虚拟机） |
| `host_disk_full` | 宿主机剩余空间不足 | 宿主机磁盘剩余空间不足，已安全中止升级 |
| `unsupported_disk_format` | 不支持安全备份的磁盘格式 | 当前磁盘格式不支持安全快照备份，无法原地升级 |
| `recovery_required` | 存在未完成事务或回滚失败 | 检测到上次 Claude 升级未完成，请先执行恢复操作 |
| `rollback_failed` | 磁盘回滚执行失败 | 自动回滚未完成，已保留原始恢复点并锁定启动，请先重试恢复 |
| `backup_cleanup_failed` | 提交/回滚后清理备份失败 | 升级已完成，但临时备份清理失败，下次操作将自动重试清理 |
| `mihomo_failed` | 代理启动或 HTTPS 探活失败 | 客机代理未就绪或节点不可达，请检查代理节点配置 |
| `guest_disk_full` | 客机 `/` 或 HOME 空间/inode 不足 | 虚拟机磁盘空间或 inode 不足，请清理后重试 |
| `rootfs_readonly` | 客机根分区只读 | 虚拟机系统盘处于只读异常状态，已中止升级 |
| `guest_prerequisite_missing` | 旧模板缺少必要工具或架构不符 | 虚拟机系统缺少升级所需基础工具或架构不匹配 |
| `dpkg_preexisting_dirty` | 升级前 dpkg 已有损坏包 | 检测到虚拟机原有软件包状态异常，为避免扩大改动已中止升级 |
| `gpg_fingerprint_mismatch` | Anthropic GPG 指纹不匹配 | Anthropic 官方软件源签名指纹校验未通过，已安全中止 |
| `apt_source_conflict` | 源冲突、路径异常或候选降级 | 检测到软件源配置冲突或候选来源异常，已安全中止 |
| `apt_signature_failed` | APT 仓库签名校验失败 | 官方软件源签名验证失败，已安全中止升级 |
| `desktop_upgrade_failed` | Desktop 下载/模拟/安装失败 | Claude Desktop 更新失败，请检查代理网络后重试 |
| `dpkg_broken` | 安装后 `dpkg --audit` / `apt-get check` 失败 | 软件包状态核验未通过 |
| `cli_upgrade_failed` | CLI 更新与回退均失败 | Claude Code 命令行更新失败，请检查代理网络后重试 |
| `serial_protocol_error` | 串口终态协议非法/重复冲突 | 维护通信协议异常 |
| `serial_truncated` | 串口触及容量上限或日志被截断 | 维护通信日志被截断，无法确认结果 |
| `upgrade_timeout` | 超过维护总超时 | 升级超时未完成 |
| `shutdown_timeout` | 收到结果后正常关机超时 | 升级后正常关机超时，无法确认磁盘已完整同步 |
| `upgrade_interrupted` | 用户强停或异常退出无有效终态 | 升级过程被中断 |

---

## 7. 预期变更与发版/回退纪律（闭环 P2-05）

### 7.1 功能变更文件
1. `debian_launcher.py`：
   - `LAUNCHER_CAPABILITIES` 新增 `'upgrade-claude'`；
   - 三路模式分派（`desktop` / `headless` / `maintenance_upgrade_claude`），维护分支在读取共享和创建 `LoopbackShareServer` 之前截断；
   - 新增独立维护事务管理模块（或内聚辅助类）：`claude-upgrade-transaction.json` 读写与状态机、macOS APFS CoW 备份/原子替换与 Windows `qemu-img snapshot` 创建/验证/回滚/清理、`last-claude-upgrade.json` 严格写入、`_UpgradeSerialParser` 流式解析器与退出后尾部排空、协调超时预算、`_build_claude_upgrade_boot_script`、真实机密擦除追踪；
   - 新增 `--upgrade-claude {all,desktop,cli}`、`--upgrade-timeout` 与内部恢复入口。
2. `debian_engine.py`：
   - `action()` 新增 `upgrade-claude`（严格参数白名单）与 `recover-upgrade`，实现完整维护期及 `recovery_required` 互斥；
   - `_spawn_launcher()` 维护分支（含 `run_instance_id`、能力门禁、真实 Windows `golden_status` 字段核查）；
   - `state()`、`_recover_orphaned()` 集成事务检测、历史摘要严格语义校验与新状态字段。
3. `static/debian.js`：
   - `⋯` 菜单「升级 Claude…」与确认弹窗、`recovery_required` 恢复按钮、完整维护阶段徽章与结果横幅（按 `disk_outcome` 诚实展示）、按 `(vm.name, result_id)` 去重关闭、清除 `revealedPasswords`、`cardModel` 与侧栏签名同步。
4. 测试：
   - `tests/test_debian_inplace_claude_upgrade.py`（完整覆盖 §8 后端/事务/回滚/串口/安全用例）
   - `tests/test_debian_ui_regressions.js`（前端 UI 全场景回归）

### 7.2 版本号更新与降级前置条件（P2-05）
- 功能实现提交与版本号提升提交（`v1.7.20` Build `36` → `v1.7.21` Build `37`）分离，便于独立 `git revert`。
- **安全降级前置条件（须写入发布说明）**：降级回 `v1.7.20` 前，必须确保所有 Debian 虚拟机的升级事务已完全结束且无未决 `claude-upgrade-transaction.json` 或待恢复快照；否则旧版本无法识别事务恢复文件。无未决事务时，旧版本可安全忽略已完成的 `last-claude-upgrade.json`。

---

## 8. 完整验收测试矩阵（正向 + 负向 + 崩溃恢复 + 安全）

| 编号 | 类别 | 验证场景 | 预期结果 |
|---|---|---|---|
| **T-01** | 控制器正向 | `stopped` + `vpn_configured=True` 提交 `upgrade-claude`（`all`/`desktop`/`cli`/缺省） | 202 返回，生成 `run_instance_id` 与维护预约，launcher 收到 `--upgrade-claude <target> --network-mode protected` |
| **T-02** | 控制器负向与白名单 | 非 `stopped`、未绑 VPN、非法 `target`（`null`/bool/空串）、携带 `network_mode`/`headless`/`confirm_name`、旧版 launcher | 分别拒绝 `409` / `400` / `launcher_outdated`（在写入预约和磁盘操作前拒绝） |
| **T-03** | 维护与恢复期互斥 | 维护中/预约期/回滚期/`recovery_required` 请求 `start`/`open-vnc`/`copy/reveal-vnc-password`/`shutdown`/`delete`/`bind-vpn`/`save-shares`/`set-clipboard`/`upgrade-claude` | 严格按矩阵返回 `409 upgrade_in_progress`/`maintenance_mode_active`/`force_stop_unavailable`/`recovery_required`；维护前已显示密码被立即清除 |
| **T-04** | 独立维护路径隔离 | 配置多个已启用 RW 共享 + `gold-headless/autostart` 后执行维护启动（macOS VZ + Windows QEMU） | macOS 无用户 `--share gvm-s*`、无 `gvm-vnc`；Windows **零** `LoopbackShareServer` 实例化、`host_share_port=None`；`seed.iso` 指向 `/usr/local/bin/gold-upgrade-claude.sh`；不执行 `autostart` |
| **T-05** | 供应链与 APT 路径安全 | keyring/sources 缺失、多主密钥、空文件、指纹不符、父目录/目标为 symlink、第三方源同名包、签名失败+旧索引、非预期删包、版本降级 | 全部按策略 fail-closed（`gpg_fingerprint_mismatch` / `apt_source_conflict` / `apt_signature_failed`），绝不进入普通依赖回退或用旧索引报 `already_latest`；`dpkg --compare-versions` 正确处理 Debian epoch 和 `~` |
| **T-06** | CLI 隔离与真实退出码 | ① `target=desktop` 且用户 CLI 被替换；② CLI 下载失败但旧二进制仍存在；③ `--version` 阻塞；④ HOME 空间不足；⑤ 用户 `.curlrc` 存在 | ① 绝不调用 CLI；② 报 `cli_upgrade_failed`（不报 `already_latest`）；③ 15s 超时；④ `guest_disk_full`；⑤ `--disable` 忽略 `.curlrc` 且零 root 写 `/home/golduser` |
| **T-07** | Mihomo 与机密擦除 | 维护 Mihomo 仅落 `/run`；节点不可达/进程退出；Windows QMP 弹盘失败 / macOS 暂存删除失败 | 不修改 `/etc/mihomo`；代理失败中止无直连；清理失败不假报 `secrets_wiped=True` 并保留告警 |
| **T-08** | 串口流式解析与容量 | 终态跨 64KB chunk + 客机立刻退出；错误 nonce/重复冲突/乱序阶段/控制字符；macOS 触及 8 MiB 上限；Windows 64 MiB 洪水 | 退出后尾部排空准确捕获；非法/冲突报 `serial_protocol_error` 拒提交；macOS 超限报 `serial_truncated` 并回滚 |
| **T-09** | 备份 fail-closed（P0-01） | 注入 macOS APFS 克隆失败/超时、宿主机磁盘满、Windows 快照失败/同名未知快照/不支持的 raw 磁盘 | **VM 子进程从未启动**，返回 `backup_failed`/`host_disk_full`/`unsupported_disk_format`，原盘完好 |
| **T-10** | 事务日志与掉电恢复（P0-02） | 备份后未启动中断；写盘中宿主机中断后 `status.json` 被覆盖；回滚后删快照前中断；回滚失败；孤儿回收后存在未决事务 | 独立 `claude-upgrade-transaction.json` 准确阻止普通启动并触发 `recovery_required`；`recover-upgrade` 幂等恢复；回滚失败保留原始备份不误报“已回滚” |
| **T-11** | 提交优先级与强停（P0-03） | ① 收到 `ok`/`partial` 后被强停或关机超时或 `rc!=0`；② `dpkg_broken`；③ 子进程仍存活进入清理；④ 正常 `ok`/`already_latest`/`partial`(Desktop 成功+CLI 失败) | ①② 强制回滚；③ 禁止操作磁盘并转 `recovery_required`；④ 正常提交并清理备份、写 `last-claude-upgrade.json`（含 `result_id` 与 `disk_outcome`） |
| **T-12** | 旧模板自愈与既有脏状态 | ① 空 APT 列表 + 缺 keyring/sources；② Desktop 需新增 Debian 依赖；③ 升级前 `dpkg` 已损坏；④ `cli` 单目标缺 `gpg` | ① 自愈成功；② 加 Pin 回退仅扩展依赖并锁定官方候选；③ 报 `dpkg_preexisting_dirty` 中止；④ `cli` 单目标不受 `gpg` 缺失影响 |
| **T-13** | 历史结果校验与并发 | `last-claude-upgrade.json` 损坏/超 64 KiB/symlink/语义冲突；并发 `start` 与 `upgrade-claude` | 状态轮询降级忽略不崩溃；并发仅单实例获磁盘写锁 |
| **T-14** | 前端 UI 回归（Node） | `tests/test_debian_ui_regressions.js` 全覆盖：弹窗、无 VPN 提示、运行中指引、全阶段徽章、隐藏密码并清缓存、预约/回滚期禁强停、`recovery_required` 恢复按钮、按 `result_id` 关闭横幅、`disk_outcome` 诚实文案 | 全部断言通过，零 `innerHTML` 注入 |
| **T-15** | 全量回归与隔离门禁 | 全量 Python `unittest` + Node JS 测试 + `py_compile` + `scripts/check_commercial_isolation.py` | 全部 0 失败，`COMMERCIAL_ISOLATION_GATE_OK` |
