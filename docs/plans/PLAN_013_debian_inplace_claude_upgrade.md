# PLAN_013 · Debian 旧机一键原地升级 Claude（Desktop + CLI）设计方案（v1.0）

- **目标版本**：`v1.7.21`（macOS / Windows Build `37`）
- **基线提交**：`gold-vm-manager` `origin/main` @ `39dd8a6`（`v1.7.20`）
- **适用平台**：macOS（Apple Silicon `Virtualization.framework` / `arm64`）与 Windows（QEMU WHPX / `amd64`）
- **商业隔离红线**：本方案及后续实现严格零闭源协议、路径或私有文件名；提交与送审前须通过 `python3 -I scripts/check_commercial_isolation.py`（`COMMERCIAL_ISOLATION_GATE_OK`）。

---

## 1. 背景、目标与非目标

### 1.1 问题背景
在 GoldVM 当前设计中，Debian 虚拟机内的桌面用户 `golduser` 出于隔离安全原则**刻意不配置登录密码与 `sudo` 权限**，`root` 密码锁定。由此带来一个真实痛点：
- **Claude Code CLI**（`~/.local/bin/claude`）虽可在客机内由 `golduser` 运行 `claude update`，但需要用户手工开终端操作；
- **Claude Desktop 桌面端**（`claude-desktop`）是在构建系统模板时通过 Anthropic 官方签名 APT 源装入系统目录（`/usr/...`）的 `.deb` 包，老旧虚拟机内部**无法自行升级**，用户被迫「重新准备运行环境 → 新建一台虚拟机 → 重新迁移数据与登录账号」。

### 1.2 核心目标
在不削弱任何既有安全边界（不给客机加 `root` 密码、不加 `sudo`、不开 SSH/Guest Agent、不绕过 VPN 数据包硬锁）的前提下，为**已创建的旧 Debian 虚拟机**提供**宿主机一键原地升级 Claude** 能力：
1. **单键覆盖 Desktop + CLI**：默认同时升级 `claude-desktop`（APT 官方签名源）与 `claude` CLI（`golduser` 非特权更新），并支持用户在弹窗中按需选择 `all`（全部，默认）、`desktop`（仅桌面端）或 `cli`（仅命令行）。
2. **保留用户数据与登录态**：原地更新磁盘，保留 `/home/golduser` 下全部登录凭据、配置、项目与环境，无需重建虚拟机。
3. **自动备份与异常回滚**：升级前自动创建写时复制磁盘备份（macOS APFS `cp -c` / Windows `qemu-img snapshot`）；若升级过程中发生超时、崩溃、强停或 `dpkg` 未完成等非干净退出，宿主机在子进程退出后自动原子回滚磁盘，避免把旧机弄成不可启动状态。
4. **过程可见、结果明确**：通过仅 `root` 可写的串口通道 + 每次启动随机 128-bit `upgrade_nonce` 上报阶段进度与升级前后版本号，前端卡片实时展示当前阶段，升级完成后自动关机并展示版本变化或失败/回滚说明。

### 1.3 明确非目标（Out of Scope）
- **不支持热升级运行中的虚拟机**：必须先正常关机（`state == 'stopped'`），禁止在运行时强插命令或自动强杀用户正在跑的桌面/后台任务。
- **不支持无代理节点（离线模式）升级**：严格维持数据包硬锁红线，禁止临时切宿主直连网或暴露宿主机代理端口给客机；未绑定 VPN 节点的 VM 直接返回 `409 vpn_required`。
- **不升级整个 Debian 系统（禁止 `apt-get upgrade` / `dist-upgrade`）**：严格限定仅安装/升级 `claude-desktop` 及其直接缺失依赖，降低耗时与回归风险。
- **不向 `golduser` 授予 `sudo` 或新增常驻后台守护进程**：维护能力仅存在于宿主机显式触发的一次性维护启动（`--upgrade-claude`）的 `cloud-init` 一次性脚本中。

---

## 2. 架构与安全边界设计

### 2.1 维护启动（Maintenance Boot）隔离模型
旧机原地升级复用既有 `debian_launcher.py` 启动引擎，新增一次性维护模式参数 `--upgrade-claude <all|desktop|cli>`，并向 `LAUNCHER_CAPABILITIES` 注册 `'upgrade-claude'` 能力位。

与正常桌面启动和普通无桌面后台启动对比，维护启动遵循**更严格的最小暴露面**：

| 维度 | 正常桌面启动 | 无桌面后台启动（`--headless`） | Claude 原地维护启动（`--upgrade-claude`） |
|---|---|---|---|
| 网络模式 | `protected` / `offline` | `protected` / `offline` | **强制仅 `protected`**（拒绝 `offline`） |
| 数据包硬锁 | `_vm_policy`（仅放行绑定节点） | `_vm_policy`（headless） | **`_vm_policy(..., headless=True)`**（零泄漏） |
| VNC 与密码 | 开启（`gvm-vnc`） | 关闭 | **关闭**（不生成/不挂载 `vnc-pass`，无 VNC 端口转发） |
| 剪贴板 | 按配置 | 关闭 | **关闭**（`off`） |
| 宿主机共享目录 | 挂载全部启用共享 | 挂载全部启用共享 | **完全不挂载**（`share_mounts=[]`、零 VirtioFS 用户共享、零 Windows WebDAV 服务器） |
| `gold-headless/autostart` | 不执行 | 执行 | **禁止执行**（防止 `golduser` 侧脚本干扰 root 维护） |
| 宿主机维护脚本生命周期 | `gold-start-gui.sh` | `gold-start-gui.sh` | **`/usr/local/bin/gold-upgrade-claude.sh`**（`0700 root:root`，`EXIT` trap 自动删除自身） |
| 退出方式 | 常驻运行 | 常驻运行 | **升级结束自检后自动 `sync` + 正常关机**（宿主机设硬超时兜底） |

### 2.2 关键安全红线与防护措施
1. **Anthropic APT GPG 指纹强钉扎（Single Source of Truth）**
   - 直接复用 `debian_artifacts.ANTHROPIC_APT_GPG_FPR`（`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`）。
   - 升级 `claude-desktop` 前，客机脚本校验 `/etc/apt/keyrings/anthropic-claude.gpg`：
     - 拒绝符号链接（`[ ! -L ... ]`），并调用 `gpg --show-keys --with-colons` 验证其**唯一主密钥指纹**精确等于 `ANTHROPIC_APT_GPG_FPR`；
     - 若旧机缺少该 keyring 或不匹配，则通过 `$https_proxy` 从 `https://downloads.claude.ai/claude-desktop/key.asc` 下载至 **root 专属 `0700` 临时目录**（`mktemp -d /run/gold-upgrade.XXXXXX`，严禁使用 `golduser` 可写的 `/tmp`），校验指纹精确匹配后经 `gpg --dearmor` 原子安装至 `/etc/apt/keyrings/anthropic-claude.gpg`（`0644 root:root`）；
     - 若下载后指纹仍不匹配，立即 **fail-closed** 返回 `gpg_fingerprint_mismatch`，绝不执行 `apt-get`。
   - 同步校验/原子重写 `/etc/apt/sources.list.d/anthropic-claude.sources`（先拒绝符号链接），强制锁定 `URIs: https://downloads.claude.ai/claude-desktop/apt/stable`、`Suites: stable`、`Components: main`、`Architectures: {guest_arch}`（macOS=`arm64` / Windows=`amd64`）、`Signed-By: /etc/apt/keyrings/anthropic-claude.gpg`。
2. **零 root 写入 `/home/golduser`（沿用既有红线）**
   - `claude` CLI 的探测与升级**全程通过 `runuser -u golduser -- env ... bash -c '...'` 非特权执行**，不在 `/home/golduser` 下由 root 创建任何文件（包括 `.curlrc`），而是通过 `curl` 命令行超时与重试参数直接传参，杜绝符号链接提权风险。
   - 执行前检查 `id -u golduser` 存在且 `/home/golduser` 为非符号链接真实目录。
3. **只读 root 串口 + 128-bit Per-Run Nonce 防伪造**
   - 启动脚本首行即强制 `chown root:root` + `chmod 0600` 锁定 `/dev/hvc0`（macOS）与 `/dev/ttyS0`（Windows），非特权 `golduser` 无法向串口写入伪造标记或制造日志洪水。
   - 宿主机每次维护启动生成独立 `upgrade_nonce = secrets.token_hex(16)`；所有进度与结果行必须携带精确匹配的 `upgrade_nonce`：
     - 阶段行：`GVM_UPGRADE_PHASE=<nonce>:<phase>`
     - 终态行：`GVM_UPGRADE_RESULT=<nonce>:<overall>:<desktop_st>:<desktop_before>:<desktop_after>:<cli_st>:<cli_before>:<cli_after>:<err_code>`
   - 宿主机解析器对全部字段执行严格白名单校验：
     - `<phase>` ∈ `{'starting_proxy', 'checking', 'upgrading_desktop', 'upgrading_cli', 'verifying', 'finishing'}`
     - `<overall>` ∈ `{'ok', 'already_latest', 'partial', 'failed'}`
     - `<desktop_st>` / `<cli_st>` ∈ `{'updated', 'already_latest', 'skipped', 'failed'}`
     - 版本字段仅接受 `^[A-Za-z0-9._+-]{1,64}$`（`none` 表示未安装，超长或非法字符截断/降级为 `unknown`）
     - `<err_code>` 仅接受预定义白名单错误码集合（见 §7）
   - `upgrade_nonce` 仅存在于内存与单次启动的 `seed.iso` 中，**不写入 `status.json`、`last-claude-upgrade.json` 或 API 响应**。
4. **机密投递与即时擦除**
   - 仅投递 VPN 所需的 `mihomo` + `config.yaml`（macOS 走 `0700` `gvm-vpn` VirtioFS 只读共享，Windows 走 `GVMSECRETS` 只读 ISO）。
   - 收到 `GVM_SECRETS_CONSUMED=<secrets_nonce>` 后立即擦除宿主机暂存文件 / 通过 QMP 弹出并擦除 `secrets.iso`（与既有保护模式一致）。
5. **防路径篡改与锁保护**
   - 磁盘备份与回滚仅在 `debian_launcher.py` **持有该 VM 独占 `run.lock`（`lock_fd`）期间**、且 VM 子进程尚未启动（备份）或已完全退出（回滚/清理）时执行。
   - 所有涉及路径（`disk_path`、`backup_path`、`last-claude-upgrade.json`）均通过 `pcompat.is_reparse_or_symlink` 与 `O_NOFOLLOW` 拒绝符号链接/重解析点。

---

## 3. 数据结构与接口契约

### 3.1 HTTP API（复用既有动作路由）
- **端点**：`POST /api/debian/vms/<name>/action`（已有路由，返回 HTTP `202`）
- **请求体**：
  ```json
  {
    "action": "upgrade-claude",
    "target": "all"
  }
  ```
  - `action`：固定 `'upgrade-claude'`
  - `target`：可选字符串，白名单 `('all', 'desktop', 'cli')`，默认 `'all'`；其他动作携带 `target` 返回 `400`。
  - 仅允许字段集合扩展为 `{'action', 'confirm_name', 'network_mode', 'headless', 'check_rich_clipboard', 'target'}`。
- **前置门禁（在 `self.lock` 下原子检查）**：
  1. `name` 在 `self.operations` 中存在 → `409 busy`
  2. `vm_state == 'orphaned'` → `409 orphaned_state`
  3. `vm_state == 'unknown'` → `409 unknown_state`
  4. `vm_state != 'stopped'` → `409 wrong_state`（提示：`升级 Claude 前请先关闭此虚拟机`）
  5. `not entry.get('vpn_configured')` → `409 vpn_required`（提示：`请先为此虚拟机绑定代理节点，升级将通过该代理节点安全下载`）
  6. `gstatus` 检查：macOS 需 `gvproxy_ready` + `mihomo_ready`；Windows 需 WHPX/TCG + QEMU + `qemu-img` + OVMF + `gvproxy_ready` + `mihomo_ready`（与正常 `start` 一致）。
  7. 启动器能力门禁：`_launcher_supports_capability(launcher_source, 'upgrade-claude')` 为 `False` → `409 launcher_outdated`。
- **成功响应（HTTP 202）**：
  ```json
  {
    "ok": true,
    "maintenance_mode": "upgrade-claude",
    "target": "all",
    "message": "已开始原地升级此虚拟机的 Claude，完成后会自动关机"
  }
  ```
- **维护期间其他动作的互斥**：
  - 当 `maintenance_mode == 'upgrade-claude'` 且 VM 处于 `starting`/`running`/`stopping` 时：
    - `open-vnc` / `copy-vnc-password` / `reveal-vnc-password` → `409 maintenance_mode_active`（提示：`此虚拟机正在执行 Claude 原地升级，未启动图形桌面`）
    - `start` / `upgrade-claude` → 返回 `200/202` 幂等提示或 `409 busy`（`upgrade-claude` 正在进行中时返回 `409 upgrade_in_progress`，避免重复触发）
    - `shutdown` → `409 maintenance_mode_active`（维护模式会自动关机；若确需中止，须使用带确认的 `force-stop`，中止后自动触发磁盘回滚）
    - `force-stop`（带 `confirm_name == name`）→ 允许中止，宿主机终止子进程并执行自动回滚。

### 3.2 `debian_launcher.py` CLI 参数扩展
- 新增参数：
  - `--upgrade-claude {all,desktop,cli}`（默认 `None`）
  - `--upgrade-timeout <int>`（可选，默认 `600`，有效范围 `120..1800` 秒）
- 互斥校验：
  - `--upgrade-claude` 与 `--network-mode offline` 互斥（必须 `protected`）
  - `--upgrade-claude` 与 `--self-test` 互斥
  - `--upgrade-claude` 生效时自动强制 `headless=True`、`clipboard_mode='off'`、零用户共享。

### 3.3 `status.json` 新增字段（向后兼容）
在既有 `status.json` 结构中增补以下可选字段（普通启动时均为 `None` / 省略，完全兼容旧版）：
```json
{
  "maintenance_mode": "upgrade-claude",
  "upgrade_target": "all",
  "upgrade_phase": "upgrading_desktop",
  "upgrade_backup_created": true,
  "upgrade_rolled_back": false,
  "upgrade_result": null
}
```

### 3.4 持久化结果文件 `vdir / 'last-claude-upgrade.json'`（Schema v1）
维护启动结束（无论成功、部分成功或失败回滚）时，由 `debian_launcher.py` 在释放 `run.lock` 前通过 `registry.write_private` 原子写入，保证后续用户再次正常 `start` 覆盖 `status.json` 后仍可保留最近一次升级记录：
```json
{
  "version": 1,
  "target": "all",
  "overall_status": "ok",
  "desktop": {
    "status": "updated",
    "before": "0.14.0",
    "after": "0.15.2"
  },
  "cli": {
    "status": "updated",
    "before": "2.1.10",
    "after": "2.1.45"
  },
  "error_code": null,
  "backup_created": true,
  "rolled_back": false,
  "started_at": "2026-12-22T23:20:00Z",
  "finished_at": "2026-12-22T23:21:18Z"
}
```
- **Schema 校验**：`debian_engine.py` 读取时严格校验 `version == 1`、键白名单、枚举白名单与版本正则；文件缺失返回 `None`，文件损坏时仅安全忽略并记录只读告警，绝不阻塞 `/api/debian/state` 轮询或 VM 启动。
- **零机密承诺**：不含任何密码、代理节点地址、token 或 `upgrade_nonce`。

### 3.5 `/api/debian/state` VM 对象新增字段
每个 VM 项新增：
- `'maintenance_mode'`: `'upgrade-claude'`（仅在活跃且处于维护启动时）或 `None`
- `'claude_upgrade'`:
  - 活跃维护中：
    ```json
    {
      "active": true,
      "target": "all",
      "phase": "upgrading_desktop",
      "overall_status": null,
      "desktop": null,
      "cli": null,
      "error_code": null,
      "backup_created": true,
      "rolled_back": false,
      "started_at": "2026-12-22T23:20:00Z",
      "finished_at": null
    }
    ```
  - 非维护活跃但存在 `last-claude-upgrade.json`：
    ```json
    {
      "active": false,
      "target": "all",
      "phase": "done",
      "overall_status": "ok",
      "desktop": {"status": "updated", "before": "0.14.0", "after": "0.15.2"},
      "cli": {"status": "updated", "before": "2.1.10", "after": "2.1.45"},
      "error_code": null,
      "backup_created": true,
      "rolled_back": false,
      "started_at": "2026-12-22T23:20:00Z",
      "finished_at": "2026-12-22T23:21:18Z"
    }
    ```
  - 从未执行过原地升级：`null`。

---

## 4. 状态机与客机维护脚本详细流程

### 4.1 端到端状态机

```mermaid
stateDiagram-v2
    [*] --> Stopped
    Stopped --> StartingUpgrade : POST action=upgrade-claude\n(stopped + vpn_configured)
    StartingUpgrade --> BackupDisk : launcher 持 run.lock\n创建 CoW 备份/快照
    BackupDisk --> Booting : 启动 gvproxy + packet_policy + VM\n(无 VNC / 无共享 / 无 autostart)
    Booting --> StartingProxy : 串口上报 starting_proxy\n消费并擦除 VPN 机密
    StartingProxy --> Checking : Mihomo 127.0.0.1:7890 就绪\n检查 rw / 空间 >=512MiB / 当前版本
    Checking --> UpgradingDesktop : target 含 desktop
    Checking --> UpgradingCLI : target == cli
    UpgradingDesktop --> UpgradingCLI : target == all
    UpgradingDesktop --> Verifying : target == desktop
    UpgradingCLI --> Verifying : CLI 更新完成
    Verifying --> Finishing : 上报 GVM_UPGRADE_RESULT\nsync + poweroff
    Finishing --> CleanStopped : VM 正常退出(rc=0)\n清理备份 + 写 last-claude-upgrade.json
    StartingProxy --> FailedRollback : Mihomo 失败
    Checking --> FailedNoMutate : 空间不足 / 只读根分区 / GPG 不匹配
    UpgradingDesktop --> FailedRollback : 超时 / 强停 / 崩溃 / dpkg 损坏
    UpgradingCLI --> Finishing : CLI 失败(Desktop 已成功→partial)\n或全失败(failed)
    FailedRollback --> Stopped : 子进程退出后自动回滚磁盘\n写 last-claude-upgrade.json(rolled_back=true)
    FailedNoMutate --> Stopped : 清理备份 + 写失败摘要
    CleanStopped --> Stopped
```

### 4.2 客机维护脚本（`_build_claude_upgrade_boot_script`）执行步骤
1. **串口锁定 & 临时目录**：
   - `chown root:root "$SERIAL_DEV" && chmod 0600 "$SERIAL_DEV"`
   - `UP_DIR="$(mktemp -d /run/gold-upgrade.XXXXXX)"`（`0700 root:root`），`EXIT` trap 清理 `$UP_DIR` 并删除 `/usr/local/bin/gold-upgrade-claude.sh`。
2. **启动 Mihomo 与擦除机密**：
   - 与既有 `protected` 启动一致：消费 `gvm-vpn` / `GVMSECRETS` 中的 `mihomo` + `config.yaml`，立即卸载并向 `$SERIAL_DEV` 输出 `GVM_SECRETS_CONSUMED=<secrets_nonce>`。
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:starting_proxy`。
   - 等待 `127.0.0.1:7890` 可连（轮询最长 25 秒，期间若 `! kill -0 "$mihomo_pid"` 立即以 `mihomo_failed` 退出）。
   - 导出代理变量 `http_proxy` / `https_proxy` / `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`。
3. **预检与当前版本采集**：
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:checking`。
   - 根分区健康检查：确认 `/` 以 `rw` 挂载，否则以 `rootfs_readonly` 退出。
   - 磁盘可用空间检查（仅当需要升级时）：`df -Pk / | awk 'NR==2 {print $4}'` 须 `>= 524288` KiB（512 MiB），否则以 `guest_disk_full` 退出（零写入、安全中止）。
   - 采集升级前版本（严格清洗为 `[A-Za-z0-9._+-]{1,64}`，缺省 `none`）：
     - `DESKTOP_BEFORE`：`dpkg-query -W -f='${Status}\t${Version}\n' claude-desktop`（仅状态含 `install ok installed` 时取值）
     - `CLI_BEFORE`：`runuser -u golduser -- env HOME=/home/golduser PATH="/home/golduser/.local/bin:/usr/local/bin:/usr/bin:/bin" bash -c 'command -v claude >/dev/null 2>&1 && claude --version 2>/dev/null | head -n 1 | awk "{print \$1}"'`
4. **升级 Claude Desktop（当 `target` 为 `all` 或 `desktop`）**：
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:upgrading_desktop`。
   - **GPG 密钥与 APT 源核验/自愈**：
     - 校验 `/etc/apt/keyrings/anthropic-claude.gpg` 非符号链接且主指纹精确等于 `ANTHROPIC_APT_GPG_FPR`；不满足则经代理下载 `https://downloads.claude.ai/claude-desktop/key.asc` 至 `$UP_DIR/anthropic.asc`，校验指纹后 `gpg --dearmor` 原子落盘（不符即报 `gpg_fingerprint_mismatch`）。
     - 拒绝符号链接后原子写入 `/etc/apt/sources.list.d/anthropic-claude.sources`（`Architectures: {guest_arch}`）。
   - **dpkg 自检**：若 `dpkg --audit` 非空，先尝试 `DEBIAN_FRONTEND=noninteractive dpkg --configure -a`。
   - **受限优先 + 全量依赖回退**：
     - 统一 `apt_opts=(-o Acquire::http::Proxy="$http_proxy" -o Acquire::https::Proxy="$https_proxy" -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)`。
     - 先构造仅含 `anthropic-claude.sources` 的 `$UP_DIR/sources.d`，执行快速局部 `apt-get "${apt_opts[@]}" -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="$UP_DIR/sources.d" update`（~3 秒），并尝试 `apt-get "${apt_opts[@]}" install -y --no-install-recommends claude-desktop`。
     - 若上述 `install` 失败（例如新版引入尚未安装的新 Debian 依赖包），自动回退执行全量 `apt-get "${apt_opts[@]}" update && apt-get "${apt_opts[@]}" install -y --no-install-recommends claude-desktop`。
     - 执行 `apt-get clean && rm -rf /var/lib/apt/lists/*` 回收空间。
   - 校验安装后 `dpkg-query` 状态为 `install ok installed` 且采集 `DESKTOP_AFTER`：
     - 成功且 `DESKTOP_AFTER != DESKTOP_BEFORE` → `desktop_st=updated`
     - 成功且 `DESKTOP_AFTER == DESKTOP_BEFORE` → `desktop_st=already_latest`
     - 失败 → `desktop_st=failed`，并记录 `dpkg_dirty`（若 `dpkg --audit` 非空则 `err_code=dpkg_broken`，否则 `desktop_upgrade_failed`）。
5. **升级 Claude Code CLI（当 `target` 为 `all` 或 `cli`，且未触发致命 `dpkg_broken`）**：
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:upgrading_cli`。
   - 校验 `golduser` 存在且 `/home/golduser` 为非符号链接目录。
   - 通过 `runuser -u golduser -- env http_proxy="$http_proxy" https_proxy="$https_proxy" HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" ALL_PROXY="$ALL_PROXY" HOME=/home/golduser PATH="/home/golduser/.local/bin:/usr/local/bin:/usr/bin:/bin" bash -c '...'` 执行：
     - 若已有 `claude` 可执行文件，优先运行 `timeout 240 claude update`；
     - 若失败或不存在 `claude`，回退运行 `timeout 240 bash -c 'curl -fsSL --connect-timeout 30 --max-time 210 --retry 3 https://claude.ai/install.sh | bash'`。
   - 重新以 `golduser` 采集 `CLI_AFTER`：
     - 校验 `command -v claude` 成功且 `CLI_AFTER != none`：变化记 `updated`，相同记 `already_latest`；失败记 `cli_st=failed`（`cli_upgrade_failed`）。
6. **汇总、上报与安全关机**：
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:verifying`。
   - 计算 `overall`：
     - 目标全部成功且至少一项 `updated` → `ok`
     - 目标全部成功且均为 `already_latest` → `already_latest`
     - `target == all` 且一项成功、一项失败（且未 `dpkg_broken`）→ `partial`
     - 其余失败 → `failed`
   - 输出 `GVM_UPGRADE_PHASE=<upgrade_nonce>:finishing`。
   - 向 `$SERIAL_DEV` 输出唯一终态行：`GVM_UPGRADE_RESULT=<nonce>:<overall>:<desktop_st>:<desktop_before>:<desktop_after>:<cli_st>:<cli_before>:<cli_after>:<err_code>`。
   - 执行 `sync` 后调用 `systemctl --no-block poweroff`（兜底 `poweroff`）。

### 4.3 宿主机监控与超时兜底
- 宿主机主循环每 `0.5s` 增量扫描 `serial.log`（复用既有 `64 MiB` `serial_flood` 上限）：
  - 捕获 `GVM_UPGRADE_PHASE=<nonce>:<phase>` → 更新 `status['upgrade_phase']` 并写入 `status.json`。
  - 捕获 `GVM_UPGRADE_RESULT=<nonce>:...` → 解析校验并记录 `upgrade_result`，记下 `result_received_at = now`。
  - 若收到终态结果后 `15s` 客机仍未自行关机，启动既有 `_AcpiShutdownTracker` 发送优雅 ACPI 关机；若收到结果后 `60s` 仍未退出，温和停止子进程（此时结果已 `sync`）。
  - 若在未收到 `GVM_UPGRADE_RESULT` 前超过 `upgrade_timeout`（默认 `600s`），置 `error_code = 'upgrade_timeout'`、触发 `force_stop = True`，退出后执行自动回滚。

---

## 5. 磁盘快照备份与自动回滚策略

### 5.1 平台备份机制（均在持独占 `run.lock` 且 VM 未启动前完成）
- **macOS（`disk.raw`）**：
  - 路径：`vdir / 'disk.raw.pre-upgrade'`（先校验 `disk_path` 与 `backup_path` 均非符号链接）。
  - 使用 `/bin/cp -c`（APFS Copy-on-Write 瞬间零额外物理块克隆），成功即 `chmod 0600` 并标记 `backup_created = True`。
  - 若宿主机磁盘不是 APFS（`cp -c` 返回非零），清理残留空文件，标记 `backup_created = False` 并继续（不阻塞升级，但会在结果中如实反映 `backup_created: false`）。
- **Windows（`disk.qcow2`）**：
  - 前置已通过 `_verify_vm_qcow2_backing_chain` 校验。
  - 使用 `qemu-img snapshot -c gvm-pre-upgrade <disk.qcow2>` 创建内部 CoW 快照（瞬时、不改变 backing 链长度，仍满足 `chain_len == 2` 校验）。
  - 同样记录 `backup_created = True/False`。

### 5.2 回滚判定规则（严格、确定、不丢有效成果）
待 VM 子进程完全退出（`child.poll() is not None`）后、仍在持 `run.lock` 期间判定：

| 退出情形 | 是否自动回滚磁盘 | 备份处理 |
|---|---|---|
| 收到 `GVM_UPGRADE_RESULT` 且 `overall` ∈ `{'ok', 'already_latest'}`，且未 `force_stop` | **否**（保留新版） | 删除备份 / 删除内部快照 |
| 收到 `GVM_UPGRADE_RESULT` 且 `overall == 'partial'`（例如 Desktop 成功、CLI 超时，无 `dpkg_broken`） | **否**（保留已干净升级的组件，提示用户可重试失败项） | 删除备份 / 删除内部快照 |
| 收到 `GVM_UPGRADE_RESULT` 且 `err_code` ∈ `{'guest_disk_full', 'rootfs_readonly', 'gpg_fingerprint_mismatch', 'mihomo_failed'}`（未写盘前的预检失败） | **否**（磁盘未被修改，无需回滚） | 删除备份 / 删除内部快照 |
| **强制停止（`force_stop`）、硬超时（`upgrade_timeout`）、VM 崩溃/未收到 `GVM_UPGRADE_RESULT`、或 `err_code == 'dpkg_broken'`** | **是**（若 `backup_created == True`：macOS 原子 `os.replace(backup, disk)`；Windows `qemu-img snapshot -a gvm-pre-upgrade` 再 `-d`） | 回滚后清除备份，`rolled_back = True` |

### 5.3 宿主机掉电/强杀残留自愈
- 若宿主机本身在升级中途掉电，导致重启后 `vdir / 'disk.raw.pre-upgrade'` 残留：
  - 下次在持有独占 `run.lock` 的启动前检查：若 `disk.raw.pre-upgrade` 存在且非符号链接，按 `status.json` 中上次维护状态判定——若上次状态已干净完成（`state == 'stopped'` 且无维护失败）则自动删除陈旧备份；若上次状态为 `starting`/`running` 且 `maintenance_mode == 'upgrade-claude'`（说明宿主机在升级中途掉电），则在日志与 `last-claude-upgrade.json` 记录告警并清理/恢复，绝不因残留文件阻塞后续启动或导致空间泄漏。
  - Windows 同理：下一次维护启动前若检测到陈旧 `gvm-pre-upgrade` 快照，先清理后再建新快照。

---

## 6. 前端交互与卡片状态设计（`static/debian.js`）

1. **入口与发现性**
   - `stopped` 状态的虚拟机卡片 `⋯` 菜单中，在「无桌面后台启动…」下方新增 **「升级 Claude…」**。
   - `running` 状态的虚拟机卡片 `⋯` 菜单中也显示 **「升级 Claude…」**，点击后弹出清晰指引提示（而非无声隐藏）：*「请先点击「关机」等待虚拟机完全关闭，再一键原地升级 Claude Desktop；如仅需升级命令行 Claude Code，可在客机终端直接执行 `claude update`。」*
2. **确认弹窗（`openUpgradeClaudeModal`）**
   - 简明说明：将以后台无桌面方式短暂启动该机、仅经绑定代理节点更新、不挂载宿主机共享目录、升级前自动备份磁盘并在异常时自动回滚、完成后自动关机。
   - 提供升级范围单选/下拉：
     - `all`（默认）：**全部升级（推荐）— Claude Desktop 桌面版 + Claude Code 命令行**
     - `desktop`：**仅升级 Claude Desktop 桌面版**
     - `cli`：**仅升级 Claude Code 命令行**
   - 若 `!vm.vpn_configured`，弹窗内直接展示黄色提示「需先设置代理节点才能联网升级」，禁用提交并提供直达「设置代理节点」按钮。
3. **升级进行中卡片状态（`vm.maintenance_mode === 'upgrade-claude'`）**
   - 状态徽章（`chipFor`）：`正在升级 Claude · <中文阶段>`（映射：`booting`→`正在启动`、`starting_proxy`→`连接代理`、`checking`→`检查环境`、`upgrading_desktop`→`更新桌面端`、`upgrading_cli`→`更新命令行`、`verifying`→`核验版本`、`finishing`→`正在关机`）。
   - 主按钮：禁用态 `正在升级 Claude…`。
   - 隐藏密码行（`passwordLine` 返回 `null`），`⋯` 菜单仅保留带确认的 **「强制停止」**（并在确认框提示中止将自动回滚磁盘）。
4. **升级完成后结果展示**
   - 关机后卡片内展示简洁的一行状态摘要（含「知道了」关闭按钮，避免长期占空间）：
     - `ok`：`✓ Claude 升级完成：桌面端 0.14.0 → 0.15.2 · 命令行 2.1.10 → 2.1.45`
     - `already_latest`：`✓ Claude 已是最新版本（桌面端 0.15.2 · 命令行 2.1.45）`
     - `partial`：`⚠ Claude 部分升级完成：桌面端已更新，命令行更新失败（可稍后重试）`
     - `failed`：`⚠ 上次 Claude 升级失败（<中文原因>）${rolled_back ? '，已自动回滚至升级前状态' : ''}`
   - 同步将 `vm.maintenance_mode` 与 `vm.claude_upgrade` 的渲染字段纳入 `cardModel(vm)`，维持既有无闪烁精准更新机制。

---

## 7. 异常与错误码矩阵

| 错误码 | 触发点 | HTTP / 处理方式 | 前端中文提示 |
|---|---|---|---|
| `wrong_state` | 运行中/过渡态请求升级 | `409` 拒绝 | 升级 Claude 前请先关闭此虚拟机 |
| `vpn_required` | 未绑定 VPN 节点 | `409` 拒绝 | 请先为此虚拟机绑定代理节点，再执行原地升级 |
| `launcher_outdated` | 启动器缺少 `upgrade-claude` 能力 | `409` 拒绝 | 当前内置启动器版本过旧，请重启或更新应用后再试 |
| `maintenance_mode_active` | 维护期间请求开桌面/看密码/常规关机 | `409` 拒绝 | 此虚拟机正在执行 Claude 原地升级，未启动图形桌面 |
| `upgrade_in_progress` | 维护期间重复请求 `upgrade-claude` | `409` 拒绝 | 此虚拟机正在升级 Claude，请等待完成 |
| `mihomo_failed` | 客机代理启动失败或端口未就绪 | 客机中止 | 客机代理未就绪，请检查绑定的代理节点是否可用 |
| `guest_disk_full` | 客机 `/` 剩余空间 `< 512 MiB` | 预检中止（未写盘） | 虚拟机磁盘剩余空间不足（需至少 512 MiB），请清理文件后重试 |
| `rootfs_readonly` | 客机根分区非 `rw` | 预检中止（未写盘） | 虚拟机系统盘处于只读异常状态，已中止升级 |
| `gpg_fingerprint_mismatch` | Anthropic APT 签名指纹不匹配 | fail-closed 中止 | Anthropic 官方软件源签名校验未通过，已安全中止升级 |
| `desktop_upgrade_failed` | `apt-get` 安装/更新失败 | 记录失败 | Claude Desktop 软件包下载或安装失败，请检查代理网络后重试 |
| `dpkg_broken` | `dpkg --audit` 异常 | 自动回滚磁盘 | 软件包管理器状态异常，已自动回滚磁盘至升级前状态 |
| `cli_upgrade_failed` | `claude update` 与官方脚本均失败 | 记录失败/部分成功 | Claude Code 命令行更新失败，请检查代理网络后重试 |
| `upgrade_timeout` | 超过 `upgrade_timeout` 秒未完成 | 强停 + 自动回滚 | 升级超时未完成，已中止并自动回滚至升级前状态 |
| `upgrade_interrupted` | 用户强停或 VM 异常退出无终态 | 自动回滚磁盘 | 升级过程被中断，已自动回滚至升级前状态 |

---

## 8. 预期变更文件与版本号规划

### 8.1 功能变更文件
1. `debian_launcher.py`：
   - `LAUNCHER_CAPABILITIES` 新增 `'upgrade-claude'`
   - 新增 `_build_claude_upgrade_boot_script`、串口阶段/结果增量解析器（带 `upgrade_nonce` 与白名单校验）、磁盘 CoW 备份与回滚工具（macOS `cp -c` + Windows `qemu-img snapshot`）、`last-claude-upgrade.json` 读写与主循环维护模式集成（macOS VZ + Windows QEMU 双端）
2. `debian_engine.py`：
   - `action()` 支持 `upgrade-claude` 与 `target` 参数校验、互斥门禁及维护期保护
   - `_spawn_launcher()` 支持 `upgrade_claude_target` 参数、能力门禁与 `status_reservation` 维护字段
   - `state()` 读取并严格校验 `last-claude-upgrade.json`，透出 `maintenance_mode` 与 `claude_upgrade`
3. `static/debian.js` & `static/styles.css`（如需微调样式）：
   - 卡片 `⋯` 菜单「升级 Claude…」、`openUpgradeClaudeModal`、维护阶段徽章、结果摘要行与错误码中文文案、`cardModel` 更新
4. 测试文件：
   - `tests/test_debian_inplace_claude_upgrade.py`（新增专项全覆盖单测）
   - `tests/test_debian_ui_regressions.js`（新增前端 UI 交互、弹窗、阶段徽章、结果横幅与 `cardModel` 回归用例）

### 8.2 版本号更新（独立 commit，便于单独审计与回滚）
`v1.7.20` (Build `36`) → `v1.7.21` (Build `37`)：
- `manager.py`、`bootstrap.py`、`install_app.py`、`debian_artifacts.py`、`windows/GoldVMManager/GoldVMManager.csproj`、`windows/installer.iss`
- 配套版本号一致性测试断言：`tests/test_clipboard_defaults.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`

### 8.3 回滚策略
- **代码/发版侧**：功能实现提交与版本号提升提交分离，必要时可独立 `git revert`。
- **用户侧**：旧版 `v1.7.20` 完全忽略新增的 `last-claude-upgrade.json` 及 `status.json` 扩展字段，降级覆盖安装零兼容破坏。

---

## 9. 验收测试矩阵（正向 + 负向 + 安全）

| 编号 | 类别 | 验证内容 | 预期结果 |
|---|---|---|---|
| **T-01** | 控制器门禁 | `stopped` + `vpn_configured=True` 调用 `action='upgrade-claude'`（`target=all/desktop/cli` 与缺省） | 返回 `202`，正确写入维护 `status_reservation` 并以 `--upgrade-claude <target> --network-mode protected --headless --clipboard-mode off` 拉起 launcher |
| **T-02** | 控制器负向 | `running`/`starting`/`stopping`/`orphaned`/`unknown` 或 `vpn_configured=False` 或非法 `target`/`extra keys` 或旧版 launcher | 分别拒绝：`409 wrong_state` / `orphaned_state` / `unknown_state` / `vpn_required` / `launcher_outdated` / `400` |
| **T-03** | 维护期互斥 | 维护启动活跃时调用 `open-vnc`/`copy-vnc-password`/`reveal-vnc-password`/`shutdown`/`upgrade-claude` | 返回 `409 maintenance_mode_active` / `upgrade_in_progress`；带 `confirm_name` 的 `force-stop` 允许中止 |
| **T-04** | 启动脚本安全 | 断言 `_build_claude_upgrade_boot_script`（macOS `virtiofs` 与 Windows `qemu-iso-davfs` 双平台） | ① 含 `chown root:root` + `chmod 0600` 锁定串口；② 含精确 `ANTHROPIC_APT_GPG_FPR` 指纹校验；③ 零 `vncpasswd`、零用户共享挂载、零 `gold-headless/autostart`、零 `/home/golduser/.curlrc` root 写入、零 `chpasswd`/`sudoers`；④ CLI 严格经 `runuser -u golduser` 执行；⑤ 含 `EXIT` trap 清理脚本自身 |
| **T-05** | 串口解析与防伪造 | 解析阶段与终态串口标记 | 正确 `upgrade_nonce` 正常更新阶段与结果；错误 nonce、非法状态值、含特殊字符/换行的版本号、超长串全部拒绝或安全降级；跨 64KB chunk 边界重叠读取不漏检 |
| **T-06** | 磁盘备份与自动回滚 | 模拟 macOS APFS `cp -c` 备份与 Windows `qemu-img snapshot` 备份 | ① 正常 `ok`/`already_latest`/`partial` → 清理备份、保留新盘、`rolled_back=False`；② `upgrade_timeout`/`force_stop`/`dpkg_broken`/崩溃无终态 → 子进程退出后自动原子回滚磁盘、`rolled_back=True`；③ 备份路径为 symlink 时 fail-closed 拒绝 |
| **T-07** | 持久化摘要与状态接口 | `last-claude-upgrade.json` 读写与 `/api/debian/state` 序列化 | 维护中返回 `maintenance_mode='upgrade-claude'` 与 `active=True`；完成后返回版本前后对比；文件损坏/symlink 不影响 `state()` 正常返回；再次常规启动后仍保留历史摘要且 `active=False` |
| **T-08** | 前端 UI 回归（Node） | `tests/test_debian_ui_regressions.js` | ① `stopped` 卡片菜单含「升级 Claude…」，打开弹窗提交 `all/desktop/cli`；② 未绑 VPN 时禁用提交并提示绑定；③ `running` 卡片点「升级 Claude…」提示先关机；④ 维护中徽章显示阶段、隐藏密码行、菜单仅剩强停；⑤ 完成后卡片显示版本变化或失败回滚提示，`cardModel` 正确触发刷新 |
| **T-09** | 全量回归与隔离门禁 | 全量 Python `unittest` + Node JS 测试 + `py_compile` + `scripts/check_commercial_isolation.py` | 全部 0 失败，`COMMERCIAL_ISOLATION_GATE_OK` |
