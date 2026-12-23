# PLAN_013 · Debian 旧机一键原地升级 Claude（Desktop + CLI）设计方案（v1.4 终审定稿）

- **目标版本**：`v1.7.21`（macOS / Windows Build `37`）
- **基线提交**：`gold-vm-manager` `origin/main` @ `39dd8a6`（`v1.7.20`）
- **修订记录**：
  - v1.1–v1.3：闭环 `REVIEW_PLAN_013_v1`–`v3` 全部 P0/P1/P2；
  - v1.4：闭环 `REVIEW_PLAN_013_v4.md` 最后 3 项精准细节（Windows `GetFileInformationByHandle` 原盘唯一身份绑定 + 未录 `snapshot_id` 禁自动删快照 + `FILE_FLAG_WRITE_THROUGH` / `FlushFileBuffers` 严格刷盘、`timeout --kill-after=10` 宽限期扣减 `usable = rem - 15`、明确 `recover-upgrade` 持 `control.lock`+`run.lock` 为未决事务的显式恢复例外）。
- **适用平台**：macOS（Apple Silicon `Virtualization.framework` / `arm64`）与 Windows（QEMU WHPX / `amd64`）
- **商业隔离红线**：本方案及后续实现严格零闭源协议、路径或私有文件名；提交与送审前须通过 `python3 -I scripts/check_commercial_isolation.py`（`COMMERCIAL_ISOLATION_GATE_OK`）。

---

## 1. 背景、目标、威胁模型与系统不变量

### 1.1 背景与目标
GoldVM 的 Debian 客机出于隔离安全原则刻意不为 `golduser` 设置登录密码或 `sudo`，`root` 密码锁定。本方案在不削弱任何安全边界的前提下，为**已有旧 Debian 虚拟机**提供**宿主机事务化一键原地升级 Claude（Desktop + CLI）**能力：保留 `/home/golduser` 内全部用户数据与登录态，升级前强制创建并验证磁盘恢复点，升级后自动正常关机并在卡片展示结果，任意异常自动回滚。

### 1.2 系统不变量（全部强制执行）

| 编号 | 不可违反不变量 |
|---|---|
| **INV-A** | 没有已创建且已验证的平台恢复点，绝对禁止启动维护客机 |
| **INV-B** | 存在未决升级事务（`claude-upgrade-transaction.json`）或处于 `recovery_required` 时，禁止任何普通写盘启动、删除、配置修改或二次升级（控制器与直接调用 `debian_launcher.py` 双重强制） |
| **INV-C** | VM 子进程或 `qemu-img` 磁盘工具未确认退出（`poll() is not None`）前，绝对禁止执行回滚、替换或删除恢复点 |
| **INV-D** | 强停、任意超时、后端故障、非零退出码、缺少正常关机证据、串口协议错误或截断（无论发生在终态之前还是之后），一律无条件优先于客机结果并触发回滚 |
| **INV-E** | 在宿主机验证全部提交谓词并将 `commit_pending`（含 `pending_summary`）持久化至事务日志之前，绝不删除唯一恢复点 |
| **INV-F** | 回滚失败或事务/磁盘身份存疑时，必须保留原始恢复材料并锁定进入 `recovery_required` |
| **INV-G** | 普通运行状态预约覆盖 `status.json` 绝不会破坏独立持久化事务日志 `claude-upgrade-transaction.json` |
| **INV-H** | 客机串口输出仅可影响受白名单约束的业务结果字段，绝不可决定宿主机文件路径或磁盘操作目标 |
| **INV-I** | 维护启动在读取用户共享与创建共享服务之前走独立模式分支，绝不创建 macOS 用户 VirtioFS 参数或 Windows `LoopbackShareServer` |
| **INV-J** | 仅当宿主机实际验证回滚成功（`disk_outcome == 'rolled_back'`）时才向用户展示“已自动回滚”，绝不按错误码或阶段名过度承诺 |

### 1.3 威胁模型与非目标
- **威胁模型边界**：客机侧隔离防护（root 串口锁、root 私有工作目录、防 `/home/golduser` 符号链接写入、零 root 执行 CLI）以“普通用户 `golduser` 不拥有客机 `root` 权限”为前提。若客机 `root` 已被攻破，客机脚本无法重建可信执行环境，但宿主机侧 VPN 数据包硬锁、零共享挂载、零 VNC/剪贴板、事务备份与串口白名单仍守住宿主机与外部隔离边界。
- **非目标**：不支持热升级运行中 VM；不支持无 VPN（`offline`）升级；不执行全系统 `apt-get upgrade`/`dist-upgrade`；不自动对升级前已损坏的第三方 dpkg 执行 `dpkg --configure -a`；不向客机增加 `root` 密码、`sudo`、SSH 或常驻 Guest Agent。

---

## 2. 架构与安全边界设计

### 2.1 三路独立启动模式分派（P0-05）
`debian_launcher.py` 在 macOS `run_vm` 与 Windows `_run_vm_windows_qemu` 入口（读取用户共享与创建共享服务**之前**）完成显式三路模式分派：
- `desktop`：常规桌面启动
- `headless`：常规无桌面后台启动
- `maintenance_upgrade_claude`：Claude 原地维护启动

维护模式强制约束：
- 仅允许 `network_mode == 'protected'`（CLI 与控制器双重拒绝 `offline`、`--self-test`、非 `off` 剪贴板参数）；
- 跳过 `dreg.read_debian_shares`，Windows **不实例化** `LoopbackShareServer`，`_vm_policy(..., offline=False, host_share_port=None, headless=True)`；macOS 仅允许挂载私有只读 `gvm-vpn`；
- 不读 `vnc-pass`、不建 `gvm-vnc`、无 VNC 端口转发、剪贴板置 `None`/`off`；
- 完全不走 `_build_guest_boot_script()`（彻底排除 `gold-headless/autostart`、输入法安装、时区探测与桌面启动）；
- `build_seed_iso(..., script_profile='gui' | 'upgrade_claude')` 仅从内部封闭白名单映射脚本路径（`'gui'` → `/usr/local/bin/gold-start-gui.sh`；`'upgrade_claude'` → `/usr/local/bin/gold-upgrade-claude.sh`），绝不接受外部路径参数。

### 2.2 APT 供应链强绑定（闭环 P0-04 / P1-03 / P1-06）
1. **目录与已有文件安全检查**：
   - 验证 `/etc/apt`、`/etc/apt/keyrings`（不存在时 `install -d -m 0755 -o root -g root` 创建）、`/etc/apt/sources.list.d` 为真实目录、非符号链接、`uid == 0`、`mode & 0022 == 0`。
   - 若 `/etc/apt/keyrings/anthropic-claude.gpg` 或 `/etc/apt/sources.list.d/anthropic-claude.sources` 已存在，必须为普通文件、非符号链接、`uid == 0`、`nlink == 1`、`mode & 0022 == 0`（否则 fail-closed 报 `apt_source_conflict`）；若合理缺失（旧模板），允许走可信自愈流程创建。
   - 扫描 `/etc/apt/sources.list` 与 `/etc/apt/sources.list.d/*`（排除规范 `anthropic-claude.sources`），存在重复/冲突的 `downloads.claude.ai` 或 `claude-desktop` 源条目时直接报 `apt_source_conflict`。
2. **同文件系统原子安装 + 二次指纹校验**：
   - 全脚本启用 `set -u -o pipefail`。
   - 密钥下载与验签在 root 私有目录 `UP_RUN="$(mktemp -d /run/gold-upgrade.XXXXXX)"` 完成（严禁 `/tmp`）。
   - 在 `/etc/apt/keyrings/` 同目录建独占临时文件，经 `gpg --dearmor` 写入、`chmod 0644`、`chown 0:0`、`sync` 后，**对落盘前的最终 dearmored keyring 再次调用 `gpg --show-keys --with-colons`**，验证唯一主密钥指纹精确等于 `artifacts.ANTHROPIC_APT_GPG_FPR`（`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`），拒绝空文件、解析错误、多主密钥或指纹不符（`gpg_fingerprint_mismatch`），通过后同目录 `mv -f` 原子替换。
   - `.sources` 同理在 `/etc/apt/sources.list.d/` 同目录原子写入（锁定 `URIs: https://downloads.claude.ai/claude-desktop/apt/stable`、`Suites: stable`、`Components: main`、`Architectures: {guest_arch}`、`Signed-By: /etc/apt/keyrings/anthropic-claude.gpg`）。若 keyring 写入后 `.sources` 写入失败，立即失败退出并由宿主机回滚磁盘。
3. **隔离 APT 配置贯穿更新、候选查询、下载、模拟与正式安装（核心闭环 P0-04）**：
   - 创建本事务独占 root `0700` 目录 `UP_APT="$(mktemp -d /var/cache/gold-upgrade.XXXXXX)"`（子目录：`lists/partial`、`archives/partial`、`pkg`、`sources-anthropic.d`、`sources-deps.d`、`preferences.d` 及空文件 `preferences`）。退出时仅清理 `$UP_APT`，**不清空用户原有 `/var/lib/apt/lists/`**。
   - 所有 `apt-get` 与 `apt-cache` 命令**统一强制携带**同一组隔离参数 `apt_base_opts`：
     - `-o Dir::State::lists="$UP_APT/lists"`
     - `-o Dir::Cache::archives="$UP_APT/archives"`
     - `-o Dir::Etc::preferences="$UP_APT/preferences"`
     - `-o Dir::Etc::preferencesparts="$UP_APT/preferences.d"`
     - `-o Acquire::http::Proxy="$http_proxy" -o Acquire::https::Proxy="$https_proxy"`
     - `-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o DPkg::Lock::Timeout=60`
     - `-o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false`
     - `-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold`
   - **第一阶段（仅官方 Anthropic 源 + SHA-256 精确包绑定）**：
     1. 仅将 `anthropic-claude.sources` 放入 `$UP_APT/sources-anthropic.d`，执行 `apt-get "${apt_base_opts[@]}" -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="$UP_APT/sources-anthropic.d" update`。任意失败均中止（签名/GPG 错误归类为 `apt_signature_failed`），**绝不依赖旧索引报 `already_latest`**。
     2. 以同一 Stage 1 隔离参数执行 `apt-cache` 查询 `claude-desktop`，校验候选唯一来源 URI 以 `https://downloads.claude.ai/claude-desktop/apt/stable/` 开头、架构精确等于 `{guest_arch}`，并直接从该已签名官方索引读取精确 `CAND_VER` 与 64 位十六进制 `CAND_SHA256`。
     3. 若已装 `DESKTOP_BEFORE != none`，使用 `dpkg --compare-versions "$CAND_VER" ... "$DESKTOP_BEFORE"` 判定方向：`eq` → `already_latest`；`lt` → 拒绝降级报 `apt_source_conflict`；`gt`（或未装）→ 继续。
     4. 以同一 Stage 1 隔离参数执行 `apt-get ... download "claude-desktop=${CAND_VER}"` 将目标 `.deb` 下载至 `$UP_APT/pkg/`，并**校验该 `.deb` 文件的实际 `sha256sum` 精确等于官方签名索引中的 `CAND_SHA256`**（彻底杜绝同版本多来源替换！）。
     5. 对本地已校验文件 `$DEB_FILE` 先执行模拟安装 `apt-get -s "${apt_base_opts[@]}" -o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts="$UP_APT/sources-anthropic.d" install --no-install-recommends "$DEB_FILE"`：
        - 解析模拟输出：拒绝任意 `Remv `（删除包）、拒绝降级、校验变更范围；
        - 若模拟通过 → 以完全相同的 Stage 1 隔离参数执行正式安装 `apt-get "${apt_base_opts[@]}" ... install -y --no-install-recommends "$DEB_FILE"`。
   - **第二阶段（受控 Debian 官方基础依赖回退，仅在 Stage 1 模拟因缺失未装依赖失败时触发）**：
     - **严禁直接拷贝客机既有 `/etc/apt/sources.list*`**（彻底杜绝带入 `Trusted: yes`、`[trusted=yes]`、`Check-Valid-Until: no`、`Allow-Insecure: yes` 或第三方源）。改为在 `$UP_APT/sources-deps.d/debian-official.sources` 中直接生成纯净的官方 Debian 13 `trixie` 配置（仅含 `https://deb.debian.org/debian` 与 `https://deb.debian.org/debian-security`，`Suites: trixie trixie-updates` / `trixie-security`，`Components: main`，`Architectures: {guest_arch}`，`Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg`，无任何 `Trusted:` 覆盖；生成前先校验 `/usr/share/keyrings/debian-archive-keyring.gpg` 为 root 属主非符号链接普通文件），同时在 `$UP_APT/preferences.d/pin-claude` 写入 `Package: claude-desktop / Pin: release * / Pin-Priority: -1` 防止任何仓库替代目标包。
     - 刷新 `$UP_APT/lists`（失败直接中止，禁止部分刷新继续安装），对**同一 SHA-256 校验通过的本地 `$DEB_FILE`** 重新运行 `apt-get -s` 模拟：拒绝任何 `Remv `、拒绝任何降级、拒绝非依赖必需变更、限制新增依赖包数量上限（`<= 32`）。通过后以完全相同的隔离参数执行正式安装。
   - **无条件后置核验**：
     - 无论正式安装成功或失败，均无条件执行 `dpkg --audit` 与 `apt-get "${apt_base_opts[@]}" check`（同时检查退出码与非空诊断输出），异常置 `health_st=broken`（`dpkg_broken`）。
     - 安装成功时额外校验 `dpkg-query -W -f='${Status}\t${Architecture}\t${Version}\n' claude-desktop` 精确等于 `install ok installed\t${guest_arch}\t${CAND_VER}`。

### 2.3 CLI 非特权更新与隔离（闭环 P1-08）
- `target == 'desktop'` 时**绝不探测或执行**任何用户态 `claude` 二进制。
- 校验 `golduser` 存在、`uid > 0`、`passwd` HOME 为 `/home/golduser`、目录非符号链接且属主为 `golduser`；检查 `/home/golduser` 所在文件系统可用空间（`>= 256 MiB`）与可用 inode（`>= 5000`）。
- 全程经 `runuser -u golduser -- setsid env -i HOME=/home/golduser USER=golduser LOGNAME=golduser PATH="/home/golduser/.local/bin:/usr/local/bin:/usr/bin:/bin" http_proxy=... https_proxy=... HTTP_PROXY=... HTTPS_PROXY=... ALL_PROXY=... NO_PROXY="" no_proxy="" bash -c '...' </dev/null` 执行（显式关闭继承串口 FD，绝不传入 `upgrade_nonce`，零 root 写 `/home/golduser`）。
- 定位可执行路径时优先校验 `/home/golduser/.local/bin/claude`（允许 `claude.ai/install.sh` 创建的合法指向 `~/.local/share/claude/versions/...` 的用户内相对/家目录符号链接，拒绝指向 `/home/golduser` 外部或非 `golduser` 属主的可疑路径）；所有 `curl` 强制 `--disable --fail --silent --show-error --location --proto '=https' --tlsv1.2 --noproxy ''`。
- 回退安装严格拆为两步独立验码：先下载至 `golduser` 私有 `mktemp -d` 中的 `install.sh` 并校验非空，再执行 `timeout --kill-after=10 "$step_to" bash "$cli_tmp/install.sh"`（零管道掩码）。
- 仅当更新命令实际返回 `rc == 0` 且后置 `timeout --kill-after=5 15 "$CLAUDE_BIN" --version` 成功时，才允许标记 `updated`（版本变化）或 `already_latest`（版本未变）；若更新失败但旧二进制仍可运行，**必须标记 `cli_st=failed`（`cli_upgrade_failed`）**。

### 2.4 维护期 Mihomo 与机密生命周期（闭环 P1-09）
- 顺序严格统一（§2.4 与 §4.2 一致）：
  1. 挂载 `gvm-vpn` / `GVMSECRETS` → 拷贝 `mihomo` 与 `config.yaml` 至 root 私有内存目录 `/run/gold-upgrade-vpn/`（`0700`，**零写入 `/usr/local/bin/mihomo` 或 `/etc/mihomo/config.yaml`**）；
  2. 立即卸载 `gvm-vpn` / `GVMSECRETS` 并向串口输出 `GVM_SECRETS_CONSUMED=<secrets_nonce>`；
  3. 启动 `/run/gold-upgrade-vpn/mihomo -d /run/gold-upgrade-vpn -f /run/gold-upgrade-vpn/config.yaml`（日志落 `$UP_RUN/mihomo.log`）；
  4. 在 `proxy_timeout`（30s）内持续检查 `kill -0 "$mihomo_pid"`，并通过显式代理 `http://127.0.0.1:7890`（`--disable --noproxy ''`，保持正常 TLS 证书校验）对目标域名发起受限 HTTPS HEAD 探活（优先 `https://downloads.claude.ai/claude-desktop/key.asc` 或 `https://claude.ai`），验证节点真实可达且无直连回退；并在 Desktop/CLI 关键步骤前复核 `kill -0 "$mihomo_pid"`。
- 宿主机机密擦除实证：
  - Windows `_eject_and_wipe_secrets()` 仅在 QMP `eject_device` **且** `_secure_unlink(secrets_iso)` 均成功后才置 `ejected_secrets = True`；失败时记录告警并在后续轮询最多重试 5 次。
  - macOS 仅在 `_cleanup_stage_secrets()` 确认全部目标文件已实际删除后才置 `secrets_wiped = True`；否则保留告警并在退出清理阶段复试。

### 2.5 串口协议、Swift 排空保证与容量防护（闭环 P0-03 / P1-04 / P1-05）
1. **无歧义 `|` 分隔串口协议（彻底消除 Debian epoch `:` 冲突！）**：
   - 阶段行（固定 3 段）：`GVM_UPGRADE_PHASE|<upgrade_nonce>|<phase>`
   - 终态行（固定 11 段）：
     `GVM_UPGRADE_RESULT|<upgrade_nonce>|<overall>|<desktop_st>|<desktop_before>|<desktop_after>|<cli_st>|<cli_before>|<cli_after>|<health_st>|<err_code>`
   - 字段字符集校验：版本号允许 `^[A-Za-z0-9._:+~-]{1,64}$`（完整支持 Debian epoch `:` 与 `~`，与分隔符 `|` 100% 互斥）；禁止任何控制字符、空白或非 ASCII 字节；单行硬上限 `4096` 字节。
   - `health_st` 枚举：`ok` | `not_applicable`（`cli` 单目标）| `dirty_preexisting`（升级前已有破损）| `broken`（本次升级后核验失败）。
2. **`GoldDebianVM.swift` 退出前串口确定性排空（闭环 P0-03 & P1-04）**：
   - 在 `GoldDebianVM.swift` 中为 `gold.debian.serial-drain` 异步队列绑定 `DispatchGroup`（`serialDrainGroup`）：
   - 当 `guestDidStop(_:)` 触发正常关机退出前，先关闭 `writeFH`（触发读端 EOF），调用 `serialDrainGroup.wait(timeout: .now() + .seconds(2))` 并在排空协程 `defer` 中执行 `Darwin.fsync(logFD)`，**确保客机发出的 `GVM_UPGRADE_RESULT` 100% 完整落盘至 `serial.log` 后 helper 才返回 `exit(0)`**！
3. **全程截断与重复冲突否决（含终态之后！）**：
   - 专用有界流式行解析器 `_UpgradeSerialParser` 保存游标 `offset`、已观测 `st_ino` 与残行缓冲，保证永不跨块丢行、永不重复消费；
   - **终态到达之后依然持续监测串口直至子进程退出并完成最终排空读取**：若在任意时刻（含终态之后）出现重复/冲突的第二条 `GVM_UPGRADE_RESULT`、非法阶段回跳、日志文件被替换/截断、macOS 出现 `[GoldDebianVM] serial.log reached 8 MiB cap` 或文件尺寸 `>= 8 MiB - 4096`、或 Windows 超过 `64 MiB` → 立即置 `serial_error = 'serial_truncated' | 'serial_protocol_error'`，无条件否决提交并回滚！
4. **Nonce 与云初始化残留生命周期（P1-05）**：
   - `upgrade_nonce`、`secrets_nonce`、`transaction_id`、`result_id` 四者完全独立。
   - `upgrade_nonce` 仅用于本次串口关联，不可替代完整可信认证；`serial.log` 保持 `0600` / Windows Protected DACL；`upgrade_nonce` 绝不进入 `status.json`、`claude-upgrade-transaction.json`、`last-claude-upgrade.json`、API、前端或普通诊断摘要；`seed.iso` 随 `run_dir` 在退出清理时立即删除；客机 `EXIT` trap 尽力删除自身脚本及当次 cloud-init 实例目录中的 `user-data` 副本。

---

## 3. 写前事务日志、跨平台恢复点与提交/回滚闭环（闭环 P0-01 / P0-02 / P0-03 / P1-01 / P1-02 / P1-07）

### 3.1 独立模块 `debian_upgrade_tx.py` 与四类文件职责
新增聚焦事务管理模块 `debian_upgrade_tx.py`（由 `debian_launcher.py` 与 `debian_engine.py` 共用，统一处理读写、校验、备份、回滚与恢复）：

| 文件 | 职责 | 损坏/异常时处理 |
|---|---|---|
| `status.json` | 单次运行实时阶段、PID、`run_instance_id`、`can_force_stop` | 保守判定运行态；**绝不作为事务恢复依据** |
| `claude-upgrade-transaction.json` | 写前/写后磁盘恢复与提交唯一权威（Schema v1） | 损坏、身份不匹配或备份丢失 → fail-closed `recovery_required` |
| `last-claude-upgrade.json` | 最近一次已完成升级摘要（含 `result_id`，上限 64 KiB） | 损坏/超限/symlink/语义冲突时安全忽略并告警，不阻塞启动 |
| 平台恢复点 | macOS：`disk.raw.upgrade-<tx_id>`<br>Windows：qcow2 内部快照 `gvm-upg-<tx_id>` | 仅在提交/回滚验证并持久化决策后才可清理 |

### 3.2 事务日志 Schema（`claude-upgrade-transaction.json`，v1）
```json
{
  "version": 1,
  "transaction_id": "a1b2c3d4e5f60718",
  "result_id": "9f8e7d6c5b4a",
  "vm_id": "<vm-id>",
  "target": "all",
  "disk_path_name": "disk.raw",
  "disk_format": "raw",
  "disk_size_bytes": 17179869184,
  "orig_disk_inode": 12345678,
  "orig_disk_file_id": null,
  "backing_generation": null,
  "backup_kind": "apfs_cow",
  "backup_id": "disk.raw.upgrade-a1b2c3d4e5f60718",
  "backup_inode": 12345999,
  "snapshot_id": null,
  "state": "guest_running",
  "outcome_decision": null,
  "recovery_from_state": null,
  "pending_summary": null,
  "started_at": "2026-12-22T23:20:00Z",
  "updated_at": "2026-12-22T23:20:03Z",
  "last_error": null
}
```

### 3.3 严格写前事务顺序与持久化保证（闭环 P0-02 A/B/C/D）
在持有该 VM 独占 `run.lock` 后按以下顺序推进（任一步失败立即中止，**未完成第 5 步绝不启动 VM**）：
1. **冲突门禁**：检查是否已存在 `claude-upgrade-transaction.json`（不论是否由控制器还是直接调用 launcher 启动，普通模式与维护模式**均**先查此文件）；若存在，立即 fail-closed 拒绝启动（`recovery_required`）。
2. **宿主机空间与盘格式预检**：
   - 检查 VM 所在文件系统可用空间 `>= 1 GiB`（否则 `host_disk_full`）；
   - 验证 `disk_path` 为真实普通文件（非 symlink/reparse，`nlink == 1`）；
   - Windows 若 `disk_format != 'qcow2'` → 直接拒绝 `unsupported_disk_format`；若为 `qcow2`，执行 `_verify_vm_qcow2_backing_chain`（兼容独立 qcow2 链长 1 与 overlay 链长 2）。
3. **写前持久化 `preparing_backup`**（**在首次可能修改磁盘/qcow2 元数据之前落盘！**）：
   - 预分配 `tx_id`、`result_id`、`backup_id`，记录 `orig_disk_inode`（POSIX）、`orig_disk_file_id`（Windows 通过 `GetFileInformationByHandle` 采集稳定三元组 `[volume_serial, file_index_high, file_index_low]`）与 `disk_size_bytes`，写入 `state='preparing_backup'`。
   - **持久化保证（跨平台严格刷盘，零静默降级）**：
     - POSIX：`write_private` 对临时文件 `fsync` + 原子 `os.replace` + `registry.sync_directory(vdir)`；
     - Windows：在 `platform_compat.py` 新增 `write_durable_windows_json(path, payload)`：以 `FILE_FLAG_WRITE_THROUGH` 打开临时文件并调用 `FlushFileBuffers` → 原子 `safe_replace` → 以 `CreateFileW(..., FILE_FLAG_BACKUP_SEMANTICS)` 打开目录句柄并调用 `FlushFileBuffers`；**任何刷盘调用失败均直接向上抛错中止**（在确认目录与文件均持久化落盘前绝不删除唯一恢复点，不存在静默降级分支）。
4. **创建并实证校验恢复点**：
   - **macOS**：执行 `/bin/cp -c`（超时 `60s`）创建 `vdir / backup_id` → 校验普通文件、非 symlink、`nlink == 1`、`st_size == disk_size_bytes`、`chmod 0600`、`fsync(backup_fd)`、`sync_directory(vdir)`，采集 **`backup_inode = lstat(backup_path).st_ino`**（必与 `orig_disk_inode` 不同）。
   - **Windows**：先 `qemu-img snapshot -l` 确认不存在同名快照（若存在未知同名快照立即拒绝 `backup_failed`）→ 执行 `qemu-img snapshot -c <snap> <disk>`（超时 `60s`，绝不传 `-U`；超时后强制杀掉 `qemu-img` 子进程并等待 `poll() is not None`）→ 再次执行 `qemu-img snapshot -l` 核验 `<snap>` 确实存在并提取 `snapshot_id` → 复核 `_verify_vm_qcow2_backing_chain`。
   - 任一步失败：macOS 清理未完成克隆并删除事务文件后报 `backup_failed`；Windows 若已触发 `snapshot -c` 且因超时/异常状态不明，保留 `preparing_backup` 事务并标 `recovery_required`（绝不假定 qcow2 未被改动！），仅在确认快照未创建且镜像完好时清理事务报 `backup_failed`。
5. **持久化 `backup_verified` → `guest_running`**（记录 `backup_inode` / `snapshot_id`），至此才允许拉起 VM 子进程。

### 3.4 统一提交谓词与严格优先级判定（闭环 P0-03）
1. **子进程退出确权（INV-C）**：主循环结束后若 `child.poll() is None`，执行终止并等待最多 `15s` 再次复核 `child.poll() is not None`；若仍无法确认退出，**严禁碰触磁盘或恢复点**，直接将事务转入 `recovery_required` 退出。
2. **正常关机确权**：
   - **macOS**：`GoldDebianVM.swift` 仅在真实 `guestDidStop(_:)` 排空串口后返回 `exit(0)`（强停为 `143`），因此 `clean_shutdown_confirmed = (rc == 0) and (not force_stop) and (not shutdown_timed_out)`。
   - **Windows**：在 `qemu_net_relay.QmpClient` 中保留并收集异步 QMP `SHUTDOWN` 事件（`event == 'SHUTDOWN'` 且 `data.get('guest') is True`），主循环与退出前排空 QMP 事件；`clean_shutdown_confirmed = (rc == 0) and qmp.saw_guest_shutdown and (not force_stop) and (not shutdown_timed_out)`。
3. **最终串口排空**：确认子进程退出后执行最终排空读取，校验全程无 `serial_error`（含终态后截断或重复终态）。
4. **统一提交谓词**（所有提交分支含 `partial` 均须满足）：
   ```text
   commit_allowed =
       valid_unique_result
       && result_semantically_consistent
       && required_health_checks_passed        # desktop 目标须 health_st=='ok'；cli 单目标须 health_st=='not_applicable'
       && child_exit_code == 0
       && clean_shutdown_confirmed
       && serial_drain_completed
       && !force_stop
       && !any_timeout                         # boot_timeout / upgrade_timeout / shutdown_timeout
       && !backend_error
       && !serial_error
   ```
5. **固定优先级决策**：
   - **P1**：`not commit_allowed` → **强制回滚**（保留真实失败错误码：`force_stop`→`upgrade_interrupted`、`upgrade_timeout`、`shutdown_timeout`、`serial_truncated`、`serial_protocol_error`、`dpkg_broken` 等）。
   - **P2**：`commit_allowed` 且 `overall in ('ok', 'already_latest')` → **提交**（`outcome_decision='commit'`, `disk_outcome='committed'`）。
   - **P3**：`commit_allowed` 且 `target == 'all'`、`overall == 'partial'`、`desktop_st in ('updated', 'already_latest')`、`cli_st == 'failed'`、`health_st == 'ok'`、`err_code == 'cli_upgrade_failed'` → **提交保留已升级桌面端**（`outcome_decision='commit'`, `disk_outcome='committed'`）。
   - **P4**：其余一切情形（含单目标失败、Desktop 失败+CLI 成功、启动后预检失败如 `dpkg_preexisting_dirty`/`guest_disk_full`/`gpg_fingerprint_mismatch`/`mihomo_failed` 等）→ **强制回滚**（消除当次启动一切写盘残留，恢复干净原盘）。

### 3.5 两阶段落盘、macOS 幂等重放与 `recover-upgrade` 状态机（闭环 P0-02 C/D & P1-01）
- **提交落地顺序**：
  1. 组装完整 `pending_summary`（含 `result_id`、`disk_outcome='committed'`），持久化事务 `state='commit_pending', outcome_decision='commit', pending_summary=...`；
  2. 清理备份前先复核目标身份：
     - macOS：核验 `backup_path` 为普通非符号链接文件且 `lstat(backup_path).st_ino == tx['backup_inode']` 后删除 + `sync_directory`；
     - Windows：先复核当前 `disk_path` 的 `GetFileInformationByHandle` 精确等于 `tx['orig_disk_file_id']`、`_verify_vm_qcow2_backing_chain` 通过，且 `qemu-img snapshot -l` 确认目标 `backup_id` 与非空 `snapshot_id` 精确匹配后，再执行 `qemu-img snapshot -d <snap>`（确认工具退出）+ 复核 backing chain；
     - 若清理失败或身份不匹配 → 持久化 `state='cleanup_pending', last_error='backup_cleanup_failed'`（身份不匹配则进入 `recovery_required` 保留快照）；
  3. 写入 `last-claude-upgrade.json`（若写摘要失败，保留 `state='cleanup_pending'`，由下次恢复用 `pending_summary` 幂等补写而不重做磁盘操作）；
  4. 删除 `claude-upgrade-transaction.json` + `sync_directory`（Windows 调目录 `FlushFileBuffers`）。
- **回滚落地顺序**：
  1. 组装 `pending_summary`（`disk_outcome='rolled_back'`），持久化事务 `state='rollback_pending', outcome_decision='rollback', pending_summary=...`；
  2. 执行回滚（均须先复核原盘与恢复点身份）：
     - **macOS（`backup_inode` 幂等重放）**：
       - 若 `backup_path` 存在且 `lstat(backup_path).st_ino == tx['backup_inode']`、`st_size == tx['disk_size_bytes']` 且 `disk_path` 为普通非符号链接文件（inode 等于 `orig_disk_inode`）→ 执行 `os.replace(backup_path, disk_path)` + `sync_directory(vdir)`；
       - 若 `backup_path` 已不存在且 `lstat(disk_path).st_ino == tx['backup_inode']`、`st_size == tx['disk_size_bytes']` → **确认上次 `os.replace` 已完成**（断电幂等重放成功！）；
       - 其余情形（备份缺失或原盘/备份 inode 不匹配）→ 保留现场进入 `state='recovery_required', recovery_from_state='rollback_pending'`，写 `last-claude-upgrade.json`（`disk_outcome='rollback_failed'`）。
     - **Windows**：确认无残留 QEMU / `qemu-img` 进程 → 复核当前 `disk_path` 的 `GetFileInformationByHandle` 精确等于 `tx['orig_disk_file_id']`、`_verify_vm_qcow2_backing_chain` 通过，且 `qemu-img snapshot -l` 确认目标 `backup_id` 与非空 `snapshot_id` 精确匹配 → `qemu-img snapshot -a <snap> <disk>`（超时 `120s`，强制等待退出）→ 复核 `orig_disk_file_id` 与 `_verify_vm_qcow2_backing_chain` → 持久化 `state='cleanup_pending', outcome_decision='rollback'` → 再次核验 `orig_disk_file_id` 与 `snapshot_id` 后执行 `qemu-img snapshot -d <snap> <disk>` + 复核 backing chain。若 `-a` 失败或任一身份核验不匹配，保留快照进入 `state='recovery_required', recovery_from_state='rollback_pending'`；若 `-a` 成功但 `-d` 失败，停在 `state='cleanup_pending', outcome_decision='rollback', last_error='backup_cleanup_failed'`（已回滚成功，后续仅清理快照）。
  3. 写入 `last-claude-upgrade.json` → 删除 `claude-upgrade-transaction.json` + 目录刷盘。
- **`recover-upgrade` 幂等恢复例程**（在控制器内持 `control.lock` + `run.lock` 同步执行，先确认无活跃 VM/launcher 进程且确实存在未决事务）：
  - `state == 'recovery_required'` 时，根据 `recovery_from_state` 与实时磁盘/快照实证重新分派：
    - `preparing_backup`：
      - macOS：若 `backup_path` 存在且 `disk_path` 仍匹配 `orig_disk_inode`，删除残余克隆并清理事务；
      - Windows：先复核 `orig_disk_file_id` 与 `_verify_vm_qcow2_backing_chain`，再运行 `qemu-img snapshot -l`——**仅当确认不存在同名 `backup_id` 快照**时才清理事务；若存在同名快照但事务尚未记录可信 `snapshot_id`（`snapshot_id is None`），**严禁自动删除该快照**，保持 `recovery_required` 等待人工确认，杜绝误删归属不明快照！
    - `backup_verified` / `guest_running` / `rollback_pending`：执行上述完整回滚落地顺序（含 macOS `backup_inode` 幂等识别）；
    - `commit_pending` / `cleanup_pending`：按 `outcome_decision` 仅完成剩余备份清理与 `pending_summary` 落盘，**绝不对 `outcome_decision == 'commit'` 执行回滚**；
    - 事务文件 JSON 损坏或备份/磁盘身份无法验证：保持 `recovery_required`，绝不误删。
- 孤儿回收 `_recover_orphaned` 完成后亦检查是否存在未决事务，若存在则保持 `upgrade_recovery_required=True` 引导用户执行 `recover-upgrade`。

---

## 4. 协调超时预算与客机维护脚本（闭环 P1-10 / P1-13）

### 4.1 统一单调超时预算（严格保守约束）
- **宿主机总计时起点**：`t_upgrade_start = time.monotonic()` 始于 VM 子进程拉起时刻；总截止时间 `upgrade_deadline = t_upgrade_start + upgrade_timeout`（默认 `600s`，允许范围 `240..1800s`，后续在 VZ/WHPX 实机校准）。
- **宿主机独立子预算**：
  - `boot_timeout = 120s`（未收到首个合法串口阶段前超时，覆盖旧 VM `cloud-init` 未触发场景）；
  - `shutdown_timeout = 60s`（收到终态结果后：前 `10s` 等待客机自关机，`10s` 起通过 `_AcpiShutdownTracker` / QMP `system_powerdown` 优雅关机，满 `60s` 仍未退出则强停并置 `shutdown_timeout` → 回滚）；
  - 备份创建（`60s`）、回滚恢复（`120s`）独立于 `upgrade_timeout`，不挤占升级业务窗口。
- **客机保守剩余预算派生（数学保证慢启动也不超宿主截止时间）**：
  - 宿主机按 `GUEST_BUDGET_SECONDS = upgrade_timeout - boot_timeout - shutdown_timeout` 注入脚本常量（默认 `600 - 120 - 60 = 420s`；因 `upgrade_timeout >= 240s`，始终满足 `GUEST_BUDGET_SECONDS >= 60s` 且最坏慢启动耗时 `boot_timeout + GUEST_BUDGET_SECONDS == upgrade_timeout - shutdown_timeout`，严格落在宿主机关机预留前！）；
  - 客机使用 bash 单调内置计时器 `$SECONDS`（免疫客机时钟跳变）：`GUEST_DEADLINE=$((SECONDS + GUEST_BUDGET_SECONDS))`；
  - 每次步骤执行前计算 `rem=$((GUEST_DEADLINE - SECONDS))`，**显式扣除 `KILL_GRACE=10` 秒强杀宽限与 `5` 秒收尾余量**（`usable=$((rem - 15))`），确保即使子进程忽略 `SIGTERM` 吃满 `--kill-after=10` 宽限，实际结束时刻仍严格 `<= GUEST_DEADLINE`、绝不侵占宿主机 `shutdown_timeout` 预留：
    - 代理探活：`min(30, usable)`（`usable < 10` 直接报 `upgrade_timeout`）
    - 版本探测：`min(15, usable)`（`usable < 5` 直接报 `upgrade_timeout`）
    - Desktop APT 更新与安装：`min(210, usable)`（`usable < 35` 不启动，直接报 `upgrade_timeout`）
    - CLI `claude update`：`min(120, usable)`（`usable < 20` 不启动）
    - CLI 官方脚本回退（下载 + 执行合并）：`min(120, usable)`（`usable < 20` 不启动）
  - 所有超时调用均加 `timeout --kill-after=10` 并在独立进程组（`setsid`）中终止回收全部子进程。
- **macOS ACPI 就绪**：维护模式下 `_AcpiShutdownTracker` 的 `vm_ready` 不依赖 `headless_ready`，收到任意合法串口阶段或终态即视为可接收 `SIGUSR2` ACPI 关机。

### 4.2 旧模板前置检查与环境边界（闭环 P1-13 / P2-04）
- 客机 `checking` 阶段核查：
  1. `/` 为 `rw` 挂载；`dpkg --print-architecture` 精确匹配预期 `guest_arch`；
  2. 按 `target` 查工具：`desktop` 需 `dpkg-query`/`apt-get`/`apt-cache`/`gpg`/`curl`/`timeout`/`sha256sum`；`cli` 仅需 `runuser`/`curl`/`timeout`/`setsid`（`cli` 单目标不依赖 `gpg`/`apt-get`）；缺任一报 `guest_prerequisite_missing`；
  3. 空间与 inode（当前为待实机校准初始阈值）：`desktop` 查 `/` 与 `/var/cache` 挂载点（`>= 512 MiB` 且 inode `>= 20000`）；`cli` 查 `/home/golduser` 挂载点（`>= 256 MiB` 且 inode `>= 5000`）；
  4. TLS CA 证书存在检查（`/etc/ssl/certs/ca-certificates.crt` 非空）与合理系统时钟初检（年份 `>= 2024`，异常记录明确提示）；
  5. `target` 含 `desktop` 时，前置执行 `dpkg --audit` 与 `apt-get check`，既有异常直接报 `dpkg_preexisting_dirty` 中止。

---

## 5. 控制器全路由互斥、API 契约与前端交互（闭环 P1-11 / P1-12 / P2-01 / P2-02 / P2-03）

### 5.1 全路由公共门禁与统一判定顺序（闭环 Review v2 §3.2）
在 `DebianController` 中提取公共门禁 `_guard_maintenance_and_recovery(name, vm_id, vm_state, status, op, *, route)`，并在**全部变更入口**调用：
- `action()`（所有 action）、`bind_vpn()`、`save_shares()`、`set_clipboard()`、`delete_vm()`（`delete_vm` 另在获取删除操作前与最终目录移入 `.trash` 前锁内复核无未决事务）。

**统一优先级判定顺序**（彻底消除正常升级中被误判 `recovery_required` 的 bug）：
1. **活跃维护或有效维护预约**（`op` 为 `upgrade-claude` 或活跃 `status['maintenance_mode'] == 'upgrade-claude'`）→
   - `start` / `upgrade-claude` 返回 `409 upgrade_in_progress`；
   - `open-vnc` / `copy-vnc-password` / `reveal-vnc-password` / `shutdown` / `bind-vpn` / `save-shares` / `set-clipboard` / `delete` 返回 `409 maintenance_mode_active`；
   - `force-stop`（带 `confirm_name == name`）：若 `can_force_stop` 为假（预约尚未写 PID 或处于 `rolling_back` / `cleanup_pending`）返回 `409 force_stop_unavailable`，否则放行强停；
2. **无活跃实例但存在未决 `claude-upgrade-transaction.json`** →
   - 仅放行 `action='recover-upgrade'`；
   - 其余所有变更路由（`start`、`upgrade-claude`、`delete`、`bind-vpn`、`save-shares`、`set-clipboard`）一律返回 `409 recovery_required`；
3. **普通运行状态及能力门禁**（`stopped`、`vpn_configured`、`_launcher_supports_capability(..., 'upgrade-claude')`、真实 `golden_status()` 字段）。

### 5.2 跨进程临界区预约互斥（`control.lock`，闭环 Review v3 P1-11）
- 在每个 VM 目录下引入专用短时跨进程控制锁 `vdir / 'control.lock'`（`0600`、`O_NOFOLLOW`，与长周期的 `run.lock` 分离）：
  - **`_spawn_launcher()`** 全程在独占持有 `control.lock` 的同一临界区内完成：① 复核 `run.lock` 未被占用；② 复核无未决 `claude-upgrade-transaction.json`；③ 复核 `status.json` 中不存在其他未过期预约（`state == 'starting'` 且距 `started_unix < 5s` 且 `run_instance_id` 不同）；④ 原子写入带本实例 `run_instance_id` 的 `status_reservation`；⑤ 启动 `debian_launcher.py`（传入 `--run-instance-id <id>`），然后释放 `control.lock`；
  - 若 `subprocess.Popen` 失败，在重新持有 `control.lock` 下**仅当当前 `status.json` 仍属于本 `run_instance_id` 时**才回写失败状态，绝不覆盖新预约；
  - **`debian_launcher.py`** 持 `run.lock` 后亦获取短时 `control.lock` 核验 `status.json` 归属（若传入 `--run-instance-id` 且当前 `status.json` 已被更新的合法实例取代，迟到 launcher 立即退出不写盘）；
  - **独立配置变更路由**（`bind_vpn`、`save_shares`、`set_clipboard`、`delete_vm`）在关键写入/状态核查点同样获取 `control.lock` 复核无活跃维护预约与未决事务，彻底消除双控制器交错写入窗口；
  - **`recover-upgrade` 为未决事务门禁的显式例外**：获取 `control.lock` + `run.lock` 后确认**无活跃 VM/launcher/有效预约且确实存在未决事务**（若无未决事务则返回 `409 wrong_state`），在双锁保护下执行 §3.5 幂等恢复，避免与并发启动或配置写入竞争。
- Windows `forcestop.request` / `shutdown.request` 携带 `run_instance_id`；launcher 持 `run.lock` 启动前先清理旧请求文件，防止跨运行误触。

### 5.3 `last-claude-upgrade.json` 完整交叉语义校验（闭环 P0-03 & P2-01）
读取与提交前校验均强制满足：
1. 普通文件、非 symlink/reparse、大小 `<= 65536` 字节；
2. `type(version) is int and version == 1`（拒绝 `bool`）；键集合严格等于白名单；
3. `result_id` 匹配 `^[0-9a-f]{12}$`；`started_at <= finished_at`（ISO-8601 UTC 可解析）；
4. `target` ∈ `{'all', 'desktop', 'cli'}` 与组件状态严格交叉一致（同步约束 `commit_allowed` 中的 `result_semantically_consistent`）：
   - `target == 'desktop'` ⇒ `desktop.status != 'skipped'` 且 `cli.status == 'skipped'`；
   - `target == 'cli'` ⇒ `cli.status != 'skipped'` 且 `desktop.status == 'skipped'`；
   - **`target == 'all'` ⇒ 提交路径（`ok` / `already_latest` / `partial`）下 `desktop.status != 'skipped'` 且 `cli.status != 'skipped'`（绝不允许漏跑任一组件仍判 `ok`！）**；
5. `overall_status` 与组件状态、`error_code`、`disk_outcome` 交叉一致：
   - `overall_status == 'ok'` ⇒ 无组件 `failed`、对应目标均非 `skipped`、至少一项 `updated`、`error_code is None`、`disk_outcome == 'committed'`；
   - `overall_status == 'already_latest'` ⇒ 无组件 `failed`/`updated`、对应目标均非 `skipped`、`error_code is None`、`disk_outcome == 'committed'`；
   - `overall_status == 'partial'` ⇒ `target == 'all'`、`desktop.status in ('updated', 'already_latest')`、`cli.status == 'failed'`、`error_code == 'cli_upgrade_failed'`、`disk_outcome == 'committed'`；
   - `rolled_back == (disk_outcome == 'rolled_back')`；且 `rolled_back is True` 时必须 `backup_created is True`。

### 5.4 前端精确区分 `recovery_required`、`cleanup_commit` 与 `cleanup_rollback`（闭环 P2-02 / P2-03）
- API 暴露 `upgrade_recovery_mode`: `None | 'rollback_or_recover' | 'cleanup_commit' | 'cleanup_rollback'`（由事务日志的 `state` 与 `outcome_decision` 派生）：
  - `cleanup_commit`（已提交但临时备份待清理）：卡片主按钮为 **「清理升级临时备份」**（调用 `recover-upgrade`），提示「升级已提交完成，点击清理残留临时备份后即可正常启动」；
  - `cleanup_rollback`（磁盘已回滚完成但临时快照待清理）：卡片主按钮为 **「清理残留备份」**（调用 `recover-upgrade`），明确提示「磁盘已恢复至升级前状态，点击清理残留快照即可正常启动」；
  - `rollback_or_recover`（待回滚或恢复失败）：卡片主按钮为 **「恢复升级前磁盘」**（调用 `recover-upgrade`），明确提示磁盘待恢复并锁定普通启动。
- 错误文案完全诚实（闭环 P2-03）：
  - `backup_failed`：「升级前磁盘备份失败，已中止升级（如存在未完成恢复点请按提示清理）」
  - `backup_cleanup_failed`：「事务已结束，但临时备份清理失败，请点击清理临时备份」
  - 仅在 `disk_outcome === 'rolled_back'` 时拼接「，已自动回滚至升级前状态」。
- 维护开始时立即 `hideRevealedPassword(vm.name)`；按 `(vm.name, result_id)` 记录横幅关闭；全文本节点渲染（零 `innerHTML`）；同步更新 `cardModel(vm)` 与侧栏签名。

---

## 6. 变更文件与发版/回退计划

- **功能实现提交**：
  1. `debian_upgrade_tx.py`（新增：事务日志、跨平台恢复点管理、回滚与 `recover-upgrade` 幂等恢复、`last-claude-upgrade.json` 严格校验）
  2. `GoldDebianVM.swift`（`serialDrainGroup` 退出前串口排空 + `fsync`）
  3. `qemu_net_relay.py`（`QmpClient` 保留并排空 `SHUTDOWN` 异步事件，提供 `saw_guest_shutdown`）
  4. `debian_launcher.py`（`LAUNCHER_CAPABILITIES` 新增 `'upgrade-claude'`、三路独立模式分派、`_UpgradeSerialParser` `|` 协议解析与终态后截断监测、`_build_claude_upgrade_boot_script`、协调单调超时预算、真实机密擦除追踪、直接启动事务门禁）
  5. `debian_engine.py`（全路由公共维护/恢复门禁、`upgrade-claude` 严格白名单与 `recover-upgrade`、跨控制器预约保护、`state()` 与 `_recover_orphaned()` 集成）
  6. `static/debian.js`（菜单入口、确认弹窗、全阶段徽章、区分 `cleanup_commit`/`rollback_or_recover`、结果横幅与 `cardModel`/侧栏同步）
  7. `tests/test_debian_inplace_claude_upgrade.py` & `tests/test_debian_ui_regressions.js`
- **版本号更新提交（独立 commit）**：`v1.7.20` (Build `36`) → `v1.7.21` (Build `37`)（`manager.py`、`bootstrap.py`、`install_app.py`、`debian_artifacts.py`、`windows/GoldVMManager/GoldVMManager.csproj`、`windows/installer.iss` 及版本断言测试）。
- **安全降级前置条件**：降级回 `v1.7.20` 前必须先完成全部升级事务且无未决 `claude-upgrade-transaction.json` 或残留快照。

---

## 7. 完整验收测试矩阵（T-01…T-25）

| 编号 | 类别 | 验证场景 | 必须满足的预期 |
|---|---|---|---|
| **T-01** | 控制器正向 | `stopped` + `vpn_configured=True` 提交 `upgrade-claude`（`all`/`desktop`/`cli`/缺省） | 202 返回，写维护预约与 `run_instance_id`，launcher 收到维护参数 |
| **T-02** | 白名单与门禁 | 非 `stopped`、未绑 VPN、非法 `target`、携带 `network_mode`/`headless`/`confirm_name`、旧 launcher | 写预约与磁盘操作前分别拒 `409`/`400`/`launcher_outdated` |
| **T-03** | 全路由互斥 | 维护活跃/预约/回滚/`recovery_required` 调 `start`/`upgrade-claude`/`open-vnc`/`copy-reveal-vnc`/`shutdown`/`bind-vpn`/`save-shares`/`set-clipboard`/`delete` | 按统一顺序返回 `upgrade_in_progress`/`maintenance_mode_active`/`force_stop_unavailable`/`recovery_required` |
| **T-04** | 维护隔离路径 | 多 RW 共享 + `gold-headless/autostart` 下维护启动（macOS VZ + Windows QEMU） | macOS 无用户 `--share gvm-s*` / `gvm-vnc`；Windows 零 `LoopbackShareServer`、`host_share_port=None`；`seed.iso` 走 `/usr/local/bin/gold-upgrade-claude.sh`；不执行 `autostart` |
| **T-05** | 不可信源/路径 fail-closed | 已有 keyring/sources 为 symlink/非 root 属主/多硬链接、多主密钥、空文件、错误指纹、重复冲突源、非预期删包、候选降级 | 全部 fail-closed（`gpg_fingerprint_mismatch`/`apt_source_conflict`/`apt_signature_failed`），不进依赖回退 |
| **T-06** | CLI 隔离与验码 | `target=desktop` 不触碰 CLI；CLI 下载失败旧二进制仍在报 `cli_upgrade_failed`；`--version` 阻塞 15s 超时；HOME 满报 `guest_disk_full`；`curl --disable` 忽略 `.curlrc`；零 root 写 HOME | 全部断言通过 |
| **T-07** | Mihomo 与机密擦除 | 维护 Mihomo 仅落 `/run`；代理退出/不可达中止无直连；Windows QMP 弹盘失败或 macOS 删暂存失败不假报 `secrets_wiped=True` | 全部断言通过 |
| **T-08** | 串口流式解析与排空 | 终态跨 64KB chunk + 客机立刻退出；错误 nonce/非法阶段回跳/控制字符；macOS 触及 8 MiB / Windows 64 MiB | 退出后尾部排空捕获；非法/截断否决提交并回滚 |
| **T-09** | 备份 fail-closed | macOS `cp -c` 失败/超时、宿主机磁盘满、Windows 快照失败/同名未知快照/不支持的 raw 磁盘 | VM 子进程从未启动，返回 `backup_failed`/`host_disk_full`/`unsupported_disk_format` |
| **T-10** | 掉电事务恢复 | 备份后未启动中断；写盘中中断后 `status.json` 被普通启动预约覆盖；孤儿回收后存在未决事务 | 独立事务日志准确阻止普通启动，`recover-upgrade` 幂等恢复 |
| **T-11** | 提交谓词与强停 | 收到 `ok`/`partial` 后强停/关机超时/`rc!=0`/无 QMP `SHUTDOWN`；`all` 目标下漏跑组件（`desktop=updated, cli=skipped`）仍报 `ok`；慢启动 `120s` + 子进程忽略 `SIGTERM` 吃满 `--kill-after=10` 边界；`dpkg_broken`；正常 `ok`/`already_latest`/`partial` | 异常与漏跑组件全否决并回滚；扣减 `usable = rem - 15` 后仍严格不超宿主截止时间；仅全谓词通过才提交 |
| **T-12** | 旧模板可信自愈 | 合法缺失 keyring/sources + 空 APT 列表；Desktop 需新增官方 Debian 依赖；升级前 `dpkg` 已损报 `dpkg_preexisting_dirty`；`cli` 单目标缺 `gpg` 仍可运行 | 合法缺失经可信指纹自愈成功；其余均符合契约 |
| **T-13** | 历史结果语义校验 | `last-claude-upgrade.json` 损坏/超 64 KiB/symlink/`bool` 版本/时间倒挂/组件与 `overall` 冲突 | 安全忽略不阻塞 `state()` |
| **T-14** | 前端 UI 回归 | 弹窗、无 VPN 提示、运行中指引、全阶段徽章、清 `revealedPasswords`、预约/回滚禁强停、`result_id` 去重关闭、诚实 `disk_outcome` 文案 | Node 回归测试全通过，零 `innerHTML` |
| **T-15** | 全量门禁 | 全量 Python `unittest` + Node JS 测试 + `py_compile` + `scripts/check_commercial_isolation.py` | 0 失败，`COMMERCIAL_ISOLATION_GATE_OK` |
| **T-16** | Windows 写前快照与刷盘边界 | `preparing_backup` 阶段 `snapshot -c` 掉电/未记录 `snapshot_id` 但存在同名快照；目录/文件 `FlushFileBuffers` 失败；`commit_pending` 与删快照间断电；同 backing 链但 `orig_disk_file_id` 异盘不匹配 | 未录 `snapshot_id` 严禁自动删快照；刷盘失败中止且不删唯一恢复点；异盘不匹配转 `recovery_required` |
| **T-17** | macOS 替换后掉电重放 | `rollback_pending` 下 `os.replace()` 成功后掉电（`backup_path` 消失且 `disk_path.st_ino == backup_inode`） | `recover-upgrade` 识别已恢复磁盘并幂等收尾，不误判丢失备份 |
| **T-18** | 写摘要失败重放 | 提交/回滚完成后写入 `last-claude-upgrade.json` 失败 | 从事务 `pending_summary` 重建摘要，不重复破坏性磁盘操作 |
| **T-19** | `recovery_required` 边界 | `recovery_required` 重复重试、备份真实缺失、磁盘 inode 异常变化 | 可恢复则安全闭环，证据不足则持续锁定绝不误删 |
| **T-20** | 终态后串口异常 | 收到合法终态后发生 macOS 8 MiB 截断、重复/冲突第二终态或异常退出 | 仍否决提交并触发回滚 |
| **T-21** | Debian epoch 串口往返 | 版本含 `1:0.15.2~rc1+deb13u1` 经 `|` 协议完整往返 | 无字段个数歧义，`dpkg --compare-versions` 方向正确 |
| **T-22** | APT 多来源与信任覆盖防护 | 第三方源提供同版本 `claude-desktop`、既有 `/etc/apt/preferences`、客机既有源含 `Trusted: yes`/`[trusted=yes]`、部分索引刷新失败 | Stage 2 使用纯净官方 Debian 源（忽略客机源与信任覆盖），部分刷新拒装，仅安装经 Stage 1 `CAND_SHA256` 校验通过的 `.deb` |
| **T-23** | 跨控制器 `control.lock` 与持锁恢复 | 双控制器交错预约、迟到 launcher 携带过期 `run_instance_id`、直接 CLI 调用普通 launcher 存在未决事务、独立配置路由并发写入、持 `control.lock`+`run.lock` 执行 `recover-upgrade` 恢复未决事务 | `control.lock` 串行化预约与配置写入，迟到 launcher 拒启，直接 launcher 复核事务拒启，`recover-upgrade` 正向持锁恢复成功 |
| **T-24** | 工具/子进程存活保护 | `qemu-img` 超时残留、launcher 被杀但 helper/QEMU 存活 | `poll() is None` 期间绝对禁止回滚、替换或删恢复点 |
| **T-25** | `cleanup_pending` 来源与文案区分 | 分别构造提交后与回滚后 `cleanup_pending` | 提交来源仅清理不回滚、前端按钮「清理升级临时备份」；回滚来源仅清理快照、前端按钮「清理残留备份」且提示磁盘已恢复 |
