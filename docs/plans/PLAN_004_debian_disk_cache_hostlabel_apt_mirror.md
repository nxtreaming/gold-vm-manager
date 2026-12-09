# PLAN_004（v2.0）：修复 Debian 13 磁盘缓存 I/O 失败、前端 `hostLabel` 未定义、国内 APT 镜像源漏匹配与失败诊断加固（v1.7.14）

- **版本目标**：`v1.7.14`（Build `29`）
- **开发分支**：`fix/v1714-debian-disk-cache-ui-mirror`（基于最新 `origin/main` `e3929b3` / `v1.7.13`）
- **覆盖平台**：macOS 14 / 15 / 26（Apple Silicon Virtualization.framework / WKWebView）与 Windows 10/11 x64（WHPX QEMU / WebView2）
- **范围声明**：纯开源底座 `gold-vm-manager` 缺陷修复与回归测试，**不触碰任何商业扩展代码或私密路径**；不改变 Windows/macOS 壳层安全边界、不放宽网络隔离策略。
- **v2.0 修订记录**：逐条吸收第一轮独立方案审查全部 **2 高危（H-1~H-2）、7 中危（M-1~M-7）与 12 低危（L-1~L-12）**：
  - `H-1`：失败 trap 改为命名函数 `gvm_on_exit()`，开头 `set +eu; set +o pipefail`，严格执行 **纯内建先落终态标记 → 纯内建看门狗 → 尽力诊断 → sync → poweroff**；
  - `H-2`：验收矩阵补齐真机与真实执行项 `E-1..E-5`、明确「先红后绿」基线记录、`T-3` 实跑 `debian_builder` 真实生成脚本并声明 bash/平台执行策略；
  - `M-1`：已从钉死 Debian 13 镜像实测确认 `/etc/fstab` 含 `rw,discard,errors=remount-ro`，将 `.cached` 定性为经验性规避措施并叠加客机构建期 `remount,nodiscard` + 封盘前 `fstrim` + **ext4/dmesg 构建完整性闸门**；
  - `M-2`：补全 `ensure_helper_binary()` 并发文件锁、编译参数入回执、`swiftc` 不可用策略（构建 fail-closed、存量 VM 启动带告警回退旧已签二进制）与 Windows 零触发测试；
  - `M-3 / M-5`：镜像正则改为无花括号无反斜杠且去注释、锚定行首行尾的 `URIs: mirror[+]file:(/|///)etc/apt/mirrors/debian[.]list([[:space:]]|$)`，并从钉死镜像提取真实 fixture；
  - `M-4`：客机上报 `apt_mirror_effective`（`active`/`inactive`/`fallback`/`official`），宿主机新增只增不改的 `apt_mirror_effective` 字段并在未激活时展示提示、重写准确 WARNING 文案；
  - `M-6`：macOS 客机内核日志独立写入 `/mnt/gvm-out/kernel.log`（彻底杜绝与 `tee` 双写 `build.log` 覆盖）并纳入 `diagnostics.py` 脱敏导出；采用「前 10 行 + 后 20 行 + 行宽截断 300 字符」保留首条根因错误；宿主机串口标记正则严格锚定行首 `^`；
  - `M-7`：核实商业侧线上最新已钉住 `v1.7.13`（`v1.0.3`），记录 `hostLabel` 引入提交 `cd0d1b8`（影响 `v1.7.11`–`v1.7.13`），建立 `v1.7.14` 发布后 24 小时内同步商业安装器与触达存量用户的明确跟进项。

---

## 一、问题背景与实测证据

基于 `v1.7.13` 脱敏诊断导出包、真实 macOS 15.8.3（Apple Silicon, arm64, 16 GiB RAM, 162.4 GiB 可用磁盘）用户复现反馈，以及对钉死 Debian 13 云镜像（`debian-13-genericcloud-arm64-20261130-2678.tar.xz`）的实测解包核查，确认以下 3 个独立缺陷及 1 项失败诊断加固点：

1. **P0 · 前端按钮无响应（`ReferenceError: hostLabel is not defined`）**
   - **引入与影响范围**：提交 `cd0d1b8`（合入 `v1.7.11`），影响 **`v1.7.11` – `v1.7.13`**。
   - **源码定位**：`static/debian.js:149` 定义的函数名为 `function hostName()`（第 1296 行正常调用），但第 **501 行**（准备/重建 Debian 母镜像弹窗代理端口提示）和第 **869 行**（删除 Debian 虚拟机确认弹窗描述）误调用了不存在的 `hostLabel()`，点击按钮直接抛 `ReferenceError` 导致弹窗无法打开。
   - **静态缓存核实（L-4）**：已核实 `manager.py:1597` 对全部静态资源（含 `/debian.js`）统一返回 `Cache-Control: no-store`，升级后 WKWebView / WebView2 不会滞留旧脚本。

2. **P0 · macOS 15.x 构建 Debian 13 母镜像解包阶段突发 `Input/output error`**
   - **实测现象**：同一台 macOS 15.8.3 机器重试 25+ 次，352 MB APT 包均正常下完，但在 `dpkg --unpack` 密集小文件写入阶段（第 217 个包 `libgs10`）突发 `Input/output error`，随后 `dpkg-split`、`/var/lib/dpkg/status-new`、`/usr/bin/sync` 全部报 `Input/output error`（客机 ext4 根分区掉盘/只读）。
   - **镜像实测证据（M-1）**：解包钉死镜像 `debian-13-genericcloud-arm64-20261130-2678.tar.xz` 实测确认 `/etc/fstab` 挂载选项为：
     ```text
     UUID=3306ad12-bf8d-44b2-9b56-1a575ff4fa13 / ext4 rw,discard,errors=remount-ro,x-systemd.growfs 0 1
     ```
     可见根分区默认启用了同步在线 `discard` 与 `errors=remount-ro`。在 macOS 15（Sequoia）上，`GoldDebianVM.swift:160` 的双参构造默认采用 `cachingMode: .automatic, synchronizationMode: .full`；在 APFS 稀疏 raw 镜像上，密集 `dpkg` 解包与 ext4 预分配块释放触发的 discard/块请求与 `.automatic` 路径存在高概率 EIO 风险（**待证实假说**：待在复现机上抓取一次 `v1.7.13` 失败期完整 `dmesg` + `lsblk -D` 最终确认出错块命令类型）。
   - **经验性规避与对照证据**：在复现机上独立对照仅将主盘缓存模式从 `.automatic` 改为 `.cached`、保留 `synchronizationMode: .full`，构建稳定跑至 100% 且 Claude Desktop/Code 均安装成功（业界如 Tart 对 Linux 客机亦默认 `.cached`）。本次采取 **宿主机 `.cached` 规避 + 客机构建期 `remount,nodiscard` + 封盘前 `fstrim` + ext4 完整性闸门** 的双层纵深防护。
   - **Windows 侧核实（L-7）**：已核实 `debian_builder.py:1217` 与 `debian_launcher.py:1002` 中 QEMU `-drive` 未指定 `cache=unsafe`（使用 QEMU 默认 `writeback`），不受 Apple Virtualization.framework 该问题影响。

3. **P1 · Debian 13 国内 APT 镜像源（USTC / NJU / SJTU / TUNA / Aliyun）静默回退海外官方源**
   - 实测解包 `debian-13-genericcloud-arm64-20261130-2678.tar.xz` 确认 `/etc/apt/sources.list.d/debian.sources` 原文使用**三斜杠**：
     ```text
     URIs: mirror+file:///etc/apt/mirrors/debian.list
     URIs: mirror+file:///etc/apt/mirrors/debian-security.list
     ```
   - `debian_builder.py:942` 写死了单斜杠 `grep -q "mirror+file:/etc/apt/mirrors/debian.list"`，导致所有 5 个国内 APT 镜像源 100% 误判并静默回退 `deb.debian.org`，且 `template.json` 仍按用户选择记录为国内镜像，造成静默失真。

4. **P2 · 母镜像构建失败缺少客机内核错误摘录与原子终态保护**
   - 原 `EXIT` trap 仅记录 `stage rc` 且 macOS 路径依赖外部命令 `mv` 重命名 `failed.tmp -> failed`；当根分区 EIO 导致外部命令无法执行时存在丢终态标记或无法定位内核块错误的风险。

---

## 二、精确修复方案

### 2.1 修复 `static/debian.js` 未定义的 `hostLabel()`（P0）

- **改动位置**：`static/debian.js` 第 501 行与第 869 行，将 `${hostLabel()}` 改为 `${hostName()}`。
- **平台未知行为明确（L-1）**：`isWindowsHost()` 优先读取 `cachedHostPlatform`（来自 `/api/state` `capabilities.host_platform`），次选 `lastData?.engine?.platform`，两者均未就绪时默认返回 `'Mac'`（符合 macOS 主平台预期，测试覆盖 `capabilities.host_platform`、`engine.platform` 及未知三态）。
- **防回归测试（`tests/test_debian_ui_regressions.js`，关闭 L-1/L-2/L-3）**：
  1. 静态扫描 `static/*.js` 与 `static/index.html`：断言零 `hostLabel`、零未声明的裸函数调用（扫描非属性访问 `(?<![.\w$])ident\(` 对照定义集与精确浏览器/ES 内置白名单，而非仅扫 `${ident()}`）且零新增内联 `onclick=`；
  2. 在独立全新 `node:vm` 沙盒上下文中（每个平台/用例隔离 `cachedHostPlatform` 状态）加载真实 `static/debian.js`，通过**真实 UI 入口**（点击「准备/重建 Debian」按钮与 VM 卡片「删除」按钮）驱动 `openModal`，正向断言弹窗 DOM 被创建、零 `ReferenceError`、描述与提示分别准确包含 `'Mac'` 与 `'Windows 电脑'`。

### 2.2 磁盘缓存规避、双层 `nodiscard` 防护与完整性闸门（P0，关闭 M-1 / L-6 / L-7）

1. **宿主机 `GoldDebianVM.swift`（规避措施 + 现场回滚开关）**：
   - 新增可选命令行参数 `--disk-cache cached|automatic`（非法值 exit 2），默认 **`cached`**（为现场应急回滚留开关，无需改代码重编）；
   - `GoldDebianVM.swift:160` 读写主盘显式调用 4 参构造（macOS 12+ 原生可用，编译目标 `arm64-apple-macos14.0`）：
     ```swift
     let mainDisk = try VZDiskImageStorageDeviceAttachment(
         url: URL(fileURLWithPath: opts.diskPath),
         readOnly: false,
         cachingMode: opts.diskCacheMode, // 默认 .cached
         synchronizationMode: .full
     )
     ```
   - `GoldDebianVM.swift:163` 只读 `seedISO` 顺手显式写 `cachingMode: .cached, synchronizationMode: .none`（不依赖系统默认值）；
   - `CleanVMInstaller.swift:426` 经核实仅用于 macOS（APFS 客机）恢复安装，保持不动。
2. **客机构建期双层防护与完整性闸门（`debian_builder.py`）**：
   - 在 `gold-build-golden.sh` 启动阶段执行 `mount -o remount,nodiscard / 2>/dev/null || true`（缓解密集 `dpkg --unpack` 期间同步在线 discard 冲击）；
   - 构建收尾清空缓存后执行 `fstrim / 2>/dev/null || true`（一次性回收稀疏空间）；
   - **构建完整性闸门（封盘硬门槛）**：在写入 `BUILD_OK` / `GVM_BUILD_OK` 之前，检查所有 `/sys/fs/ext4/*/errors_count` 必须为 `0`，且 `dmesg -l err,crit,alert,emerg 2>/dev/null` 中不得出现 `EXT4-fs error|Buffer I/O error|I/O error.*vd`；任意不满足即输出明确错误并 `exit 1`，绝不把带隐性文件系统损坏的盘封成母镜像；
   - 已核实 `debian_builder.py` 每次构建均在全新临时 `work` 目录从钉死云镜像重新解压铺盘，绝不复用失败残留磁盘。

### 2.3 `ensure_helper_binary()` 并发锁、回执完整性与 `swiftc` 失败策略（关闭 M-2）

在 `debian_artifacts.py:ensure_helper_binary()` 补齐以下强语义：
1. **并发互斥锁**：持 `pcompat.file_lock(build_dir / '.GoldDebianVM.build.lock', blocking=True)` 包裹「二次校验回执 → 编译 → 签名 → `os.replace` → 写回执」全过程；多个 VM 同时启动或构建并发触发时，后到进程拿到锁后二次校验命中新回执，**只编译一次**。
2. **完整回执字段**：`GoldDebianVM.receipt.json` 记录 `source_sha256`、`entitlements_sha256`、`compile_args_sha256`（涵盖 `swiftc` 目标平台与编译参数）与 `binary_sha256`；任意缺失、二进制被删/被截断或参数变化均触发重编。
3. **原子替换安全**：继续采用同目录 `tempfile.mkstemp` → `swiftc -O` → `codesign` → `chmod 0700` → `os.replace`，绝不原地覆写正在运行的已签名二进制（不会触发 macOS 强杀运行中 VM）。
4. **`swiftc` 不可用 / 编译失败分级策略**：
   - 新增参数 `allow_stale_fallback: bool = False`：
     - **母镜像构建（`debian_builder.py`）与工具准备（`debian_engine.py`）**：`allow_stale_fallback=False`（**fail-closed**，拒绝使用旧 `.automatic` 二进制构建母镜像，返回 `swift_compile_failed` 并保留原旧二进制与旧回执不被破坏）；
     - **启动存量 Debian VM（`debian_launcher.py`）**：`allow_stale_fallback=True`；当且仅当旧 `GoldDebianVM` 二进制与旧回执通过完整 `_verify_regular_owned` + `binary_sha256` + `entitlements_sha256` 核验时，若因 macOS 升级导致 Xcode CLT 临时不可用，则向日志输出明确告警（`stale_helper_binary_fallback`）并允许以旧二进制启动存量 VM，避免锁死用户存量机器；
   - 编译失败路径严格在 `finally` 清理临时文件，旧二进制与旧回执原封不动。
5. **启动超时与运行中 VM 提示**：
   - `debian_launcher.py` 启动阶段等待逻辑覆盖首次重编耗时（`ensure_helper_binary` 上限 180s，已在 `start` 状态机 `starting` 阶段内执行，不触发短超时误杀）；
   - 发行说明明确提示：「升级至 `v1.7.14` 后，正在运行的 Debian 虚拟机需重启一次以生效新磁盘缓存策略，首次启动会自动重编辅助引擎（约数秒）」。
6. **Windows 平台隔离**：Windows 上 `debian_launcher.py` / `debian_builder.py` / `debian_engine.py` 走 QEMU 分支，绝不调用 `ensure_helper_binary`（补单测显式断言）。

### 2.4 修复 Debian 13 国内 APT 镜像源匹配与实际生效状态上报（P1，关闭 M-3 / M-4 / M-5 / L-8）

1. **零花括号、零反斜杠、去注释、锚定行首行尾的镜像检测（M-3 / M-5）**：
   - `debian_builder.py` 生成的 `mirror_setup` 采用：
     ```bash
     _clean_sources="$(sed 's/#.*//' /etc/apt/sources.list.d/debian.sources 2>/dev/null || true)"
     _has_main=0; _has_sec=0
     printf '%s\n' "$_clean_sources" | grep -qE '^[[:space:]]*URIs:[[:space:]]*mirror[+]file:(/|///)etc/apt/mirrors/debian[.]list([[:space:]]|$)' && _has_main=1
     printf '%s\n' "$_clean_sources" | grep -qE '^[[:space:]]*URIs:[[:space:]]*mirror[+]file:(/|///)etc/apt/mirrors/debian-security[.]list([[:space:]]|$)' && _has_sec=1
     ```
   - 特点：不含 `{}`（永不被 Python f-string 误求值）、不含 `\`（Python 3.12+ 零 `SyntaxWarning`）、跳过 `#` 注释行、拒绝 `mirror+file://etc/...` 与 `debian.list.bak`、同时校验主源与安全源。
   - **准确 WARNING 文案（M-4 #4）**：当文件缺失或 `_has_main`/`_has_sec` 不满足时，明确输出缺失的具体文件或 `debian.sources` 中未匹配到的具体 URI 项，不再笼统打印 `/etc/apt/mirrors/*.list unavailable`。
2. **幂等备份、可写检测与重试对齐（L-8）**：
   - 仅在备份不存在时拷贝 `/root/.gold-apt-mirrors.orig/{debian,debian-security}.list`（防止重复执行覆盖原备份）；
   - 镜像路径的 `apt-get update` 对齐官方路径 3 次重试；
   - 镜像安装失败准备回退官方源前，先用 `touch /tmp/.gvm-rw-check && rm -f /tmp/.gvm-rw-check` 验证根分区可写；若根分区已只读/EIO 则立即失败，不再白白重下 352 MB；
   - 收尾已含 `apt-get clean && rm -rf /var/lib/apt/lists/*`，确保 `/var/lib/apt/lists/` 无镜像主机名残留。
3. **客机上报实际镜像状态 + 宿主机可观测字段（M-4）**：
   - 客机状态枚举：`official`（用户选官方源）、`active`（所选国内镜像激活并完成）、`inactive`（检测条件未满足，从头走官方源）、`fallback`（镜像激活后中途回退官方源）；
   - macOS 客机写入 `/mnt/gvm-out/mirror-state.txt`，Windows 客机输出行首锚定标记 `GVM_MIRROR_STATE=<nonce> <state>`；
   - 宿主机在 `template.json`、`golden-build.json`（含 `GET /api/debian/state`）与 `download-diagnostics.jsonl` 新增只增不改字段 **`apt_mirror_effective`**（保留原 `apt_mirror` 表示用户选择，零迁移成本）；
   - 前端进度/完成提示：当用户选择了国内镜像但 `apt_mirror_effective` 为 `inactive` 或 `fallback` 时，在界面给出温和提示（「所选国内镜像未生效，已自动回退官方源完成」）。
4. **双架构真实 Fixture 与升级清单（M-5）**：
   - 从本机钉死的 `debian-13-genericcloud-arm64-20261130-2678.tar.xz` 原样提取 `debian.sources`、`debian.list`、`debian-security.list` 与 `fstab` 作为测试 fixture（旁注镜像文件名与 SHA-256），并在测试中运行 `debian_builder` **真实生成脚本**的对应段落；
   - 若 amd64 镜像未在本机缓存，记录其官方版本批次与 arm64 同源（Debian 13 `20261130-2678` 统一 deb822 模板），并在 Windows CI/真机 `E-3` 实测校验；把「升级钉死镜像版本时重新提取 fixture」写入发布检查清单。

### 2.5 失败 `EXIT` Trap 重构与独立内核日志采集（P2，关闭 H-1 / M-6）

1. **命名函数 + 严格执行顺序（H-1）**：
   - 将单引号一行 trap 重构为清晰命名函数 `gvm_on_exit()` 并 `trap gvm_on_exit EXIT`，函数首行强制 `set +eu; set +o pipefail`；
   - **关键路径顺序（先落标记 → 再起看门狗 → 再尽力诊断 → 最后同步断电）**：
     1. **纯内建先落终态标记**：
        - macOS：`printf '%s %s\n' "${stage:-unknown}" "$rc" > /mnt/gvm-out/failed 2>/dev/null || true`（纯 bash 内建直接落盘，不依赖外部 `/usr/bin/mv`）；
        - Windows：`printf '\nGVM_FAILED=%s %s %s\n' "$BUILD_NONCE" "${stage:-unknown}" "$rc" > /dev/ttyS0 2>/dev/null || true`；
     2. **纯内建后台看门狗（15 秒强制断电兜底）**：
        - 在 GNU bash 4+（Debian 13 为 bash 5.2）下通过 `coproc` 管道 + `read -t 15` 纯内建等待（零外部命令、零磁盘读取、零 CPU 空转，即使 stdin 为 `/dev/null` 也精确等待 15 秒），到期直接通过内建写 `/proc/sys/kernel/sysrq` 与 `/proc/sysrq-trigger` 强断电，确保后续任何一步因块设备挂死也不会无限阻塞（低版本 bash 测试环境回退受控等待）；
     3. **尽力采集客机内核错误（不竞写 `build.log`，保留首条根因错误，M-6）**：
        - 通过 `timeout -k 2 3 dmesg -T -l err,crit,alert,emerg 2>/dev/null` 采集，提取 **前 10 行 + 省略分隔线 + 后 20 行**（若总行数 <= 30 则全部保留），单行截断至 300 字符；
        - 标题采用中性措辞：`--- guest kernel messages (err+), may be unrelated ---`；
        - **macOS**：同步写入独立文件 `/mnt/gvm-out/kernel.log`（绝不与 `tee` 竞争写 `build.log`），同时直接重定向输出一份到 `/dev/hvc0`；宿主机 `_preserve_failure_logs()` 保存为 `debian-golden-<job>-kernel.log`，`diagnostics.py:_BUILD_LOG_TAGGED_RE` 扩展为 `(build|serial|gvproxy|kernel)`，自动纳入脱敏导出与体积预算；
        - **Windows**：直接重定向写入 `/dev/ttyS0`（不经过 `tee`），并在诊断输出完毕后不再依赖重复标记（首条 `GVM_FAILED` 已落地）。
     4. **刷出与安全断电**：关闭标准输出等待管道排空（短延迟 <= 1s）→ `sync` → `poweroff -ff` → sysrq 兜底。
2. **宿主机串口标记解析行首锚定（M-6 #6）**：
   - 将 `debian_builder.py` 中 `ok_re`、`step_re`、`apt_re`、`fail_re` 及新增 `mirror_re` 全部改为**严格行首锚定**（`^GVM_FAILED=...` 等，去除 `(?:^|\s)`），防止任何 `dmesg` 或软件输出中夹带的 `GVM_FAILED=` 子串被误解析。

### 2.6 版本号同步与商业/存量触达跟进（关闭 M-7 / L-11）

- **开源版本同步（`v1.7.14` / Build `29`）**：
  - 全仓检索 `1.7.13` 与 Build `28` 并归类更新：`manager.py`、`bootstrap.py`、`debian_artifacts.py`、`install_app.py`（`1.7.14` / Build `29`）、`windows/installer.iss`、`README.md`、`README.en.md`（开源下载链接更新至 `v1.7.14`；商业安装器段落说明仍准确对应线上 `v1.0.3` / `v1.7.13` 直到商业同步完成）、`tests/test_clipboard_defaults.py`、`tests/test_host_tools.py`；
  - 保留项明确标注：历史诊断测试里的 `app_version='1.7.13'` 样本字段可同步更新或注明为静态夹具；`docs/plans/PLAN_003_*.md` 等历史方案文档保持原样不动。
- **商业侧带期限跟进项（M-7）**：
  - 核实商业仓 `origin/main`（`1d2194c`，tag `v1.0.3`）当前固定底座为 `1.7.13`。待开源 `v1.7.14` GitHub Release 正式发布并取得 ARM64 DMG 精确 SHA-256 与字节数后，**24 小时内**按独立商业发布流程同步商业安装器（Shell 脚本、Swift 图形安装器、官网 `goldvmmanager.com` 三处交叉核验）至 `v1.7.14`。
- **存量用户触达与发行说明要点（M-1 #7 / M-2 / M-7 / L-11）**：
  - 通过 GitHub Release Notes（触发应用内版本检查提示）、README 顶部最新下载链接与用户群同步推送；
  - Release Notes 显式包含四项提示：(1) 升级后请重启正在运行的 Debian 虚拟机；(2) 升级后首次启动将自动重编辅助引擎（耗时数秒）；(3) 国内 APT 镜像源（USTC/NJU/SJTU/TUNA/Aliyun）本版起真正生效；(4) `v1.7.13` 及更早在 macOS 15 上曾报过 I/O 只读错误的母镜像/VM 建议重建。

---

## 三、异常与安全边界

| 风险点 | 实际防护保证 |
| :--- | :--- |
| `.cached` 模式下宿主机断电一致性 | 严格保留 `synchronizationMode: .full`（客机刷盘屏障映射宿主机 `F_FULLFSYNC`），并支持 `--disk-cache` 开关应急回退 |
| 根分区已 EIO / 块设备挂死导致 trap 阻塞 | **终态标记先通过纯内建落地**；诊断最多占用受控短时，15 秒后由纯内建后台看门狗写 `/proc/sysrq-trigger` 强制断电（不依赖外部二进制） |
| `dmesg` 覆写 `build.log` 或污染串口解析 | macOS 写入独立 `kernel.log`（不碰 `build.log`）；Windows 标记行严格 `^` 行首锚定；行宽截断 300 字符、首 10 + 尾 20 行 |
| 并发重编译或 `swiftc` 失效锁死存量 VM | `ensure_helper_binary` 持文件锁 + 原子 `os.replace`；母镜像构建 fail-closed，存量 VM 启动在校验旧二进制完整时允许带告警回退 |
| 静默回退与隐性损坏母镜像封盘 | 客机上报 `apt_mirror_effective`；封盘前硬校验 `/sys/fs/ext4/*/errors_count == 0` 且无 ext4/块设备 EIO |
| 开闭源隔离边界 | 仅修改开源文件；合并前用独立本地脚本扫描全 diff，确认零闭源模块名与私密路径，关键词表不入开源仓 |

---

## 四、回滚策略

- 4 项修复彼此解耦，均支持单点 `git revert`：
  - `GoldDebianVM.swift` 可通过 `--disk-cache automatic` 现场回退，或单行回退默认参数（`ensure_helper_binary` 自动重编）；
  - `template.json` / `golden-build.json` 仅**新增** `apt_mirror_effective` 可选字段，不改旧字段结构，旧版本可无损读取。

---

## 五、验收测试矩阵（含先红后绿与真机端到端项，关闭 H-2）

> **运行环境与跳过策略**：Python 与 Node 自动化测试在 macOS 本机与 GitHub Actions（macOS + Windows）全量运行；涉及 GNU bash 5 / `timeout` 的脚本行为测试（`T-3`、`E-5`）同时兼容 macOS（自带 `bash` + Python 提供的 `timeout` 垫片/直接执行）与 Linux，**严禁在 macOS 上静默跳过**。所有新增自动化测试（`T-2`、`T-3`、`T-4`、`E-5`）均须先在未修复的 `v1.7.13` 代码上运行验证为 **FAIL（红）**，修复后转为 **PASS（绿）**，并把前后对比结果记录进合并汇报。

| 编号 | 类别 | 验证项 | 验证方式与证据留存 | 通过标准 |
| :--- | :--- | :--- | :--- | :--- |
| **T-1** | 自动化 | `GoldDebianVM.swift` 参数、编译与 `ensure_helper_binary` 并发/回退 | `swiftc -O -target arm64-apple-macos14.0` 编译检查；单元测试覆盖并发双调用仅编译一次、编译失败保留旧二进制/回执、`allow_stale_fallback` 差异行为、Windows 零触发 | 零警告编译通过；4 类单测全绿 |
| **T-2** | 自动化 | `static/debian.js` 修复 `hostLabel` → `hostName` | `tests/test_debian_ui_regressions.js`：静态全量函数引用扫描（含 `index.html`）+ 独立 `node:vm` 沙盒经真实按钮入口驱动准备/删除弹窗（覆盖 macOS / Windows / 未知三态与两类平台来源） | 先红后绿；`node --test tests/test_*.js` 全绿 |
| **T-3** | 自动化 | 国内 APT 镜像激活、上报与还原（真实脚本 + 真实镜像 Fixture） | 从钉死镜像提取真实 `debian.sources` / `debian.list` / `debian-security.list` / `fstab`；从 `debian_builder._build_golden_script()` **真实生成输出**提取 `mirror_setup` / `mirror_restore` / `mirror_verify` 执行，覆盖三斜杠激活、注释行防误判、`.bak` 防过宽、重复执行幂等、只读盘跳过回退、`apt_mirror_effective` 落盘 | 先红后绿；全部正反用例通过 |
| **T-4** | 自动化 | 完整性闸门、`kernel.log` 脱敏导出与行首锚定解析 | 单测验证 `errors_count > 0` 阻断封盘、`_preserve_failure_logs` + `diagnostics.py` 采集并脱敏 `kernel.log`、串口解析器拒绝行中 `GVM_FAILED=` 注入 | 先红后绿；全绿 |
| **E-5** | 自动化实跑 | 真实执行生成的 `gvm_on_exit` trap（macOS + Windows 两条路径） | 提取生成脚本真实运行 `gvm_on_exit`，注入 4 种假 `dmesg`（不存在 / 睡 60s / 输出 10000 行 / 行中夹带 `GVM_FAILED=`）与禁用 `mv` 模拟只读根盘 | 终态标记必先落地、耗时受看门狗/timeout 严格上限保护、输出保留首 10 + 尾 20 行且不覆写 `build.log`、解析器零误判 |
| **E-1** | 真机端到端 | 受影响 macOS 15 机型实机对照（磁盘 EIO） | 邀请原复现用户或同款 macOS 15 环境：`v1.7.14` 连续完整构建验证成功；留存构建日志与 `dmesg`（并尽量补采一次 `v1.7.13` 失败 `dmesg` + `lsblk -D` 以证伪/证实 `discard` 假说） | `v1.7.14` 连续成功、零 ext4/I/O 错误 |
| **E-2** | 真机端到端 | macOS 14 / 26 回归与存量 VM 负载 | 在本机 macOS 26 执行完整母镜像构建 + 启动存量 Debian VM 运行写入负载与重启，记录 `vm_stat` / `memory_pressure` 与 `dmesg` | 构建 100% 通过、存量 VM 重启后 `dmesg` 零 ext4 错误 |
| **E-3** | 真机端到端 | 国内镜像真实构建（含代理端口 + 直连组合） | 选至少 1 个国内镜像（如 `nju` / `ustc`）在 macOS（arm64）执行完整构建并在日志中确认 `Get:` 命中镜像域名、`mirror_verify` 通过、`template.json` 中 `apt_mirror_effective == 'active'`；Windows CI / 真机核验 amd64 镜像 | 真实命中镜像且零残留封盘成功 |
| **E-4** | 真机 / 集成 | 镜像不可达自动回退官方源 | 模拟镜像主机不可达，验证自动回退 `deb.debian.org` 构建成功且 `apt_mirror_effective == 'fallback'` | 构建成功且状态准确上报 `fallback` |
| **T-5** | 自动化 | 版本一致性、全量回归套件与闭源隔离扫描 | `python3 -B -m unittest discover -s tests -v` + `node --test tests/test_*.js` + 全 diff 闭源关键词扫描 | 零失败、零闭源残留 |
