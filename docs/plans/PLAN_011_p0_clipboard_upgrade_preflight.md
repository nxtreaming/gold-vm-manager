# PLAN_011: 剪贴板保护（G05）、升级失败保护（G04）与底座运行前自检（G02）方案

> 仓库：`gold-vm-manager`（开源底座，严格零闭源内容）
> 分支：`feat/p0-gvm-guard`（基于 `origin/main` `31513a3`）
> 范围：**G05**（剪贴板保护与定向模式）、**G04**（构建号识别、升级前兼容预检、母镜像回退保留与故障数据导出）、**G02 底座侧**（VM/Debian 只读运行前自检）
> 涉及文件范围：`clipboard_guard.py`（新增）、`debian_registry.py`、`debian_launcher.py`、`debian_engine.py`、`debian_artifacts.py`、`debian_builder.py`、`preinstall_runtime.py`、`bootstrap.py`、`manager.py`、`diagnostics.py`、`install_app.py`、`windows/build_windows_bundle.py`、`windows/installer.iss`、`static/index.html`、`static/debian.js`、`static/app.js`、`static/style.css` 及配套测试（含新增 `tests/test_clipboard_protection.py`、`tests/test_upgrade_protection.py`、`tests/test_preflight.py`）。

---

## 0. 背景与痛点目标

结合 `PLAN_010` 合并后的剩余 P0 痛点与社区反馈（对应 Cage #1679/#1566、#1523/#1490、#1576/#1106），本方案补齐开源底座长期高频使用的 **3 道安全与可靠性护栏**：

1. **G05｜剪贴板保护**：双向剪贴板启用时，客机 X11/Chromium/Electron 的任意剪贴板变更会触发 `ServerCutText` / 宿主覆盖写入，直接洗白宿主机 **Excel、WPS 表格公式/格式或 Figma 设计对象**；用户缺少「单向（仅宿主机→客机）」模式与宿主机富格式剪贴板检测提醒。
2. **G04｜升级失败保护**：当前仅有三段版本号 `1.7.17`，缺少跨平台统一构建号 `BUILD_NUMBER`（同版本号热修重包无法区分）；Debian 母镜像虽已支持代际目录，但缺少升级前兼容预检、可回退的 `previous_generation` 保留保护、一键回退入口，以及升级/启动故障时隔离导出用户共享配置与文档的安全入口。
3. **G02 底座侧｜运行前环境自检**：提供只读、零副作用的分项体检 API 与前端提示（配置有效性、代理链路、共享目录、磁盘余量、助手签名与剪贴板风险），在 VM 启动或 AgentBox 派活前即发现配置/共享/端口问题。

---

## 1. G05：剪贴板保护与定向控制

### 1.1 状态机与向后兼容契约（`debian_registry.py`）

- 保留 `clipboard_enabled: bool` 字段与现有全部 API 字段，避免破坏既有回归测试与旧配置兼容；新增规范化枚举字段：
  ```python
  CLIPBOARD_MODES = ('bidirectional', 'host_to_guest', 'off')
  ```
- **权威推导规则**（单一辅助函数 `resolve_clipboard_mode(entry)`）：
  1. 若 `entry.get('clipboard_mode')` 在 `CLIPBOARD_MODES` 内，以该值为准；
  2. 否则按历史字段 `entry.get('clipboard_enabled', True)` 推导：`True -> 'bidirectional'`，`False -> 'off'`；
  3. 对外始终保持 `clipboard_enabled = (clipboard_mode != 'off')`，`clipboard_mode` 一并写入 `config.json` 与 `/api/debian/vms` 状态字典。
- `set_debian_clipboard(state_dir, name, enabled_or_mode)`：
  - 支持传入 `enabled: bool` 或 `mode: str`（不可同时冲突传入，如 `enabled=False` 且 `mode='bidirectional'` 返回 HTTP 400 `invalid_clipboard_setting`）；
  - 当只传 `enabled=False` 时设为 `'off'`；只传 `enabled=True` 时设为 `'bidirectional'`（保持旧 API 语义不变）；传入 `mode='host_to_guest'` 时置 `clipboard_mode='host_to_guest'` 且 `clipboard_enabled=True`。

### 1.2 客机启动与 TigerVNC Viewer 对称控制

| 模式 | `debian_launcher.py` (`Xtigervnc`) | 客机 `vncconfig` | `debian_engine.py` (`_open_tigervnc`) | 实际剪贴流向 |
|---|---|---|---|---|
| `'off'` | `-AcceptCutText=0 -SendCutText=0` (+ `-AllowOverride=desktop` 若支持) | 不启动 | `-AcceptClipboard=0 -SendClipboard=0` | 完全禁止 |
| `'host_to_guest'` | `-AcceptCutText=1 -SendCutText=0` (+ `-AllowOverride=desktop` 若支持) | **不启动**（防客机主动反向推送） | `-AcceptClipboard=0 -SendClipboard=1 -MaxCutText=1048576` | **仅宿主机 → 客机**（客机绝不能覆盖宿主机剪贴板） |
| `'bidirectional'` | `-AcceptCutText=1 -SendCutText=1 -MaxCutText=1048576` | 启动 `vncconfig -nowin -SetPrimary=1 -SendPrimary=0`（若 server 无内建） | `-AcceptClipboard=1 -SendClipboard=1 -MaxCutText=1048576` | 双向（配合富格式护栏预警） |

- **Fail-Closed 探测**：
  - 在 `debian_launcher.py` 中若 `clipboard_mode == 'host_to_guest'` 但 `Xtigervnc -help` 不支持 `SendCutText` 或 `Xtigervnc` 拒绝参数降级重拉，将 `clip_state` 置为 `host_to_guest_unenforced`、`status['clipboard_guest_enforced'] = False`，前端显式展示降级告警（且宿主机侧 TigerVNC Viewer 仍以 `-AcceptClipboard=0` 兜底拦截反向写回）。
  - 扩展 `debian_engine._parse_tigervnc_clipboard_mode(args)` 返回 `'enabled' | 'host_to_guest' | 'disabled' | 'unknown'`：当 `-AcceptClipboard=0` 且 `-SendClipboard=1` 时返回 `'host_to_guest'`；若已打开 Viewer 的模式与当前预期模式不一致，继续走原有互斥告警阻止错混。
- **macOS Tart (`preinstall_runtime.py` & `manager.py`)**：
  - 严格保持现有 `isolated-clipboard-locked` 硬门禁；不改变 `isolated` 虚拟机强制 `--no-clipboard` 的不可解锁底线。
  - 非隔离 Tart 虚拟机沿用 `--no-clipboard` / `clipboard_shared`，并在 `clipboard_shared=True` 时联动宿主机富格式剪贴板探针给出风险提示。

### 1.3 宿主机富格式剪贴板探针（`clipboard_guard.py`）

1. **零内容泄露原则**：
   - 仅读取操作系统剪贴板**格式标识列表（UTI / Windows Clipboard Format Name）**与变更计数（`changeCount`），**严禁读取、打印、记录或返回任何剪贴板文本/表格/设计稿原值**。
2. **受保护富格式分类映射（闭集）**：
   - `excel_spreadsheet`：`com.microsoft.excel*`、`com.microsoft.ole*`、`XML Spreadsheet`、`Biff8`、`Biff12`、`public.comma-separated-values-text`（当同剪贴板存在微软/Office 格式时）
   - `wps_office`：`com.kingsoft.*`、`WPS*`、`et.*`、`wpp.*`、`Kingsoft*`
   - `figma_design`：`org.chromium.web-custom-data`、`com.figma.*`、`Chromium Web Custom Data`、`public.svg-image`、`image/svg+xml`
   - `rich_document`：`public.rtf`、`public.html`、`HTML Format`、`Rich Text Format`、`NeXT Rich Text Format v1.0 pasteboard type`
   - `image_binary`：`public.png`、`public.tiff`、`CF_DIB`、`CF_BITMAP`、`CF_ENHMETAFILE`
   - `plain_text`：仅含纯文本 UTI / `CF_UNICODETEXT` / `CF_TEXT`
   - `empty`：无任何格式
3. **跨平台只读实现**：
   - 抽象纯函数 `classify_clipboard_types(type_names: Iterable[str]) -> dict`（单测直接注入构造的 Excel/WPS/Figma/RTF/Image 类型集合校验分类与判定）；
   - macOS 运行时：通过固定绝对路径 `/usr/bin/osascript -l JavaScript`（或 `/usr/bin/python3` / `ctypes` 读 `AppKit.NSPasteboard`）只读枚举 `NSPasteboard.generalPasteboard().types` 与 `changeCount()`（500ms 超时、干净环境变量），失败时降级返回 `{'probe_status': 'unavailable', 'protected_rich': False, 'categories': []}`（不阻塞业务，不吞异常崩溃）；
   - Windows 运行时：纯 `ctypes` `user32.OpenClipboard(None)` → `EnumClipboardFormats` / `GetClipboardFormatNameW` → `finally: CloseClipboard()`，返回标准 CF_* 与自定义格式名列表给 `classify_clipboard_types`。
4. **API 与前端**：
   - `GET /api/clipboard/guard`（受 Bearer token + Loopback Origin 校验）：返回 `{'protected_rich': bool, 'categories': list[str], 'recommended_mode': 'host_to_guest' | 'ok', 'probe_status': str}`；
   - 当对 Debian VM 设置/启动 `'bidirectional'` 或 `open-vnc`（`'bidirectional'`）且 `protected_rich=True` 时，在响应与事件日志附加 `rich_clipboard_warning`（列出受保护类别中文名如“检测到宿主机剪贴板含 Excel / WPS / Figma 富格式内容，建议改用『仅宿主机→客机』单向模式防覆盖”）；若用户选择「强制双向」仍需在 UI 明确切换，默认提供一键切换 `host_to_guest`。
   - **安全回归测试（`tests/test_clipboard_protection.py`）**：覆盖 Excel/WPS/Figma 多组合格式识别、零原文泄露、`host_to_guest` 参数精确性、`open-vnc` 冲突校验、`set_debian_clipboard` 向后兼容以及现有 `tests/test_clipboard_defaults.py` 全量保留。

---

## 2. G04：升级失败保护（构建号、兼容预检、旧环境回退、数据导出）

### 2.1 统一构建号体系（Build Number）

- `bootstrap.py` 新增：`BUILD_NUMBER = 100`、`BUILD_CHANNEL = 'stable'`（正整数，与 `CONTROLLER_VERSION = '1.7.17'` 并列）；
- `manager.py` 暴露 `BUILD_NUMBER = bootstrap.BUILD_NUMBER`，`/api/state` 顶部返回 `app_version`、`build_number`、`version_build_label`（如 `'1.7.17+100'`）；`diagnostics.py` 脱敏摘要纳入 `build_number`；
- `install_app.py`（macOS `CFBundleVersion = str(bootstrap.BUILD_NUMBER)`）与 `windows/build_windows_bundle.py` / `windows/installer.iss`（支持 `MyAppBuildNumber`）同步通过 AST 校验与打包清单写入 `build_number`，彻底解决同版本号热修覆盖无法识别版本的问题。

### 2.2 母镜像升级预检、上代保留与安全回退

1. **版本谱系与永不误删规则（`debian_artifacts.py`）**：
   - `import_golden_template` 写 `golden/current.json` 时保留上一代指针与构建元信息：
     ```json
     {
       "version": 1,
       "generation": "<new_gen_id>",
       "previous_generation": "<prev_gen_id_or_null>",
       "build_number": 100,
       "app_version": "1.7.17",
       "published_at": "..."
     }
     ```
   - `template.json` 同步记录 `build_number`、`app_version`、`disk_sha256`（当为 `qcow2` 或小校验开销文件时校验记录，或在导入后记录 `disk_size` + `efi_sha256`）与 `previous_generation`。
   - 若旧 `current.json` 损坏或不存在，`previous_generation` 置为 `None`，绝不猜测写入未核实代际。
   - **保活边界**：最多仅保留 `current` 及其 `previous_generation`（以及任何仍被 `debian_registry` 中 `overlay` 依赖的 base generation）；任何失败的新构建目录若未激活不会污染 `current.json`。
2. **升级/重建前兼容预检 `GET /api/debian/upgrade/preflight`**：
   - 只读检测：① 当前 `current` 与 `previous_generation` 状态及 `build_number`；② 是否有活跃构建任务 (`build.lock` / `__golden__`) 或运行中 Debian VM（正在运行的 VM 若基于 qcow2 底座不应在无提示下强制重建）；③ 磁盘剩余空间与当前预留空间是否满足安全阈值；④ 本地 `helper`（`GoldDebianVM` / `qemu-img`）及平台兼容性是否就绪；返回 `{ready: bool, can_rollback: bool, current_generation, previous_generation, checks: [...]}`。
3. **一键回退上一可用代际 `POST /api/debian/golden/rollback`**：
   - 加锁顺序严格遵守：`Controller.lock` 检查无活跃 Debian VM（`starting`/`running`/`stopping`）且无 `__golden__` 操作 → 释放 `Controller.lock` → 非阻塞 `_acquire_build_lock(state_dir)`（失败返回 `409 build_in_progress`）；
   - 读取 `current.json` 的 `previous_generation`，严格校验 `releases/<prev_gen_id>/template.json`、磁盘文件（若 `qcow2` 调 `verify_qcow2_standalone`）和 `efi-vars.bin` 均完整可读；
   - 原子写回 `current.json` 指向 `previous_generation`（并将被回退的故障代际 ID 记为 `rolled_back_from`），记录 `diagnostics` 事件 `golden_rollback`；前端 `debian.js`「高级 / 状态」面板提供清晰提示与确认后回退按钮。

### 2.3 升级/启动故障时安全导出用户数据（`POST /api/debian/vms/<name>/export-user-data`）

- 当某个 Debian VM 因镜像或系统升级故障无法启动时，用户可在不停留高风险破坏操作的前提下，从宿主机侧**安全只读导出**该 VM 绑定的用户资料清单与非系统共享数据：
  - **严格安全边界**：
    1. 仅允许导出：① 该 VM 脱敏运行元数据（`vm_name`、`os`、`network_mode`、`created_at`、`last_build_number`，**严禁包含 `vpn` 密钥/节点原文/VNC 密码**）；② 该 VM 在 `shares.json` 中登记的**宿主机真实目录清单**（通过 `runtime_shares.validate_shares` 校验，**严禁跟踪任何 symlink、device、socket、FIFO**，跳过隐藏凭证目录如 `.ssh`/`.gnupg`/`.aws`）；③ 客机状态非敏感文本日志快照（如 `serial.log` 最近 64 KiB 脱敏尾部、禁止导出 `/home/golduser` 私有凭证）；
    2. 导出目标固定写在受控目录 `state_dir / 'exports' / f'{safe_vm_name}-{ts}-{uuid4_8}'`（`0o700` 目录、`0o600` 文件），总文件数上限 `2000`、总字节上限 `512 MiB`、单文件上限 `64 MiB`，全部采用 `O_NOFOLLOW` 只读打开，防止磁盘爆满或符号链接穿越；
    3. VM 必须处于 `stopped` / `failed` 状态，运行中拒绝导出（返回 `409 vm_running_stop_first`）。

---

## 3. G02 底座侧：只读运行前自检（`preflight`）

- 新增只读端点：
  - `GET /api/debian/vms/<name>/preflight`（`debian_engine.preflight_vm(name)`）
  - `GET /api/vms/<name>/preflight`（`manager.preflight_tart_vm(name)`）
- 统一返回模型：
  ```json
  {
    "ok": true,
    "verdict": "ready | warn | fail",
    "vm_name": "...",
    "checks": [
      {"id": "config_effective", "label": "配置有效", "status": "ok|warn|fail", "code": "...", "message": "...", "hint": "..."}
    ]
  }
  ```
- 检查项明细（零副作用、绝不自动启停 VM、绝不回显密钥或本地完整敏感路径以外的私钥）：
  1. `disk_or_golden`：Debian 核验磁盘文件与母镜像（`qcow2` backing file）完好且剩余空间充足；Tart 核验 `.tart` 镜像与 receipt 就绪；
  2. `vpn_effective`：`protected` 模式下核验 `vpn.json`/bundle 存在且格式完整（不解析出密码回传前端），`offline` 明确标注离线合规；
  3. `shares_ready`：逐项校验已启用共享目录宿主路径存在且非危险挂载/权限可读（`ro`/`rw` 与预期一致）；
  4. `network_and_ports`：检查目标 VNC/proxy 端口是否被本机非预期进程占死（仅在需开桌面且停机时检查预设端口/本地工具链完整）；
  5. `helper_and_clipboard`：检查 `GoldDebianVM`/`gvproxy`/`qemu` 签名或 SHA-256 就绪，以及当前 `clipboard_mode` 与宿主机富格式剪贴板状态提醒。
- 前端 `static/debian.js` 与 `static/app.js` 在 VM 卡片（可选点击「运行前自检」）展示纯 `textContent` 分项体检结果，方便用户和 AgentBox 排障。

---

## 4. 安全边界、回滚策略与验收测试矩阵

- **严禁触碰**：`packet_policy.py` 与现有隔离网络防火墙逻辑保持 **0 修改**；不新增弱加密/绕过 `isolated-clipboard-locked` 的开关；不泄露任何剪贴板文本、密码或完整本地敏感配置。
- **回滚策略**：特性限定于独立分支 `feat/p0-gvm-guard`，新增 `clipboard_guard.py` 等文件需同步加入 `install_app.py` `FILES` 与 `windows/build_windows_bundle.py` `WINDOWS_PYTHON_FILES` 打包闭包，通过 AST 闭包校验；若需回退，直接 `git revert` 分支提交即可。
- **验收测试矩阵**：
  1. `tests/test_clipboard_protection.py`（新增）：Excel/WPS/Figma/RTF/Image 格式识别、零内容泄露、`host_to_guest` 参数对齐（`Xtigervnc` `-AcceptCutText=1 -SendCutText=0`、`TigerVNC Viewer` `-AcceptClipboard=0 -SendClipboard=1`）、降级告警、`GET /api/clipboard/guard` 鉴权与 Origin 拦截；
  2. `tests/test_clipboard_defaults.py`（扩展保契约）：所有原有 `enabled=True/False` 契约零削弱；
  3. `tests/test_upgrade_protection.py`（新增）：`BUILD_NUMBER` 一致性、`import_golden_template` 双代际保留与清理保护、`rollback_golden_template` 正常回退/缺上代阻断/构建锁互斥、`upgrade/preflight`、`export-user-data` symlink/超限/密钥排除与脱敏测试；
  4. `tests/test_preflight.py`（新增）：Debian & Tart `preflight` 正常/缺共享/缺 VPN/剪贴板告警全分支；
  5. `tests/test_debian_ui_regressions.js` & `tests/test_manager.py`（扩展）：前端单向剪贴板开关、富格式提醒、回退/导出/自检 DOM 零 `innerHTML`；
  6. 全量 Python + JS 回归、`install_app.py` & `build_windows_bundle.py` AST 打包闭包校验、`swiftc -parse`、`check_opensource_redline.sh`。
