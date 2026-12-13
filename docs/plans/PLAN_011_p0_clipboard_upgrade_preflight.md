# PLAN_011: 剪贴板保护（G05）、升级失败保护（G04）与底座运行前自检（G02）方案（v2 终审修订版）

> 版本：`v2.1`（已获 `REVIEW_PLAN_011 v2` APPROVED 并补齐 N1–N12 编码细则，完整闭环 [REVIEW_PLAN_011](../reviews/REVIEW_PLAN_011_p0_clipboard_upgrade_preflight.md) 与 [REVIEW_PLAN_011_v2](../reviews/REVIEW_PLAN_011_v2_p0_clipboard_upgrade_preflight.md)）
> 仓库：`gold-vm-manager`（开源底座，严格零闭源内容与外部 issue/产品词）
> 分支：`feat/p0-gvm-guard`（基于 `origin/main` `31513a3`）
> 范围：**G05**（单向剪贴板模式端到端链路 + 宿主机富格式剪贴板探针与防覆盖回归）、**G04**（跨平台构建号 `33`、母镜像代际安全清理与回退、升级预检、只读清单级故障导出）、**G02 底座侧**（VM/Debian 只读分项自检）。
> 涉及文件范围：`clipboard_guard.py`（新增）、`debian_registry.py`、`debian_launcher.py`、`debian_engine.py`、`debian_artifacts.py`、`debian_builder.py`、`preinstall_runtime.py`、`bootstrap.py`、`manager.py`、`diagnostics.py`、`install_app.py`、`windows/build_windows_bundle.py`、`windows/installer.iss`、`windows/GoldVMManager/GoldVMManager.csproj`、`.github/workflows/build-windows.yml`、`API_CONTRACT.md`、`static/index.html`、`static/debian.js`、`static/app.js`、`static/style.css` 及配套测试（`tests/test_clipboard_protection.py`[新增]、`tests/test_upgrade_protection.py`[新增]、`tests/test_preflight.py`[新增]、`tests/test_clipboard_defaults.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`、`tests/test_vnc_single_window.py`、`tests/test_debian_ui_regressions.js`、`tests/test_manager.py`）。`packet_policy.py` 保持 **0 修改**。

---

## 0. 背景与有意契约变更批准声明（B2 显式闭环）

本版除解决全部审查阻断外，明确以下 **1 处有意契约变更 + 1 处保真承诺**（并已纳入发版号同步）：
1. **构建号递增（B2 Option A）**：`bootstrap.BUILD_NUMBER` 设为 `33`（大于现行 `'32'` 且单调递增），`install_app.py` 保留字面量 `'CFBundleVersion':'33'`；同步更新 `tests/test_clipboard_defaults.py:492` 与 `tests/test_host_tools.py:423` 中对 `'32'` 的发版号断言为 `'33'`（沿用历史发版号同步惯例），并新增四端一致校验。
2. **TigerVNC 解析函数保真（B2 Option B）**：保持 `debian_engine._parse_tigervnc_clipboard_mode(args)` 原函数与 `tests/test_vnc_single_window.py:65,74`（对 `-AcceptClipboard=0 -SendClipboard=1` 返回 `'unknown'`）**100% 零改动**；新增三态解析函数 `_parse_tigervnc_clipboard_mode3(args) -> Literal['enabled', 'host_to_guest', 'disabled', 'unknown']` 供 `_find_tigervnc_viewers` 使用。

---

## 1. G05：剪贴板保护与 `clipboard_mode` 端到端链路

### 1.1 注册表唯一真源与严格降级优先级（H1, H2, M6）

- 枚举常量：`CLIPBOARD_MODES = ('off', 'host_to_guest', 'bidirectional')`（严格有序：越靠前越严格）。
- **唯一真源函数 `debian_registry.resolve_clipboard_mode(entry) -> str`**（Engine 与 Launcher 一律调用它，**严禁再直接读取 `clipboard_enabled` 决定行为**，B1）：
  1. 若 `entry.get('clipboard_enabled') is False` 或 `entry.get('clipboard_mode') == 'off'` → 一律返回 **`'off'`**（H1：防止降级回退旧版关剪贴板后升级被残留 `clipboard_mode='bidirectional'` 悄悄重开）；
  2. 否则若 `entry.get('clipboard_mode') in ('host_to_guest', 'bidirectional')` 且 `clipboard_enabled is not False` → 返回该 `clipboard_mode`；
  3. 否则（老配置缺少 `clipboard_mode` 且 `clipboard_enabled` 为 `True` 或缺省）→ 返回 `'bidirectional'`。
- `_validate_registry`（`debian_registry.py`）补充校验：`'clipboard_mode' in entry and entry['clipboard_mode'] not in CLIPBOARD_MODES` → 抛出 `500 invalid_debian_entry`。
- **原子双写与非静默放宽（H1, H2）**：
  - `set_debian_clipboard(state_dir, name, *, enabled=None, mode=None)`：
    - `POST /api/debian/vms/<name>/clipboard` 允许严格白名单入参 `{enabled}`、`{mode}` 或两者一致的 `{enabled, mode}`；冲突（如 `enabled=False` 与 `mode='bidirectional'`）或未知键返回 HTTP `400 invalid_clipboard_setting`。
    - 当仅传入 `enabled=True` 时（兼容旧开关）：若当前处于 `'host_to_guest'` 或 `'bidirectional'` 则**保持现状（空操作，不将 `'host_to_guest'` 悄悄放宽为双向）**；仅当当前为 `'off'` 时恢复为 `entry.get('clipboard_last_on_mode')`（默认为 `'bidirectional'`）。
    - 当传入 `mode='host_to_guest'` 或 `'bidirectional'` 时，同步原子写入 `clipboard_mode = mode`、`clipboard_last_on_mode = mode`、`clipboard_enabled = True`；传入 `mode='off'` / `enabled=False` 时保留 `clipboard_last_on_mode` 并将 `clipboard_mode = 'off'`、`clipboard_enabled = False`。

### 1.2 端到端运行传播链（B1, H3, H4, M6, M8, L7）

1. **Launcher 参数与能力探测（B1）**：
   - `debian_launcher.py` `LAUNCHER_CAPABILITIES = ('headless', 'no-clipboard', 'clipboard-mode')`，新增 CLI 参数 `--clipboard-mode {off,host_to_guest,bidirectional}`（保留 `--clipboard`/`--no-clipboard` 向后兼容；二者同传且冲突时参数退出错误）。
   - 未传 `--clipboard-mode` 且未传 `--clipboard`/`--no-clipboard` 时，macOS/Windows 启动器一律调用 `debian_registry.resolve_clipboard_mode(config)`（不再直接 `config.get('clipboard_enabled', True)`）。
   - Engine `_spawn_launcher`（`debian_engine.py`）：当 `desired_mode != 'bidirectional'` 且无头模式关闭时传 `--clipboard-mode <mode>`（始终传 `--clipboard-mode` 若启动器支持 `'clipboard-mode'`）；若 `desired_mode == 'host_to_guest'` 而 `_launcher_supports_capability(source, 'clipboard-mode')` 为 False，**Fail-Closed 拒绝启动（HTTP `409 launcher_outdated`）**，绝不退化成双向。
2. **Launcher `status.json` 与双端串口闭环（B1, H4, M8）**：
   - 启动期即写入 `status['clipboard_mode'] = eff_mode`（`None if headless else eff_mode`）、`status['clipboard_enabled'] = (eff_mode != 'off')`、`status['clipboard_effective'] = (None if headless else eff_mode != 'off')`。
   - **初始 `clipboard_guest_enforced`（H4）**：`off` 与 `host_to_guest` 初始值一律为 `None`（未验证），仅等待串口明确回执后再置 `True`/`False`。
   - **guest 启动脚本参数**：
     - `'off'`：`-AcceptCutText=0 -SendCutText=0`（+ `-AllowOverride=desktop` 若支持），不启动 `vncconfig`，写 `"mode":"disabled"` / `"disabled_unenforced"`。
     - `'host_to_guest'`：`-AcceptCutText=1 -SendCutText=0`（+ `-AllowOverride=desktop` 若支持）。若 `Xtigervnc` 自身不内建 `SendPrimary`（旧版 Xvnc，M8）：只有当 `AllowOverride=desktop` 已被接受（锁定禁止改 `SendCutText`）时才允许辅助 `vncconfig -nowin -SetPrimary=1 -SendPrimary=0`；否则不启动 `vncconfig` 并写 `clip_state host_to_guest_degraded clipboard_args_rejected none`。若 `-SendCutText` 缺省或兜底无参数重启 `Xtigervnc`，写 `clip_state host_to_guest_unenforced clipboard_args_rejected none`。正常写入 `clip_state host_to_guest "" "$CLIP_DAEMON"`。
     - `'bidirectional'`：`-AcceptCutText=1 -SendCutText=1 -MaxCutText=1048576`（仅在旧版 `Xtigervnc` 缺少内建 `SendPrimary` 时启 `vncconfig`，L7）。
   - **root 侧串口转发与独立标记（H4）**：不仅在 `off` 时生成转发器，`host_to_guest` 同样生成转发器，严格使用精确引号匹配 `"mode":"host_to_guest"` → `GOLD_CLIPBOARD_H2G_OK`，`"mode":"host_to_guest_unenforced"` / `"mode":"host_to_guest_degraded"` → `GOLD_CLIPBOARD_H2G_UNENFORCED`（互不为子串）；宿主机扫描循环对称支持 `host_to_guest`。
3. **Engine 运行态、TigerVNC Viewer 与安全边界诚实声明（B1, H3, M6）**：
   - 新增 `_effective_clipboard_mode(status, entry, is_active, headless_eff)`：`headless_eff` 时为 `None`；活跃时取 `status.get('clipboard_mode')`（合法值）或由 `status['clipboard_effective']` 与 `resolve_clipboard_mode(entry)` 取更严格值。
   - `/api/debian/state`（L1）每行包含 `clipboard_mode`（配置）、`clipboard_mode_effective`（运行态）、`clipboard_enabled`、`clipboard_effective`、`clipboard_applicable`、`clipboard_guest_enforced`；`static/debian.js` 的 `cardModel` 纳入 `vm.clipboard_mode` 与 `vm.clipboard_mode_effective`（H2），UI 提供三态选择器（关闭 / 仅宿主→客机 / 双向）。
   - **Trust Boundary 诚实声明（H3）**：在方案、代码注释与 UI 文案中明确：**唯一可信且不可被客机绕过的边界是「本 App 启动的宿主机 TigerVNC Viewer 参数」**；客机 Xvnc 参数仅属纵深防御。`open-vnc` 计算目标 Viewer 模式 = `min_strictness(runtime_mode, config_mode)`（`off` < `host_to_guest` < `bidirectional`）：用户把运行中 VM 调成更严格模式后再次打开窗口即可立刻生效。
   - `_open_tigervnc(..., clipboard_enabled: bool = True, clipboard_mode: str | None = None)`：保留 `clipboard_enabled` 默认签名；当同时传递 `clipboard_mode` 与冲突 `clipboard_enabled` 时抛 `ValueError`；参数映射：`'off' -> ['-AcceptClipboard=0', '-SendClipboard=0']`、`'host_to_guest' -> ['-AcceptClipboard=0', '-SendClipboard=1', '-MaxCutText=1048576']`、`'bidirectional' -> ['-AcceptClipboard=1', '-SendClipboard=1', '-MaxCutText=1048576']`。
   - **Windows Viewer 追踪与互斥（H3）**：`DebianController` 维护 `self._tracked_viewers: dict[str, list[tuple[Popen, str]]]`（按 VM 维度登记进程与 `mode`）；当 Windows 下执行 `set_clipboard` 调严模式、VM 停止、或以新模式重新 `open-vnc` 时，自动优雅终止该 VM 名下旧模式 Viewer；`copy-vnc-password` / `reveal-vnc-password` 在 `'off'` / `'host_to_guest'` 下返回提示：「第三方 VNC 客户端不受单向剪贴板保护」。

### 1.3 宿主机富格式剪贴板探针（`clipboard_guard.py`）（M3, M7）

1. **零内容读取与零泄露原则**：
   - **绝对禁止**调用任何读剪贴板文本/数据 API（macOS 禁 `stringForType` / `dataForType` / `readObjectsForClasses`；Windows 禁 `GetClipboardData`）。仅读取类型名列表与 `changeCount`；原始类型名绝不进入日志、异常、诊断或 API 响应。
2. **闭集精确 + 前缀匹配分类（M3）**：
   - 将枚举类型名做 `strip().casefold()`，上限 `MAX_PROBE_FORMATS = 256`、单名截断 `128` 字符：
     - `excel_spreadsheet`：精确/前缀匹配 `com.microsoft.excel`、`com.microsoft.ole`、`xml spreadsheet`、`biff8`、`biff12`；
     - `wps_office`：前缀匹配 `com.kingsoft.`、`kingsoft`、`wps`、`et.`、`wpp.`；
     - `web_design_rich`（如 Figma/浏览器结构化画板/SVG 矢量，M3 精确命名避免非网页内容误判）：`org.chromium.web-custom-data`、`chromium web custom data`、`com.figma.`、`public.svg-image`、`image/svg+xml`；
     - `rich_document`：`public.rtf`、`public.html`、`html format`、`rich text format`、`next rich text format`；
     - `image_binary`：`public.png`、`public.tiff`、`cf_dib`、`cf_dibv5`、`cf_bitmap`、`cf_enhmetafile`；
     - `plain_text`：`public.utf8-plain-text`、`public.utf16-external-plain-text`、`cf_unicodetext`、`cf_text`、`cf_oemtext`；
   - `protected_rich = any(cat in ('excel_spreadsheet', 'wps_office', 'web_design_rich', 'rich_document', 'image_binary') for cat in categories)`。
3. **安全子进程 / OS 实现**：
   - **macOS**：绝不在控制器进程内 `ctypes` 初始化 AppKit；通过子进程调用 `/usr/bin/osascript -l JavaScript` 只读 `$.NSPasteboard.generalPasteboard.types` 与 `changeCount`（超时 `2.0s` + `pcompat.clean_subprocess_env()`，M3），失败/超时安全降级 `probe_status='unavailable', protected_rich=False`；
   - **Windows**：复用 `platform_compat._user32`（统一设置 `argtypes`/`restype`），`OpenClipboard` 沿用 `5 次 × 50ms` 重试，`EnumClipboardFormats` + 标准预设 ID 映射表（`1: CF_TEXT`, `2: CF_BITMAP`, `7: CF_OEMTEXT`, `8: CF_DIB`, `13: CF_UNICODETEXT`, `14: CF_ENHMETAFILE`, `15: CF_HDROP`, `17: CF_DIBV5`）+ `GetClipboardFormatNameW` 读自定义名，`finally: CloseClipboard()`。
4. **仅按需触发 + 1s TTL 缓存（M3, M7）**：
   - **不轮询**；结果按 `(uid, monotonic_ts)` 在模块级锁内缓存 `1.0s`；
   - `GET /api/clipboard/guard`（受 auth + Origin 校验）：返回 `{'protected_rich': bool, 'categories': list[str], 'recommended_mode': 'host_to_guest' | 'ok', 'probe_status': str}`；
   - `open-vnc`（锁外执行、失败不阻断启动）与 `set_debian_clipboard` 切为 `'bidirectional'` / `set_vm_clipboard` 启用共享时附加快照警告 `rich_clipboard_warning`（明确标注为“当前瞬时快照提示，持续保护请使用『仅宿主→客机』”）。

---

## 2. G04：升级失败保护（构建号、代际安全清理与回退、清单导出）

### 2.1 四端统一构建号与启动版本交接校验（B2, M1, M2, L5, L6）

- 在 `bootstrap.py` 新增 **`BUILD_NUMBER = 33`**（正整数，严格 `> 32`，不引入无用 `BUILD_CHANNEL` 常量，L6）；在 `manager.py` 增加 `BUILD_NUMBER = bootstrap.BUILD_NUMBER`。
- **正则不变量一致性检验（`windows/build_windows_bundle.py:200-226` 及单测，M1）**：
  - 校验四处严格相等：`bootstrap.BUILD_NUMBER` == `install_app.py` 字面量 `'CFBundleVersion':'33'` == `windows/installer.iss` `#define MyAppBuildNumber "33"`（`#ifndef MyAppBuildNumber` 兜底，独立于三段 `MyAppVersion`，设 `VersionInfoVersion={#MyAppVersion}.{#MyAppBuildNumber}`，L5）== `windows/GoldVMManager/GoldVMManager.csproj` `<FileVersion>1.7.17.33</FileVersion>`（CI `.github/workflows/build-windows.yml` 同步传入 `/DMyAppBuildNumber=...`）；
  - `bundle-manifest.json`、`/api/state`（`build_number`, `app_version`, `version_build_label`）及 `diagnostics.py` 脱敏摘要同步输出 `build_number`。
- **热修同版本号旧控制器检测（M2）**：
  - `/api/health` 补充公开整数字段 `build_number`；`bootstrap.running_info(..., required_build=BUILD_NUMBER)` 核对旧控制器返回的 `build_number`（缺失或不等时明确触发 `port_conflict_gvm` 并提示退出旧版后重开，保证同版本号不同构建号不会悄悄复用旧内存代码）。

### 2.2 母镜像代际升级预检、安全清理（`prune_golden_generations`）与回退（B3, H6, M5）

1. **`template.json` 与 `current.json` 元数据增强（M5, H6）**：
   - `import_golden_template` 在 `template.json` 新增记录：`build_number`、`app_version`、`template_schema = 1`、`min_launcher_compat = 1`、`disk_size = disk_stat.st_size`、`previous_generation = prev_gen_id`。
   - 切换 `current.json` 前读取旧 `current.json`，在 `registry.state_lock` 内写：
     `{'version': 1, 'generation': gen_id, 'previous_generation': prev_gen_id, 'build_number': ..., 'app_version': ..., 'quarantined_generations': [...], 'published_at': ...}`。
2. **新增 `prune_golden_generations(state_dir)`（B3 完整闭环）**：
   - **唯一触发点与锁边界**：仅在 `import_golden_template` 成功更新 `current.json` 之后调用，且必须**同时持有 `build.lock` 与 `registry.state_lock`**；清理失败只记事件/日志，绝不反向破坏已成功的发布。
   - **权威保留集合**：`keep = {current_gen, previous_gen} ∪ {registry 所有条目 backing_generation} ∪ {直接扫描 vms/*/config.json 得到的 backing_generation}`。
   - **Fail-Safe 全体跳过条件**：① `registry` 或任一 `vms/*/config.json` 读取/解析失败；② 存在 `disk_format == 'qcow2'` 但缺 `backing_generation` 字段的 VM；③ `vms/` 下存在 `.creating-*` 正在创建临时目录。
   - **安全清理约束**：只处理匹配 `GEN_ID_RE`、通过 `not is_reparse_or_symlink` 的 `golden/releases/<gen>` 目录，**永不触碰旧版布局 `golden/disk.raw`/`golden/efi-vars.bin`**；Windows 上 `rmtree` 使用 `onerror` 先解除只读属性（`0o400` qcow2 底座）再删除。
   - **`create_debian_vm` 第 3 阶段复核**：持 `state_lock` 写入注册表前复核 `releases/<backing_gen>/disk.qcow2` 仍然存在，缺失则回滚暂存目录并抛出 HTTP 409。
3. **升级预检 `GET /api/debian/upgrade/preflight`（M5, N7, N11）**：
   - 复用 `check_disk_space` 与 `estimate_golden_build_required_bytes`（将多保留 1 代估算计入余量阈值），检测 `current` / `previous_generation`（缺失 `previous_generation` 指针时静默报 `can_rollback=False`，N11）/ `template_schema` & `min_launcher_compat`、`build.lock` 忙闲、若 `vms/` 存在崩溃遗留 `.creating-*` 暂存目录则报固定警告码 `prune_skipped_stale_staging`（提示但不自动删除，N7）、运行中 VM 提示（仅作提示，不强阻）、`GoldDebianVM` / `qemu-img` 就绪状态。
4. **回退上一可用母镜像 `POST /api/debian/golden/rollback`（H6, N1, N6）**：
   - **严格锁序与占位清理（N6）**：`DebianController.lock`（短持检查 `__golden__` 并占位，**绝不持有 `self.lock` 获取 `build.lock`**，`finally` 中必清 `__golden__` 占位）→ 释放 `DebianController.lock` → 非阻塞 `_acquire_build_lock(state_dir)`（忙返回 `409 build_in_progress`）→ `registry.state_lock`。
   - **完整性硬校验（兼容 v2 前旧代际，N1）**：
     - `previous_generation` 存在且匹配 `GEN_ID_RE`、非 `quarantined`、非 symlink；
     - `releases/<prev>/template.json` 合法：`generation == prev`、`os == active_guest_os()`、`disk_format == active_disk_format()`、缺 `template_schema` 视为 `0` 且 `<= CURRENT_TEMPLATE_SCHEMA`；
     - `efi-vars.bin` 存在非 symlink 且 SHA-256 == `template.json['efi_sha256']`；
     - `disk` 非 symlink：`qcow2` 执行 `verify_qcow2_standalone`；`raw` 若含 `disk_size` 则校验 `st_size == disk_size` 且 `>= 512 MiB`，若为旧版缺 `disk_size` 则校验常规文件 + 非 symlink + `>= 512 MiB` + `round(st_size / 1024**3, 1) == template.json['logical_gib']` 并返回 `legacy_target: true`（`upgrade/preflight` `can_rollback` 同口径）；任一项失败即返回 `409 rollback_target_invalid`，绝不修改 `current.json`。
   - **防前滚环保护（H6）**：回退写入 `current.json` 时，`generation = prev_gen`，`previous_generation = prev_template.get('previous_generation')`（不再指回坏代际），`rolled_back_from = bad_gen`，并将 `bad_gen` 加入 `quarantined_generations` 防止误回滚到坏包；记录 `golden_rollback` 固定码诊断事件。运行中 VM 不强阻（raw 为独立 clone、qcow2 锁定各自 `backing_generation`），仅在响应附带提示信息。

### 2.3 只读清单级故障导出 `POST /api/debian/vms/<name>/export-user-data`（H5, L3, L4）

- 采纳审查建议：本期聚焦**「只读清单与脱敏串口尾部导出」**（**不复制宿主机共享目录原始大文件内容，不写入 `state_dir` 内部**，彻底杜绝 RW 共享目录写入 `state_dir` 的信任域混用、FIFO 阻塞、密钥黑名单遗漏与磁盘挤占问题）：
  - **并发与状态门禁**：先持有 `DebianController.lock` 校验 VM 状态为 `'stopped'`（拒绝 `starting`/`running`/`stopping`/`orphaned`/`unknown`，L3）并登记 `self.operations[name] = 'export'`；导出期间同时持有 `dreg.try_vm_run_lock(vdir)`（`debian_registry.py:105-128`）防止并发启动。
  - **导出内容**：
    1. 脱敏 VM 元数据 JSON（`vm_name`、`os`、`network_mode`、`clipboard_mode`、`created_build_number`、`last_started_build_number`、`created_at` —— VM 创建与启动时由 `debian_registry`/`debian_launcher` 写入，**绝不含任何 VPN 节点/密钥/VNC 密码**）；
    2. 共享目录统计清单（仅遍历 `shares.json` 登记项的命名与状态：`name`、`mode`、`exists`、非对称安全 `os.scandir(follow_symlinks=False)` 统计直属可读规则文件数与总字节数上限 `MAX_STAT_ENTRIES=10000`，**不读文件字节、不随 symlink**）；
    3. 复用 `diagnostics._read_safe_tail` + `redact_text` 提取最近 `64 KiB` 脱敏 `serial.log` 尾部。
  - **统一输出位置（N8, L4）**：沿用现有诊断导出的保存/reveal 流程（**绝不放入 `state_dir`**，单导出目录下最多保留最近 `20` 份 manifest，超限按 mtime 轮换删除最旧文件）；单文件 `< 1 MiB`，`0o700`/`0o600` 独占创建。
  - **API 文档降级说明（N11）**：在 `API_CONTRACT.md` 写明若切回旧版 App，旧版只认 `clipboard_enabled`，`host_to_guest` 会被旧版按双向对待。

---

## 3. G02 底座侧：只读运行前自检（`preflight`）（M4, L2）

- **GET 路由安全解析（M4）**：`manager.py` 的 `do_GET` 新增精确参数匹配（复用 `unquote(path, errors='strict')` + `validate_name`）：
  - `GET /api/debian/vms/<name>/preflight`（macOS & Windows）
  - `GET /api/vms/<name>/preflight`（macOS Tart；Windows 按现有 Tart 路由习惯返回 `501 unsupported_platform`）
- **锁外慢 I/O 与防误判（M4）**：
  - 在 `DebianController.lock` 内只复制 VM 登记配置快照与 `is_active`/`busy` 标识后**立即释放锁**，锁外执行磁盘/`codesign`/`qemu-img info -U`（运行中叠加 `-U` 防镜像锁冲突）、`clipboard_guard` 检查。
  - 端口与锁定检查当 `operations[name]` 忙或 VM 已运行时跳过端口 `bind` 探测并记 `status='warn', code='skipped_busy'`，绝不与并发 `start` 抢端口。
  - 所有文案与提示均使用**静态错误码映射表**，**绝不拼接 `str(exc)`**，绝不返回 VPN 节点地址/名称/私钥，共享目录只返回 `name` + 状态码，源码与文案严格零闭源词与外部 issue 编号（L2）。

---

## 4. 完整闭环追踪表（REVIEW_PLAN_011 B1–B3, H1–H6, M1–M8, L1–L7）

| 编号 | 处置 | 修订落点 |
|---|---|---|
| **B1** | 已闭环 | §1.1–1.2：`resolve_clipboard_mode` 唯一真源 + `--clipboard-mode` + `LAUNCHER_CAPABILITIES` + `status.json` + `_effective_clipboard_mode` + `_open_tigervnc(..., clipboard_mode=...)` + 端到端链路测试 |
| **B2** | 已闭环 | §0 & §2.1：Option A 递增 `BUILD_NUMBER = 33`（显式批准同步两处发版号测试），Option B 保留 `_parse_tigervnc_clipboard_mode` 零改动另设 `_parse_tigervnc_clipboard_mode3`；补齐全部涉及文件 |
| **B3** | 已闭环 | §2.2：`prune_golden_generations` 独立设计与三重 Fail-Safe（overlay 保留/创建期保护/Windows 只读清理/`create_debian_vm` 复核） |
| **H1** | 已闭环 | §1.1：`clipboard_enabled is False` / `mode=='off'` 取严 + `_validate_registry` 枚举检验 + 原子双写 |
| **H2** | 已闭环 | §1.1 & §1.2：`enabled=True` 不悄悄放宽 `host_to_guest` + 严格入参白名单 + `cardModel` 接入 |
| **H3** | 已闭环 | §1.2：明确 Viewer 为唯一可信边界 + Windows 进程追踪终止 + 第三方密码复制警告 |
| **H4** | 已闭环 | §1.2：`host_to_guest` 初值 `None` + 独立不碰撞标记 `GOLD_CLIPBOARD_H2G_OK`/`UNENFORCED` + 精确引号匹配 + 3 分支 stub 测试 |
| **H5** | 已闭环 | §2.3：缩为安全零内容泄露的「只读清单 + 64 KiB 脱敏串口尾部导出」，移出 `state_dir`，全程持 `try_vm_run_lock` + 拒绝 `orphaned`/`unknown` + 记构建号 |
| **H6** | 已闭环 | §2.2：`DebianController.lock`（+ `__golden__`）→ 释放 → `build.lock` → `state_lock` 锁序 + 全套校验 + `rolled_back_from`/`quarantined_generations` 防前滚 + 非阻塞运行中提示 |
| **M1–M8 / L1–L7** | 已闭环 | M1 正则校验 & 4 端对齐 (§2.1)；M2 `/api/health` 含 `build_number` 交接 (§2.1)；M3 `2s` 子进程 `osascript` / Windows `_user32` 预设映射 / 1s 缓存 / 闭集前缀表 (§1.3)；M4 GET 路由参数检验/锁外 `-U` I/O/无异常回显/Windows 501 (§3)；M5 复用 `estimate_golden_build_required_bytes` & `template_schema`/`min_launcher_compat` (§2.2)；M6 `/api/debian/state` & `API_CONTRACT.md` (§1.2)；M7 `open-vnc` 锁外不阻塞提示 (§1.3)；M8 旧 Xvnc 兼容降级/AllowOverride 条件启用 (§1.2)；L1–L7 已逐一修正（删 `BUILD_CHANNEL`、分离 `MyAppBuildNumber`、`check_opensource_redline.sh` 在宿主 CI 运行） |

---

## 5. 验收测试与编码拆分规划

1. **并行编码切分（互不重叠 `--allowed-path`）**：
   - **子任务 A（G05 核心与前端，open-source）**：`clipboard_guard.py`、`debian_registry.py`、`debian_launcher.py`、`debian_engine.py`、`preinstall_runtime.py`、`tests/test_clipboard_protection.py`、`tests/test_clipboard_defaults.py`、`tests/test_vnc_single_window.py`（仅新增三态测试，原断言不改）。
   - **子任务 B（G04 升级保护与构建号）**：`bootstrap.py`、`debian_artifacts.py`、`debian_builder.py`、`install_app.py`、`windows/build_windows_bundle.py`、`windows/installer.iss`、`windows/GoldVMManager/GoldVMManager.csproj`、`.github/workflows/build-windows.yml`、`tests/test_upgrade_protection.py`、`tests/test_host_tools.py`、`tests/test_windows_merge_security.py`。
   - **子任务 C（G02 自检 + API 路由 + 诊断摘要 + UI）**：`manager.py`、`diagnostics.py`、`API_CONTRACT.md`、`static/index.html`、`static/debian.js`、`static/app.js`、`static/style.css`、`tests/test_preflight.py`、`tests/test_manager.py`、`tests/test_debian_ui_regressions.js`（协调 `debian_engine.py` 只调公开 helper，或按串行/接口契约整合）。
2. **整仓验证门槛**：全量 `python3 -m unittest`、`node --test tests/*.js`、`python3 -B windows/build_windows_bundle.py --verify-only`、`verify_version_and_policy_invariants()`、`swiftc -parse`、`packet_policy.py` SHA-256 与 diff 为空；商业隔离脚本 `check_opensource_redline.sh` 位于仓库外宿主机私有工具链中，由宿主机发布方在合并前对当前开源分支执行并返回 `0 hits`（N10）。
