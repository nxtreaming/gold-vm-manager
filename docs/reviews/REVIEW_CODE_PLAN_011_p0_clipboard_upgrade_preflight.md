# REVIEW_CODE_PLAN_011：剪贴板保护（G05）、升级失败保护（G04）与运行前自检（G02）代码审查

> 审查对象：当前工作区源码（已实现 [PLAN_011 v2.1](../plans/PLAN_011_p0_clipboard_upgrade_preflight.md) 的 G05 / G04 / G02，含 [REVIEW_PLAN_011_v2](REVIEW_PLAN_011_v2_p0_clipboard_upgrade_preflight.md) 的 N1–N12）
> 审查方式：严格只读。除本报告外未修改、未新建任何文件。
> 判定依据：以 PLAN_011 v2.1 正文为准；与任务说明措辞不一致之处见 §0.2。

---

## 0. 结论摘要

| 等级 | 数量 | 编号 |
|---|---|---|
| Blocking | 0 | — |
| High | 1 | H-1 |
| Medium | 3 | M-1、M-2、M-3 |
| Low | 11 | L-1 … L-11 |
| Nit | 7 | N-1 … N-7 |

**总体结论：有条件通过（APPROVE WITH CHANGES）**。没有阻断项，计划要求的主链路全部落地：三态模式、唯一真源、启动器 fail-closed、宿主机 Viewer 参数边界、构建号 33 四端一致、代际清理与回退、只读清单导出、只读自检。**H-1 必须在发版前修正**：这是面向用户的安全提示写错了，会让用户误以为“仅宿主→客机”能挡住客机读取宿主机剪贴板。M-1～M-3 建议在本版本或紧随的补丁里处理。

### 0.1 实测核对（本沙箱：Linux arm64，Python 3.13.5；无 Node / Bun 运行时）

| 命令 / 套件 | 结果 | 说明 |
|---|---|---|
| `tests.test_upgrade_protection` | OK | — |
| `tests.test_preflight` | OK | — |
| `tests.test_vnc_single_window` | OK | 原 `_parse_tigervnc_clipboard_mode` 断言（含 `0/1 → unknown`）未改动 |
| `tests.test_diagnostics` | OK | — |
| `tests.test_windows_merge_security` | OK（skipped=6） | 跳过的是仅限 Windows 的用例 |
| `tests.test_clipboard_protection` | 39/40，1 error | 唯一的错误是 `unsafe-parent`（环境原因，见下） |
| `tests.test_clipboard_defaults` | 2 failures + 2 errors | 全部是 `unsafe-parent`（环境原因） |
| `tests.test_host_tools` | 28 failures + 25 errors | 全部是 `unsafe-parent`（环境原因） |
| `tests.test_manager` | 11 failures + 6 errors | 集中在 Tart 预装首次设置、磁盘扩容和 G01 YAML 路径用例；根因是沙箱里 `/`、`/tmp` 属主为 uid 65534，触发父目录属主校验，另有稀疏文件语义差异。与 PLAN_011 改动无关 |
| `node --test tests/test_debian_ui_regressions.js` | **未执行** | 沙箱里没有 JS 运行时，只做了静态核对 |
| `build_windows_bundle.verify_version_and_policy_invariants()` | OK | `build_number=33`；`bootstrap` / `install_app` / `installer.iss` / `csproj` 四处都是 `'33'`；版本号六处都是 `1.7.17` |
| `build_windows_bundle.verify_windows_closure()` | OK | 37 个模块，闭包完整（含 `clipboard_guard.py`） |
| macOS `install_app.FILES` 本地 import 闭包（AST 静态扫描） | OK | 42 个文件，没有遗漏的本地依赖 |

> 环境限制：凡是因父目录属主校验（`unsafe-parent`）失败的用例，本沙箱都无法给出结论。请在 macOS 实机和 Windows CI 上补跑全量 `python3 -m unittest` 与 `node --test tests/*.js`，再把结果附到合并记录里。

### 0.2 任务说明与 PLAN v2.1 的措辞差异（不算缺陷，逐条说明审查口径）

| 任务说明中的表述 | 当前实现 / PLAN v2.1 | 审查口径 |
|---|---|---|
| 三态 `bidirectional / host_to_guest / disabled` | `CLIPBOARD_MODES = ('off', 'host_to_guest', 'bidirectional')`（`debian_registry.py:43`）；`'disabled'` 只是 Viewer 解析器的返回值（`debian_engine.py:49`） | 按 PLAN 的 `off` 审查 |
| Windows 用 PowerShell `DataObject.GetFormats()` 只读查询 | 实现用 `ctypes` 调用 `user32`：`OpenClipboard` / `EnumClipboardFormats` / `GetClipboardFormatNameW`（`clipboard_guard.py:245-278`），与 PLAN §1.3-3 一致；整个探针没有 PowerShell，所以不存在 `-EncodedCommand` 或命令注入面 | 按 PLAN 审查；结论：零内容读取，没有注入面 |
| macOS QEMU `-spice` / `virtserialport` / vdagent 单向限制 | macOS 上的 Debian 走 VZ + 客机 Xvnc + 宿主机 TigerVNC Viewer；`spice`/`vdagent` 只出现在 Tart 路径（`oneclick.py`、`host_artifacts.py`），PLAN_011 没有改动它们 | 按 PLAN 的“Viewer 参数是唯一可信边界 + 客机 Xvnc 纵深防御”审查 |
| `enforced / pending_restart / viewer_enforced` 语义 | 实际字段：`clipboard_guest_enforced`（客机回执，仅作提示）、`restart_required`、`clipboard_mode_effective`、`viewers_closed` | 按实际字段审查语义是否诚实 |
| `/golden/upgrade-preflight`、`pending_rollback` | 实际路由：`GET /api/debian/upgrade/preflight`、`POST /api/debian/golden/rollback`；回退状态用 `rolled_back_from` / `quarantined_generations` / 顶层 `golden_rollback_active` | 按 PLAN 路由审查 |

---

## 1. PLAN v2.1 逐条符合度核对

### 1.1 G05 剪贴板

| PLAN 条目 | 落点 | 结论 |
|---|---|---|
| §1.1 唯一真源 `resolve_clipboard_mode` 及三条规则（H1 残留 `bidirectional` + `enabled=False` → `off`） | `debian_registry.py:65-89` | ✅ 非 dict、非 bool、未知 mode 一律取最严的 `off` |
| `_validate_registry` 枚举校验 | `debian_registry.py:153-154` | ✅（前向兼容风险见 L-8） |
| `set_debian_clipboard` 白名单、冲突 400、`enabled=True` 不放宽 `host_to_guest`、`clipboard_last_on_mode` 原子双写 | `debian_registry.py:518-588`；引擎 `debian_engine.py:1882-1897` | ✅ 未知键和类型错误在引擎层返回 400 |
| 历史配置默认 `bidirectional`（零回归） | `resolve_clipboard_mode` 规则 3；`create_debian_vm` 不写 `clipboard_mode`（`debian_registry.py:448-465`） | ✅ |
| §1.2-1 `LAUNCHER_CAPABILITIES` 含 `clipboard-mode`；`--clipboard-mode` 与旧开关冲突时报参数错误 | `debian_launcher.py:11, 2427-2436` | ✅ |
| N2 传参表（支持→始终传；不支持：`off`→`--no-clipboard`、`bidirectional`→不传、`host_to_guest`→409） | `debian_engine.py:2976-3011` | ✅ fail-closed，不会退化成双向 |
| §1.2-2 `status.json` 初值；`off`/`host_to_guest` 的 `clipboard_guest_enforced=None` | `debian_launcher.py:404-409` | ✅ |
| 客机脚本 `host_to_guest`：`-AcceptCutText=1 -SendCutText=0`，`AllowOverride=desktop`，旧 Xvnc 降级不启动 `vncconfig`，三种 `clip_state` | `debian_launcher.py:870-906, 941-980` | ✅ |
| root 侧转发器精确引号匹配，`H2G_OK` / `H2G_UNENFORCED` 互不为子串；宿主机双平台扫描 | `debian_launcher.py:355-380, 1023-1044, 1672-1678, 2290-2310` | ✅ `/dev/hvc0`、`/dev/ttyS0` 保持仅 root 可写 |
| §1.2-3 `_effective_clipboard_mode`；`/api/debian/state` 六个字段 | `debian_engine.py:209-226, 1300-1333` | ✅（旧启动器口径见 L-9） |
| `open-vnc` 取 `min_strictness(runtime, config)`；Viewer 参数映射 | `debian_engine.py:43-47, 229-239, 815-829, 2831-2906` | ✅ `-AcceptClipboard=0 -SendClipboard=1` 方向正确（不接收客机剪贴板，只发送宿主机剪贴板） |
| B2 Option B：原解析函数零改动，新增 `_parse_tigervnc_clipboard_mode3`（N4 支持 `-MaxCutText`） | `debian_engine.py:452-529` | ✅ |
| H3/N5：Windows 复用 `_viewer_procs` 记录 VM 名和模式；收紧、停机、重开时关闭旧 Viewer | `debian_engine.py:1046-1124, 1362-1368, 1926-1930, 2777-2779, 2833-2841` | ⚠️ 功能已实现，但只覆盖本进程生命周期（M-2）；macOS 收紧不会主动关闭旧 Viewer（M-1） |
| 第三方 VNC 客户端警告（copy / reveal / open-vnc） | `debian_engine.py:51-54, 2766-2771, 2909-2910, 2927-2932` | ✅ |
| §1.3 探针零内容：只读类型名与 `changeCount`；闭集分类；上限 256 / 128 | `clipboard_guard.py` 全文 | ✅ 未调用任何内容读取 API；原始类型名不出模块；异常不带文本（`clipboard_guard.py:288-292`）。闭集覆盖缺口见 L-10 |
| macOS 用 `osascript -l JavaScript` 子进程（2 s 超时，干净环境） | `clipboard_guard.py:126-134, 208-229` | ✅ 脚本是常量（只代入两个整数），走 argv 不经 shell，没有注入面；N9 实机隐私提示验证未见记录（L-11） |
| Windows `_user32` 原型、5 × 50 ms 重试、`finally` 关闭剪贴板 | `clipboard_guard.py:232-278` | ✅ 原型与 `platform_compat.py:234-238` 一致 |
| 只在需要时探测，1 s TTL 缓存；`GET /api/clipboard/guard` 需鉴权 | `clipboard_guard.py:317-335`；`manager.py:1566-1581, 2250, 2306-2307` | ✅（锁内执行子进程见 N-5） |
| `open-vnc` 需显式开启探测（`check_rich_clipboard`），失败不阻断；切到双向时附加快照警告 | `debian_engine.py:2657-2663, 2911-2915, 1956-1961` | ✅ 结构正确；**文案错误，见 H-1** |
| 前端：只用 `textContent` / DOM API；三态弹窗；模式未变时不提交；富内容提示不阻断 | `static/debian.js:1138-1203, 2401-2438`；`static/app.js:493-541`；`static/index.html:251-257` | ✅ `debian.js`、`app.js`、`index.html` 里没有 `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write`；`onSubmit` 在 `mode === current` 时直接返回（`debian.js:1187`）；富内容提示只是卡片上一行，带“改为仅宿主→客机 / 知道了”按钮，不拦截任何操作 |

### 1.2 G04 升级保护

| PLAN 条目 | 落点 | 结论 |
|---|---|---|
| `BUILD_NUMBER = 33`，没有 `BUILD_CHANNEL` | `bootstrap.py:25`；`manager.py:58-59` | ✅ |
| 四端一致 + `#ifndef MyAppBuildNumber` + `VersionInfoVersion` + CI 传入 `/DMyAppBuildNumber` | `windows/build_windows_bundle.py:238-292`；`windows/installer.iss:9-23`；`csproj:12`；`.github/workflows/build-windows.yml:90-107`；`install_app.py:97,124` | ✅ 已实测 |
| M2：`/api/health` 带 `build_number`；`running_info(required_build=…)` 版本相同但构建号不同时报 `port_conflict_gvm` | `manager.py:2275-2282`；`bootstrap.py:56-117, 135-136, 163-164` | ✅ |
| 打包闭包含 `clipboard_guard.py` | `install_app.py:16-24`；`windows/build_windows_bundle.py:49`；`installer.iss:43` 递归打包 dist 目录 | ✅ 已实测 |
| `template.json` / `current.json` 元数据增强 | `debian_artifacts.py:2283-2329` | ✅ |
| B3 prune：只在发布后、同时持有两把锁时运行；保留集合；三项 fail-safe；不碰旧布局和链接；Windows 只读文件处理 | `debian_artifacts.py:2330-2336, 2394-2606` | ✅ 用 `is_file_locked` 双重确认两把锁都已持有；`.trash-*` 跳过合理（手工导入不清理，见 L-5） |
| `create_debian_vm` 第 3 阶段复核底座代际 | `debian_registry.py:431-443` | ✅（与回退并发的边角情况见 L-6） |
| 升级预检：磁盘多算一代余量、N7 固定码、N11 静默 `can_rollback=False`、提示运行中 VM、工具就绪 | `debian_artifacts.py:2813-2976`；`debian_engine.py:2001-2029` | ✅ 不抛异常；与回退共用 `validate_rollback_target` |
| 回退锁序 N6（`self.lock` 短持有 + `__golden__` 占位 → 释放 → 非阻塞 `build.lock` → `state_lock`，`finally` 清除占位） | `debian_engine.py:2031-2082`；`debian_artifacts.py:2723-2792` | ✅ 拿 `build.lock` 时从不持有 `self.lock`；写入前在 `state_lock` 内复核指针是否变化 |
| N1 旧代际兼容（缺 schema 视为 0；raw 缺 `disk_size` 走 `logical_gib` 规则，返回 `legacy_target`） | `debian_artifacts.py:2609-2720` | ✅ macOS 构建与导入都不传 `logical_gib_override`，口径一致 |
| H6 防前滚：`rolled_back_from`、隔离列表、`previous_generation` 改为目标代的前一代 | `debian_artifacts.py:2757-2781` | ✅ |
| H5 导出：仅 `stopped`；占位 `operations`；全程持有 `try_vm_run_lock`；内容白名单；`O_NOFOLLOW|O_EXCL` 0600；最多 20 份；不写入 `state_dir` | `debian_engine.py:932-1033, 2084-2285` | ✅ HTTP 只接受 `{reveal}`，`export_dir` 不能从外部传入；文件名只由 `vm_id` 前 8 位、时间戳和随机十六进制组成，不存在路径穿越；清单里没有 VPN 节点、密钥、VNC 密码（串口尾部还额外替换了 VNC 密码，`debian_engine.py:2150-2156`）。默认目录限制见 L-7，TOCTOU 见 L-4 |
| N11 降级说明写进 `API_CONTRACT.md` | `API_CONTRACT.md:141` | ✅ |

### 1.3 G02 只读自检

| PLAN 条目 | 落点 | 结论 |
|---|---|---|
| GET 路由：`unquote(errors='strict')` + `validate_name`；Windows 上 Tart 路由返回 501 | `manager.py:2310-2329` | ✅ |
| `self.lock` 内只取快照（忙态时连 `_live_state` 都不调用） | `debian_engine.py:2296-2312` | ✅ 非忙态时 `_live_state` 在锁内执行（进程探测），与 `state()` 现有做法一致，可以接受 |
| 磁盘、`qemu-img info -U`、`codesign`、端口、剪贴板探测全部在锁外 | `debian_engine.py:2313-2499` | ✅ |
| 忙态 / 运行中跳过运行锁和端口探测，记为 `warn/skipped_busy` | `debian_engine.py:2473-2481` | ✅（快照过期后的竞态见 M-3） |
| 静态码表；不拼接 `str(exc)`；不含宿主机路径；共享目录只返回 `name` + 状态码 | `debian_engine.py:72-124, 908-911, 2438-2471` | ✅ 测试也断言了响应里不含 `state_dir` / `home` |
| 前端自检抽屉只读 + 文案映射 | `static/debian.js:1205-1312`；`static/app.js:493-541` | ✅ 只发 GET，不显示未知字段，标签走白名单映射 |

---

## 2. 问题清单（按严重程度）

### High

#### H-1｜“富内容剪贴板”警告把两种模式的安全含义说反了，用户会误以为“仅宿主→客机”能防止客机读取宿主机剪贴板

- **位置**
  - `debian_engine.py:55-58`（`RICH_CLIPBOARD_WARNING_TEXT`：“双向模式下客机可以读取这些内容；需要持续保护请使用「仅宿主→客机」”）
  - `debian_engine.py:119`（`PREFLIGHT_MESSAGES['rich_clipboard_detected']`：“双向模式下客机可读取，建议改用「仅宿主→客机」”）
  - `static/debian.js:1145`（前端兜底文案，内容相同）
  - `API_CONTRACT.md:146`（“continuous protection requires `host_to_guest`”）
- **事实**：`host_to_guest` 的 Viewer 参数是 `-AcceptClipboard=0 -SendClipboard=1`（`debian_engine.py:45`），客机侧是 `-AcceptCutText=1`（`debian_launcher.py:871`）。也就是说，只要桌面窗口连着，**宿主机剪贴板的每一次变化（文本形式）都会被主动推送进客机**，客机完全可以读到，这一点与双向模式相同。“仅宿主→客机”真正挡住的是**客机回写、覆盖宿主机剪贴板**（G05 的防覆盖目标：Excel、WPS 富格式不会被客机里的纯文本冲掉），并不防止客机读取。
- **复现路径**：宿主机复制一段含机密数据的 Excel 表格 → 对运行中的 VM 点“打开桌面”（模式为双向）→ 卡片上出现警告：“双向模式下客机可以读取……需要持续保护请使用「仅宿主→客机」” → 用户点“改为仅宿主→客机”并重开桌面 → 再从宿主机复制任何内容 → 客机里 `xclip -o -selection clipboard` 仍能读到文本。
- **影响**：核心安全提示失实，用户会基于错误的“持续保护”判断去处理机密数据。数据流本身不比双向模式更差，但错误的安全承诺属于安全缺陷。
- **修复建议**（只改文案和契约，不动逻辑）：
  1. 统一改成类似：“宿主机剪贴板里有表格、富文本、设计稿或图片等格式内容。双向模式下，客机里的复制操作可能**覆盖**这些内容；『仅宿主→客机』可以防止客机回写宿主机。注意：只要桌面窗口连着，宿主机复制的文本在两种模式下都会同步进客机；不想让客机看到时请选『关闭』。”
  2. 同步修改 `PREFLIGHT_MESSAGES`、`debian.js` 兜底文案、`API_CONTRACT.md:146`，以及剪贴板模式弹窗说明（`static/debian.js:1176`，建议补一句“宿主机复制的内容会自动同步进客机”）。
  3. 加一条回归测试：断言上述文案里不再出现“客机可以读取……请使用仅宿主→客机”这类因果表述。

### Medium

#### M-1｜macOS：运行中把模式调严后，已经打开的旧（更宽松）Viewer 仍按旧模式连着，客机→宿主机通道继续开着，直到用户手动重开桌面

- **位置**：`debian_engine.py:1926-1930`（只有 `_terminate_tracked_viewers`，而它在非 Windows 上直接 `return 0`，见 `debian_engine.py:1079-1080`）；提示文案 `debian_engine.py:1937-1938`、`static/debian.js:1173, 2414`。
- **复现路径**：macOS 上 VM 以双向模式运行，桌面窗口开着 → 在“剪贴板模式…”里改为“关闭”或“仅宿主→客机” → 返回 `viewers_closed: 0` → 原 TigerVNC 窗口还连着（`-AcceptClipboard=1`），客机复制的内容照样写进宿主机剪贴板。
- **评估**：符合 PLAN §1.2-3 的字面要求（“再次打开窗口即可立刻生效”），文案也提示了“重新打开桌面”。但用户的直觉是“保存后立即生效”，而且 Windows 会自动关闭旧窗口，两个平台行为不一致。
- **修复建议**：在 `set_clipboard` 的 `tightened` 分支里，macOS 复用现成的 `_find_tigervnc_viewers(viewer, vnc_port)` 和 `_terminate_verified_viewers(...)`，只关闭 `clipboard_mode != _VIEWER_MODE_BY_CLIPBOARD[target]` 的 Viewer（这两个函数已经有 PID 复核，不会误杀）；或者至少在响应里返回 `stale_viewers_open: n`，让 UI 明确提示“当前窗口仍按旧模式连接，请关闭后重开”。补一条 macOS 分支测试。

#### M-2｜Windows：Viewer 跟踪只在内存里；控制器重启（包括 G04 的升级重启）后，旧的宽松 Viewer 既不会因收紧被关闭，也不会在重开时被替换

- **位置**：`debian_engine.py:1046-1050`（`_viewer_procs` / `_viewer_meta` 只存在于进程内存）；`debian_engine.py:2833-2841`（Windows `open-vnc` 只关闭本进程登记过的 Viewer，然后以 `-Shared` 新开一个）；`debian_engine.py:1362-1368`。
- **复现路径**：Windows 上 VM 以双向模式运行并打开桌面 → 退出并重新打开 App（或安装新构建后重启控制器）→ 把模式改为“关闭” → `viewers_closed: 0`，旧窗口还在 → 再点“打开桌面”，会新开一个 `-AcceptClipboard=0` 的窗口，但旧窗口仍以 `-Shared` 连着，客机→宿主机通道依然存在。
- **评估**：H3 的“自动终止旧模式 Viewer”只在单个控制器生命周期内成立。客机侧 Xvnc 参数在重启客机前也不会变。
- **修复建议**：（任选其一或组合）
  1. 把 `(pid, 进程创建时间, vm_name, mode)` 持久化到 `state_dir` 的私有文件里，重启后用 PID + 创建时间 + 命令行复核再接管；
  2. Windows 上用 `process_identity.arguments(pid)` 枚举本用户的 `vncviewer.exe`，按 `127.0.0.1::<port>` 和三态解析器识别模式（macOS 已有同类逻辑）；
  3. 至少在 UI 和 API 里诚实说明：“App 重启前打开的桌面窗口不受自动关闭保护，请手动关闭”。

#### M-3｜“用加锁来探测锁”的写法会和并发启动、构建抢锁；自检快照过期后仍会去探测运行锁和端口

- **位置**
  - `platform_compat.py:752-771`：`is_file_locked` 实际是非阻塞地加锁再解锁；
  - `debian_engine.py:2473-2481`：自检非忙态分支在 `self.lock` 释放后才调用 `dreg.is_vm_run_locked(vdir)` 和 `_probe_loopback_port_free(port)`；
  - `debian_artifacts.py:2917-2923`：升级预检探测 `build.lock`（docstring 写着 “Never takes build.lock”，`debian_engine.py:2019`，与实际不符）。
- **复现路径（窄窗口竞态）**：VM 处于停机状态 → 用户打开“运行前自检”，几乎同时点“启动” → 自检已经过了 `self.lock` 快照（`busy=False`）→ 启动器子进程执行 `try_vm_run_lock` 时，恰好碰上自检的 `is_file_locked` 短暂持锁 → 启动器拿到 `BlockingIOError`，启动失败（`vm_running_or_locked`）；或者 `_probe_loopback_port_free` 的 bind 正好和 gvproxy 的端口绑定撞上。升级预检和后台构建 worker 之间的 `build.lock` 也有同样的窗口。
- **评估**：概率很低，但违背了“自检纯只读、不与并发 start 抢端口”的承诺（PLAN §3），而且出事时的现象是莫名其妙的启动失败。
- **修复建议**：
  1. 自检里的运行锁和端口探测改到 `self.lock` 内执行，并在锁内再确认一次 `name not in self.operations`（bind 和 flock 都是微秒级，不会拖慢锁）；或者用“只读探测”（Windows 用 `LockFileEx` 测试后立即解锁；POSIX 用 `fcntl.F_GETLK` 或查 `/proc/locks`，macOS 无替代时保持现状但必须在锁内执行）。
  2. 升级预检优先看 `golden_build_status().active` 和 `'__golden__' in operations` 判断忙闲，`build.lock` 探测只作兜底，并改正 docstring。

### Low

#### L-1｜自检测试对“运行中”分支断言不全，且没有覆盖 `qemu-img info -U` 和 `codesign` 是否在锁外执行
- **位置**：`tests/test_preflight.py:469-476` 只断言了 `vnc_port == skipped_busy`，没有断言 `run_lock`；`tests/test_preflight.py:420-449` 只验证了 `golden_status` 和端口探测在锁外，`qemu-img` / `codesign` 子进程没有覆盖，也没有断言 argv 里有 `-U`。
- **建议**：补测试：mock `subprocess.run`，断言 qcow2 自检 argv 包含 `['info', '-U', '--output=json']`，并在 side_effect 里用 `_lock_free_from_other_thread` 断言锁已释放；“运行中”分支补上 `run_lock == skipped_busy`。

#### L-2｜Tart 路径的富内容警告推荐了 Tart 不存在的模式
- **位置**：`manager.py:1830-1838`（`recommended_mode: 'host_to_guest'`）、`manager.py:1624`。Tart 只有共享 / 关闭两态（`preinstall_runtime.py:658-664`）。
- **建议**：Tart 分支把 `recommended_mode` 改成 `'off'`（或省略该字段），文案按 H-1 统一。

#### L-3｜卡片在 `host_to_guest` 模式下没有体现“客机侧未能强制”
- **位置**：`static/debian.js:2418-2420`：`off` 模式会根据 `clipboard_guest_enforced` 显示“客机侧未能强制，仅宿主机查看器拦截”，`host_to_guest` 却一律显示“客机内容不会回写宿主机”。
- **建议**：`host_to_guest` 且 `clipboard_guest_enforced === false` 时显示“仅宿主→客机（客机侧未能强制，仅由本 App 的桌面窗口拦截；第三方 VNC 客户端不受保护）”，并补一条 JS 用例。

#### L-4｜导出清单统计共享目录时存在 TOCTOU：先 `lstat`，再按路径 `scandir`
- **位置**：`debian_engine.py:956-977`。如果在 `is_reparse_or_symlink` / `lstat` 检查之后、`os.scandir(path)` 之前，目录被换成符号链接，统计会跟随链接，统计到别处目录的文件数量和字节数（不读内容，所以只是元信息泄露）。前提是本机同一用户有恶意进程，属于纵深防御。
- **建议**：POSIX 上改为 `fd = os.open(path, O_RDONLY|O_DIRECTORY|O_NOFOLLOW)`，再 `os.scandir(fd)`，并用 `fstat` 复核与 `lstat` 结果的 `st_dev/st_ino` 一致；Windows 维持现状。

#### L-5｜手工导入母镜像（`prepare_golden mode=import`）从不触发代际清理
- **位置**：`debian_engine.py:1628-1635` 已经持有 `build.lock`，但调用 `import_golden_template` 时没有传 `build_lock_held=True`。反复手工导入时，`releases/` 下的代际会一直累积；升级预检的余量估算只算了“多保留一代”（`debian_artifacts.py:2878-2889`），用户不会察觉磁盘被占用。
- **建议**：传入 `build_lock_held=True`（prune 自己会用 `is_file_locked` 复核两把锁）；或在升级预检中报告“未引用的代际数量和占用”。

#### L-6｜与回退并发的新建 VM 可能落在刚被隔离的坏代际上
- **位置**：`debian_registry.py:354-443`。第 1 阶段读到当前代 B → 第 2 阶段在锁外克隆 → 回退把 `current` 切回 A，并把 B 加入隔离列表 → 第 3 阶段只检查 B 的目录是否还在，于是成功创建一台基于坏代际的新 VM。
- **建议**：第 3 阶段在 `state_lock` 内再读一次 `current.json`；如果 `backing_gen` 已在 `quarantined_generations` 里，或者已不是当前代，就返回 409 并清理暂存目录（与“代际在创建过程中已不可用”同一个错误码即可）。

#### L-7｜默认导出目录对常见的“下载”文件夹布局不友好
- **位置**：`debian_engine.py:158-160, 2093-2095`。`~/Downloads` 本身是符号链接（macOS 上常见于把下载目录挪到外置盘）时，导出直接被拒，返回 `invalid_export_dir`；Windows 上“下载”被重定向（已知文件夹重定向、同步盘）时，`Path.home()/'Downloads'` 可能不是真正的下载目录，用户会找不到文件（`reveal` 能缓解一部分）。
- **建议**：只拒绝“最终目录 `GoldVM-Exports` 本身是链接”和“解析后位于 `state_dir` 内”这两种情况；Windows 用 `SHGetKnownFolderPath(FOLDERID_Downloads)` 取真实路径。

#### L-8｜`_validate_registry` 遇到未知 `clipboard_mode` 会让整个注册表 500，前向兼容很脆弱
- **位置**：`debian_registry.py:154`。如果将来版本新增了模式值，用户再降级回本版本，所有 Debian VM 都会变得不可用（`invalid_debian_entry`），而 `resolve_clipboard_mode` 本身已经能把未知值安全地当作 `off`。
- **说明**：这是 PLAN §1.1 的明确要求，这里只记录风险。
- **建议**：后续 PLAN 改为“校验时容忍未知值，行为上按 `off` 处理，写入时拒绝”，并在升级预检里给出提示码。

#### L-9｜旧启动器（只上报开/关）时，`clipboard_mode_effective` 用配置值替代了实际运行值
- **位置**：`debian_engine.py:221-226`：`clipboard_enabled=True` 时返回 `stricter('bidirectional', config)`。如果客机实际以双向启动、随后配置被调成 `host_to_guest`，卡片会认为“生效模式 = 配置模式”，于是不显示“客机侧重启后生效”（`static/debian.js:2412-2415`）。
- **评估**：Viewer 仍按更严的模式连接，安全上没问题，只是状态显示不准。
- **建议**：旧状态（`status.clipboard_mode` 缺失且 `clipboard_enabled is True`）直接返回 `'bidirectional'`，由 `_viewer_target_mode` 负责取更严的值。

#### L-10｜富格式闭集有明显缺口
- **位置**：`clipboard_guard.py:58-123`。缺少 PDF（`com.adobe.pdf`）、文件列表（`CF_HDROP` 已映射但没有分类；还有 `public.file-url`）、Windows 上 Chromium/Office 注册的 `PNG`、`JFIF`，以及 `public.jpeg`、`com.apple.iwork.*`。另外 `wps`、`et.` 这类短前缀比较宽，可能误判。
- **评估**：误判方向是“不提示”，属于提示能力不足，不影响安全边界。
- **建议**：补充上述类型（各归入 `image_binary` / `rich_document`），把短前缀改成更具体的名称，并补分类用例。

#### L-11｜N9（macOS 只读取 `types`/`changeCount` 是否触发系统剪贴板隐私提示）没有实机验证记录
- **位置**：仓库内没有任何验证记录；探针由 `open-vnc`（需显式开启）、切换到双向、自检时触发。
- **建议**：在较新的 macOS 实机上验证并把结论写进 `SECURITY.md` 或发版说明；如果会触发提示，自检的剪贴板项改为用户点击后才探测。

### Nit

- **N-1**：升级预检和回退确认里显示“第 `<32 位十六进制>` 代”（`static/debian.js:1345, 1352, 1393`），用户看不懂。建议显示“发布于 `<published_at>`，构建 `<n>`”，代际 ID 只取前 8 位作参考。
- **N-2**：`_terminate_tracked_viewers` 注释写的是“优雅关闭”，但 Windows 上 `Popen.terminate()` 就是 `TerminateProcess`（`debian_engine.py:1097`）。对 Viewer 无害，建议改注释。
- **N-3**：每次启动会写两次 `last_started_build_number`：引擎写一次（`debian_engine.py:3068-3071`），启动器又写一次（`debian_launcher.py:412-420`），等于多了一次注册表读写。保留其中一处即可。
- **N-4**：`tests/test_debian_ui_regressions.js:729` 的标题声称检查了“闭源措辞”，实际只断言了 `innerHTML`。建议同时覆盖 `outerHTML` / `insertAdjacentHTML` / `document.write` 和 `index.html`，或者把标题改成与断言一致。
- **N-5**：`inspect_host_clipboard` 在 `_CACHE_LOCK` 内执行最长 2 s 的子进程（`clipboard_guard.py:322-335`）。这能防止缓存击穿，但并发请求会被串行化。可以接受，建议加注释说明是有意为之。
- **N-6**：`tests/test_upgrade_protection.py:191-195` 只断言了 `clipboard_guard.py` 在两个文件清单里。闭包完整性由 `verify_windows_closure` 和 `host_tools` 的闭包测试保证，建议在该用例里顺带调用一次 `verify_windows_closure(ROOT)`，让意图更清楚。
- **N-7**：`set_debian_clipboard` 先写 `config.json` 再写注册表（`debian_registry.py:586-587`），两步之间失败会让两份数据不一致。这是既有模式，不是本次引入的，记录在案。

---

## 3. 安全边界专项结论

| 边界 | 结论 |
|---|---|
| 剪贴板内容零读取、零回传 | ✅ 两个平台都只读类型名；对外只返回闭集类别（`manager.py:1572`、`debian_engine.py:148` 二次过滤）；异常不带文本；不写日志 |
| 子进程注入 | ✅ `osascript` 脚本是常量，`qemu-img` / `codesign` / `open` 都以 argv 列表调用，使用干净环境，不经 shell |
| Viewer 参数可信边界 | ✅ 参数映射正确；macOS 复用前做三态解析，有冲突就替换；⚠️ macOS 收紧时不会主动替换（M-1），Windows 只跟踪本进程启动的 Viewer（M-2） |
| fail-closed | ✅ 旧启动器 + `host_to_guest` → 409；未知值或格式错误 → `off`；Viewer 探测失败 → 503，不盲目复用 |
| 回退与清理不误删用户数据 | ✅ 只删 `golden/releases/<32hex>` 目录（非链接、父目录复核过），读不准就整体跳过；回退只改指针 |
| 导出不泄露敏感信息 | ✅ 白名单字段；不读文件内容；不含主机路径、VPN、VNC 密码；串口尾部经过脱敏；`O_NOFOLLOW|O_EXCL`，0600/0700；不写入 `state_dir`；⚠️ L-4 TOCTOU 属于纵深防御 |
| 自检不泄露路径和异常 | ✅ 静态码表；有测试断言响应不含 `state_dir` / `home` |
| 前端 XSS | ✅ 只用 `textContent` / `el()`，没有任何 HTML 注入 API |
| CSRF / 鉴权 | ✅ 新增 GET 都走 `_guard(authenticated=True)`；新增 POST 走 `_guard(mutation=True)`，并要求 JSON 与长度上限 |
| 安全提示诚实性 | ❌ H-1 |

---

## 4. 测试充分性评估

| 文件 | 评价 |
|---|---|
| `tests/test_clipboard_protection.py` | 覆盖充分：分类闭集、零泄露、macOS 子进程参数与超时、Windows 重试与 `finally` 关闭、禁用 API 静态扫描、真值表、H1/H2、CLI 冲突、客机脚本三分支 stub、标记互不碰撞。缺：L-10 的新增类型、M-1 macOS 收紧 |
| `tests/test_upgrade_protection.py` | 覆盖充分：构建号四端一致、`--verify-only`、交接、发布元数据、prune 全部 fail-safe 分支、只读文件钩子、两代保留、回退链与隔离、旧代际（N1）、指针变化中止、预检各类提示。缺：L-5、L-6 |
| `tests/test_preflight.py` | 主体充分（锁外执行、静态文案、忙态跳过、共享目录、导出、轮换、锁序）。缺：L-1 列出的断言；导出测试都显式传了 `export_dir`，默认下载目录分支（L-7）没有覆盖 |
| `tests/test_vnc_single_window.py` | 原断言保持不变（已核对第 60-73 行），符合 B2 Option B |
| `tests/test_debian_ui_regressions.js` | 用例设计合理（三态弹窗 POST `{mode}`、未变化不提交、富内容提示、自检抽屉、导出、回退被阻断时的文案）。本沙箱没有执行；断言不足见 N-4；缺 H-1 文案回归和 L-3 |
| `tests/test_manager.py` / `test_diagnostics.py` / `test_windows_merge_security.py` / `test_host_tools.py` / `test_clipboard_defaults.py` | 与 PLAN_011 相关的断言（`'33'`、`build_number` 字段、闭包）已核对；本环境下的失败全部由父目录属主校验等环境因素造成，需在实机复跑确认 |

---

## 5. 总体审查结论

- **Blocking：0。High：1（H-1，文案/契约级，必须在发版前修正）。Medium：3。Low：11。Nit：7。**
- PLAN_011 v2.1 的 B1–B3、H1–H6、M1–M8、L1–L7 及 N1–N8、N10–N12 在代码中**全部有对应实现**；N9（macOS 隐私提示实机验证）**未闭环**（L-11）。
- **结论：有条件通过（APPROVE WITH CHANGES）。** 合并或发版前须完成：
  1. 修正 H-1 的全部文案和 `API_CONTRACT.md` 表述，并补回归测试；
  2. 在 macOS 实机和 Windows CI 上补跑全量 Python 与 JS 测试并附上结果（本沙箱无法验证父目录属主相关用例，JS 用例未执行）；
  3. M-1～M-3 建议本版本处理；如延后，须在发版说明里写明“运行中调严模式后请手动关闭旧桌面窗口；App 重启前打开的窗口不受自动关闭保护”。
