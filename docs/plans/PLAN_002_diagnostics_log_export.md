# PLAN_002：开源底座一键导出脱敏诊断日志与结构化下载排错方案（macOS + Windows x64）

- **版本目标**：`v1.7.12`（Build `27`）
- **开发分支**：`feat/diagnostics-log-export`（基于最新 `origin/main` `9b9fe18`）
- **覆盖平台**：macOS 14.0+（Apple Silicon WKWebView）与 Windows 10/11 x64（.NET 8 WebView2）
- **状态**：待独立安全方案审查

---

## 一、背景与痛点

用户反馈在「准备 Debian 运行环境 / 构建母镜像 / 下载恢复镜像 / 升级可选扩展」环节出现下载错误时，当前存在三处排障短板：
1. **无一键导出入口**：现有日志分散在私有目录（macOS `~/Library/Application Support/GoldVMManager/`、Windows `%LOCALAPPDATA%\GoldVMManager\`），普通用户难以定位；
2. **下载排错信息不足**：`debian_artifacts.py`、`host_artifacts.py`、`lifecycle.py`、`addon_bridge.py` 失败时多只向上抛出简短文案，未结构化记录**镜像源尝试/回退链路、是否配置回环代理端口、HTTP 状态码、TLS/DNS/超时异常类型、已下载字节与耗时、SHA-256 校验结果**；
3. **直接发原始目录有隐私与安全风险**：状态目录内包含 `server.json`（本地 API Bearer token）、`vpn/`（Clash 节点配置与凭据）、`config.json`（用户共享目录路径）等敏感文件，绝不能让用户整目录打包外发。

另外需注意跨端壳层安全边界：Windows `Program.cs` 中 `core.DownloadStarting` 强制取消浏览器下载（`args.Cancel = true`），macOS `WKWebView` 亦不开启任意浏览器下载。因此导出必须由**本地受控后端安全写入本地 ZIP + 原生文件管理器高亮定位（Reveal）**完成，**不放宽**任何 WebView 下载限制。

---

## 二、总体架构与新增/修改文件清单

### 2.1 新增核心模块：`diagnostics.py`（纯 Python 标准库，双端共享）

#### (A) 结构化下载诊断日志（`STATE_DIR/logs/download-diagnostics.jsonl`）
- **写入安全**：
  - 严格检查 `STATE_DIR`、`STATE_DIR/logs` 及目标文件非符号链接/重解析点（`pcompat.is_reparse_or_symlink`）；
  - 使用 `pcompat.open_nofollow(..., os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)` 并在 Windows 调用 `pcompat.harden_private_path(..., is_dir=False)`；
  - 进程内使用模块级 `threading.Lock` 保证并发写入行完整；
  - **Fail-safe 原则**：日志记录自身遇到任何 `OSError`/序列化异常时仅向 `stderr` 打印异常类名，**绝不中断或影响正常下载主流程**。
- **体积轮转**：
  - 单文件上限 **`1 MiB`**（`1_048_576` 字节），超过时原子轮转至 `download-diagnostics.jsonl.1`（最多保留 1 个历史文件，总占用 <= `2 MiB`）。
- **Schema v1（严格白名单字段）**：
  ```json
  {
    "schema": 1,
    "ts": "2026-12-08T07:40:00Z",
    "component": "debian_image|mihomo|gvproxy|podman_installer|ipsw|tart|tart_guest_agent|addon_bridge|golden_build",
    "stage": "start|mirror_try|mirror_fallback|success|error",
    "mirror_key": "ustc|nju|sjtu|tuna|aliyun|official|null",
    "url_sanitized": "https://mirrors.ustc.edu.cn/debian-cdimage/.../debian-13-genericcloud-arm64.tar.xz",
    "proxy_configured": true,
    "proxy_port": 7890,
    "http_status": 502,
    "error_code": "download_failed",
    "error_type": "URLError",
    "error_summary": "redacted <= 300 chars",
    "bytes_downloaded": 1048576,
    "expected_bytes": 173256704,
    "duration_ms": 15230,
    "sha256_matched": false
  }
  ```
- **URL 强清洗规则 `sanitize_url(raw_url)`**：
  - 仅保留 `scheme://hostname[:port]/path`；
  - **强制剥离** `username:password@`、`?query` 与 `#fragment`；非 `http`/`https` 统一返回 `[NON_HTTP_URL]`。

#### (B) 统一文本脱敏引擎 `redact_text(text: str) -> str`
对所有导出文本与日志行统一执行多阶段脱敏：
1. **路径脱敏**：
   - 将当前进程真实 `HOME`（含 `resolve()` 后的真实路径及正反斜杠形式）及通用 `/Users/<name>`、`/home/<name>`、`C:\Users\<name>`（不区分大小写）替换为 `~`；
2. **凭据与令牌脱敏**：
   - `Bearer\s+[A-Za-z0-9._~+/=-]{8,}` → `Bearer [REDACTED]`；
   - `Authorization\s*:\s*[^\r\n]+` → `Authorization: [REDACTED]`；
   - `(?i)(?:#|\b)(?:token|access_token|refresh_token|api[_-]?key|secret|password|passwd|sig|signature|hmac)\s*[:=]\s*[^\s&"'` + "`" + `,;}\]]+` → `<key>=[REDACTED]`；
   - 已知秘钥前缀：`(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z_-]{20,})` → `[REDACTED_SECRET]`；
   - URL 中 `://[^/\s@]+@` → `://[REDACTED]@`，以及 URL 中 `\?[^\s"'<>]+` → `?[REDACTED_QUERY]`；
3. **邮箱脱敏**：
   - `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` → `[EMAIL_REDACTED]`。

#### (C) 严格白名单脱敏诊断包导出 `export_diagnostics_bundle(...)`
**严禁黑名单扫描状态目录**，必须严格按白名单逐项采集：
1. `README.txt`：中英文说明，明确列出本压缩包包含内容与未包含的敏感项清单；
2. `summary.json`：
   - `app_version`、`schema_version`、`exported_at_utc`；
   - `os`、`os_version`、`arch`、`python_version`；
   - `disk_free_gib`（保留 1 位小数）、`cpu_count`、`memory_gib`；
   - `proxy_env_detected`（仅布尔值，检测常见代理环境变量是否存在，**绝不输出变量值**）；
   - `debian_readiness`（仅布尔状态与版本号，如 `engine_ready`/`golden_ready`/`mihomo_ready`/`gvproxy_ready`/`qemu_ready`，绝不暴露用户路径或共享目录）；
   - `recent_download_errors`（来自 `download-diagnostics.jsonl` 最近 10 条 `stage == "error"` 或 `"mirror_fallback"` 的结构化摘要）。
3. `download-diagnostics.jsonl`：合并 `.1`（若存在）与当前文件末尾，总截断上限 **512 KiB**，逐行经 `redact_text`；
4. `events.jsonl`：仅读取最近 **300 行**（截断上限 **256 KiB**），仅保留公开字段 `ts`/`vm`/`action`/`message` 并经 `redact_text`；
5. `controller.log`：仅读取末尾 **256 KiB**，经 `redact_text`；
6. `logs/` 子目录：仅收集**同时满足**「普通文件 + 非符号链接/重解析点 + 文件名严格匹配白名单正则」的最近 **5 个**日志，每文件读取末尾最多 **128 KiB**，经 `redact_text`：
   - 允许文件名正则：`^(?:debian-golden-[0-9a-f]{8}-[0-9a-f]{6}|debian-[0-9a-f]{8}-\d{8}-\d{6}-[0-9a-f]{6}|[A-Za-z0-9._-]+-\d{8}-\d{6}-[0-9a-f]{6})\.log$`（且显式拒绝包含 `..` 或路径分隔符）。

**硬性排除（代码不读取、不遍历、不引用）**：
- `server.json`（本地 API token）、`server.lock`；
- `vpn/` 目录及所有 `.yaml`/`.yml` 文件；
- `config.json`（用户共享目录列表）；
- `github-star.json`、`addon-*.json`（任何订单号/邮箱/许可证状态）；
- 任何 `*.gvmlic`、虚拟机磁盘镜像、ISO/种子文件、共享文件夹内容。

**打包安全与容量护栏**：
- 压缩包所有成员路径强制扁平或仅 `logs/<basename>`，使用标准 `zipfile.ZIP_DEFLATED`，固定安全权限位；
- **总未压缩字节硬上限 `4 MiB`**（`4_194_304` 字节），达到上限时截断并记录 `truncated: true` 到 `summary.json`；
- 落盘策略：
  - 目标文件名固定格式：`GoldVMManager-Diagnostics-YYYYMMDD-HHMMSS-<4hex>.zip`；
  - 若请求 `destination == "desktop"`（默认）：先校验 `HOME / "Desktop"` 存在、是目录且非符号链接/重解析点且归当前用户所有（macOS/Windows），满足条件则以 `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`（`0600`）独占写入桌面；若桌面不可用/为符号链接，则安全回退写入 `STATE_DIR/diagnostics/`（私有目录 `0700`）；
  - `STATE_DIR/diagnostics/` 内自动清理仅保留最近 **5** 个导出包；
  - 同时在内存注册短期 `export_id`（32 位 hex，最多缓存最近 10 个导出路径，受锁保护），供 `POST /api/diagnostics/reveal` 安全复点定位，**绝不接受前端传入任意文件路径**。

---

### 2.2 下载链路埋点接入清单

| 模块 | 接入点 | 记录内容（全脱敏） |
| --- | --- | --- |
| `debian_artifacts.py` | `pinned_urlopen`、`ensure_debian_image`、`ensure_mihomo`、`ensure_gvproxy_windows` | 每次镜像尝试（`mirror_try`）、镜像失败回退（`mirror_fallback`）、最终成功/失败（`http_status`、`error_type`、`proxy_configured`、`proxy_port`、`bytes_downloaded`、`expected_bytes`、`duration_ms`、`sha256_matched`） |
| `debian_builder.py` | `build_golden` 关键阶段（镜像源准备、工具下载、桌面与 Claude 安装、导入母镜像） | 阶段开始/失败与错误码/摘要（脱敏） |
| `host_artifacts.py` | `acquire`（`podman-installer`、`tart`、`tart-guest-agent`、`ipsw`） | 制品名、脱敏 URL、HTTP 状态/异常类型、已下载字节与耗时 |
| `lifecycle.py` | `offline_image`（空白 macOS IPSW 下载） | 脱敏 URL、异常类型、已下载字节与耗时 |
| `addon_bridge.py` | 下载/校验可选扩展包失败或成功 | 仅记录 `component="addon_bridge"`、脱敏域名（无 query/order_id/email/sig）、HTTP 状态码与 `error_code` |

---

### 2.3 后端 HTTP API 设计（`manager.py`）

全部新增路由复用现有 Bearer Token + 同源 `Origin`/`Sec-Fetch-Site` 鉴权与严格 JSON 解析（`strict_pairs`）：

1. **`POST /api/diagnostics/export`**（macOS + Windows 均支持）：
   - 请求体严格白名单：`{"destination": "desktop" | "private", "reveal": true | false}`（均可省略，默认 `destination="desktop"`, `reveal=true`）；
   - 并发与频控：使用独立 `diagnostics_lock`（非阻塞获取，冲突返回 `409 busy`）+ 最小导出间隔 `2s`（超频返回 `429 rate_limited`）；
   - Reveal 实现：
     - macOS：`/usr/bin/open -R <exact_zip_path>`（`subprocess.run` 列表参数，零 shell）；
     - Windows：定位系统 `%WINDIR%\explorer.exe`，调用 `[str(explorer_exe), f'/select,{zip_path}']`（严格校验 `zip_path` 无换行/引号/控制字符且为已验证存在的 `.zip` 常规文件，零 shell）；
   - 返回体：
     ```json
     {
       "ok": true,
       "export_id": "a1b2c3d4...",
       "filename": "GoldVMManager-Diagnostics-20261208-074500-ab12.zip",
       "saved_location": "desktop",
       "display_path": "~/Desktop/GoldVMManager-Diagnostics-20261208-074500-ab12.zip",
       "size_bytes": 18432,
       "entry_count": 5,
       "truncated": false,
       "redacted": true,
       "revealed": true,
       "recent_error_count": 2
     }
     ```
2. **`POST /api/diagnostics/reveal`**（macOS + Windows 均支持）：
   - 请求体严格白名单：`{"export_id": "<32hex>"}`；
   - 仅允许定位本进程刚刚导出的且依然存在的常规 `.zip` 文件（非 symlink），拒绝任意路径输入。

---

### 2.4 前端 UI 设计（`static/`）

新增轻量模块 `static/diagnostics.js`（纯原生 DOM API，零 `innerHTML`，严格遵守 `script-src 'self'` CSP），并在 `static/index.html` 引入：
1. **常驻入口**：侧栏底部（连接状态上方）新增简洁次按钮 **「导出诊断日志」**（`id="export-diagnostics-btn"`），点击后弹出统一结果对话框（`id="diagnostics-dialog"`）：
   - 显示导出文件名、脱敏保存路径（`~/Desktop/...`）、文件大小、已自动脱敏声明（「已自动排除访问令牌、代理配置、密码与虚拟机文件」）；
   - 提供「在访达中显示 / 在资源管理器中显示」复点按钮与「关闭」按钮。
2. **报错现场一键入口**：
   - `static/debian.js`：Debian 引擎准备 / 母镜像构建报错区域自动附加「导出诊断日志」按钮；
   - `static/app.js`：macOS 虚拟机任务失败横幅自动附加「导出诊断日志」按钮；
   - `static/addon-bridge.js`：扩展安装/升级失败提示下方附加「导出诊断日志」按钮；
   - 全部入口共享 `window.GoldDiagnostics.exportNow()`，自带防重入加载态。

---

### 2.5 打包与平台清单同步

- `install_app.py`：将 `diagnostics.py` 和 `static/diagnostics.js` 加入 macOS App Bundle 打包清单；
- `windows/build_windows_bundle.py`：将 `diagnostics.py` 加入 `WINDOWS_PY_FILES`，将 `diagnostics.js` 加入 `WINDOWS_STATIC_FILES`；
- `windows/GoldVMManager/Program.cs`：**零改动**（继续维持 `core.DownloadStarting => args.Cancel = true` 与 `--no-proxy-server` 安全边界）；
- `packet_policy.py`：**零改动**（SHA-256 保持 `3feded0b8521c8c1f71b880731c18b53f00df64162e114b7c6936474851da10a`）；
- 版本号（6 处同步）升级至 `1.7.12`（Build `27`）。

---

## 三、安全边界、异常处理与回滚策略

1. **零敏感信息泄露**：严格白名单采集 + 统一多正则脱敏 + 单元测试放置诱饵凭据（`server.json`、`vpn/clash.yaml`、`.gvmlic`、URL `?token=`、`Bearer`、邮箱、本机路径）断言导出包内零命中；
2. **防符号链接/重解析点攻击**：日志写入、日志读取、桌面目录检查、独占创建 ZIP 及 Reveal 全部检查 `pcompat.is_reparse_or_symlink` 与 `O_NOFOLLOW`；
3. **防覆盖用户文件与防磁盘膨胀**：ZIP 使用时间戳+随机 4 位 hex 且 `O_EXCL` 独占创建；`download-diagnostics.jsonl` 单文件 1 MiB 轮转（最多 2 份）；`STATE_DIR/diagnostics/` 最多留 5 份；
4. **开源/闭源隔离红线**：开源仓零出现任何闭源内部路径、名称或代码，`check_opensource_redline.sh` 必须 `0 hits`；
5. **回滚策略**：新增模块与 API 完全独立解耦，如遇异常可直接回退分支提交恢复至 `v1.7.11`，不影响已有虚拟机与配置文件。

---

## 四、验收测试矩阵

1. **单元测试 `tests/test_diagnostics.py`（macOS + Windows 双端运行）**：
   - URL 清洗（去 userinfo / query / fragment / 非 http）与多模式文本脱敏覆盖；
   - `record_download_event` 正常落盘、1 MiB 体积轮转、symlink 拒绝、fail-safe 不抛异常；
   - `export_diagnostics_bundle` 白名单完整性 + 诱饵敏感文件（`server.json`、`vpn/clash.yaml`、`config.json`、`license.gvmlic`、symlink 日志）零泄露断言；
   - 4 MiB 未压缩总上限截断与 `truncated: true` 标记断言；
   - `Desktop` 为 symlink 或不可写时安全回退至 `STATE_DIR/diagnostics/` 断言；
   - `manager.py` `POST /api/diagnostics/export`（鉴权、非法参数、409 并发冲突、429 频控）与 `POST /api/diagnostics/reveal`（合法 `export_id` vs 路径穿越拦截）；
   - `debian_artifacts.py` 模拟下载失败/镜像回退验证 `download-diagnostics.jsonl` 产生预期结构化记录。
2. **前端测试 `tests/test_diagnostics_ui.js`**：
   - 验证侧栏按钮、结果对话框、Debian/macOS/扩展错误区快捷按钮交互与零 `innerHTML` / 零内联脚本。
3. **全量回归与打包校验**：
   - macOS 全量 Python + JS 测试套件通过；
   - `python3 -B windows/build_windows_bundle.py --verify-only` 通过；
   - GitHub Actions `windows-2022` CI（`test_windows_*.py` + `FieldContractTests` + 安装包/便携包构建）全绿；
   - `check_opensource_redline.sh` `0 hits`；
   - `packet_policy.py` SHA-256 不变。
